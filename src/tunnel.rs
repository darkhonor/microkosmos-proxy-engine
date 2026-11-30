//! The fixed-buffer duplex copy every tunnel runs.

use std::future::{poll_fn, Future};
use std::io::ErrorKind;
use std::pin::{pin, Pin};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::coop;
use tokio::time::{sleep_until, Instant};

use crate::discipline::{rearm_at, Deadlines, DrainSignal, Expiry};
use crate::event::{CloseReason, Direction};
use crate::revocation::{Revocation, RevokeReason};

pub(crate) struct CopyBounds {
    pub idle: Duration,
    pub stall: Duration,
    pub lifetime: Duration,
    pub drain: Duration,
    pub buffer: usize,
}

#[derive(Debug)]
pub(crate) struct CopyOutcome {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub reason: CloseReason,
}

#[derive(Clone, Copy)]
enum End {
    Client,
    Upstream,
}

impl End {
    fn other(self) -> End {
        match self {
            End::Client => End::Upstream,
            End::Upstream => End::Client,
        }
    }

    fn failed(self, kind: ErrorKind) -> CloseReason {
        match (kind, self) {
            (
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe,
                End::Client,
            ) => CloseReason::PeerClosed,
            (
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe,
                End::Upstream,
            ) => CloseReason::UpstreamClosed,
            (kind, _) => CloseReason::Io(kind),
        }
    }
}

struct Leg {
    dir: Direction,
    from: End,
    prefix: Bytes,
    buf: Box<[u8]>,
    pos: usize,
    len: usize,
    eof: bool,
    unflushed: bool,
    finished: bool,
    bytes: u64,
}

impl Leg {
    fn new(dir: Direction, from: End, prefix: Bytes, size: usize) -> Leg {
        Leg {
            dir,
            from,
            prefix,
            buf: vec![0; size].into_boxed_slice(),
            pos: 0,
            len: 0,
            eof: false,
            unflushed: false,
            finished: false,
            bytes: 0,
        }
    }

    fn held(&self) -> &[u8] {
        if self.prefix.is_empty() {
            &self.buf[self.pos..self.len]
        } else {
            &self.prefix
        }
    }

    fn consume(&mut self, n: usize) {
        if self.prefix.is_empty() {
            self.pos += n;
            if self.pos == self.len {
                self.pos = 0;
                self.len = 0;
            }
        } else {
            self.prefix.advance(n);
        }
    }

    fn poll_flush<W>(
        &mut self,
        cx: &mut Context<'_>,
        deadlines: &mut Deadlines,
        writer: Pin<&mut W>,
    ) -> Result<(), CloseReason>
    where
        W: AsyncWrite + ?Sized,
    {
        if let Poll::Ready(res) = writer.poll_flush(cx) {
            res.map_err(|e| self.from.other().failed(e.kind()))?;
            self.unflushed = false;
            deadlines.drained(self.dir);
        }
        Ok(())
    }

    /// One read, write, flush and shutdown attempt each; `Ok(true)` if any made progress.
    fn poll_once<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        deadlines: &mut Deadlines,
        reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Result<bool, CloseReason>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        if self.finished {
            return Ok(false);
        }
        let mut moved = false;
        if self.held().is_empty() && !self.eof {
            let mut rb = ReadBuf::new(&mut self.buf);
            match reader.poll_read(cx, &mut rb) {
                Poll::Ready(res) => {
                    res.map_err(|e| self.from.failed(e.kind()))?;
                    let n = rb.filled().len();
                    self.eof = n == 0;
                    self.len = n;
                    if n > 0 {
                        deadlines.waiting(self.dir, now);
                    }
                    moved = true;
                }
                Poll::Pending if self.unflushed => {
                    self.poll_flush(cx, deadlines, writer.as_mut())?;
                }
                Poll::Pending => {}
            }
        }
        if !self.held().is_empty() {
            if let Poll::Ready(res) = writer.as_mut().poll_write(cx, self.held()) {
                let to = self.from.other();
                let n = res.map_err(|e| to.failed(e.kind()))?;
                if n == 0 {
                    return Err(to.failed(ErrorKind::WriteZero));
                }
                self.consume(n);
                self.bytes += n as u64;
                deadlines.wrote(self.dir, now);
                self.unflushed = self.held().is_empty();
                moved = true;
            }
        }
        if self.held().is_empty() && self.eof {
            if self.unflushed {
                self.poll_flush(cx, deadlines, writer.as_mut())?;
            }
            if !self.unflushed {
                if let Poll::Ready(res) = writer.poll_shutdown(cx) {
                    res.map_err(|e| self.from.other().failed(e.kind()))?;
                    self.finished = true;
                    moved = true;
                }
            }
        }
        Ok(moved)
    }
}

pub(crate) fn expired(e: Expiry) -> CloseReason {
    match e {
        Expiry::Idle => CloseReason::Idle,
        Expiry::Stall(dir) => CloseReason::Stall(dir),
        Expiry::Lifetime => CloseReason::Lifetime,
        Expiry::Drain => CloseReason::Shutdown,
    }
}

pub(crate) fn revoked(r: RevokeReason) -> CloseReason {
    match r {
        RevokeReason::Revoked => CloseReason::Revoked,
        RevokeReason::Reclaimed => CloseReason::Reclaimed,
    }
}

pub(crate) async fn copy<C, U>(
    mut client: C,
    mut upstream: U,
    prefix_up: Bytes,
    prefix_down: Bytes,
    bounds: &CopyBounds,
    mut revocation: Revocation,
    mut drain: DrainSignal,
) -> CopyOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let mut deadlines = Deadlines::new(start, bounds.idle, bounds.stall, bounds.lifetime);
    let mut up = Leg::new(Direction::Up, End::Client, prefix_up, bounds.buffer);
    let mut down = Leg::new(Direction::Down, End::Upstream, prefix_down, bounds.buffer);
    for leg in [&up, &down] {
        if !leg.held().is_empty() {
            deadlines.waiting(leg.dir, start);
        }
    }
    let mut armed = rearm_at(deadlines.next(), start);
    let mut sleep = pin!(sleep_until(armed));
    let mut fired = pin!(revocation.fired());
    let mut started = pin!(drain.started());
    let mut draining = false;

    let reason = poll_fn(|cx| {
        let now = Instant::now();
        if let Poll::Ready(r) = fired.as_mut().poll(cx) {
            return Poll::Ready(revoked(r));
        }
        if !draining && started.as_mut().poll(cx).is_ready() {
            draining = true;
            if let Some(at) = now.checked_add(bounds.drain) {
                deadlines.drain_by(at);
            }
        }
        if let Some(e) = deadlines.expired(now) {
            return Poll::Ready(expired(e));
        }
        loop {
            if up.finished && down.finished {
                return Poll::Ready(CloseReason::Done);
            }
            let budget = ready!(coop::poll_proceed(cx));
            let step = up
                .poll_once(
                    cx,
                    now,
                    &mut deadlines,
                    Pin::new(&mut client),
                    Pin::new(&mut upstream),
                )
                .and_then(|a| {
                    down.poll_once(
                        cx,
                        now,
                        &mut deadlines,
                        Pin::new(&mut upstream),
                        Pin::new(&mut client),
                    )
                    .map(|b| a || b)
                });
            match step {
                Err(reason) => return Poll::Ready(reason),
                Ok(false) => break,
                Ok(true) => budget.made_progress(),
            }
        }
        let next = deadlines.next();
        if next < armed {
            armed = rearm_at(next, now);
            sleep.as_mut().reset(armed);
        }
        while sleep.as_mut().poll(cx).is_ready() {
            let now = Instant::now();
            if let Some(e) = deadlines.expired(now) {
                return Poll::Ready(expired(e));
            }
            armed = rearm_at(deadlines.next(), now);
            sleep.as_mut().reset(armed);
        }
        Poll::Pending
    })
    .await;

    CopyOutcome {
        bytes_up: up.bytes,
        bytes_down: down.bytes,
        reason,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::{self, ErrorKind};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf};
    use tokio::task::JoinHandle;
    use tokio::time::{advance, Instant};

    use super::*;
    use crate::discipline::Drain;
    use crate::event::Direction;
    use crate::revocation::{revocation, RevokeReason, Revoker};

    const IDLE: Duration = Duration::from_secs(60);
    const STALL: Duration = Duration::from_secs(10);
    const LIFETIME: Duration = Duration::from_secs(3600);
    const DRAIN: Duration = Duration::from_secs(5);

    fn bounds(buffer: usize) -> CopyBounds {
        CopyBounds {
            idle: IDLE,
            stall: STALL,
            lifetime: LIFETIME,
            drain: DRAIN,
            buffer,
        }
    }

    struct Running {
        copy: JoinHandle<CopyOutcome>,
        revoker: Revoker,
        drain: Drain,
    }

    fn start<C, U>(
        client: C,
        upstream: U,
        prefixes: (&'static [u8], &'static [u8]),
        bounds: CopyBounds,
    ) -> Running
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (revoker, rev) = revocation();
        let drain = Drain::new();
        let signal = drain.signal();
        let copy = tokio::spawn(async move {
            copy(
                client,
                upstream,
                Bytes::from_static(prefixes.0),
                Bytes::from_static(prefixes.1),
                &bounds,
                rev,
                signal,
            )
            .await
        });
        Running {
            copy,
            revoker,
            drain,
        }
    }

    struct Pipes {
        client: DuplexStream,
        origin: DuplexStream,
        running: Running,
    }

    fn pipes(capacity: usize, prefix: &'static [u8], bounds: CopyBounds) -> Pipes {
        pipes_with(capacity, (prefix, b""), bounds)
    }

    fn pipes_with(
        capacity: usize,
        prefixes: (&'static [u8], &'static [u8]),
        bounds: CopyBounds,
    ) -> Pipes {
        let (client, client_end) = duplex(capacity);
        let (upstream_end, origin) = duplex(capacity);
        Pipes {
            client,
            origin,
            running: start(client_end, upstream_end, prefixes, bounds),
        }
    }

    async fn bounded<F: std::future::Future>(body: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(5), body)
            .await
            .expect("the test did not finish in real time")
    }

    fn within(elapsed: Duration, expected: Duration) {
        assert!(
            elapsed >= expected && elapsed < expected + Duration::from_secs(1),
            "elapsed {elapsed:?}, expected {expected:?}"
        );
    }

    #[tokio::test]
    async fn bytes_flow_both_ways_and_are_counted() {
        bounded(async {
            let Pipes {
                mut client,
                mut origin,
                running,
            } = pipes(64 * 1024, b"", bounds(4096));
            client.write_all(b"hello").await.unwrap();
            let mut got = [0u8; 5];
            origin.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
            origin.write_all(b"world!!").await.unwrap();
            let mut got = [0u8; 7];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"world!!");
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            origin.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            origin.shutdown().await.unwrap();
            client.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            let out = running.copy.await.unwrap();
            assert_eq!(out.reason, CloseReason::Done);
            assert_eq!((out.bytes_up, out.bytes_down), (5, 7));
        })
        .await;
    }

    #[tokio::test]
    async fn prefix_is_sent_first_and_counted() {
        bounded(async {
            let Pipes {
                mut client,
                mut origin,
                running,
            } = pipes(64 * 1024, b"PRE", bounds(4096));
            client.write_all(b"abc").await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            origin.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"PREabc");
            origin.shutdown().await.unwrap();
            let out = running.copy.await.unwrap();
            assert_eq!(out.reason, CloseReason::Done);
            assert_eq!((out.bytes_up, out.bytes_down), (6, 0));
        })
        .await;
    }

    #[tokio::test]
    async fn the_down_prefix_reaches_the_client_first_and_is_counted() {
        bounded(async {
            let Pipes {
                mut client,
                mut origin,
                running,
            } = pipes_with(64 * 1024, (b"UP", b"DOWN"), bounds(4096));
            origin.write_all(b"xyz").await.unwrap();
            origin.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"DOWNxyz");
            client.shutdown().await.unwrap();
            origin.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"DOWNxyzUP");
            let out = running.copy.await.unwrap();
            assert_eq!(out.reason, CloseReason::Done);
            assert_eq!((out.bytes_up, out.bytes_down), (2, 7));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_down_prefix_the_client_never_reads_stalls() {
        const BIG: &[u8] = &[7u8; 4096];
        let t0 = Instant::now();
        let Pipes {
            client: _client,
            origin: _origin,
            running,
        } = pipes_with(1024, (b"", BIG), bounds(512));
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Stall(Direction::Down));
        within(t0.elapsed(), STALL);
    }

    #[tokio::test]
    async fn a_prefix_larger_than_the_buffer_is_sent_whole() {
        bounded(async {
            const BIG: &[u8] = &[7u8; 10_000];
            let Pipes {
                mut client,
                mut origin,
                running,
            } = pipes(1024, BIG, bounds(512));
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            origin.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, BIG);
            origin.shutdown().await.unwrap();
            let out = running.copy.await.unwrap();
            assert_eq!((out.reason, out.bytes_up), (CloseReason::Done, 10_000));
        })
        .await;
    }

    #[tokio::test]
    async fn half_close_keeps_the_other_direction_open() {
        bounded(async {
            const MIB: usize = 1024 * 1024;
            let Pipes {
                mut client,
                mut origin,
                running,
            } = pipes(8 * 1024, b"", bounds(4096));
            client.shutdown().await.unwrap();
            let mut eof = [0u8; 1];
            assert_eq!(origin.read(&mut eof).await.unwrap(), 0);
            let sender = tokio::spawn(async move {
                let block = vec![0xa5u8; MIB];
                origin.write_all(&block).await.unwrap();
                origin.shutdown().await.unwrap();
                origin
            });
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), MIB);
            assert!(got.iter().all(|b| *b == 0xa5));
            let _origin = sender.await.unwrap();
            let out = running.copy.await.unwrap();
            assert_eq!(out.reason, CloseReason::Done);
            assert_eq!((out.bytes_up, out.bytes_down), (0, MIB as u64));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn idle_closes_a_silent_tunnel() {
        let t0 = Instant::now();
        let Pipes {
            client: _c,
            origin: _o,
            running,
        } = pipes(1024, b"", bounds(512));
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Idle);
        within(t0.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn stall_closes_when_one_direction_cannot_write() {
        let t0 = Instant::now();
        let Pipes {
            mut client,
            origin: _origin,
            running,
        } = pipes(1024, b"", bounds(512));
        let writer = tokio::spawn(async move {
            let block = [1u8; 256];
            while client.write_all(&block).await.is_ok() {}
        });
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Stall(Direction::Up));
        within(t0.elapsed(), STALL);
        writer.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stall_is_attributed_to_the_down_direction() {
        let t0 = Instant::now();
        let Pipes {
            client: _client,
            mut origin,
            running,
        } = pipes(1024, b"", bounds(512));
        let writer = tokio::spawn(async move {
            let block = [1u8; 256];
            while origin.write_all(&block).await.is_ok() {}
        });
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Stall(Direction::Down));
        within(t0.elapsed(), STALL);
        writer.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_direction_does_not_stall() {
        let Pipes {
            mut client,
            mut origin,
            running,
        } = pipes(1024, b"", bounds(512));
        client.write_all(b"x").await.unwrap();
        let mut got = [0u8; 1];
        origin.read_exact(&mut got).await.unwrap();
        let t1 = Instant::now();
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Idle);
        within(t1.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_finished_direction_does_not_stall() {
        let Pipes {
            mut client,
            mut origin,
            running,
        } = pipes(1024, b"", bounds(512));
        client.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(origin.read(&mut eof).await.unwrap(), 0);
        let t1 = Instant::now();
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Idle);
        within(t1.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_that_progresses_restarts_the_stall_clock() {
        let t0 = Instant::now();
        let Pipes {
            mut client,
            mut origin,
            running,
        } = pipes(1024, b"", bounds(512));
        let writer = tokio::spawn(async move {
            let block = [1u8; 256];
            while client.write_all(&block).await.is_ok() {}
        });
        let mut chunk = [0u8; 64];
        for _ in 0..4 {
            tokio::time::sleep(STALL - Duration::from_secs(1)).await;
            origin.read_exact(&mut chunk).await.unwrap();
        }
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Stall(Direction::Up));
        within(t0.elapsed(), (STALL - Duration::from_secs(1)) * 4 + STALL);
        writer.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn revocation_closes_with_its_reason() {
        for (reason, expected) in [
            (RevokeReason::Revoked, CloseReason::Revoked),
            (RevokeReason::Reclaimed, CloseReason::Reclaimed),
        ] {
            let t0 = Instant::now();
            let Pipes {
                mut client,
                mut origin,
                running,
            } = pipes(1024, b"", bounds(512));
            client.write_all(b"ab").await.unwrap();
            let mut got = [0u8; 2];
            origin.read_exact(&mut got).await.unwrap();
            running.revoker.revoke(reason);
            let out = running.copy.await.unwrap();
            assert_eq!(out.reason, expected);
            assert_eq!(out.bytes_up, 2);
            assert_eq!(t0.elapsed(), Duration::ZERO);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn drain_closes_after_the_drain_bound() {
        let t0 = Instant::now();
        let Pipes {
            client: _c,
            origin: _o,
            running,
        } = pipes(1024, b"", bounds(512));
        tokio::task::yield_now().await;
        running.drain.start();
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Shutdown);
        within(t0.elapsed(), DRAIN);
    }

    #[tokio::test(start_paused = true)]
    async fn a_tunnel_that_finishes_inside_the_drain_is_done() {
        let Pipes {
            mut client,
            mut origin,
            running,
        } = pipes(1024, b"", bounds(512));
        tokio::task::yield_now().await;
        running.drain.start();
        tokio::time::sleep(DRAIN / 2).await;
        client.shutdown().await.unwrap();
        origin.shutdown().await.unwrap();
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Done);
    }

    #[tokio::test(start_paused = true)]
    async fn lifetime_closes_a_busy_tunnel() {
        let lifetime = Duration::from_secs(30);
        let b = CopyBounds {
            idle: Duration::from_secs(100),
            stall: Duration::from_secs(100),
            lifetime,
            drain: DRAIN,
            buffer: 512,
        };
        let t0 = Instant::now();
        let Pipes {
            mut client,
            mut origin,
            running,
        } = pipes(1024, b"", b);
        let writer = tokio::spawn(async move {
            while client.write_all(b"x").await.is_ok() {
                tokio::task::yield_now().await;
            }
        });
        let reader = tokio::spawn(async move {
            let mut sink = [0u8; 64];
            while matches!(origin.read(&mut sink).await, Ok(n) if n > 0) {
                tokio::task::yield_now().await;
            }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(!running.copy.is_finished());
        advance(lifetime - Duration::from_secs(1)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(!running.copy.is_finished());
        advance(Duration::from_secs(1)).await;
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Lifetime);
        assert!(out.bytes_up > 0);
        within(t0.elapsed(), lifetime);
        writer.await.unwrap();
        reader.await.unwrap();
    }

    struct Recording<T> {
        inner: T,
        largest: Arc<AtomicUsize>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for Recording<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.largest.fetch_max(buf.remaining(), Ordering::Relaxed);
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for Recording<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn buffers_never_grow() {
        bounded(async {
            const BUFFER: usize = 1024;
            const TOTAL: usize = 64 * BUFFER;
            let largest = Arc::new(AtomicUsize::new(0));
            let (mut client, client_end) = duplex(8 * BUFFER);
            let (upstream_end, mut origin) = duplex(8 * BUFFER);
            let running = start(
                Recording {
                    inner: client_end,
                    largest: largest.clone(),
                },
                Recording {
                    inner: upstream_end,
                    largest: largest.clone(),
                },
                (b"", b""),
                bounds(BUFFER),
            );
            let up = tokio::spawn(async move {
                client.write_all(&[3u8; TOTAL]).await.unwrap();
                client.shutdown().await.unwrap();
                let mut back = Vec::new();
                client.read_to_end(&mut back).await.unwrap();
                back.len()
            });
            let mut got = Vec::new();
            origin.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), TOTAL);
            origin.write_all(&[4u8; TOTAL]).await.unwrap();
            origin.shutdown().await.unwrap();
            assert_eq!(up.await.unwrap(), TOTAL);
            let out = running.copy.await.unwrap();
            assert_eq!(out.reason, CloseReason::Done);
            assert_eq!((out.bytes_up, out.bytes_down), (TOTAL as u64, TOTAL as u64));
            assert_eq!(largest.load(Ordering::Relaxed), BUFFER);
        })
        .await;
    }

    #[derive(Clone, Copy, Default)]
    struct Faults {
        read: Option<ErrorKind>,
        write: Option<ErrorKind>,
        shutdown: Option<ErrorKind>,
        flush: Option<ErrorKind>,
        zero_write: bool,
    }

    struct Failing {
        inner: DuplexStream,
        faults: Faults,
    }

    impl AsyncRead for Failing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.faults.read {
                Some(kind) => Poll::Ready(Err(kind.into())),
                None => Pin::new(&mut self.inner).poll_read(cx, buf),
            }
        }
    }

    impl AsyncWrite for Failing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.faults.zero_write {
                return Poll::Ready(Ok(0));
            }
            match self.faults.write {
                Some(kind) => Poll::Ready(Err(kind.into())),
                None => Pin::new(&mut self.inner).poll_write(cx, buf),
            }
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.faults.flush {
                Some(kind) => Poll::Ready(Err(kind.into())),
                None => Pin::new(&mut self.inner).poll_flush(cx),
            }
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.faults.shutdown {
                Some(kind) => Poll::Ready(Err(kind.into())),
                None => Pin::new(&mut self.inner).poll_shutdown(cx),
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Side {
        Client,
        Upstream,
    }

    async fn fail(side: Side, faults: Faults) -> CopyOutcome {
        let (mut client, client_end) = duplex(1024);
        let (upstream_end, mut origin) = duplex(1024);
        client.write_all(b"c").await.unwrap();
        origin.write_all(b"o").await.unwrap();
        if faults.shutdown.is_some() {
            match side {
                Side::Client => origin.shutdown().await.unwrap(),
                Side::Upstream => client.shutdown().await.unwrap(),
            }
        }
        let wrap = |inner, mine: bool| Failing {
            inner,
            faults: if mine { faults } else { Faults::default() },
        };
        let mine = matches!(side, Side::Client);
        let running = start(
            wrap(client_end, mine),
            wrap(upstream_end, !mine),
            (b"", b""),
            bounds(512),
        );
        let out = running.copy.await.unwrap();
        drop((client, origin));
        out
    }

    #[tokio::test(start_paused = true)]
    async fn resets_are_attributed_to_their_side() {
        let sides = [
            (Side::Client, CloseReason::PeerClosed),
            (Side::Upstream, CloseReason::UpstreamClosed),
        ];
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            for (side, expected) in sides {
                for faults in [
                    Faults {
                        read: Some(kind),
                        ..Faults::default()
                    },
                    Faults {
                        write: Some(kind),
                        ..Faults::default()
                    },
                    Faults {
                        shutdown: Some(kind),
                        ..Faults::default()
                    },
                    Faults {
                        flush: Some(kind),
                        ..Faults::default()
                    },
                ] {
                    assert_eq!(fail(side, faults).await.reason, expected);
                }
            }
        }
        for (side, _) in sides {
            let faults = Faults {
                read: Some(ErrorKind::TimedOut),
                ..Faults::default()
            };
            assert_eq!(
                fail(side, faults).await.reason,
                CloseReason::Io(ErrorKind::TimedOut)
            );
            let faults = Faults {
                write: Some(ErrorKind::TimedOut),
                ..Faults::default()
            };
            assert_eq!(
                fail(side, faults).await.reason,
                CloseReason::Io(ErrorKind::TimedOut)
            );
            let faults = Faults {
                flush: Some(ErrorKind::TimedOut),
                ..Faults::default()
            };
            assert_eq!(
                fail(side, faults).await.reason,
                CloseReason::Io(ErrorKind::TimedOut)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_direction_that_wrote_nothing_is_not_flushed() {
        let (_client, client_end) = duplex(1024);
        let (upstream_end, _origin) = duplex(1024);
        let faults = Faults {
            flush: Some(ErrorKind::BrokenPipe),
            ..Faults::default()
        };
        let running = start(
            client_end,
            Failing {
                inner: upstream_end,
                faults,
            },
            (b"", b""),
            bounds(512),
        );
        assert_eq!(running.copy.await.unwrap().reason, CloseReason::Idle);
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_length_write_is_an_error() {
        for side in [Side::Client, Side::Upstream] {
            let faults = Faults {
                zero_write: true,
                ..Faults::default()
            };
            let out = fail(side, faults).await;
            assert_eq!(out.reason, CloseReason::Io(ErrorKind::WriteZero));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_written_before_an_error_are_counted() {
        let (mut client, client_end) = duplex(1024);
        let (upstream_end, mut origin) = duplex(1024);
        let running = start(client_end, upstream_end, (b"PRE", b""), bounds(512));
        let mut got = [0u8; 3];
        origin.read_exact(&mut got).await.unwrap();
        client.write_all(b"xy").await.unwrap();
        let mut got = [0u8; 2];
        origin.read_exact(&mut got).await.unwrap();
        drop(origin);
        client.write_all(b"z").await.unwrap();
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::UpstreamClosed);
        assert_eq!((out.bytes_up, out.bytes_down), (5, 0));
        drop(client);
    }

    #[tokio::test(start_paused = true)]
    async fn buffered_writes_are_flushed() {
        let (mut client, client_end) = duplex(1024);
        let (upstream_end, mut origin) = duplex(1024);
        let running = start(
            client_end,
            BufWriter::with_capacity(64 * 1024, upstream_end),
            (b"", b""),
            bounds(512),
        );
        client.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        origin.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        origin.write_all(b"back").await.unwrap();
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"back");
        client.shutdown().await.unwrap();
        origin.shutdown().await.unwrap();
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Done);
        assert_eq!((out.bytes_up, out.bytes_down), (5, 4));
    }

    struct Unflushable {
        inner: DuplexStream,
    }

    impl AsyncRead for Unflushable {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Unflushable {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unflushed_direction_stalls() {
        let t0 = Instant::now();
        let (mut client, client_end) = duplex(1024);
        let (upstream_end, _origin) = duplex(1024);
        let running = start(
            client_end,
            Unflushable {
                inner: upstream_end,
            },
            (b"", b""),
            bounds(512),
        );
        client.write_all(b"x").await.unwrap();
        let out = running.copy.await.unwrap();
        assert_eq!(out.reason, CloseReason::Stall(Direction::Up));
        within(t0.elapsed(), STALL);
    }
}
