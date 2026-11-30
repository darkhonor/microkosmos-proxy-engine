//! The client-facing stream: whether hyper has written bytes it has not yet flushed, and since when.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use super::forward::{conclude, ExchangeClock};
use super::ConnCtx;
use crate::event::CloseReason;

/// What the client has sent: its byte count, where its heads end, and where the next head starts.
#[derive(Default)]
pub(crate) struct Reads {
    scan: Mutex<Scan>,
}

#[derive(Default)]
struct Scan {
    total: u64,
    last: [u8; 2],
    ends: VecDeque<u64>,
    next: Next,
    heard: bool,
}

#[derive(Default)]
enum Next {
    #[default]
    Fresh,
    At(u64),
    Unknown,
}

const ENDS_KEPT: usize = 64;

impl Reads {
    fn scan(&self) -> MutexGuard<'_, Scan> {
        self.scan.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn saw(&self, bytes: &[u8]) {
        let mut s = self.scan();
        for &b in bytes {
            s.total += 1;
            if b == b'\n' && (s.last[1] == b'\n' || s.last == *b"\n\r") {
                if s.ends.len() == ENDS_KEPT {
                    s.ends.pop_front();
                }
                let at = s.total;
                s.ends.push_back(at);
            }
            s.last = [s.last[1], b];
        }
        s.heard |= !bytes.is_empty();
    }

    /// A head was parsed whose body is `body` bytes long, or of unknown length if `None`.
    pub(crate) fn headed(&self, body: Option<u64>) {
        let mut s = self.scan();
        let start = match s.next {
            Next::Fresh => 0,
            Next::At(at) => at,
            Next::Unknown => return,
        };
        while s.ends.front().is_some_and(|&e| e <= start) {
            s.ends.pop_front();
        }
        s.next = match (s.ends.pop_front(), body) {
            (Some(end), Some(len)) => Next::At(end.saturating_add(len)),
            _ => Next::Unknown,
        };
    }

    /// A request ended.
    pub(crate) fn ended(&self) {
        self.scan().heard = false;
    }

    /// Whether a request has ended and the client has sent nothing of another since.
    pub(crate) fn quiet(&self) -> bool {
        let s = self.scan();
        match s.next {
            Next::Fresh => false,
            Next::At(at) => s.total <= at,
            Next::Unknown => !s.heard,
        }
    }
}

/// Delivery state of one connection's responses.
#[derive(Default)]
pub(crate) struct Delivery {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    since: Option<Instant>,
    awaiting: Option<Arc<ExchangeClock>>,
}

impl Delivery {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wrote(&self, progressed: bool, now: Instant) {
        let mut s = self.state();
        if progressed || s.since.is_none() {
            s.since = Some(now);
        }
    }

    fn flushed(&self) -> Option<Arc<ExchangeClock>> {
        let mut s = self.state();
        s.since = None;
        s.awaiting.take()
    }

    /// The exchange whose body has ended concludes `Done` at the next completed flush.
    pub(crate) fn await_flush(&self, clock: Arc<ExchangeClock>) {
        self.state().awaiting = Some(clock);
    }

    /// When unflushed bytes have waited `stall` without a write making progress; `None` if nothing is unflushed.
    pub(crate) fn deadline(&self, stall: Duration) -> Option<Instant> {
        self.state().since.and_then(|at| at.checked_add(stall))
    }
}

/// Wraps the client stream handed to hyper, reporting writes and flushes to the connection's [`Delivery`].
pub(crate) struct Wire<S> {
    pub inner: S,
    pub ctx: ConnCtx,
}

impl<S> Wire<S> {
    fn wrote(&self, polled: &Poll<io::Result<usize>>, len: usize) {
        if len == 0 {
            return;
        }
        let progressed = matches!(polled, Poll::Ready(Ok(n)) if *n > 0);
        self.ctx.delivery.wrote(progressed, Instant::now());
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Wire<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.ctx.progress.reads.saw(&buf.filled()[before..]);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Wire<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.wrote(&polled, buf.len());
        polled
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(&polled, bufs.iter().map(|b| b.len()).sum());
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        if let Poll::Ready(Ok(())) = polled {
            if let Some(clock) = self.ctx.delivery.flushed() {
                conclude(&self.ctx, &clock, CloseReason::Done);
            }
        }
        polled
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stall_clock_runs_only_while_bytes_are_unflushed() {
        let s = Duration::from_secs(1);
        let d = Delivery::default();
        let t0 = Instant::now();
        assert_eq!(d.deadline(s), None);
        d.wrote(false, t0);
        assert_eq!(d.deadline(s), Some(t0 + s));
        d.wrote(false, t0 + s / 2);
        assert_eq!(d.deadline(s), Some(t0 + s));
        d.wrote(true, t0 + s / 2);
        assert_eq!(d.deadline(s), Some(t0 + s + s / 2));
        assert!(d.flushed().is_none());
        assert_eq!(d.deadline(s), None);
        d.wrote(false, t0 + s * 5);
        assert_eq!(d.deadline(s), Some(t0 + s * 6));
        assert_eq!(d.deadline(Duration::MAX), None);
    }

    #[test]
    fn a_first_head_is_never_quiet() {
        let r = Reads::default();
        assert!(!r.quiet());
        r.ended();
        assert!(!r.quiet());
    }

    #[test]
    fn quiet_means_nothing_past_the_last_request() {
        for head in [
            &b"GET / HTTP/1.1\r\nA: b\r\n\r\n"[..],
            b"GET / HTTP/1.1\nA: b\n\n",
        ] {
            let r = Reads::default();
            for chunk in head.chunks(3) {
                r.saw(chunk);
            }
            r.headed(Some(0));
            r.ended();
            assert!(r.quiet());
            r.saw(b"G");
            assert!(!r.quiet());
        }
    }

    #[test]
    fn a_body_is_skipped_even_if_it_holds_a_blank_line() {
        let r = Reads::default();
        r.saw(b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\n\r\n");
        r.headed(Some(4));
        assert!(!r.quiet());
        r.headed(Some(0));
        assert!(r.quiet());
        r.saw(b"\r");
        assert!(!r.quiet());
    }

    #[test]
    fn an_unknown_length_falls_back_to_bytes_since_the_end() {
        let r = Reads::default();
        r.saw(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
        r.headed(None);
        assert!(!r.quiet());
        r.ended();
        assert!(r.quiet());
        r.saw(b"");
        assert!(r.quiet());
        r.saw(b"G");
        assert!(!r.quiet());
        r.headed(Some(0));
        r.ended();
        assert!(r.quiet());
    }

    #[test]
    fn a_head_with_no_end_seen_is_unknown() {
        let r = Reads::default();
        r.saw(b"GET / HTTP/1.1\r\n");
        r.headed(Some(0));
        r.ended();
        assert!(r.quiet());
        r.saw(b"x");
        assert!(!r.quiet());
    }

    #[test]
    fn only_the_newest_head_ends_are_kept() {
        let r = Reads::default();
        for _ in 0..ENDS_KEPT + 5 {
            r.saw(b"\n\n");
        }
        assert_eq!(r.scan().ends.len(), ENDS_KEPT);
        assert_eq!(r.scan().ends.back(), Some(&(2 * (ENDS_KEPT as u64 + 5))));
    }
}
