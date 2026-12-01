//! The load generator: cases (a) to (d) through a proxy, or direct to the sink.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

const MIB: usize = 1024 * 1024;
const GIB: f64 = 1024.0 * MIB as f64;
const CHUNK: usize = 64 * 1024;

/// How each exchange tells the sink it is complete; must match the sink's [`Mode`](crate::sink::Mode).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exchange {
    /// Send the payload, then half-close.
    HalfClose,
    /// Send an 8-byte little-endian length, then the payload; never half-close.
    Framed,
}

/// How much each case does, and how long a case may take before the run fails.
#[derive(Clone, Debug)]
pub struct Scale {
    /// Untimed one-byte exchanges before (a).
    pub warmup: usize,
    /// Timed sequential one-byte exchanges in (a).
    pub sequential: usize,
    /// Bytes through the one tunnel of (b).
    pub bulk_bytes: usize,
    /// Tunnels in (c).
    pub concurrent: usize,
    /// Bytes through each tunnel of (c).
    pub each_bytes: usize,
    /// Tunnels (c) opens at a time.
    pub open_at_once: usize,
    /// Concurrent workers in (d).
    pub workers: usize,
    /// One-byte exchanges each worker of (d) runs.
    pub per_worker: usize,
    /// The watchdog over each whole case, outside its clock.
    pub case_timeout: Duration,
}

impl Scale {
    /// The scale of the recorded runs in `docs/benchmarks.md`.
    pub fn full() -> Scale {
        Scale {
            warmup: 200,
            sequential: 1000,
            bulk_bytes: 1024 * MIB,
            concurrent: 256,
            each_bytes: 16 * MIB,
            open_at_once: 32,
            workers: 64,
            per_worker: 200,
            case_timeout: Duration::from_secs(900),
        }
    }
}

/// The figures of one run, and the work behind them.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// The target and exchange, as `RESULT` lines name them.
    pub label: String,
    /// (a) median exchange, microseconds.
    pub a_median_us: f64,
    /// (a) p99 exchange, microseconds.
    pub a_p99_us: f64,
    /// (b) GiB per second through one tunnel.
    pub b_gib_s: f64,
    /// (c) aggregate GiB per second.
    pub c_gib_s: f64,
    /// (d) exchanges per second across all workers.
    pub d_tunnels_s: f64,
    /// (d) median exchange, microseconds.
    pub d_median_us: f64,
    /// (d) p99 exchange, microseconds.
    pub d_p99_us: f64,
    /// (a) exchanges completed, warm-ups included.
    pub a_exchanges: usize,
    /// (b) payload bytes sent and acknowledged.
    pub b_bytes: usize,
    /// (c) payload bytes sent and acknowledged, all tunnels.
    pub c_bytes: usize,
    /// (d) exchanges completed, all workers.
    pub d_exchanges: usize,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let l = &self.label;
        writeln!(
            f,
            "RESULT {l} a_median_us={:.1} a_p99_us={:.1}",
            self.a_median_us, self.a_p99_us
        )?;
        writeln!(f, "RESULT {l} b_gib_s={:.2}", self.b_gib_s)?;
        writeln!(f, "RESULT {l} c_gib_s={:.2}", self.c_gib_s)?;
        writeln!(
            f,
            "RESULT {l} d_tunnels_s={:.0} d_median_us={:.1} d_p99_us={:.1}",
            self.d_tunnels_s, self.d_median_us, self.d_p99_us
        )
    }
}

/// Runs cases (a) to (d) against `origin`, through `proxy` when given.
///
/// Each case runs under its own [`Scale::case_timeout`]; an error names the case and the step.
pub async fn run(
    origin: SocketAddr,
    proxy: Option<SocketAddr>,
    exchange: Exchange,
    scale: &Scale,
) -> io::Result<Report> {
    scale.check()?;
    let label = format!(
        "{}{}",
        proxy.map_or("direct".to_string(), |p| p.to_string()),
        match exchange {
            Exchange::HalfClose => "/halfclose",
            Exchange::Framed => "/framed",
        }
    );
    let t = Target {
        origin,
        proxy,
        exchange,
    };
    let within = scale.case_timeout;

    let mut a = case("a", within, case_a(t, scale.warmup, scale.sequential)).await?;
    a.sort();
    let (b_elapsed, _bulk) = case("b", within, case_b(t, scale.bulk_bytes)).await?;
    let (c_elapsed, c_bytes) = case(
        "c",
        within,
        case_c(t, scale.concurrent, scale.each_bytes, scale.open_at_once),
    )
    .await?;
    let (d_elapsed, mut d) = case("d", within, case_d(t, scale.workers, scale.per_worker)).await?;
    d.sort();

    Ok(Report {
        label,
        a_median_us: us(pct(&a, 0.5)),
        a_p99_us: us(pct(&a, 0.99)),
        b_gib_s: gib_per_s(scale.bulk_bytes, b_elapsed),
        c_gib_s: gib_per_s(c_bytes, c_elapsed),
        d_tunnels_s: per_s(d.len(), d_elapsed),
        d_median_us: us(pct(&d, 0.5)),
        d_p99_us: us(pct(&d, 0.99)),
        a_exchanges: scale.warmup + a.len(),
        b_bytes: scale.bulk_bytes,
        c_bytes,
        d_exchanges: d.len(),
    })
}

impl Scale {
    fn check(&self) -> io::Result<()> {
        for (name, value) in [
            ("sequential", self.sequential),
            ("bulk_bytes", self.bulk_bytes),
            ("concurrent", self.concurrent),
            ("each_bytes", self.each_bytes),
            ("open_at_once", self.open_at_once),
            ("workers", self.workers),
            ("per_worker", self.per_worker),
        ] {
            if value == 0 {
                return Err(invalid(format!("scale: {name} must be at least 1")));
            }
        }
        if self.case_timeout.is_zero() {
            return Err(invalid("scale: case_timeout must be nonzero".to_owned()));
        }
        if self.workers.checked_mul(self.per_worker).is_none()
            || self.concurrent.checked_mul(self.each_bytes).is_none()
        {
            return Err(invalid("scale: a case's total overflows".to_owned()));
        }
        Ok(())
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Clone, Copy)]
struct Target {
    origin: SocketAddr,
    proxy: Option<SocketAddr>,
    exchange: Exchange,
}

/// Spawned tasks of one case, aborted when the case ends early.
struct Tasks<T>(Vec<JoinHandle<T>>);

impl<T> Drop for Tasks<T> {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

async fn case<T>(
    name: &str,
    within: Duration,
    work: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match tokio::time::timeout(within, work).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(io::Error::new(e.kind(), format!("case ({name}): {e}"))),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("case ({name}) did not finish within {within:?}"),
        )),
    }
}

async fn case_a(t: Target, warmup: usize, sequential: usize) -> io::Result<Vec<Duration>> {
    for _ in 0..warmup {
        one_byte(t).await?;
    }
    let mut v = Vec::with_capacity(sequential);
    for _ in 0..sequential {
        v.push(one_byte(t).await?);
    }
    Ok(v)
}

async fn case_b(t: Target, bytes: usize) -> io::Result<(Duration, TcpStream)> {
    let start = Instant::now();
    let mut s = open(t).await?;
    send_all(&mut s, bytes, t.exchange).await?;
    Ok((start.elapsed(), s))
}

async fn case_c(
    t: Target,
    concurrent: usize,
    each: usize,
    at_once: usize,
) -> io::Result<(Duration, usize)> {
    let gate = Arc::new(Semaphore::new(at_once));
    let mut opening = Tasks(
        (0..concurrent)
            .map(|_| {
                let gate = Arc::clone(&gate);
                tokio::spawn(async move {
                    let _permit = gate.acquire().await.map_err(io::Error::other)?;
                    open(t).await
                })
            })
            .collect(),
    );
    let mut opened = Vec::with_capacity(concurrent);
    for o in &mut opening.0 {
        opened.push(o.await.map_err(io::Error::other)??);
    }
    drop(opening);
    let start = Instant::now();
    let mut tasks = Tasks(
        opened
            .into_iter()
            .map(|mut s| tokio::spawn(async move { send_all(&mut s, each, t.exchange).await }))
            .collect(),
    );
    for task in &mut tasks.0 {
        task.await.map_err(io::Error::other)??;
    }
    let elapsed = start.elapsed();
    Ok((elapsed, tasks.0.len() * each))
}

async fn case_d(t: Target, workers: usize, per: usize) -> io::Result<(Duration, Vec<Duration>)> {
    let start = Instant::now();
    let mut tasks = Tasks(
        (0..workers)
            .map(|_| {
                tokio::spawn(async move {
                    let mut v = Vec::with_capacity(per);
                    for _ in 0..per {
                        v.push(one_byte(t).await?);
                    }
                    Ok::<_, io::Error>(v)
                })
            })
            .collect(),
    );
    let mut all = Vec::with_capacity(workers * per);
    for task in &mut tasks.0 {
        all.extend(task.await.map_err(io::Error::other)??);
    }
    Ok((start.elapsed(), all))
}

async fn open(t: Target) -> io::Result<TcpStream> {
    let Some(proxy) = t.proxy else {
        let s = connect(t.origin).await?;
        s.set_nodelay(true)?;
        return Ok(s);
    };
    let mut s = connect(proxy).await?;
    s.set_nodelay(true)?;
    let o = t.origin.to_string();
    s.write_all(format!("CONNECT {o} HTTP/1.1\r\nHost: {o}\r\n\r\n").as_bytes())
        .await
        .map_err(at("send CONNECT"))?;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.map_err(at("read the CONNECT reply"))? != 1 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "proxy closed during the CONNECT reply, after {:?}",
                    String::from_utf8_lossy(&head)
                ),
            ));
        }
        head.push(b[0]);
    }
    if !(head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200")) {
        let line = head.split(|&c| c == b'\r').next().unwrap_or_default();
        return Err(io::Error::other(format!(
            "proxy refused the tunnel: {}",
            String::from_utf8_lossy(line)
        )));
    }
    Ok(s)
}

async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    TcpStream::connect(addr)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("connect to {addr}: {e}")))
}

fn at(step: &'static str) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{step}: {e}"))
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "tunnel closed before the origin answered",
    )
}

async fn one_byte(t: Target) -> io::Result<Duration> {
    let start = Instant::now();
    let mut s = open(t).await?;
    match t.exchange {
        Exchange::Framed => {
            s.write_all(&1u64.to_le_bytes()).await.map_err(at("send"))?;
            s.write_all(b"x").await.map_err(at("send"))?;
        }
        Exchange::HalfClose => {
            s.write_all(b"x").await.map_err(at("send"))?;
            s.shutdown().await.map_err(at("half-close"))?;
        }
    }
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => closed(),
        _ => at("read the answer")(e),
    })?;
    Ok(start.elapsed())
}

async fn send_all(s: &mut TcpStream, bytes: usize, exchange: Exchange) -> io::Result<()> {
    let chunk = vec![0xa5u8; CHUNK];
    if exchange == Exchange::Framed {
        s.write_all(&(bytes as u64).to_le_bytes())
            .await
            .map_err(at("send"))?;
    }
    let mut left = bytes;
    while left > 0 {
        let n = left.min(chunk.len());
        s.write_all(&chunk[..n]).await.map_err(at("send"))?;
        left -= n;
    }
    if exchange == Exchange::HalfClose {
        s.shutdown().await.map_err(at("half-close"))?;
    }
    let mut ack = [0u8; 1];
    if s.read(&mut ack).await.map_err(at("read the answer"))? != 1 {
        return Err(closed());
    }
    Ok(())
}

fn pct(sorted: &[Duration], p: f64) -> Duration {
    let n = sorted.len();
    let rank = ((n as f64 * p).ceil() as usize).clamp(1, n.max(1));
    sorted.get(rank - 1).copied().unwrap_or_default()
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn per_s(count: usize, elapsed: Duration) -> f64 {
    count as f64 / elapsed.as_secs_f64()
}

fn gib_per_s(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / GIB / elapsed.as_secs_f64()
}

#[cfg(test)]
mod tests {
    use microkosmos_proxy_engine::TcpAcceptor;
    use tokio::net::TcpListener;

    use super::*;
    use crate::fakes;
    use crate::sink::counts::Counts;
    use crate::sink::{self, Mode};

    fn small() -> Scale {
        Scale {
            warmup: 2,
            sequential: 20,
            bulk_bytes: 4 * MIB,
            concurrent: 8,
            each_bytes: MIB,
            open_at_once: 4,
            workers: 4,
            per_worker: 10,
            case_timeout: Duration::from_secs(10),
        }
    }

    async fn counted_sink(mode: Mode) -> (SocketAddr, Counts) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counts = Counts::default();
        tokio::spawn(sink::serve_with(listener, mode, counts.clone()));
        (addr, counts)
    }

    async fn engine() -> SocketAddr {
        let engine = crate::engine::bench_engine().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
        addr
    }

    fn mode(exchange: Exchange) -> Mode {
        match exchange {
            Exchange::HalfClose => Mode::HalfClose,
            Exchange::Framed => Mode::Framed,
        }
    }

    fn assert_complete(report: &Report, counts: &Counts, exchange: Exchange, scale: &Scale) {
        let one_byte = scale.warmup + scale.sequential;
        let workers = scale.workers * scale.per_worker;
        assert_eq!(report.a_exchanges, one_byte);
        assert_eq!(report.d_exchanges, workers);
        assert_eq!(report.b_bytes, scale.bulk_bytes);
        assert_eq!(report.c_bytes, scale.concurrent * scale.each_bytes);
        let frame = usize::from(exchange == Exchange::Framed) * 8;
        let tunnels = one_byte + 1 + scale.concurrent + workers;
        let payload = one_byte + scale.bulk_bytes + report.c_bytes + workers;
        assert_eq!(counts.bytes(), (payload + tunnels * frame) as u64);
        assert_eq!(counts.answers(), tunnels as u64);
        for figure in [
            report.a_median_us,
            report.a_p99_us,
            report.b_gib_s,
            report.c_gib_s,
            report.d_tunnels_s,
            report.d_median_us,
            report.d_p99_us,
        ] {
            assert!(figure.is_finite() && figure > 0.0, "{report:?}");
        }
        assert!(report.a_median_us <= report.a_p99_us, "{report:?}");
        assert!(report.d_median_us <= report.d_p99_us, "{report:?}");
    }

    async fn completes(proxy: bool, exchange: Exchange) {
        let scale = small();
        let (origin, counts) = counted_sink(mode(exchange)).await;
        let proxy = if proxy { Some(engine().await) } else { None };
        let report = run(origin, proxy, exchange, &scale).await.unwrap();
        let target = proxy.map_or("direct".to_owned(), |p| p.to_string());
        let suffix = match exchange {
            Exchange::HalfClose => "halfclose",
            Exchange::Framed => "framed",
        };
        assert_eq!(report.label, format!("{target}/{suffix}"));
        assert_complete(&report, &counts, exchange, &scale);
    }

    #[tokio::test]
    async fn direct_half_close_completes_every_case() {
        completes(false, Exchange::HalfClose).await;
    }

    #[tokio::test]
    async fn direct_framed_completes_every_case() {
        completes(false, Exchange::Framed).await;
    }

    #[tokio::test]
    async fn engine_half_close_completes_every_case() {
        completes(true, Exchange::HalfClose).await;
    }

    #[tokio::test]
    async fn engine_framed_completes_every_case() {
        completes(true, Exchange::Framed).await;
    }

    #[tokio::test]
    async fn the_shipped_sink_serves_a_full_run() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = listener.local_addr().unwrap();
        tokio::spawn(sink::serve(listener, Mode::Framed));
        let proxy = engine().await;
        let report = run(origin, Some(proxy), Exchange::Framed, &small())
            .await
            .unwrap();
        assert_eq!(report.d_exchanges, 40);
    }

    #[tokio::test]
    async fn a_proxy_that_drops_half_closed_tunnels_fails_half_close() {
        let (origin, _) = counted_sink(Mode::HalfClose).await;
        let proxy = fakes::half_close_dropping().await;
        let e = run(origin, Some(proxy), Exchange::HalfClose, &small())
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        assert!(
            e.to_string()
                .contains("tunnel closed before the origin answered"),
            "{e}"
        );
        assert!(e.to_string().contains("case (a)"), "{e}");
    }

    #[tokio::test]
    async fn a_proxy_that_drops_half_closed_tunnels_passes_framed() {
        let (origin, counts) = counted_sink(Mode::Framed).await;
        let proxy = fakes::half_close_dropping().await;
        let scale = small();
        let report = run(origin, Some(proxy), Exchange::Framed, &scale)
            .await
            .unwrap();
        assert_complete(&report, &counts, Exchange::Framed, &scale);
    }

    #[tokio::test]
    async fn a_refusal_names_the_status_line() {
        let (origin, _) = counted_sink(Mode::Framed).await;
        let proxy = fakes::refusing().await;
        let e = run(origin, Some(proxy), Exchange::Framed, &small())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("HTTP/1.1 403 Forbidden"), "{e}");
        assert!(!e.to_string().contains("Content-Length"), "{e}");
    }

    #[tokio::test]
    async fn a_reply_cut_short_names_what_arrived() {
        let (origin, _) = counted_sink(Mode::Framed).await;
        let proxy = fakes::truncating().await;
        let e = run(origin, Some(proxy), Exchange::Framed, &small())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("HTTP/1.1 200 Conn"), "{e}");
        assert!(e.to_string().contains("case (a)"), "{e}");
    }

    #[tokio::test]
    async fn an_unreachable_proxy_names_the_case() {
        let (origin, _) = counted_sink(Mode::Framed).await;
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = closed.local_addr().unwrap();
        drop(closed);
        let e = run(origin, Some(proxy), Exchange::Framed, &small())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("case (a)"), "{e}");
        assert!(e.to_string().contains(&proxy.to_string()), "{e}");
    }

    #[tokio::test]
    async fn a_silent_proxy_fails_case_a_by_its_watchdog() {
        let (origin, _) = counted_sink(Mode::Framed).await;
        let proxy = fakes::silent().await;
        let scale = Scale {
            case_timeout: Duration::from_millis(200),
            ..small()
        };
        let t = Instant::now();
        let e = run(origin, Some(proxy), Exchange::Framed, &scale)
            .await
            .unwrap_err();
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(t.elapsed() >= Duration::from_millis(200));
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(e.to_string().contains("case (a)"), "{e}");
    }

    #[tokio::test]
    async fn every_case_has_its_own_watchdog() {
        let (origin, counts) = counted_sink(Mode::HalfClose).await;
        for (scale, case) in [
            (
                Scale {
                    bulk_bytes: 1 << 40,
                    ..small()
                },
                "case (b)",
            ),
            (
                Scale {
                    each_bytes: 1 << 40,
                    ..small()
                },
                "case (c)",
            ),
        ] {
            let scale = Scale {
                case_timeout: Duration::from_millis(300),
                ..scale
            };
            let e = run(origin, None, Exchange::HalfClose, &scale)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
            assert!(e.to_string().contains(case), "{e}");
            stops_sending(&counts).await;
        }
    }

    async fn stops_sending(counts: &Counts) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let settled = counts.bytes();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(counts.bytes(), settled, "the case's tasks outlived it");
    }

    #[tokio::test]
    async fn case_d_has_a_watchdog_that_ends_its_workers() {
        let (origin, _) = counted_sink(Mode::HalfClose).await;
        let scale = Scale {
            case_timeout: Duration::from_millis(300),
            ..small()
        };
        let before_d = scale.warmup + scale.sequential + 1 + scale.concurrent;
        let (proxy, closed) = fakes::stalling_after(before_d).await;
        let e = run(origin, Some(proxy), Exchange::HalfClose, &scale)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(e.to_string().contains("case (d)"), "{e}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            closed.load(std::sync::atomic::Ordering::SeqCst),
            scale.workers
        );
    }

    #[tokio::test]
    async fn a_scale_with_nothing_to_measure_is_refused() {
        let (origin, counts) = counted_sink(Mode::Framed).await;
        let zero = [
            Scale {
                sequential: 0,
                ..small()
            },
            Scale {
                bulk_bytes: 0,
                ..small()
            },
            Scale {
                concurrent: 0,
                ..small()
            },
            Scale {
                each_bytes: 0,
                ..small()
            },
            Scale {
                open_at_once: 0,
                ..small()
            },
            Scale {
                workers: 0,
                ..small()
            },
            Scale {
                per_worker: 0,
                ..small()
            },
            Scale {
                case_timeout: Duration::ZERO,
                ..small()
            },
            Scale {
                workers: usize::MAX,
                per_worker: 2,
                ..small()
            },
            Scale {
                concurrent: 2,
                each_bytes: usize::MAX,
                ..small()
            },
        ];
        for scale in zero {
            let e = run(origin, None, Exchange::Framed, &scale)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{scale:?}");
        }
        assert_eq!(counts.bytes(), 0);
    }

    #[tokio::test]
    async fn a_scale_without_warmup_runs() {
        let (origin, counts) = counted_sink(Mode::Framed).await;
        let scale = Scale {
            warmup: 0,
            ..small()
        };
        let report = run(origin, None, Exchange::Framed, &scale).await.unwrap();
        assert_complete(&report, &counts, Exchange::Framed, &scale);
    }

    #[test]
    fn full_scale_is_the_recorded_one() {
        let s = Scale::full();
        assert_eq!(
            (
                s.warmup,
                s.sequential,
                s.bulk_bytes,
                s.concurrent,
                s.each_bytes,
                s.open_at_once,
                s.workers,
                s.per_worker,
                s.case_timeout
            ),
            (
                200,
                1000,
                1 << 30,
                256,
                16 << 20,
                32,
                64,
                200,
                Duration::from_secs(900)
            )
        );
    }

    #[test]
    fn report_prints_the_result_lines() {
        let report = Report {
            label: "127.0.0.1:3129/framed".to_owned(),
            a_median_us: 63.84,
            a_p99_us: 104.65,
            b_gib_s: 6.894,
            c_gib_s: 3.775,
            d_tunnels_s: 51666.4,
            d_median_us: 1146.04,
            d_p99_us: 2864.06,
            a_exchanges: 1200,
            b_bytes: 1 << 30,
            c_bytes: 1 << 32,
            d_exchanges: 12800,
        };
        assert_eq!(
            report.to_string(),
            "RESULT 127.0.0.1:3129/framed a_median_us=63.8 a_p99_us=104.7\n\
             RESULT 127.0.0.1:3129/framed b_gib_s=6.89\n\
             RESULT 127.0.0.1:3129/framed c_gib_s=3.77\n\
             RESULT 127.0.0.1:3129/framed d_tunnels_s=51666 d_median_us=1146.0 d_p99_us=2864.1\n"
        );
    }

    fn micros(v: &[u64]) -> Vec<Duration> {
        v.iter().map(|&n| Duration::from_micros(n)).collect()
    }

    #[test]
    fn pct_of_one_is_that_one() {
        let v = micros(&[7]);
        assert_eq!(pct(&v, 0.5), Duration::from_micros(7));
        assert_eq!(pct(&v, 0.99), Duration::from_micros(7));
    }

    #[test]
    fn pct_of_a_hundred_takes_the_ceiling_rank() {
        let v = micros(&(1..=100).collect::<Vec<_>>());
        assert_eq!(pct(&v, 0.5), Duration::from_micros(50));
        assert_eq!(pct(&v, 0.99), Duration::from_micros(99));
        assert_eq!(pct(&v, 1.0), Duration::from_micros(100));
        assert_eq!(pct(&v, 0.0), Duration::from_micros(1));
    }

    #[test]
    fn pct_of_a_thousand_matches_the_recorded_runs() {
        let v = micros(&(1..=1000).collect::<Vec<_>>());
        assert_eq!(pct(&v, 0.5), Duration::from_micros(500));
        assert_eq!(pct(&v, 0.99), Duration::from_micros(990));
        let odd = micros(&[1, 2, 3]);
        assert_eq!(pct(&odd, 0.5), Duration::from_micros(2));
    }

    #[test]
    fn pct_of_nothing_is_zero() {
        assert_eq!(pct(&[], 0.5), Duration::ZERO);
    }

    #[test]
    fn the_bulk_write_is_64_kib() {
        assert_eq!(CHUNK, 65536);
    }

    #[test]
    fn microseconds_and_rates() {
        assert_eq!(super::us(Duration::from_micros(250)), 250.0);
        assert_eq!(super::us(Duration::from_nanos(1500)), 1.5);
        assert_eq!(per_s(12800, Duration::from_millis(250)), 51200.0);
        assert_eq!(per_s(3, Duration::from_secs(2)), 1.5);
    }

    #[test]
    fn throughput_is_gib_over_seconds() {
        assert_eq!(gib_per_s(1 << 30, Duration::from_secs(1)), 1.0);
        assert_eq!(gib_per_s(1 << 32, Duration::from_millis(500)), 8.0);
        assert_eq!(gib_per_s(1 << 29, Duration::from_secs(2)), 0.25);
    }
}
