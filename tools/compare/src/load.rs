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
const MAX_COUNT: usize = 1 << 20;
const MAX_BYTES: usize = 1 << 40;
const MAX_HEAD: usize = 16 * 1024;

/// How each exchange tells the sink it is complete; must match the sink's [`Mode`](crate::sink::Mode).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exchange {
    /// Send the payload, then half-close.
    HalfClose,
    /// Send an 8-byte little-endian length, then the payload; never half-close.
    Framed,
}

/// How much each case does, and how long a case may take before the run fails.
///
/// [`run`] refuses a count above 2^20 (`workers × per_worker` included), a byte size above 1 TiB
/// (`concurrent × each_bytes` included), and more `open_at_once` permits than a semaphore holds.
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

/// The figures of one run.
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
    let c_elapsed = case(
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
        c_gib_s: gib_per_s(scale.concurrent_bytes(), c_elapsed),
        d_tunnels_s: per_s(d.len(), d_elapsed),
        d_median_us: us(pct(&d, 0.5)),
        d_p99_us: us(pct(&d, 0.99)),
    })
}

impl Scale {
    fn concurrent_bytes(&self) -> usize {
        self.concurrent * self.each_bytes
    }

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
        for (name, value, cap) in [
            ("warmup", self.warmup, MAX_COUNT),
            ("sequential", self.sequential, MAX_COUNT),
            ("bulk_bytes", self.bulk_bytes, MAX_BYTES),
            ("concurrent", self.concurrent, MAX_COUNT),
            ("each_bytes", self.each_bytes, MAX_BYTES),
            ("open_at_once", self.open_at_once, Semaphore::MAX_PERMITS),
            ("workers", self.workers, MAX_COUNT),
            ("per_worker", self.per_worker, MAX_COUNT),
        ] {
            if value > cap {
                return Err(invalid(format!("scale: {name} must be at most {cap}")));
            }
        }
        for (name, a, b, cap) in [
            (
                "workers × per_worker",
                self.workers,
                self.per_worker,
                MAX_COUNT,
            ),
            (
                "concurrent × each_bytes",
                self.concurrent,
                self.each_bytes,
                MAX_BYTES,
            ),
        ] {
            if a.checked_mul(b).is_none_or(|total| total > cap) {
                return Err(invalid(format!("scale: {name} must be at most {cap}")));
            }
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

async fn case_c(t: Target, concurrent: usize, each: usize, at_once: usize) -> io::Result<Duration> {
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
    Ok(elapsed)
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
        if head.len() >= MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("CONNECT reply head reached {MAX_HEAD} bytes without ending"),
            ));
        }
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
mod tests;
