//! `CONNECT` added latency and throughput against a loopback sink origin; prints results.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use microkosmos_proxy_engine::{
    Admission, Audit, Bounds, BoxFuture, CapacityKey, CountingCapacity, CountingCaps, Decision,
    Engine, EngineConfig, Event, Hop, Policy, ProxyRequest, Resolver, Revocation, Route, Screen,
    Seams, TcpAcceptor, Ticket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MIB: usize = 1024 * 1024;

struct AllowAll;

impl Policy for AllowAll {
    fn decide<'a>(&'a self, _req: &'a ProxyRequest) -> BoxFuture<'a, Decision> {
        Box::pin(async {
            Decision::Admit(Admission {
                ticket: Ticket::new("bench"),
                capacity_key: CapacityKey::new("bench"),
                revocation: Revocation::never(),
                route: Route::Direct,
            })
        })
    }
}

struct NoAudit;

impl Audit for NoAudit {
    fn record(&self, _event: Event) {}
}

struct LoopbackScreen;

impl Screen for LoopbackScreen {
    fn check(&self, _ticket: &Ticket, _host: &str, _addr: std::net::IpAddr) -> Result<(), String> {
        Ok(())
    }
}

struct Literal;

impl Resolver for Literal {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<std::net::IpAddr>>> {
        Box::pin(async move {
            host.parse()
                .map(|a| vec![a])
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::NotFound))
        })
    }
}

struct BenchHop;

impl Hop for BenchHop {
    fn via(&self) -> http::HeaderValue {
        http::HeaderValue::from_static("1.1 bench")
    }

    fn forwarded_for(&self) -> Option<http::HeaderValue> {
        None
    }

    fn attribution_name(&self) -> Option<http::HeaderName> {
        None
    }

    fn attribution(&self, _ticket: &Ticket) -> Option<http::HeaderValue> {
        None
    }
}

fn bounds() -> Bounds {
    let s = Duration::from_secs(1);
    Bounds {
        head_read: s * 10,
        head_max_bytes: 16384,
        head_max_count: 64,
        decide: s * 5,
        challenges: 2,
        resolve: s * 5,
        connect: s * 10,
        chain: s * 10,
        upstream_head: s * 30,
        idle: s * 300,
        stall: s * 300,
        lifetime: s * 3600,
        drain: s,
        copy_buffer: 16384,
        linger: s,
        lingering: 8,
    }
}

/// Reads everything it is sent, then answers one byte and closes.
async fn sink() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = s.write_all(b"k").await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn proxy() -> SocketAddr {
    let engine = Engine::new(
        EngineConfig::new(bounds(), Vec::new(), Vec::new()).unwrap(),
        Seams {
            policy: Arc::new(AllowAll),
            capacity: CountingCapacity::new(CountingCaps {
                peer_total: 100_000,
                per_peer_ip: None,
                total: 100_000,
                per_key: 100_000,
            }),
            resolver: Arc::new(Literal),
            screen: Arc::new(LoopbackScreen),
            audit: Arc::new(NoAudit),
            hop: Arc::new(BenchHop),
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
    addr
}

async fn tunnel(proxy: SocketAddr, origin: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.set_nodelay(true).unwrap();
    let t = origin.to_string();
    s.write_all(format!("CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).await.unwrap(), 1);
        head.push(b[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    s
}

async fn send_all(s: &mut TcpStream, bytes: usize) {
    let chunk = vec![0xa5u8; 64 * 1024];
    let mut left = bytes;
    while left > 0 {
        let n = left.min(chunk.len());
        s.write_all(&chunk[..n]).await.unwrap();
        left -= n;
    }
    s.shutdown().await.unwrap();
    let mut ack = [0u8; 1];
    assert_eq!(s.read(&mut ack).await.unwrap(), 1);
}

fn pct(sorted: &[Duration], p: f64) -> Duration {
    sorted[((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1]
}

fn report(name: &str, mut v: Vec<Duration>) {
    v.sort();
    println!(
        "{name}: median {:?}, p99 {:?}, n={}",
        pct(&v, 0.5),
        pct(&v, 0.99),
        v.len()
    );
}

#[tokio::main]
async fn main() {
    let origin = sink().await;
    let proxy = proxy().await;

    let n = 1000;
    let mut direct = Vec::with_capacity(n);
    let mut tunnelled = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        let mut s = TcpStream::connect(origin).await.unwrap();
        s.write_all(b"x").await.unwrap();
        s.shutdown().await.unwrap();
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await.unwrap();
        direct.push(t.elapsed());
    }
    for _ in 0..n {
        let t = Instant::now();
        let mut s = tunnel(proxy, origin).await;
        s.write_all(b"x").await.unwrap();
        s.shutdown().await.unwrap();
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await.unwrap();
        tunnelled.push(t.elapsed());
    }
    println!("(a) sequential tunnels, connect + 1 byte round trip");
    report("direct", direct.clone());
    report("tunnel", tunnelled.clone());
    direct.sort();
    tunnelled.sort();
    println!(
        "added latency: median {} us, p99 {} us",
        pct(&tunnelled, 0.5).as_micros() as i128 - pct(&direct, 0.5).as_micros() as i128,
        pct(&tunnelled, 0.99).as_micros() as i128 - pct(&direct, 0.99).as_micros() as i128
    );

    let gib = 1024 * MIB;
    let t = Instant::now();
    let mut s = tunnel(proxy, origin).await;
    send_all(&mut s, gib).await;
    let e = t.elapsed();
    println!(
        "(b) one tunnel, 1 GiB: {:?}, {:.2} GiB/s",
        e,
        1.0 / e.as_secs_f64()
    );

    let conc = 256;
    let each = 16 * MIB;
    let gate = Arc::new(tokio::sync::Semaphore::new(32));
    let opening: Vec<_> = (0..conc)
        .map(|_| {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                let _permit = gate.acquire().await.unwrap();
                tunnel(proxy, origin).await
            })
        })
        .collect();
    let mut open = Vec::with_capacity(conc);
    for o in opening {
        open.push(o.await.unwrap());
    }
    let t = Instant::now();
    let tasks: Vec<_> = open
        .into_iter()
        .map(|mut s| tokio::spawn(async move { send_all(&mut s, each).await }))
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    let e = t.elapsed();
    let total = (conc * each) as f64 / (1024.0 * MIB as f64);
    println!(
        "(c) {conc} concurrent tunnels x 16 MiB: {:?}, {:.2} GiB/s aggregate",
        e,
        total / e.as_secs_f64()
    );
}
