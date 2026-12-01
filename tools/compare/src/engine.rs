//! The engine as `benches/connect.rs` builds it: allow-all policy, literal-address resolver, no
//! screening, no audit sink, and the same `Bounds`.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use microkosmos_proxy_engine::{
    Admission, Audit, Bounds, BoxFuture, CapacityKey, CountingCapacity, CountingCaps, Decision,
    Engine, EngineConfig, Event, Hop, Policy, ProxyRequest, Resolver, Revocation, Route, Screen,
    Seams, Ticket,
};

/// Builds the engine `benches/connect.rs` measures, with its seams and `Bounds`.
pub fn bench_engine() -> io::Result<Engine> {
    Engine::new(
        EngineConfig::new(bounds(), Vec::new(), Vec::new()).map_err(io::Error::other)?,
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
    .map_err(io::Error::other)
}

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
    fn check(&self, _ticket: &Ticket, _host: &str, _addr: IpAddr) -> Result<(), String> {
        Ok(())
    }
}

struct Literal;

impl Resolver for Literal {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            host.parse()
                .map(|a| vec![a])
                .map_err(|_| io::Error::from(io::ErrorKind::NotFound))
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

#[cfg(test)]
mod tests {
    use microkosmos_proxy_engine::TcpAcceptor;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn bounds_are_those_of_benches_connect_rs() {
        assert_eq!(
            format!("{:?}", bounds()),
            "Bounds { head_read: 10s, head_max_bytes: 16384, head_max_count: 64, decide: 5s, \
             challenges: 2, resolve: 5s, connect: 10s, chain: 10s, upstream_head: 30s, \
             idle: 300s, stall: 300s, lifetime: 3600s, drain: 1s, copy_buffer: 16384, \
             linger: 1s, lingering: 8 }"
        );
    }

    async fn read_head(s: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut b).await.unwrap(), 1);
            head.push(b[0]);
        }
        String::from_utf8(head).unwrap().to_ascii_lowercase()
    }

    #[tokio::test]
    async fn a_forwarded_request_carries_only_the_bench_via() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let head = read_head(&mut s).await;
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            head
        });
        let engine = bench_engine().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });

        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(
            format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        assert!(read_head(&mut c).await.starts_with("http/1.1 204"));
        let head = seen.await.unwrap();
        assert!(head.contains("\r\nvia: 1.1 bench\r\n"), "{head}");
        assert!(!head.contains("forwarded"), "{head}");
        assert_eq!(head.matches("\r\n").count(), 4, "{head}");
    }

    #[tokio::test]
    async fn a_name_is_not_resolved() {
        let engine = bench_engine().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(b"CONNECT localhost:9 HTTP/1.1\r\nHost: localhost:9\r\n\r\n")
            .await
            .unwrap();
        let head = read_head(&mut c).await;
        assert!(!head.starts_with("http/1.1 200"), "{head}");
    }
}
