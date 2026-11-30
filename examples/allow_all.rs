//! A forward proxy that admits every request to a public address.
//!
//! `cargo run --example allow_all -- 127.0.0.1:3128`

use std::sync::Arc;
use std::time::Duration;

use microkosmos_proxy_engine::{
    Admission, Audit, Bounds, BoxFuture, CapacityKey, CountingCapacity, CountingCaps, Decision,
    Engine, EngineConfig, Event, Hop, Policy, ProxyRequest, PublicOnly, Revocation, Route, Seams,
    SystemResolver, TcpAcceptor, Ticket,
};
use tokio::net::TcpListener;

struct AllowAll;

impl Policy for AllowAll {
    fn decide<'a>(&'a self, _req: &'a ProxyRequest) -> BoxFuture<'a, Decision> {
        Box::pin(async {
            Decision::Admit(Admission {
                ticket: Ticket::new("example"),
                capacity_key: CapacityKey::new("example"),
                revocation: Revocation::never(),
                route: Route::Direct,
            })
        })
    }
}

struct StdoutAudit;

impl Audit for StdoutAudit {
    fn record(&self, event: Event) {
        println!("{:?}", event.kind);
    }
}

struct ExampleHop;

impl Hop for ExampleHop {
    fn via(&self) -> http::HeaderValue {
        http::HeaderValue::from_static("1.1 example")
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

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listen = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:3128".to_owned());
    let s = Duration::from_secs(1);
    let bounds = Bounds {
        head_read: s * 10,
        head_max_bytes: 16384,
        head_max_count: 64,
        decide: s * 5,
        challenges: 2,
        resolve: s * 5,
        connect: s * 10,
        chain: s * 10,
        upstream_head: s * 30,
        idle: s * 120,
        stall: s * 30,
        lifetime: s * 3600,
        drain: s * 5,
        copy_buffer: 16384,
        linger: s,
        lingering: 8,
    };
    let config = EngineConfig::new(bounds, Vec::new(), vec![http::Method::TRACE])
        .map_err(std::io::Error::other)?;
    let engine = Engine::new(
        config,
        Seams {
            policy: Arc::new(AllowAll),
            capacity: CountingCapacity::new(CountingCaps {
                peer_total: 1000,
                per_peer_ip: None,
                total: 1000,
                per_key: 1000,
            }),
            resolver: Arc::new(SystemResolver),
            screen: Arc::new(PublicOnly),
            audit: Arc::new(StdoutAudit),
            hop: Arc::new(ExampleHop),
        },
    )
    .map_err(std::io::Error::other)?;
    let listener = TcpListener::bind(&listen).await?;
    println!("listening on {}", listener.local_addr()?);
    engine.serve(TcpAcceptor::new(listener, None)).await
}
