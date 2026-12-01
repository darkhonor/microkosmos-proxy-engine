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
mod tests;
