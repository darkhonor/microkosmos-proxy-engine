#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{HeaderName, HeaderValue, StatusCode};
use tokio::sync::mpsc;

use super::{forward, ConnCtx, ConnProgress, Seams};
use crate::config::{Bounds, EngineConfig};
use crate::discipline::{CountingCapacity, CountingCaps, Drain};
use crate::event::{Event, EventKind};
use crate::peer::{Peer, PeerAddr};
use crate::seams::{
    Audit, BoxFuture, Decision, Hop, Policy, ProxyRequest, PublicOnly, SystemResolver, Ticket,
};

pub(crate) fn bounds() -> Bounds {
    let s = Duration::from_secs(1);
    Bounds {
        head_read: s * 5,
        head_max_bytes: 16384,
        head_max_count: 32,
        decide: s * 5,
        challenges: 2,
        resolve: s * 2,
        connect: s * 5,
        chain: s * 5,
        upstream_head: s * 5,
        idle: s * 30,
        stall: s * 30,
        lifetime: s * 60,
        drain: s,
        copy_buffer: 16384,
        linger: Duration::from_millis(50),
        lingering: 8,
    }
}

pub(crate) fn caps(peer_total: u64) -> CountingCaps {
    CountingCaps {
        peer_total,
        per_peer_ip: None,
        total: 100,
        per_key: 100,
    }
}

#[derive(Default)]
pub(crate) struct Recording {
    events: Mutex<Vec<Event>>,
}

impl Recording {
    pub(crate) fn kinds(&self) -> Vec<EventKind> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.kind.clone())
            .collect()
    }
}

impl Audit for Recording {
    fn record(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

pub(crate) struct Refusing;

impl Policy for Refusing {
    fn decide<'a>(&'a self, _req: &'a ProxyRequest) -> BoxFuture<'a, Decision> {
        Box::pin(async {
            Decision::Refuse {
                status: StatusCode::FORBIDDEN,
                reason: "refused".into(),
            }
        })
    }
}

pub(crate) struct Plain;

impl Hop for Plain {
    fn via(&self) -> HeaderValue {
        HeaderValue::from_static("1.1 t")
    }

    fn forwarded_for(&self) -> Option<HeaderValue> {
        None
    }

    fn attribution_name(&self) -> Option<HeaderName> {
        None
    }

    fn attribution(&self, _ticket: &Ticket) -> Option<HeaderValue> {
        None
    }
}

pub(crate) fn seams(audit: Arc<dyn Audit>, peer_total: u64) -> Seams {
    Seams {
        policy: Arc::new(Refusing),
        capacity: CountingCapacity::new(caps(peer_total)),
        resolver: Arc::new(SystemResolver),
        screen: Arc::new(PublicOnly),
        audit,
        hop: Arc::new(Plain),
    }
}

pub(crate) fn config() -> EngineConfig {
    EngineConfig::new(bounds(), Vec::new(), vec![http::Method::TRACE]).unwrap()
}

pub(crate) fn peer() -> Peer {
    let a = "127.0.0.1:1".parse().unwrap();
    Peer::new(PeerAddr::Tcp {
        local: a,
        remote: a,
    })
}

pub(crate) fn ctx(seams: Seams) -> (ConnCtx, mpsc::Receiver<forward::Exchange>, Drain) {
    let drain = Drain::new();
    let (exchanges, handed) = mpsc::channel(1);
    let ctx = ConnCtx {
        peer: peer(),
        config: Arc::new(config()),
        seams: Arc::new(seams),
        drain: drain.signal(),
        progress: Arc::new(ConnProgress::default()),
        exchanges,
        delivery: Arc::default(),
    };
    (ctx, handed, drain)
}
