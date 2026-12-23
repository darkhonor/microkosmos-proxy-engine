//! A revocation that fires between `Admit` and the relay: while resolving, connecting or chaining.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use http::StatusCode;
use microkosmos_proxy_engine::{
    revocation, Admission, Audit, BoxFuture, Capacity, CapacityKey, CloseReason, CountingCapacity,
    CountingCaps, Decision, Engine, EngineConfig, Event, EventKind, Hop, Peer, Policy,
    ProxyRequest, RequestKind, Resolver, RevokeReason, Revoker, Route, RouteKind, Screen, Seams,
    Slot, Stage, Ticket, UpstreamId,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Where the tripwire fires the admission's revoker, if a seam fires it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum At {
    Test,
    Policy,
    Capacity,
    Screen,
    Hop,
    Opened,
}

struct Tripwire {
    at: At,
    reason: RevokeReason,
    revoker: Revoker,
}

impl Tripwire {
    fn fire(&self) {
        self.revoker.revoke(self.reason);
    }

    fn at(&self, at: At) {
        if self.at == at {
            self.fire();
        }
    }
}

struct TripPolicy(Arc<Tripwire>, ScriptedPolicy);

impl Policy for TripPolicy {
    fn decide<'a>(&'a self, req: &'a ProxyRequest) -> BoxFuture<'a, Decision> {
        Box::pin(async move {
            let decision = self.1.decide(req).await;
            self.0.at(At::Policy);
            decision
        })
    }
}

struct TripCapacity(Arc<Tripwire>, Arc<CountingCapacity>);

impl Capacity for TripCapacity {
    fn admit_peer(&self, peer: &Peer) -> Option<Slot> {
        self.1.admit_peer(peer)
    }

    fn admit(&self, key: &CapacityKey) -> Option<Slot> {
        let slot = self.1.admit(key);
        self.0.at(At::Capacity);
        slot
    }
}

struct TripScreen(Arc<Tripwire>);

impl Screen for TripScreen {
    fn check(&self, ticket: &Ticket, host: &str, addr: IpAddr) -> Result<(), String> {
        self.0.at(At::Screen);
        AllowLoopback.check(ticket, host, addr)
    }
}

struct TripHop(Arc<Tripwire>);

impl Hop for TripHop {
    fn via(&self) -> http::HeaderValue {
        self.0.at(At::Hop);
        TestHop.via()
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

struct TripAudit(Arc<Tripwire>, Arc<RecordingAudit>);

impl Audit for TripAudit {
    fn record(&self, event: Event) {
        let opened = matches!(event.kind, EventKind::Opened { .. });
        self.1.record(event);
        if opened {
            self.0.at(At::Opened);
        }
    }
}

/// Resolves `origin.test` to loopback after `delay`, counting each call the moment it is made.
struct SlowResolver {
    delay: Duration,
    calls: AtomicUsize,
}

impl Resolver for SlowResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            Ok(vec![loopback()])
        })
    }
}

struct Rig {
    addr: SocketAddr,
    engine: Engine,
    audit: Arc<RecordingAudit>,
    capacity: Arc<CountingCapacity>,
    resolver: Arc<SlowResolver>,
    trip: Arc<Tripwire>,
    serve: JoinHandle<io::Result<()>>,
}

impl Rig {
    async fn new(at: At, reason: RevokeReason, chain: Option<SocketAddr>, delay: Duration) -> Rig {
        let (revoker, revoked) = revocation();
        let trip = Arc::new(Tripwire {
            at,
            reason,
            revoker,
        });
        let route = match chain {
            Some(_) => Route::Chain(UpstreamId(0)),
            None => Route::Direct,
        };
        let policy = ScriptedPolicy::new(vec![Decision::Admit(Admission {
            ticket: Ticket::new("t"),
            capacity_key: CapacityKey::new("key"),
            revocation: revoked,
            route,
        })]);
        let audit = Arc::new(RecordingAudit::default());
        let capacity = CountingCapacity::new(CountingCaps {
            peer_total: 100,
            per_peer_ip: None,
            total: 100,
            per_key: 100,
        });
        let resolver = Arc::new(SlowResolver {
            delay,
            calls: AtomicUsize::new(0),
        });
        let upstreams = chain.map(|a| upstream_at(a, None)).into_iter().collect();
        let config = EngineConfig::new(bounds(), upstreams, vec![http::Method::TRACE]).unwrap();
        let engine = Engine::new(
            config,
            Seams {
                policy: Arc::new(TripPolicy(Arc::clone(&trip), policy)),
                capacity: Arc::new(TripCapacity(Arc::clone(&trip), Arc::clone(&capacity))),
                resolver: resolver.clone(),
                screen: Arc::new(TripScreen(Arc::clone(&trip))),
                audit: Arc::new(TripAudit(Arc::clone(&trip), Arc::clone(&audit))),
                hop: Arc::new(TripHop(Arc::clone(&trip))),
            },
        )
        .unwrap();
        let (addr, serve) = start(&engine).await;
        Rig {
            addr,
            engine,
            audit,
            capacity,
            resolver,
            trip,
            serve,
        }
    }

    async fn wait_resolving(&self) {
        wait_until("resolver asked", || {
            self.resolver.calls.load(Ordering::SeqCst) == 1
        })
        .await;
    }

    /// Ends the engine and returns every event it recorded.
    async fn events(self) -> Vec<EventKind> {
        wait_until("slot released", || self.capacity.admitted() == 0).await;
        self.engine.shutdown();
        bounded(self.serve).await.unwrap().unwrap();
        self.audit.kinds()
    }
}

/// The one refusal a revoked establishment records.
fn revoked_at(stage: Stage, reason: RevokeReason) -> EventKind {
    let (status, why) = match reason {
        RevokeReason::Revoked => (StatusCode::FORBIDDEN, "revoked"),
        RevokeReason::Reclaimed => (StatusCode::SERVICE_UNAVAILABLE, "reclaimed"),
    };
    EventKind::Refused {
        stage,
        status: Some(status),
        reason: why.into(),
    }
}

/// How long ending a revoked establishment may take: a small fraction of `connect`.
fn prompt() -> Duration {
    bounds().connect / 10
}

/// A listener that reads every connection to its end, never answering, and records peers and bytes.
struct Watched {
    addr: SocketAddr,
    peers: Mutex<Vec<SocketAddr>>,
    bytes: AtomicUsize,
    ends: AtomicUsize,
}

async fn watched() -> (SocketAddr, Arc<Watched>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Watched {
        addr,
        peers: Mutex::default(),
        bytes: AtomicUsize::new(0),
        ends: AtomicUsize::new(0),
    });
    let counts = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut s, peer)) = listener.accept().await {
            counts.peers.lock().unwrap().push(peer);
            let counts = Arc::clone(&counts);
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while let Ok(Ok(n @ 1..)) = tokio::time::timeout(WAIT, s.read(&mut b)).await {
                    counts.bytes.fetch_add(n, Ordering::SeqCst);
                }
                counts.ends.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (addr, seen)
}

impl Watched {
    fn accepts(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    /// The connections accepted before a probe that connects now; the queue is accepted in order.
    async fn accepted_before_a_probe(&self) -> usize {
        let probe = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let me = probe.local_addr().unwrap();
        wait_until("probe accepted", || {
            self.peers.lock().unwrap().contains(&me)
        })
        .await;
        self.accepts() - 1
    }

    /// The bytes received once `n` connections have ended.
    async fn bytes_once(&self, n: usize) -> usize {
        wait_until("connections ended", || {
            self.ends.load(Ordering::SeqCst) == n
        })
        .await;
        assert_eq!(self.accepts(), n);
        self.bytes.load(Ordering::SeqCst)
    }
}

fn tunnel_to(port: u16) -> String {
    connect_head(&format!("origin.test:{port}"), "")
}

fn forward_to(port: u16) -> String {
    format!("GET http://origin.test:{port}/x HTTP/1.1\r\nHost: origin.test:{port}\r\n\r\n")
}

/// Sends `head`, fires the tripwire unless a seam does, and returns the client's head and how long it took.
async fn refused_after(rig: &Rig, head: &str) -> (String, Duration) {
    let mut s = send(rig.addr, head.as_bytes()).await;
    if rig.trip.at == At::Test {
        rig.wait_resolving().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        rig.trip.fire();
    }
    let start = Instant::now();
    let got = read_head(&mut s).await;
    let took = start.elapsed();
    read_to_close(&mut s).await;
    (got, took)
}

#[tokio::test]
async fn a_tunnel_revoked_while_resolving_reaches_no_origin() {
    let (origin, seen) = watched().await;
    let rig = Rig::new(
        At::Test,
        RevokeReason::Revoked,
        None,
        Duration::from_secs(1),
    )
    .await;
    let (head, took) = refused_after(&rig, &tunnel_to(origin.port())).await;
    assert_eq!(status(&head), 403, "{head}");
    assert!(took < prompt(), "{took:?}");
    let events = rig.events().await;
    assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
    assert_eq!(seen.accepted_before_a_probe().await, 0);
}

#[tokio::test]
async fn a_forward_reclaimed_while_resolving_reaches_no_origin() {
    let (origin, seen) = watched().await;
    let rig = Rig::new(
        At::Test,
        RevokeReason::Reclaimed,
        None,
        Duration::from_secs(1),
    )
    .await;
    let (head, took) = refused_after(&rig, &forward_to(origin.port())).await;
    assert_eq!(status(&head), 503, "{head}");
    assert!(took < prompt(), "{took:?}");
    let events = rig.events().await;
    assert_eq!(
        events,
        [revoked_at(Stage::Connect, RevokeReason::Reclaimed)]
    );
    assert_eq!(seen.accepted_before_a_probe().await, 0);
}

#[tokio::test]
async fn a_revocation_fired_before_admission_reaches_neither_resolver_nor_origin() {
    for head in [tunnel_to as fn(u16) -> String, forward_to] {
        let (origin, seen) = watched().await;
        let rig = Rig::new(At::Policy, RevokeReason::Revoked, None, Duration::ZERO).await;
        let (got, _) = refused_after(&rig, &head(origin.port())).await;
        assert_eq!(status(&got), 403, "{got}");
        assert_eq!(rig.resolver.calls.load(Ordering::SeqCst), 0);
        let events = rig.events().await;
        assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
        assert_eq!(seen.accepted_before_a_probe().await, 0);
    }
}

#[tokio::test]
async fn a_forward_revoked_as_it_connects_sends_no_syn() {
    let (origin, seen) = watched().await;
    let rig = Rig::new(At::Screen, RevokeReason::Revoked, None, Duration::ZERO).await;
    let (head, _) = refused_after(&rig, &forward_to(origin.port())).await;
    assert_eq!(status(&head), 403, "{head}");
    let events = rig.events().await;
    assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
    assert_eq!(seen.accepted_before_a_probe().await, 0);
}

#[tokio::test]
async fn a_forward_revoked_after_connecting_sends_the_origin_nothing() {
    let (origin, seen) = watched().await;
    let rig = Rig::new(At::Hop, RevokeReason::Revoked, None, Duration::ZERO).await;
    let (head, _) = refused_after(&rig, &forward_to(origin.port())).await;
    assert_eq!(status(&head), 403, "{head}");
    let events = rig.events().await;
    assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
    assert_eq!(seen.bytes_once(1).await, 0);
}

#[tokio::test]
async fn a_forward_revoked_once_opened_writes_nothing_upstream() {
    let (origin, seen) = watched().await;
    let rig = Rig::new(At::Opened, RevokeReason::Revoked, None, Duration::ZERO).await;
    let mut s = send(rig.addr, forward_to(origin.port()).as_bytes()).await;
    assert!(read_to_close(&mut s).await.is_empty());
    let events = rig.events().await;
    let [EventKind::Opened {
        kind: RequestKind::Forward,
        route: RouteKind::Direct,
    }, EventKind::Closed {
        bytes_up: 0,
        bytes_down: 0,
        reason: CloseReason::Revoked,
        ..
    }] = events.as_slice()
    else {
        panic!("{events:?}")
    };
    assert_eq!(seen.bytes_once(1).await, 0);
}

#[tokio::test]
async fn a_tunnel_revoked_once_opened_relays_none_of_its_early_bytes() {
    let (origin, seen) = watched().await;
    let rig = Rig::new(At::Opened, RevokeReason::Revoked, None, Duration::ZERO).await;
    let early = format!("{}early bytes", tunnel_to(origin.port()));
    let mut s = send(rig.addr, early.as_bytes()).await;
    read_to_close(&mut s).await;
    let events = rig.events().await;
    let [EventKind::Opened {
        kind: RequestKind::Tunnel,
        route: RouteKind::Direct,
    }, EventKind::Closed {
        bytes_up: 0,
        reason: CloseReason::Revoked,
        ..
    }] = events.as_slice()
    else {
        panic!("{events:?}")
    };
    assert_eq!(seen.bytes_once(1).await, 0);
}

#[tokio::test]
async fn a_chained_forward_revoked_after_connecting_sends_the_upstream_proxy_nothing() {
    let (proxy, seen) = watched().await;
    let rig = Rig::new(At::Hop, RevokeReason::Revoked, Some(proxy), Duration::ZERO).await;
    let (head, _) = refused_after(&rig, &forward_to(1)).await;
    assert_eq!(status(&head), 403, "{head}");
    let events = rig.events().await;
    assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
    assert_eq!(seen.bytes_once(1).await, 0);
}

#[tokio::test]
async fn a_chain_revoked_as_it_connects_reaches_no_upstream_proxy() {
    for head in [tunnel_to as fn(u16) -> String, forward_to] {
        let (proxy, seen) = watched().await;
        let rig = Rig::new(
            At::Capacity,
            RevokeReason::Revoked,
            Some(proxy),
            Duration::ZERO,
        )
        .await;
        let (got, _) = refused_after(&rig, &head(1)).await;
        assert_eq!(status(&got), 403, "{got}");
        let events = rig.events().await;
        assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
        assert_eq!(seen.accepted_before_a_probe().await, 0);
    }
}

#[tokio::test]
async fn a_chained_tunnel_revoked_before_its_head_sends_the_upstream_proxy_nothing() {
    let (proxy, seen) = watched().await;
    let rig = Rig::new(At::Hop, RevokeReason::Revoked, Some(proxy), Duration::ZERO).await;
    let (head, _) = refused_after(&rig, &tunnel_to(1)).await;
    assert_eq!(status(&head), 403, "{head}");
    let events = rig.events().await;
    assert_eq!(events, [revoked_at(Stage::Chain, RevokeReason::Revoked)]);
    assert_eq!(seen.bytes_once(1).await, 0);
}

/// An upstream proxy that reports each head it reads, never answers, and reports when its peer closes.
async fn silent_proxy() -> (SocketAddr, mpsc::UnboundedReceiver<&'static str>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                if read_head(&mut s).await.starts_with("CONNECT ") {
                    let _ = tx.send("head");
                }
                let mut b = [0u8; 64];
                if let Ok(Ok(0)) = tokio::time::timeout(WAIT, s.read(&mut b)).await {
                    let _ = tx.send("closed");
                }
            });
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn a_chained_tunnel_revoked_while_its_answer_is_awaited_closes_and_sends_no_200() {
    let (proxy, mut seen) = silent_proxy().await;
    let rig = Rig::new(At::Test, RevokeReason::Revoked, Some(proxy), Duration::ZERO).await;
    let mut s = send(rig.addr, tunnel_to(1).as_bytes()).await;
    assert_eq!(bounded(seen.recv()).await, Some("head"));
    let start = Instant::now();
    rig.trip.fire();
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 403, "{head}");
    assert_eq!(bounded(seen.recv()).await, Some("closed"));
    let took = start.elapsed();
    assert!(took < prompt(), "{took:?}");
    read_to_close(&mut s).await;
    let events = rig.events().await;
    assert_eq!(events, [revoked_at(Stage::Chain, RevokeReason::Revoked)]);
}

#[tokio::test]
async fn an_unrevoked_rig_opens_and_relays() {
    let (origin, _) = echo_origin().await;
    let rig = Rig::new(At::Test, RevokeReason::Revoked, None, Duration::ZERO).await;
    let mut s = send(rig.addr, tunnel_to(origin.port()).as_bytes()).await;
    assert_eq!(status(&read_head(&mut s).await), 200);
    s.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    bounded(s.read_exact(&mut got)).await.unwrap();
    assert_eq!(&got, b"ping");
}

/// A listener whose accept queue is full, so a further connect waits for the SYN to be answered.
#[cfg(target_os = "linux")]
struct Stuck {
    listener: TcpListener,
    fillers: Vec<tokio::net::TcpStream>,
}

#[cfg(target_os = "linux")]
async fn stuck() -> (SocketAddr, Stuck) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut fillers = Vec::new();
    while let Ok(conn) = tokio::time::timeout(
        Duration::from_millis(300),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    {
        fillers.push(conn.unwrap());
        assert!(fillers.len() < 64, "the accept queue never filled");
    }
    (addr, Stuck { listener, fillers })
}

#[cfg(target_os = "linux")]
impl Stuck {
    /// Closes the fillers, accepts whatever the queue holds, and returns how many arrived beyond them and
    /// the bytes all of them sent.
    async fn drain(self) -> (usize, usize) {
        let filled = self.fillers.len();
        drop(self.fillers);
        let (mut accepted, mut bytes) = (0usize, 0usize);
        while let Ok(Ok((mut s, _))) =
            tokio::time::timeout(Duration::from_millis(1500), self.listener.accept()).await
        {
            accepted += 1;
            bytes += read_to_close(&mut s).await.len();
        }
        (accepted.saturating_sub(filled), bytes)
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_forward_revoked_while_connecting_reaches_no_origin() {
    let (origin, queue) = stuck().await;
    let rig = Rig::new(At::Test, RevokeReason::Revoked, None, Duration::ZERO).await;
    let (head, took) = refused_after(&rig, &forward_to(origin.port())).await;
    assert_eq!(status(&head), 403, "{head}");
    assert!(took < prompt(), "{took:?}");
    let events = rig.events().await;
    assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
    assert_eq!(queue.drain().await, (0, 0));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_chain_revoked_while_connecting_to_its_upstream_proxy_sends_it_nothing() {
    for head in [tunnel_to as fn(u16) -> String, forward_to] {
        let (proxy, queue) = stuck().await;
        let rig = Rig::new(At::Test, RevokeReason::Revoked, Some(proxy), Duration::ZERO).await;
        let mut s = send(rig.addr, head(1).as_bytes()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let start = Instant::now();
        rig.trip.fire();
        let got = read_head(&mut s).await;
        let took = start.elapsed();
        assert_eq!(status(&got), 403, "{got}");
        assert!(took < prompt(), "{took:?}");
        read_to_close(&mut s).await;
        let events = rig.events().await;
        assert_eq!(events, [revoked_at(Stage::Connect, RevokeReason::Revoked)]);
        assert_eq!(queue.drain().await, (0, 0));
    }
}
