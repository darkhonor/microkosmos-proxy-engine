#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use microkosmos_proxy_engine::{
    Admission, Audit, Bounds, BoxFuture, CapacityKey, CountingCapacity, CountingCaps, Decision,
    Engine, EngineConfig, Event, EventKind, Hop, Policy, ProxyRequest, PublicOnly, RequestKind,
    Resolver, Revocation, Route, Screen, Seams, TcpAcceptor, Ticket, UpstreamProxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub const WAIT: Duration = Duration::from_secs(10);
pub const BASIC_MAKNAE_TOKEN: &str = "Basic bWFrbmFlOnRva2Vu";

pub fn bounds() -> Bounds {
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
        linger: s,
        lingering: 8,
    }
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub kind: RequestKind,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct ScriptedPolicy {
    pub decisions: Mutex<VecDeque<Decision>>,
    pub seen: Mutex<Vec<Seen>>,
    pub delay: Option<Duration>,
    pub panic_host: Option<String>,
}

impl ScriptedPolicy {
    pub fn new(decisions: Vec<Decision>) -> ScriptedPolicy {
        ScriptedPolicy {
            decisions: Mutex::new(decisions.into()),
            ..ScriptedPolicy::default()
        }
    }

    pub fn push(&self, d: Decision) {
        self.decisions.lock().unwrap().push_back(d);
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Policy for ScriptedPolicy {
    fn decide<'a>(&'a self, req: &'a ProxyRequest) -> BoxFuture<'a, Decision> {
        Box::pin(async move {
            self.seen.lock().unwrap().push(Seen {
                kind: req.kind,
                host: req.host.clone(),
                port: req.port,
                user: req.credential.as_ref().map(|c| c.user.clone()),
                password: req
                    .credential
                    .as_ref()
                    .map(|c| c.password.expose().to_vec()),
            });
            if self.panic_host.as_deref() == Some(req.host.as_str()) {
                panic!("scripted policy panic");
            }
            if let Some(d) = self.delay {
                tokio::time::sleep(d).await;
            }
            let next = self.decisions.lock().unwrap().pop_front();
            next.unwrap_or_else(|| admit("default"))
        })
    }
}

pub fn admission(ticket: &str, revocation: Revocation) -> Admission {
    Admission {
        ticket: Ticket::new(ticket),
        capacity_key: CapacityKey::new("key"),
        revocation,
        route: Route::Direct,
    }
}

pub fn admit(ticket: &str) -> Decision {
    Decision::Admit(admission(ticket, Revocation::never()))
}

#[derive(Default)]
pub struct RecordingAudit {
    events: Mutex<Vec<Event>>,
}

impl RecordingAudit {
    pub fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    pub fn kinds(&self) -> Vec<EventKind> {
        self.events().into_iter().map(|e| e.kind).collect()
    }

    pub async fn wait_for(&self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            if let Some(e) = self.events().into_iter().find(|e| pred(e)) {
                return e;
            }
            if tokio::time::Instant::now() > deadline {
                panic!("no event {what}; saw {:#?}", self.events());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub async fn wait_refused(&self) -> Event {
        self.wait_for("Refused", |e| matches!(e.kind, EventKind::Refused { .. }))
            .await
    }

    pub async fn wait_closed(&self) -> Event {
        self.wait_for("Closed", |e| matches!(e.kind, EventKind::Closed { .. }))
            .await
    }
}

impl Audit for RecordingAudit {
    fn record(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

#[derive(Default)]
pub struct FixedResolver {
    pub map: HashMap<String, Vec<IpAddr>>,
    pub answers: Mutex<VecDeque<Vec<IpAddr>>>,
    pub calls: AtomicUsize,
    pub delay: Option<Duration>,
    pub panic_on: Option<String>,
}

impl FixedResolver {
    pub fn new(entries: &[(&str, &[IpAddr])]) -> FixedResolver {
        FixedResolver {
            map: entries
                .iter()
                .map(|(h, a)| (h.to_string(), a.to_vec()))
                .collect(),
            ..FixedResolver::default()
        }
    }

    pub fn answering(answers: Vec<Vec<IpAddr>>) -> FixedResolver {
        FixedResolver {
            answers: Mutex::new(answers.into()),
            ..FixedResolver::default()
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Resolver for FixedResolver {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            if self.panic_on.as_deref() == Some(host) {
                panic!("resolver asked for {host}");
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(d) = self.delay {
                tokio::time::sleep(d).await;
            }
            if let Some(next) = self.answers.lock().unwrap().pop_front() {
                return Ok(next);
            }
            self.map
                .get(host)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        })
    }
}

pub struct AllowLoopback;

impl Screen for AllowLoopback {
    fn check(&self, ticket: &Ticket, host: &str, addr: IpAddr) -> Result<(), String> {
        if addr.to_canonical().is_loopback() {
            Ok(())
        } else {
            PublicOnly.check(ticket, host, addr)
        }
    }
}

pub struct TestHop;

impl Hop for TestHop {
    fn via(&self) -> http::HeaderValue {
        http::HeaderValue::from_static("1.1 test")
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

/// A `Hop` whose chained headers are all present: `Forwarded: for=192.0.2.9` and `x-invocation: <ticket>`.
pub struct ChainHop;

impl Hop for ChainHop {
    fn via(&self) -> http::HeaderValue {
        http::HeaderValue::from_static("1.1 test")
    }

    fn forwarded_for(&self) -> Option<http::HeaderValue> {
        Some(http::HeaderValue::from_static("for=192.0.2.9"))
    }

    fn attribution_name(&self) -> Option<http::HeaderName> {
        Some(http::HeaderName::from_static("x-invocation"))
    }

    fn attribution(&self, ticket: &Ticket) -> Option<http::HeaderValue> {
        http::HeaderValue::from_str(ticket.as_str()).ok()
    }
}

/// A `Hop` that names `x-invocation` for attribution but has no value for any ticket.
pub struct NamedHop;

impl Hop for NamedHop {
    fn via(&self) -> http::HeaderValue {
        http::HeaderValue::from_static("1.1 test")
    }

    fn forwarded_for(&self) -> Option<http::HeaderValue> {
        None
    }

    fn attribution_name(&self) -> Option<http::HeaderName> {
        Some(http::HeaderName::from_static("x-invocation"))
    }

    fn attribution(&self, _ticket: &Ticket) -> Option<http::HeaderValue> {
        None
    }
}

pub fn loopback() -> IpAddr {
    IpAddr::from([127, 0, 0, 1])
}

/// An echo origin on 127.0.0.1; it half-closes after its peer does.
pub async fn echo_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    (addr, accepts)
}

pub struct Opts {
    pub bounds: Bounds,
    pub policy: ScriptedPolicy,
    pub resolver: FixedResolver,
    pub screen: Arc<dyn Screen>,
    pub caps: CountingCaps,
    pub refused: Vec<http::Method>,
    pub upstreams: Vec<UpstreamProxy>,
    pub hop: Arc<dyn Hop>,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            bounds: bounds(),
            policy: ScriptedPolicy::default(),
            resolver: FixedResolver::default(),
            screen: Arc::new(AllowLoopback),
            caps: CountingCaps {
                peer_total: 1000,
                per_peer_ip: None,
                total: 1000,
                per_key: 1000,
            },
            refused: vec![http::Method::TRACE],
            upstreams: Vec::new(),
            hop: Arc::new(TestHop),
        }
    }
}

pub struct Harness {
    pub addr: SocketAddr,
    pub engine: Engine,
    pub audit: Arc<RecordingAudit>,
    pub policy: Arc<ScriptedPolicy>,
    pub resolver: Arc<FixedResolver>,
    pub capacity: Arc<CountingCapacity>,
    pub serve: JoinHandle<io::Result<()>>,
}

pub fn engine(
    opts: Opts,
) -> (
    Engine,
    Arc<RecordingAudit>,
    Arc<ScriptedPolicy>,
    Arc<FixedResolver>,
    Arc<CountingCapacity>,
) {
    let audit = Arc::new(RecordingAudit::default());
    let policy = Arc::new(opts.policy);
    let resolver = Arc::new(opts.resolver);
    let capacity = CountingCapacity::new(opts.caps);
    let config = EngineConfig::new(opts.bounds, opts.upstreams, opts.refused).unwrap();
    let engine = Engine::new(
        config,
        Seams {
            policy: policy.clone(),
            capacity: capacity.clone(),
            resolver: resolver.clone(),
            screen: opts.screen,
            audit: audit.clone(),
            hop: opts.hop,
        },
    )
    .unwrap();
    (engine, audit, policy, resolver, capacity)
}

pub async fn start(engine: &Engine) -> (SocketAddr, JoinHandle<io::Result<()>>) {
    start_on(engine, TcpListener::bind("127.0.0.1:0").await.unwrap())
}

pub fn start_on(
    engine: &Engine,
    listener: TcpListener,
) -> (SocketAddr, JoinHandle<io::Result<()>>) {
    let addr = listener.local_addr().unwrap();
    let engine = engine.clone();
    let serve = tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
    (addr, serve)
}

pub async fn harness(opts: Opts) -> Harness {
    let (engine, audit, policy, resolver, capacity) = self::engine(opts);
    let (addr, serve) = start(&engine).await;
    Harness {
        addr,
        engine,
        audit,
        policy,
        resolver,
        capacity,
        serve,
    }
}

pub async fn bounded<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(WAIT, f).await.expect("timed out")
}

pub async fn send(addr: SocketAddr, bytes: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(bytes).await.unwrap();
    s
}

pub fn connect_head(target: &str, extra: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{extra}\r\n")
}

/// Reads one response head, byte by byte so nothing past it is consumed.
pub async fn read_head(s: &mut TcpStream) -> String {
    bounded(async {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        while !out.ends_with(b"\r\n\r\n") {
            match s.read(&mut b).await {
                Ok(1) => out.push(b[0]),
                _ => break,
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    })
    .await
}

pub fn status(head: &str) -> u16 {
    head.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Reads the response head and, by `Content-Length`, its body.
pub async fn read_response(s: &mut TcpStream) -> (String, String) {
    let head = read_head(s).await;
    let len: usize = header(&head, "content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    bounded(s.read_exact(&mut body)).await.unwrap();
    (head, String::from_utf8_lossy(&body).into_owned())
}

/// Reads until EOF or error; returns what arrived.
pub async fn read_to_close(s: &mut TcpStream) -> Vec<u8> {
    bounded(async {
        let mut out = Vec::new();
        let mut b = [0u8; 4096];
        loop {
            match s.read(&mut b).await {
                Ok(0) | Err(_) => return out,
                Ok(n) => out.extend_from_slice(&b[..n]),
            }
        }
    })
    .await
}

pub async fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !f() {
        if tokio::time::Instant::now() > deadline {
            panic!("condition never held: {what}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub fn refused(e: &Event) -> Option<(microkosmos_proxy_engine::Stage, Option<u16>, &str)> {
    match &e.kind {
        EventKind::Refused {
            stage,
            status,
            reason,
        } => Some((*stage, status.map(|s| s.as_u16()), reason.as_str())),
        _ => None,
    }
}

/// What a scripted upstream proxy does after reading a request head.
#[derive(Clone)]
pub enum Upstream {
    /// Writes these bytes, then echoes everything it reads.
    Tunnel(&'static [u8]),
    /// Writes these bytes after every head, keeping the connection for the next head.
    Answer(&'static [u8]),
    /// Writes these bytes and holds the connection without reading further.
    Raw(Vec<u8>),
    /// Answers nothing and holds the connection.
    Silent,
    /// Closes the connection.
    Close,
}

/// An upstream proxy on 127.0.0.1 that reports every head it reads and follows `script`.
pub async fn upstream_proxy(
    script: Upstream,
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let tx = tx.clone();
            let script = script.clone();
            tokio::spawn(async move {
                loop {
                    let head = read_head(&mut s).await;
                    if head.is_empty() {
                        return;
                    }
                    let _ = tx.send(head);
                    match &script {
                        Upstream::Tunnel(reply) => {
                            if s.write_all(reply).await.is_ok() {
                                let (mut r, mut w) = s.split();
                                let _ = tokio::io::copy(&mut r, &mut w).await;
                                let _ = w.shutdown().await;
                            }
                            return;
                        }
                        Upstream::Answer(reply) => {
                            if s.write_all(reply).await.is_err() {
                                return;
                            }
                        }
                        Upstream::Raw(bytes) => {
                            let _ = s.write_all(bytes).await;
                            tokio::time::sleep(WAIT).await;
                            return;
                        }
                        Upstream::Silent => {
                            tokio::time::sleep(WAIT).await;
                            return;
                        }
                        Upstream::Close => return,
                    }
                }
            });
        }
    });
    (addr, rx)
}

pub fn upstream_at(addr: SocketAddr, basic: Option<(&str, &[u8])>) -> UpstreamProxy {
    UpstreamProxy {
        host: addr.ip().to_string(),
        port: addr.port(),
        basic: basic.map(|(u, p)| {
            (
                u.to_owned(),
                microkosmos_proxy_engine::Credential::new(p.to_vec()),
            )
        }),
    }
}

pub fn admit_chain(ticket: &str, id: usize) -> Decision {
    Decision::Admit(Admission {
        ticket: Ticket::new(ticket),
        capacity_key: CapacityKey::new("key"),
        revocation: Revocation::never(),
        route: Route::Chain(microkosmos_proxy_engine::UpstreamId(id)),
    })
}

/// Every value of header `name` in `head`.
pub fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .filter_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}
