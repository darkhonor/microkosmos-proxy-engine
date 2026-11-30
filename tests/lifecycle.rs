//! Slots, revocation, panics, shutdown and accept errors.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use http::StatusCode;
use microkosmos_proxy_engine::{
    revocation, Acceptor, BoxFuture, CloseReason, Decision, EventKind, Peer, RevokeReason, Stage,
    TcpAcceptor,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn open(addr: std::net::SocketAddr, target: &str) -> TcpStream {
    let mut s = send(addr, connect_head(target, "").as_bytes()).await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    s
}

async fn echo(s: &mut TcpStream, bytes: &[u8]) {
    s.write_all(bytes).await.unwrap();
    let mut got = vec![0u8; bytes.len()];
    bounded(s.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, bytes);
}

fn closed_reason(kind: &EventKind) -> Option<CloseReason> {
    match kind {
        EventKind::Closed { reason, .. } => Some(*reason),
        _ => None,
    }
}

#[tokio::test]
async fn slots_are_released_on_every_exit() {
    let (origin, _) = echo_origin().await;
    let (revoker, revoked) = revocation();
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![
            admit("done"),
            Decision::Refuse {
                status: StatusCode::FORBIDDEN,
                reason: "no".into(),
            },
            admit("reset"),
            Decision::Admit(admission("revoked", revoked)),
            admit("screened"),
        ]),
        resolver: FixedResolver::new(&[
            ("origin.test", &[loopback()]),
            ("private.test", &["10.0.0.1".parse().unwrap()]),
        ]),
        ..Opts::default()
    })
    .await;
    let target = format!("origin.test:{}", origin.port());
    let idle = |h: &Harness| h.capacity.admitted() == 0 && h.capacity.peers() == 0;

    let mut s = open(h.addr, &target).await;
    assert_eq!(h.capacity.admitted(), 1);
    assert_eq!(h.capacity.peers(), 1);
    s.shutdown().await.unwrap();
    read_to_close(&mut s).await;
    wait_until("success released", || idle(&h)).await;

    let mut s = send(h.addr, connect_head(&target, "").as_bytes()).await;
    read_to_close(&mut s).await;
    wait_until("refusal released", || idle(&h)).await;

    let s = open(h.addr, &target).await;
    #[allow(deprecated)]
    s.set_linger(Some(Duration::ZERO)).unwrap();
    drop(s);
    wait_until("reset released", || idle(&h)).await;
    let reset = closed_reason(h.audit.kinds().last().unwrap()).unwrap();
    assert!(
        matches!(
            reset,
            CloseReason::PeerClosed | CloseReason::Io(io::ErrorKind::NotConnected)
        ),
        "{reset:?}"
    );

    let mut s = open(h.addr, &target).await;
    echo(&mut s, b"x").await;
    revoker.revoke(RevokeReason::Revoked);
    read_to_close(&mut s).await;
    wait_until("revocation released", || idle(&h)).await;

    let mut s = send(
        h.addr,
        connect_head(&format!("private.test:{}", origin.port()), "").as_bytes(),
    )
    .await;
    read_to_close(&mut s).await;
    wait_until("screen refusal released", || idle(&h)).await;

    let closes = h
        .audit
        .kinds()
        .iter()
        .filter(|k| matches!(k, EventKind::Closed { .. }))
        .count();
    assert_eq!(closes, 3);
}

#[tokio::test]
async fn revocation_closes_a_live_tunnel() {
    let (origin, _) = echo_origin().await;
    for reason in [RevokeReason::Revoked, RevokeReason::Reclaimed] {
        let (revoker, revoked) = revocation();
        let h = harness(Opts {
            policy: ScriptedPolicy::new(vec![Decision::Admit(admission("r", revoked))]),
            resolver: FixedResolver::new(&[("origin.test", &[loopback()])]),
            ..Opts::default()
        })
        .await;
        let mut s = open(h.addr, &format!("origin.test:{}", origin.port())).await;
        echo(&mut s, b"abc").await;
        revoker.revoke(reason);
        read_to_close(&mut s).await;
        let e = h.audit.wait_closed().await;
        let EventKind::Closed {
            bytes_up,
            bytes_down,
            reason: why,
            ..
        } = e.kind
        else {
            unreachable!()
        };
        let expected = match reason {
            RevokeReason::Revoked => CloseReason::Revoked,
            RevokeReason::Reclaimed => CloseReason::Reclaimed,
        };
        assert_eq!((bytes_up, bytes_down, why), (3, 3, expected));
    }
}

#[cfg(panic = "unwind")]
#[tokio::test]
async fn a_panicking_policy_ends_only_its_connection() {
    let (origin, _) = echo_origin().await;
    let h = harness(Opts {
        policy: ScriptedPolicy {
            panic_host: Some("panic.test".into()),
            ..ScriptedPolicy::default()
        },
        resolver: FixedResolver::new(&[("origin.test", &[loopback()])]),
        ..Opts::default()
    })
    .await;
    let mut live = open(h.addr, &format!("origin.test:{}", origin.port())).await;
    echo(&mut live, b"before").await;

    let mut s = send(h.addr, connect_head("panic.test:443", "").as_bytes()).await;
    assert!(read_to_close(&mut s).await.is_empty());
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Policy, None, "panicked")));
    assert_eq!(e.target, Some(("panic.test".to_string(), 443)));

    echo(&mut live, b"after").await;
    live.shutdown().await.unwrap();
    read_to_close(&mut live).await;
    let e = h.audit.wait_closed().await;
    assert_eq!(closed_reason(&e.kind), Some(CloseReason::Done));
    wait_until("slots released", || {
        h.capacity.admitted() == 0 && h.capacity.peers() == 0
    })
    .await;
}

struct PanickingAudit;

impl microkosmos_proxy_engine::Audit for PanickingAudit {
    fn record(&self, _event: microkosmos_proxy_engine::Event) {
        panic!("audit panic");
    }
}

#[cfg(panic = "unwind")]
#[tokio::test]
async fn a_panicking_audit_never_stops_connections_being_served() {
    let policy = Arc::new(ScriptedPolicy::new(vec![
        Decision::Refuse {
            status: StatusCode::FORBIDDEN,
            reason: "no".into(),
        },
        Decision::Refuse {
            status: StatusCode::FORBIDDEN,
            reason: "no".into(),
        },
    ]));
    let engine = microkosmos_proxy_engine::Engine::new(
        microkosmos_proxy_engine::EngineConfig::new(bounds(), Vec::new(), Vec::new()).unwrap(),
        microkosmos_proxy_engine::Seams {
            policy: policy.clone(),
            capacity: microkosmos_proxy_engine::CountingCapacity::new(Opts::default().caps),
            resolver: Arc::new(FixedResolver::default()),
            screen: Arc::new(AllowLoopback),
            audit: Arc::new(PanickingAudit),
            hop: Arc::new(TestHop),
        },
    )
    .unwrap();
    let (addr, serve) = start(&engine).await;
    for n in 1..=2 {
        let mut s = send(addr, connect_head("x.test:443", "").as_bytes()).await;
        wait_until("decided", || policy.seen().len() == n).await;
        read_to_close(&mut s).await;
    }
    assert!(!serve.is_finished());
    engine.shutdown();
    bounded(serve).await.unwrap().unwrap();
}

#[tokio::test]
async fn shutdown_drains_then_aborts() {
    let (origin, _) = echo_origin().await;
    let mut b = bounds();
    b.drain = Duration::from_millis(800);
    let h = harness(Opts {
        bounds: b,
        resolver: FixedResolver::new(&[("origin.test", &[loopback()])]),
        ..Opts::default()
    })
    .await;
    let mut live = open(h.addr, &format!("origin.test:{}", origin.port())).await;
    echo(&mut live, b"one").await;
    let mut stuck = TcpStream::connect(h.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = Instant::now();
    h.engine.shutdown();
    tokio::time::sleep(Duration::from_millis(200)).await;
    echo(&mut live, b"two").await;
    assert!(!h
        .audit
        .kinds()
        .iter()
        .any(|k| matches!(k, EventKind::Closed { .. })));

    read_to_close(&mut live).await;
    let e = h.audit.wait_closed().await;
    let EventKind::Closed {
        bytes_up, reason, ..
    } = e.kind
    else {
        unreachable!()
    };
    assert_eq!((bytes_up, reason), (6, CloseReason::Shutdown));
    assert!(started.elapsed() >= Duration::from_millis(700));
    bounded(h.serve).await.unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(read_to_close(&mut stuck).await.is_empty());
    assert!(TcpStream::connect(h.addr).await.is_err());
    let closes = h
        .audit
        .kinds()
        .iter()
        .filter(|k| matches!(k, EventKind::Closed { .. }))
        .count();
    assert_eq!(closes, 1);
}

#[tokio::test]
async fn shutdown_aborts_a_connection_that_ignores_the_drain() {
    let mut b = bounds();
    b.drain = Duration::from_millis(300);
    let h = harness(Opts {
        bounds: b,
        policy: ScriptedPolicy {
            delay: Some(Duration::from_secs(30)),
            ..ScriptedPolicy::default()
        },
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    wait_until("policy called", || h.policy.seen().len() == 1).await;
    let started = Instant::now();
    h.engine.shutdown();
    bounded(h.serve).await.unwrap().unwrap();
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert!(read_to_close(&mut s).await.is_empty());
    assert!(h.audit.events().is_empty(), "{:?}", h.audit.events());
    wait_until("slots released", || h.capacity.peers() == 0).await;
}

#[tokio::test]
async fn serve_returns_at_once_when_shut_down_before_it_starts() {
    let (engine, ..) = engine(Opts::default());
    engine.shutdown();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    bounded(engine.serve(TcpAcceptor::new(listener, None)))
        .await
        .unwrap();
}

struct Flaky {
    inner: TcpAcceptor,
    errors: Vec<io::Error>,
    calls: Arc<AtomicUsize>,
}

impl Acceptor for Flaky {
    type Stream = TcpStream;

    fn accept(&mut self) -> BoxFuture<'_, io::Result<(TcpStream, Peer)>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.errors.pop() {
            Some(e) => Box::pin(async move { Err(e) }),
            None => self.inner.accept(),
        }
    }
}

#[tokio::test]
async fn transient_accept_errors_are_retried() {
    let (origin, _) = echo_origin().await;
    let (engine, audit, ..) = engine(Opts {
        resolver: FixedResolver::new(&[("origin.test", &[loopback()])]),
        ..Opts::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let flaky = Flaky {
        inner: TcpAcceptor::new(listener, None),
        errors: vec![
            io::Error::from_raw_os_error(libc::EMFILE),
            io::Error::from_raw_os_error(libc::EMFILE),
        ],
        calls: Arc::clone(&calls),
    };
    let serving = engine.clone();
    let serve = tokio::spawn(async move { serving.serve(flaky).await });
    let mut s = open(addr, &format!("origin.test:{}", origin.port())).await;
    echo(&mut s, b"ok").await;
    let failed: Vec<_> = audit
        .events()
        .into_iter()
        .filter(|e| matches!(e.kind, EventKind::AcceptFailed { .. }))
        .collect();
    assert_eq!(failed.len(), 2);
    for e in &failed {
        assert_eq!(
            e.kind,
            EventKind::AcceptFailed {
                kind: io::Error::from_raw_os_error(libc::EMFILE).kind()
            }
        );
        assert_eq!(e.peer, None);
    }
    assert!(calls.load(Ordering::SeqCst) >= 3);
    engine.shutdown();
    bounded(serve).await.unwrap().unwrap();
}

#[tokio::test]
async fn a_fatal_accept_error_is_returned() {
    let (engine, audit, ..) = engine(Opts::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flaky = Flaky {
        inner: TcpAcceptor::new(listener, None),
        errors: vec![io::Error::from_raw_os_error(libc::EBADF)],
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let err = bounded(engine.serve(flaky)).await.unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    assert!(audit.events().is_empty());
}

struct Buffered(TcpAcceptor);

impl Acceptor for Buffered {
    type Stream = tokio::io::BufStream<TcpStream>;

    fn accept(&mut self) -> BoxFuture<'_, io::Result<(Self::Stream, Peer)>> {
        Box::pin(async move {
            let (s, peer) = self.0.accept().await?;
            Ok((tokio::io::BufStream::new(s), peer))
        })
    }
}

#[tokio::test]
async fn a_buffered_client_stream_is_flushed() {
    let (origin, _) = echo_origin().await;
    let (engine, ..) = engine(Opts {
        resolver: FixedResolver::new(&[("origin.test", &[loopback()])]),
        ..Opts::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = engine.clone();
    let serve = tokio::spawn(async move {
        serving
            .serve(Buffered(TcpAcceptor::new(listener, None)))
            .await
    });
    let mut s = open(addr, &format!("origin.test:{}", origin.port())).await;
    echo(&mut s, b"flushed").await;
    engine.shutdown();
    bounded(serve).await.unwrap().unwrap();
}
