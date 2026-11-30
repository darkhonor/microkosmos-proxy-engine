//! The head phase and pre-admission refusals.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::*;
use microkosmos_proxy_engine::{CountingCaps, Decision, EventKind, Stage};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn no_peers() -> CountingCaps {
    CountingCaps {
        peer_total: 0,
        per_peer_ip: None,
        total: 10,
        per_key: 10,
    }
}

const PEER_REFUSAL: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn head_timeout_closes_and_is_recorded() {
    let mut b = bounds();
    b.head_read = Duration::from_millis(300);
    let h = harness(Opts {
        bounds: b,
        ..Opts::default()
    })
    .await;
    let started = Instant::now();
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    assert!(read_to_close(&mut s).await.is_empty());
    assert!(started.elapsed() >= Duration::from_millis(250));
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Head, None, "head timed out")));
    assert_eq!(e.target, None);
    assert!(e.peer.is_some());
}

#[tokio::test]
async fn oversize_head_is_431_and_recorded() {
    let h = harness(Opts::default()).await;
    let big = "a".repeat(20000);
    let mut s = send(
        h.addr,
        connect_head("x.test:443", &format!("X-Big: {big}\r\n")).as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 431, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Head, None, "head too large")));
    assert!(h.policy.seen().is_empty());
}

#[tokio::test]
async fn overlong_uri_is_414_and_recorded() {
    let mut b = bounds();
    b.head_max_bytes = 256 * 1024;
    let h = harness(Opts {
        bounds: b,
        ..Opts::default()
    })
    .await;
    let path = "a".repeat(70000);
    let request = format!("GET http://x.test/{path} HTTP/1.1\r\nHost: x.test\r\n\r\n");
    let mut s = send(h.addr, request.as_bytes()).await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 414, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Head, None, "head too large")));
}

#[tokio::test]
async fn too_many_headers_is_431() {
    let mut b = bounds();
    b.head_max_count = 8;
    let h = harness(Opts {
        bounds: b,
        ..Opts::default()
    })
    .await;
    let extra: String = (0..8).map(|i| format!("X-H{i}: v\r\n")).collect();
    let mut s = send(h.addr, connect_head("x.test:443", &extra).as_bytes()).await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 431, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Head, None, "head too large")));

    let fits: String = (0..7).map(|i| format!("X-H{i}: v\r\n")).collect();
    let mut s = send(h.addr, connect_head("x.test:443", &fits).as_bytes()).await;
    let head = read_head(&mut s).await;
    assert_ne!(status(&head), 431, "{head}");
}

#[tokio::test]
async fn refusal_lingering_is_bounded() {
    let mut b = bounds();
    b.lingering = 4;
    b.linger = Duration::from_secs(3);
    let h = harness(Opts {
        bounds: b,
        caps: no_peers(),
        ..Opts::default()
    })
    .await;
    let mut clients = Vec::new();
    for _ in 0..64 {
        clients.push(TcpStream::connect(h.addr).await.unwrap());
        assert!(h.engine.lingering() <= 4);
    }
    let mut max = 0;
    for c in &mut clients {
        let head = read_head(c).await;
        assert_eq!(head.as_bytes(), PEER_REFUSAL);
        max = max.max(h.engine.lingering());
        assert!(h.engine.lingering() <= 4);
    }
    assert!(max >= 1, "no refusal lingered");
    wait_until("64 refusals", || h.audit.events().len() == 64).await;
    for e in h.audit.events() {
        assert_eq!(
            refused(&e),
            Some((Stage::PeerCapacity, Some(503), "peer over capacity"))
        );
    }
    drop(clients);
    wait_until("lingering ends", || h.engine.lingering() == 0).await;
}

#[tokio::test]
async fn a_lingering_refusal_ends_after_linger() {
    let mut b = bounds();
    b.lingering = 1;
    b.linger = Duration::from_millis(300);
    let h = harness(Opts {
        bounds: b,
        caps: no_peers(),
        ..Opts::default()
    })
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let started = Instant::now();
    assert_eq!(read_head(&mut s).await.as_bytes(), PEER_REFUSAL);
    wait_until("lingering", || h.engine.lingering() == 1).await;
    wait_until("linger ends", || h.engine.lingering() == 0).await;
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(s);
}

#[tokio::test]
async fn a_lingering_refusal_ends_after_head_max_bytes() {
    let mut b = bounds();
    b.lingering = 1;
    b.linger = Duration::from_secs(30);
    b.head_max_bytes = 8192;
    let h = harness(Opts {
        bounds: b,
        caps: no_peers(),
        ..Opts::default()
    })
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    assert_eq!(read_head(&mut s).await.as_bytes(), PEER_REFUSAL);
    wait_until("lingering", || h.engine.lingering() == 1).await;
    s.write_all(&[b'x'; 8191]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.engine.lingering(), 1);
    s.write_all(b"x").await.unwrap();
    wait_until("linger ends", || h.engine.lingering() == 0).await;
}

#[tokio::test]
async fn garbage_head_is_400_and_recorded() {
    let h = harness(Opts::default()).await;
    let mut s = send(h.addr, b"\x01\x02 garbage \x7f\r\n\r\n").await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 400, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Head, Some(400), "unparsable head"))
    );
}

#[tokio::test]
async fn a_quiet_keepalive_timeout_is_recorded() {
    let mut b = bounds();
    b.head_read = Duration::from_millis(300);
    let h = harness(Opts {
        bounds: b,
        policy: ScriptedPolicy::new(vec![Decision::Challenge { realm: "r".into() }]),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 407);
    assert!(read_to_close(&mut s).await.is_empty());
    h.audit.wait_refused().await;
    let kinds = h.audit.kinds();
    assert_eq!(kinds.len(), 2, "{kinds:#?}");
    assert_eq!(kinds[0], EventKind::Challenged);
    assert_eq!(
        refused(&h.audit.events()[1]),
        Some((Stage::Head, None, "head timed out"))
    );
}

#[tokio::test]
async fn a_client_that_closes_before_a_head_is_not_recorded() {
    let h = harness(Opts::default()).await;
    drop(TcpStream::connect(h.addr).await.unwrap());
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    let _ = read_head(&mut s).await;
    h.audit.wait_refused().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.audit.events().len(), 1, "{:?}", h.audit.events());
}

#[tokio::test]
async fn peer_capacity_503_arrives_even_after_a_head() {
    let h = harness(Opts {
        caps: no_peers(),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    assert_eq!(read_to_close(&mut s).await, PEER_REFUSAL);
    let e = h.audit.wait_refused().await;
    assert_eq!(e.target, None);
    assert!(h.policy.seen().is_empty());
}

#[tokio::test]
async fn peer_capacity_refusal_happens_before_reading() {
    let h = harness(Opts {
        caps: no_peers(),
        ..Opts::default()
    })
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    assert_eq!(read_head(&mut s).await.as_bytes(), PEER_REFUSAL);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::PeerCapacity, Some(503), "peer over capacity"))
    );
}

#[tokio::test]
async fn a_later_head_error_carries_no_earlier_target() {
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![Decision::Challenge { realm: "r".into() }]),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("a.test:443", "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 407);
    s.write_all(b"\x01\x02 garbage\r\n\r\n").await.unwrap();
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 400, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Head, Some(400), "unparsable head"))
    );
    assert_eq!(e.target, None);
    assert_eq!(e.ticket, None);
}

#[tokio::test]
async fn an_h2_preface_is_recorded_with_no_status() {
    let h = harness(Opts::default()).await;
    let mut s = send(h.addr, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
    assert!(read_to_close(&mut s).await.is_empty());
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Head, None, "unparsable head")));
}
