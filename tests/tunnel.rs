//! CONNECT tunnels on the direct route.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use http::StatusCode;
use microkosmos_proxy_engine::{
    Admission, CapacityKey, CloseReason, CountingCaps, Decision, EventKind, PublicOnly,
    RequestKind, Revocation, Route, RouteKind, Screen, Stage, Ticket, UpstreamId,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn open(h: &Harness, target: &str) -> tokio::net::TcpStream {
    let mut s = send(h.addr, connect_head(target, "").as_bytes()).await;
    let head = read_head(&mut s).await;
    assert!(
        head.starts_with("HTTP/1.1 200 Connection established\r\n"),
        "{head}"
    );
    s
}

async fn refused_with(h: &Harness, request: &[u8]) -> (u16, String) {
    let mut s = send(h.addr, request).await;
    let (head, body) = read_response(&mut s).await;
    (status(&head), body)
}

fn origin_resolver(origin: std::net::SocketAddr) -> FixedResolver {
    let _ = origin;
    FixedResolver::new(&[("origin.test", &[loopback()])])
}

#[tokio::test]
async fn connect_admitted_tunnels_bytes() {
    let (origin, _) = echo_origin().await;
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![admit("t1")]),
        resolver: origin_resolver(origin),
        ..Opts::default()
    })
    .await;
    let s = open(&h, &format!("origin.test:{}", origin.port())).await;
    let (mut r, mut w) = s.into_split();
    let payload: Vec<u8> = (0..65536u32).map(|i| i as u8).collect();
    let sent = payload.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        w.shutdown().await.unwrap();
        w
    });
    let mut got = Vec::new();
    bounded(r.read_to_end(&mut got)).await.unwrap();
    let _w = writer.await.unwrap();
    assert_eq!(got, payload);

    let opened = h
        .audit
        .wait_for("Opened", |e| matches!(e.kind, EventKind::Opened { .. }))
        .await;
    assert_eq!(
        opened.kind,
        EventKind::Opened {
            kind: RequestKind::Tunnel,
            route: RouteKind::Direct
        }
    );
    assert_eq!(opened.ticket, Some(Ticket::new("t1")));
    assert_eq!(
        opened.target,
        Some(("origin.test".to_string(), origin.port()))
    );
    let closed = h.audit.wait_closed().await;
    let EventKind::Closed {
        bytes_up,
        bytes_down,
        reason,
        ..
    } = closed.kind
    else {
        unreachable!()
    };
    assert_eq!(
        (bytes_up, bytes_down, reason),
        (65536, 65536, CloseReason::Done)
    );
    assert_eq!(closed.ticket, Some(Ticket::new("t1")));
    let kinds = h.audit.kinds();
    assert_eq!(kinds.len(), 2, "{kinds:?}");
    assert!(matches!(kinds[0], EventKind::Opened { .. }));
}

#[tokio::test]
async fn bytes_sent_behind_the_connect_head_are_forwarded() {
    let (origin, _) = echo_origin().await;
    let h = harness(Opts {
        resolver: origin_resolver(origin),
        ..Opts::default()
    })
    .await;
    let mut request = connect_head(&format!("origin.test:{}", origin.port()), "").into_bytes();
    request.extend_from_slice(b"EARLY-BYTES");
    let mut s = send(h.addr, &request).await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let mut echoed = [0u8; 11];
    bounded(s.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"EARLY-BYTES");
    s.write_all(b"LATE").await.unwrap();
    let mut late = [0u8; 4];
    bounded(s.read_exact(&mut late)).await.unwrap();
    assert_eq!(&late, b"LATE");
}

#[tokio::test]
async fn ip_literals_skip_the_resolver_and_are_screened() {
    let (origin, accepts) = echo_origin().await;
    let h = harness(Opts {
        screen: Arc::new(PublicOnly),
        ..Opts::default()
    })
    .await;
    for host in ["[::ffff:127.0.0.1]", "[::1]", "127.0.0.1"] {
        let target = format!("{host}:{}", origin.port());
        let (code, _) = refused_with(&h, connect_head(&target, "").as_bytes()).await;
        assert_eq!(code, 403, "{target}");
    }
    wait_until("three refusals", || {
        h.audit.events().iter().filter_map(refused).count() == 3
    })
    .await;
    for e in h.audit.events() {
        assert_eq!(
            refused(&e),
            Some((Stage::Screen, Some(403), "address is loopback")),
            "{e:?}"
        );
    }
    assert_eq!(h.resolver.calls(), 0);
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn malformed_authorities_are_refused_before_policy() {
    let h = harness(Opts::default()).await;
    for target in [
        "example.com",
        "example.com:",
        "example.com:0",
        "example.com:65536",
        "user@example.com:443",
        ":443",
        "[::1]",
    ] {
        let mut s = send(h.addr, connect_head(target, "").as_bytes()).await;
        let head = read_head(&mut s).await;
        assert_eq!(status(&head), 400, "{target}: {head}");
    }
    wait_until("seven refusals", || {
        h.audit.events().iter().filter_map(refused).count() == 7
    })
    .await;
    for e in h.audit.events() {
        let (stage, status, _) = refused(&e).unwrap();
        assert_eq!((stage, status), (Stage::Head, Some(400)), "{e:?}");
        assert_eq!(e.target, None);
    }
    assert!(h.policy.seen().is_empty());
}

#[tokio::test]
async fn resolver_outcomes() {
    let (origin, accepts) = echo_origin().await;
    let port = origin.port();
    let ten: IpAddr = "10.0.0.1".parse().unwrap();
    let h = harness(Opts {
        screen: Arc::new(PublicOnly),
        resolver: FixedResolver::new(&[("empty.test", &[]), ("screened.test", &[ten, loopback()])]),
        ..Opts::default()
    })
    .await;
    let (code, _) = refused_with(
        &h,
        connect_head(&format!("empty.test:{port}"), "").as_bytes(),
    )
    .await;
    assert_eq!(code, 403);
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Screen, Some(403), "no address")));

    let (code, _) = refused_with(
        &h,
        connect_head(&format!("screened.test:{port}"), "").as_bytes(),
    )
    .await;
    assert_eq!(code, 403);
    wait_until("two refusals", || h.audit.events().len() == 2).await;
    assert_eq!(
        refused(&h.audit.events()[1]),
        Some((Stage::Screen, Some(403), "address is private"))
    );

    let mut b = bounds();
    b.resolve = Duration::from_millis(200);
    let slow = harness(Opts {
        bounds: b,
        resolver: FixedResolver {
            delay: Some(Duration::from_secs(5)),
            ..FixedResolver::new(&[("slow.test", &[loopback()])])
        },
        ..Opts::default()
    })
    .await;
    let started = Instant::now();
    let (code, _) = refused_with(
        &slow,
        connect_head(&format!("slow.test:{port}"), "").as_bytes(),
    )
    .await;
    assert_eq!(code, 504);
    assert!(started.elapsed() < Duration::from_secs(3));
    let e = slow.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Connect, Some(504), "resolve timed out"))
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_failed_resolution_is_502() {
    let h = harness(Opts::default()).await;
    let (code, _) = refused_with(&h, connect_head("unknown.test:443", "").as_bytes()).await;
    assert_eq!(code, 502);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Connect, Some(502), "resolve failed"))
    );
}

#[tokio::test]
async fn rebinding_is_impossible() {
    let (origin, accepts) = echo_origin().await;
    let private: IpAddr = "192.168.1.1".parse().unwrap();
    let h = harness(Opts {
        resolver: FixedResolver::answering(vec![vec![private, loopback()], vec![private]]),
        ..Opts::default()
    })
    .await;
    let mut s = open(&h, &format!("rebind.test:{}", origin.port())).await;
    s.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    bounded(s.read_exact(&mut got)).await.unwrap();
    assert_eq!(&got, b"ping");
    assert_eq!(h.resolver.calls(), 1);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
}

struct AllowNet;

impl Screen for AllowNet {
    fn check(&self, _: &Ticket, _: &str, addr: IpAddr) -> Result<(), String> {
        match addr {
            IpAddr::V4(a) if a.octets()[..3] == [192, 0, 2] => Ok(()),
            _ => Err("outside 192.0.2.0/24".into()),
        }
    }
}

#[tokio::test]
async fn connect_stage_is_bounded_as_a_whole() {
    let addrs: Vec<IpAddr> = (1..=50u8).map(|i| IpAddr::from([192, 0, 2, i])).collect();
    let mut b = bounds();
    b.connect = Duration::from_millis(500);
    let h = harness(Opts {
        bounds: b,
        screen: Arc::new(AllowNet),
        resolver: FixedResolver::new(&[("many.test", &addrs)]),
        ..Opts::default()
    })
    .await;
    let started = Instant::now();
    let (code, _) = refused_with(&h, connect_head("many.test:443", "").as_bytes()).await;
    let took = started.elapsed();
    assert!(code == 504 || code == 502, "{code}");
    assert!(
        took < Duration::from_millis(500) + Duration::from_secs(2),
        "{took:?}"
    );
    let e = h.audit.wait_refused().await;
    let (stage, status, _) = refused(&e).unwrap();
    assert_eq!((stage, status), (Stage::Connect, Some(code)));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.audit.events().len(), 1);
}

#[tokio::test]
async fn a_target_equal_to_the_listener_is_refused() {
    let h = harness(Opts {
        resolver: FixedResolver::new(&[("self.test", &[loopback()])]),
        ..Opts::default()
    })
    .await;
    let port = h.addr.port();
    let targets = [
        format!("127.0.0.1:{port}"),
        format!("127.0.0.2:{port}"),
        format!("[::1]:{port}"),
        format!("0.0.0.0:{port}"),
        format!("[::]:{port}"),
        format!("[::ffff:127.0.0.1]:{port}"),
        format!("self.test:{port}"),
    ];
    for target in &targets {
        let (code, _) = refused_with(&h, connect_head(target, "").as_bytes()).await;
        assert_eq!(code, 403, "{target}");
    }
    wait_until("all refused", || h.audit.events().len() == targets.len()).await;
    for e in h.audit.events() {
        assert_eq!(
            refused(&e),
            Some((Stage::Screen, Some(403), "loop")),
            "{e:?}"
        );
    }
}

#[tokio::test]
async fn refuse_answers_its_status_and_reason() {
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![Decision::Refuse {
            status: StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            reason: "blocked by policy".into(),
        }]),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("example.test:443", "").as_bytes()).await;
    let (head, body) = read_response(&mut s).await;
    assert_eq!(status(&head), 451);
    assert_eq!(body, "blocked by policy");
    assert_eq!(header(&head, "content-type"), Some("text/plain"));
    assert_eq!(header(&head, "connection"), Some("close"));
    assert!(read_to_close(&mut s).await.is_empty());
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Policy, Some(451), "blocked by policy"))
    );
    assert_eq!(e.target, Some(("example.test".to_string(), 443)));
    assert_eq!(e.ticket, None);
}

#[tokio::test]
async fn refuse_status_is_clamped() {
    let (origin, accepts) = echo_origin().await;
    for code in [
        StatusCode::OK,
        StatusCode::SWITCHING_PROTOCOLS,
        StatusCode::FOUND,
    ] {
        let h = harness(Opts {
            policy: ScriptedPolicy::new(vec![Decision::Refuse {
                status: code,
                reason: "no".into(),
            }]),
            resolver: origin_resolver(origin),
            ..Opts::default()
        })
        .await;
        let target = format!("origin.test:{}", origin.port());
        let (got, _) = refused_with(&h, connect_head(&target, "").as_bytes()).await;
        assert_eq!(got, 500, "{code}");
        let e = h.audit.wait_refused().await;
        assert_eq!(refused(&e), Some((Stage::Policy, Some(500), "no")));
        assert!(!h
            .audit
            .kinds()
            .iter()
            .any(|k| matches!(k, EventKind::Opened { .. })));
    }
    for code in [StatusCode::FORBIDDEN, StatusCode::BAD_GATEWAY] {
        let h = harness(Opts {
            policy: ScriptedPolicy::new(vec![Decision::Refuse {
                status: code,
                reason: "no".into(),
            }]),
            ..Opts::default()
        })
        .await;
        let (got, _) = refused_with(&h, connect_head("x.test:443", "").as_bytes()).await;
        assert_eq!(got, code.as_u16());
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn challenge_keeps_the_connection_for_the_retry() {
    let (origin, _) = echo_origin().await;
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![
            Decision::Challenge {
                realm: "maknae \"proxy\" \\ x".into(),
            },
            admit("t2"),
        ]),
        resolver: origin_resolver(origin),
        ..Opts::default()
    })
    .await;
    let target = format!("origin.test:{}", origin.port());
    let mut s = send(h.addr, connect_head(&target, "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 407, "{head}");
    assert_eq!(
        header(&head, "proxy-authenticate"),
        Some(r#"Basic realm="maknae \"proxy\" \\ x""#)
    );
    assert_ne!(header(&head, "connection"), Some("close"));
    let retry = connect_head(
        &target,
        &format!("Proxy-Authorization: {BASIC_MAKNAE_TOKEN}\r\n"),
    );
    s.write_all(retry.as_bytes()).await.unwrap();
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    s.write_all(b"hi").await.unwrap();
    let mut got = [0u8; 2];
    bounded(s.read_exact(&mut got)).await.unwrap();
    assert_eq!(&got, b"hi");

    let seen = h.policy.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].user, None);
    assert_eq!(seen[1].user.as_deref(), Some("maknae"));
    assert_eq!(seen[1].password.as_deref(), Some(&b"token"[..]));
    assert_eq!(seen[1].kind, RequestKind::Tunnel);
    assert_eq!(
        (seen[1].host.as_str(), seen[1].port),
        ("origin.test", origin.port())
    );
    assert_eq!(h.audit.kinds()[0], EventKind::Challenged);
}

#[tokio::test]
async fn challenges_are_capped() {
    let mut b = bounds();
    b.challenges = 1;
    let challenge = || Decision::Challenge { realm: "r".into() };
    let h = harness(Opts {
        bounds: b,
        policy: ScriptedPolicy::new(vec![challenge(), challenge()]),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 407);
    assert_ne!(header(&head, "connection"), Some("close"));
    s.write_all(connect_head("x.test:443", "").as_bytes())
        .await
        .unwrap();
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 407);
    assert_eq!(header(&head, "connection"), Some("close"));
    assert!(read_to_close(&mut s).await.is_empty());

    let mut b = bounds();
    b.challenges = 0;
    let h = harness(Opts {
        bounds: b,
        policy: ScriptedPolicy::new(vec![challenge()]),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 407);
    assert_eq!(header(&head, "connection"), Some("close"));
}

#[tokio::test]
async fn invalid_realm_is_500() {
    for realm in [
        "a\r\nInjected: x",
        "a\nb",
        "tab\there",
        "bell\u{7}",
        "del\u{7f}",
        "c1\u{85}",
    ] {
        let h = harness(Opts {
            policy: ScriptedPolicy::new(vec![Decision::Challenge {
                realm: realm.into(),
            }]),
            ..Opts::default()
        })
        .await;
        let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
        let (head, _) = read_response(&mut s).await;
        assert_eq!(status(&head), 500, "{realm:?}");
        assert!(header(&head, "proxy-authenticate").is_none());
        assert!(!head.contains("Injected"));
        let e = h.audit.wait_refused().await;
        assert_eq!(
            refused(&e),
            Some((Stage::Policy, Some(500), "invalid realm"))
        );
    }
}

#[tokio::test]
async fn origin_form_https_absolute_and_upgrades_are_refused() {
    let h = harness(Opts::default()).await;
    let requests = [
        "GET / HTTP/1.1\r\nHost: x.test\r\n\r\n".to_string(),
        "GET https://x.test/ HTTP/1.1\r\nHost: x.test\r\n\r\n".to_string(),
        connect_head(
            "x.test:443",
            "Upgrade: websocket\r\nConnection: upgrade\r\n",
        ),
        "GET http://x.test/ HTTP/1.1\r\nHost: x.test\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"
            .to_string(),
    ];
    for r in &requests {
        let (code, _) = refused_with(&h, r.as_bytes()).await;
        assert_eq!(code, 400, "{r}");
    }
    wait_until("four refusals", || h.audit.events().len() == 4).await;
    for e in h.audit.events() {
        let (stage, status, _) = refused(&e).unwrap();
        assert_eq!((stage, status), (Stage::Head, Some(400)));
    }
    assert!(h.policy.seen().is_empty());
}

#[tokio::test]
async fn refused_forward_method_is_405() {
    let h = harness(Opts::default()).await;
    let (code, _) =
        refused_with(&h, b"TRACE http://x.test/ HTTP/1.1\r\nHost: x.test\r\n\r\n").await;
    assert_eq!(code, 405);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Method, Some(405), "method refused"))
    );
    assert!(h.policy.seen().is_empty());
}

#[tokio::test]
async fn forwarding_is_501_until_supported() {
    let h = harness(Opts::default()).await;
    let (code, _) = refused_with(&h, b"GET http://x.test/ HTTP/1.1\r\nHost: x.test\r\n\r\n").await;
    assert_eq!(code, 501);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Method, Some(501), "forwarding is not supported"))
    );
    assert_eq!(e.target, Some(("x.test".to_string(), 80)));
}

#[tokio::test]
async fn a_chain_route_is_502_until_supported() {
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![Decision::Admit(Admission {
            ticket: Ticket::new("t"),
            capacity_key: CapacityKey::new("k"),
            revocation: Revocation::never(),
            route: Route::Chain(UpstreamId(0)),
        })]),
        ..Opts::default()
    })
    .await;
    let (code, _) = refused_with(&h, connect_head("x.test:443", "").as_bytes()).await;
    assert_eq!(code, 502);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Chain, Some(502), "chained routes are not supported"))
    );
    assert_eq!(h.resolver.calls(), 0);
    wait_until("slot released", || h.capacity.admitted() == 0).await;
}

#[tokio::test]
async fn policy_timeout_is_503() {
    let mut b = bounds();
    b.decide = Duration::from_millis(200);
    let h = harness(Opts {
        bounds: b,
        policy: ScriptedPolicy {
            delay: Some(Duration::from_secs(5)),
            ..ScriptedPolicy::default()
        },
        ..Opts::default()
    })
    .await;
    let started = Instant::now();
    let (code, _) = refused_with(&h, connect_head("x.test:443", "").as_bytes()).await;
    assert_eq!(code, 503);
    assert!(started.elapsed() < Duration::from_secs(3));
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Policy, Some(503), "policy decision timed out"))
    );
}

#[tokio::test]
async fn capacity_refusal_is_503() {
    let (origin, accepts) = echo_origin().await;
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![admit("t3")]),
        resolver: origin_resolver(origin),
        caps: CountingCaps {
            peer_total: 10,
            per_peer_ip: None,
            total: 0,
            per_key: 10,
        },
        ..Opts::default()
    })
    .await;
    let target = format!("origin.test:{}", origin.port());
    let (code, _) = refused_with(&h, connect_head(&target, "").as_bytes()).await;
    assert_eq!(code, 503);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Capacity, Some(503), "over capacity"))
    );
    assert_eq!(e.ticket, Some(Ticket::new("t3")));
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
    assert_eq!(h.resolver.calls(), 0);
}

#[tokio::test]
async fn the_password_never_reaches_an_event() {
    let (origin, _) = echo_origin().await;
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![
            Decision::Challenge { realm: "r".into() },
            admit("t4"),
            Decision::Refuse {
                status: StatusCode::FORBIDDEN,
                reason: "no".into(),
            },
        ]),
        resolver: origin_resolver(origin),
        ..Opts::default()
    })
    .await;
    let target = format!("origin.test:{}", origin.port());
    let auth = format!("Proxy-Authorization: {BASIC_MAKNAE_TOKEN}\r\n");
    let mut s = send(h.addr, connect_head(&target, &auth).as_bytes()).await;
    let _ = read_response(&mut s).await;
    s.write_all(connect_head(&target, &auth).as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200);
    s.shutdown().await.unwrap();
    let _ = read_to_close(&mut s).await;
    h.audit.wait_closed().await;
    let mut s = send(h.addr, connect_head(&target, &auth).as_bytes()).await;
    let _ = read_response(&mut s).await;
    h.audit.wait_refused().await;
    assert_eq!(h.policy.seen().len(), 3);
    for e in h.audit.events() {
        let shown = format!("{e:?}");
        assert!(!shown.contains("token"), "{shown}");
        assert!(!shown.contains("bWFrbmFlOnRva2Vu"), "{shown}");
    }
}

#[tokio::test]
async fn a_retry_is_labelled_with_its_own_target() {
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![Decision::Challenge { realm: "r".into() }]),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("a.test:443", "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 407);
    s.write_all(connect_head("b.test:0", "").as_bytes())
        .await
        .unwrap();
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 400);
    let e = h.audit.wait_refused().await;
    assert_eq!(e.target, None);
}
