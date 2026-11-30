//! Chaining tunnels and forwards through an upstream proxy.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use microkosmos_proxy_engine::{
    CloseReason, EventKind, RequestKind, RouteKind, Screen, Stage, Ticket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::UnboundedReceiver;

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const OK_HELLO: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

struct RefuseAll;

impl Screen for RefuseAll {
    fn check(&self, _: &Ticket, _: &str, _: IpAddr) -> Result<(), String> {
        Err("refused by test".into())
    }
}

async fn chained(
    script: Upstream,
    basic: Option<(&str, &[u8])>,
    opts: Opts,
) -> (Harness, UnboundedReceiver<String>) {
    let (up, rx) = upstream_proxy(script).await;
    let h = harness(Opts {
        upstreams: vec![upstream_at(up, basic)],
        hop: Arc::new(ChainHop),
        ..opts
    })
    .await;
    (h, rx)
}

fn policy(ticket: &str) -> ScriptedPolicy {
    ScriptedPolicy::new(vec![admit_chain(ticket, 0)])
}

async fn upstream_saw(rx: &mut UnboundedReceiver<String>) -> String {
    bounded(rx.recv()).await.unwrap()
}

async fn echoes(s: &mut tokio::net::TcpStream, payload: &[u8]) {
    s.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    bounded(s.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, payload);
}

#[tokio::test]
async fn chained_connect_brackets_ipv6_targets() {
    let (h, mut rx) = chained(
        Upstream::Tunnel(ESTABLISHED),
        None,
        Opts {
            policy: policy("t1"),
            screen: Arc::new(RefuseAll),
            ..Opts::default()
        },
    )
    .await;
    let mut s = send(h.addr, connect_head("[2001:db8::1]:443", "").as_bytes()).await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let seen = upstream_saw(&mut rx).await;
    assert!(
        seen.starts_with("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"),
        "{seen}"
    );
    assert_eq!(header_values(&seen, "host"), vec!["[2001:db8::1]:443"]);
    echoes(&mut s, b"ping").await;
}

#[tokio::test]
async fn chained_connect_sends_hop_headers() {
    let (h, mut rx) = chained(
        Upstream::Tunnel(ESTABLISHED),
        None,
        Opts {
            policy: policy("inv-7"),
            ..Opts::default()
        },
    )
    .await;
    let mut s = send(
        h.addr,
        connect_head(
            "target.test:443",
            &format!("Proxy-Authorization: {BASIC_MAKNAE_TOKEN}\r\nX-Invocation: forged\r\n"),
        )
        .as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let seen = upstream_saw(&mut rx).await;
    assert!(
        seen.starts_with("CONNECT target.test:443 HTTP/1.1\r\n"),
        "{seen}"
    );
    assert_eq!(header_values(&seen, "host"), vec!["target.test:443"]);
    assert_eq!(header_values(&seen, "via"), vec!["1.1 test"]);
    assert_eq!(header_values(&seen, "forwarded"), vec!["for=192.0.2.9"]);
    assert_eq!(header_values(&seen, "x-invocation"), vec!["inv-7"]);
    assert!(
        header_values(&seen, "proxy-authorization").is_empty(),
        "{seen}"
    );
    assert_eq!(seen.lines().filter(|l| !l.is_empty()).count(), 5, "{seen}");
    echoes(&mut s, b"ping").await;

    let opened = h
        .audit
        .wait_for("Opened", |e| matches!(e.kind, EventKind::Opened { .. }))
        .await;
    assert_eq!(
        opened.kind,
        EventKind::Opened {
            kind: RequestKind::Tunnel,
            route: RouteKind::Chain
        }
    );
    assert_eq!(opened.ticket, Some(Ticket::new("inv-7")));
    drop(s);
    let closed = h.audit.wait_closed().await;
    let EventKind::Closed {
        bytes_up,
        bytes_down,
        ..
    } = closed.kind
    else {
        unreachable!()
    };
    assert_eq!((bytes_up, bytes_down), (4, 4));
}

#[tokio::test]
async fn chained_connect_sends_upstream_basic() {
    let (h, mut rx) = chained(
        Upstream::Tunnel(ESTABLISHED),
        Some(("up", b"pw")),
        Opts {
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    let mut s = send(
        h.addr,
        connect_head(
            "target.test:443",
            &format!("Proxy-Authorization: {BASIC_MAKNAE_TOKEN}\r\n"),
        )
        .as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let seen = upstream_saw(&mut rx).await;
    assert_eq!(
        header_values(&seen, "proxy-authorization"),
        vec!["Basic dXA6cHc="]
    );
    for e in h.audit.events() {
        assert!(!format!("{e:?}").contains("dXA6cHc"), "{e:?}");
    }
}

#[tokio::test]
async fn bytes_after_the_upstream_200_reach_the_client() {
    let (h, _rx) = chained(
        Upstream::Tunnel(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\nEARLY-BYTES"),
        None,
        Opts {
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    let mut s = send(h.addr, connect_head("target.test:443", "").as_bytes()).await;
    let head = read_head(&mut s).await;
    assert!(
        head.starts_with("HTTP/1.1 200 Connection established\r\n"),
        "{head}"
    );
    assert!(header(&head, "x-a").is_none(), "{head}");
    let mut early = [0u8; 11];
    bounded(s.read_exact(&mut early)).await.unwrap();
    assert_eq!(&early, b"EARLY-BYTES");
    echoes(&mut s, b"LATE").await;
    s.shutdown().await.unwrap();
    read_to_close(&mut s).await;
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
    assert_eq!((bytes_up, bytes_down, reason), (4, 15, CloseReason::Done));
}

#[tokio::test]
async fn chained_route_skips_the_target_resolver_and_screen() {
    let (up, mut rx) = upstream_proxy(Upstream::Tunnel(ESTABLISHED)).await;
    let resolver = FixedResolver {
        panic_on: Some("target.test".into()),
        ..FixedResolver::new(&[("proxy.test", &[loopback()])])
    };
    let h = harness(Opts {
        policy: policy("t1"),
        resolver,
        screen: Arc::new(RefuseAll),
        upstreams: vec![microkosmos_proxy_engine::UpstreamProxy {
            host: "proxy.test".into(),
            port: up.port(),
            basic: None,
        }],
        hop: Arc::new(ChainHop),
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("target.test:443", "").as_bytes()).await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    upstream_saw(&mut rx).await;
    echoes(&mut s, b"ping").await;
    assert_eq!(h.resolver.calls(), 1);
}

async fn refused_on_chain(script: Upstream, opts: Opts) -> (Harness, u16, Duration) {
    let (h, _rx) = chained(script, None, opts).await;
    let started = Instant::now();
    let mut s = send(h.addr, connect_head("target.test:443", "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    let elapsed = started.elapsed();
    (h, status(&head), elapsed)
}

#[tokio::test]
async fn upstream_refusal_is_502() {
    for reply in [
        &b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        b"HTTP/1.1 300 Multiple Choices\r\n\r\n",
    ] {
        let (h, code, _) = refused_on_chain(
            Upstream::Answer(reply),
            Opts {
                policy: policy("t1"),
                ..Opts::default()
            },
        )
        .await;
        assert_eq!(code, 502);
        let e = h.audit.wait_refused().await;
        assert_eq!(
            refused(&e),
            Some((Stage::Chain, Some(502), "upstream proxy refused"))
        );
        assert_eq!(e.ticket, Some(Ticket::new("t1")));
        wait_until("slot released", || h.capacity.admitted() == 0).await;
        assert!(!h
            .audit
            .kinds()
            .iter()
            .any(|k| matches!(k, EventKind::Opened { .. })));
    }
}

#[tokio::test]
async fn upstream_2xx_statuses_open_the_tunnel() {
    for reply in [
        &b"HTTP/1.1 204 No Content\r\n\r\n"[..],
        b"HTTP/1.1 299 Odd\r\n\r\n",
    ] {
        let (h, _rx) = chained(
            Upstream::Tunnel(reply),
            None,
            Opts {
                policy: policy("t1"),
                ..Opts::default()
            },
        )
        .await;
        let mut s = send(h.addr, connect_head("target.test:443", "").as_bytes()).await;
        let head = read_head(&mut s).await;
        assert_eq!(status(&head), 200, "{head}");
        echoes(&mut s, b"ping").await;
    }
}

#[tokio::test]
async fn upstream_garbage_close_or_partial_head_is_refused() {
    for (script, code, reason) in [
        (
            Upstream::Answer(b"garbage\r\n\r\n"),
            502,
            "upstream proxy head invalid",
        ),
        (Upstream::Close, 502, "upstream proxy closed"),
        (
            Upstream::Raw(b"HTTP/1.1 200 OK\r\n".to_vec()),
            504,
            "upstream proxy timed out",
        ),
    ] {
        let mut b = bounds();
        b.chain = Duration::from_millis(300);
        let (h, got, _) = refused_on_chain(
            script,
            Opts {
                bounds: b,
                policy: policy("t1"),
                ..Opts::default()
            },
        )
        .await;
        assert_eq!(got, code, "{reason}");
        let e = h.audit.wait_refused().await;
        assert_eq!(refused(&e), Some((Stage::Chain, Some(code), reason)));
    }
}

#[tokio::test]
async fn upstream_oversize_head_is_502() {
    let mut reply = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
    reply.extend(std::iter::repeat_n(b'a', 20_000));
    let (h, code, elapsed) = refused_on_chain(
        Upstream::Raw(reply),
        Opts {
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    assert_eq!(code, 502);
    assert!(elapsed < bounds().chain, "{elapsed:?}");
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Chain, Some(502), "upstream proxy head too large"))
    );

    let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..40 {
        many.extend(format!("X-{i}: 1\r\n").as_bytes());
    }
    many.extend(b"\r\n");
    let (h, code, _) = refused_on_chain(
        Upstream::Raw(many),
        Opts {
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    assert_eq!(code, 502);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Chain, Some(502), "upstream proxy head too large"))
    );
}

#[tokio::test]
async fn upstream_timeout_is_504() {
    let mut b = bounds();
    b.chain = Duration::from_millis(300);
    let (h, code, elapsed) = refused_on_chain(
        Upstream::Silent,
        Opts {
            bounds: b,
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    assert_eq!(code, 504);
    assert!(
        elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Chain, Some(504), "upstream proxy timed out"))
    );
}

#[tokio::test]
async fn unknown_upstream_id_is_502() {
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![admit_chain("t1", 1), admit_chain("t2", 1)]),
        upstreams: vec![upstream_at("127.0.0.1:9".parse().unwrap(), None)],
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    let (head, body) = read_response(&mut s).await;
    assert_eq!((status(&head), body.as_str()), (502, "no such upstream"));
    let mut s = send(
        h.addr,
        b"GET http://x.test/ HTTP/1.1\r\nHost: x.test\r\n\r\n",
    )
    .await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 502);
    wait_until("both refused", || h.audit.events().len() == 2).await;
    for e in h.audit.events() {
        assert_eq!(
            refused(&e),
            Some((Stage::Chain, Some(502), "no such upstream"))
        );
    }
    assert_eq!(h.resolver.calls(), 0);
    wait_until("slot released", || h.capacity.admitted() == 0).await;
}

#[tokio::test]
async fn an_upstream_equal_to_the_listener_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (engine, audit, _, resolver, _) = engine(Opts {
        policy: ScriptedPolicy::new(vec![admit_chain("t1", 0), admit_chain("t2", 1)]),
        resolver: FixedResolver::new(&[("self.test", &[loopback()])]),
        upstreams: vec![
            upstream_at(([127, 0, 0, 1], port).into(), None),
            microkosmos_proxy_engine::UpstreamProxy {
                host: "self.test".into(),
                port,
                basic: None,
            },
        ],
        ..Opts::default()
    });
    let (addr, _serve) = start_on(&engine, listener);
    for _ in 0..2 {
        let mut s = send(addr, connect_head("x.test:443", "").as_bytes()).await;
        let (head, _) = read_response(&mut s).await;
        assert_eq!(status(&head), 502, "{head}");
    }
    wait_until("both refused", || audit.events().len() == 2).await;
    for e in audit.events() {
        assert_eq!(
            refused(&e),
            Some((Stage::Chain, Some(502), "loop")),
            "{e:?}"
        );
    }
    assert_eq!(resolver.calls(), 1);
}

#[tokio::test]
async fn an_unreachable_upstream_is_502() {
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let h = harness(Opts {
        policy: policy("t1"),
        upstreams: vec![upstream_at(addr, None)],
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 502);
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Connect, Some(502), "connect failed"))
    );
}

#[tokio::test]
async fn forward_over_a_chain_uses_absolute_form() {
    let resolver = FixedResolver {
        panic_on: Some("origin.test".into()),
        ..FixedResolver::default()
    };
    let (h, mut rx) = chained(
        Upstream::Answer(OK_HELLO),
        Some(("up", b"pw")),
        Opts {
            policy: ScriptedPolicy::new(vec![admit_chain("t1", 0), admit_chain("t2", 0)]),
            resolver,
            screen: Arc::new(RefuseAll),
            ..Opts::default()
        },
    )
    .await;
    let mut s = send(
        h.addr,
        format!(
            "GET http://Origin.Test:8080/x?q=1 HTTP/1.1\r\nHost: evil.test\r\n\
             Proxy-Authorization: {BASIC_MAKNAE_TOKEN}\r\nX-Invocation: forged\r\n\
             Forwarded: for=client\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    let (head, body) = read_response(&mut s).await;
    assert_eq!((status(&head), body.as_str()), (200, "hello"), "{head}");
    let seen = upstream_saw(&mut rx).await;
    assert!(
        seen.starts_with("GET http://origin.test:8080/x?q=1 HTTP/1.1\r\n"),
        "{seen}"
    );
    assert_eq!(header_values(&seen, "host"), vec!["origin.test:8080"]);
    assert_eq!(header_values(&seen, "via"), vec!["1.1 test"]);
    assert_eq!(
        header_values(&seen, "forwarded"),
        vec!["for=client", "for=192.0.2.9"]
    );
    assert_eq!(header_values(&seen, "x-invocation"), vec!["t1"]);
    assert_eq!(
        header_values(&seen, "proxy-authorization"),
        vec!["Basic dXA6cHc="]
    );
    assert_eq!(header_values(&head, "via"), vec!["1.1 test"]);

    s.write_all(b"GET http://[2001:db8::1]/ HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let seen = upstream_saw(&mut rx).await;
    assert!(
        seen.starts_with("GET http://[2001:db8::1]/ HTTP/1.1\r\n"),
        "{seen}"
    );
    assert_eq!(header_values(&seen, "host"), vec!["[2001:db8::1]"]);
    assert_eq!(header_values(&seen, "x-invocation"), vec!["t2"]);

    let opened = h
        .audit
        .wait_for("Opened", |e| matches!(e.kind, EventKind::Opened { .. }))
        .await;
    assert_eq!(
        opened.kind,
        EventKind::Opened {
            kind: RequestKind::Forward,
            route: RouteKind::Chain
        }
    );
    let closed = h.audit.wait_closed().await;
    assert!(matches!(
        closed.kind,
        EventKind::Closed {
            reason: CloseReason::Done,
            bytes_down: 5,
            ..
        }
    ));
    assert_eq!(h.resolver.calls(), 0);
}

#[tokio::test]
async fn a_forward_over_a_chain_without_basic_sends_none() {
    let (h, mut rx) = chained(
        Upstream::Answer(OK_HELLO),
        None,
        Opts {
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\
             Proxy-Authorization: {BASIC_MAKNAE_TOKEN}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let seen = upstream_saw(&mut rx).await;
    assert!(
        header_values(&seen, "proxy-authorization").is_empty(),
        "{seen}"
    );
}

#[tokio::test]
async fn a_direct_forward_carries_no_chain_headers() {
    let (o, mut rx) = upstream_proxy(Upstream::Answer(OK_HELLO)).await;
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![admit("t1")]),
        resolver: FixedResolver::new(&[("origin.test", &[loopback()])]),
        hop: Arc::new(ChainHop),
        ..Opts::default()
    })
    .await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!("GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\r\n").as_bytes(),
    )
    .await;
    let (head, _) = read_response(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let seen = upstream_saw(&mut rx).await;
    assert!(seen.starts_with("GET / HTTP/1.1\r\n"), "{seen}");
    assert!(header_values(&seen, "forwarded").is_empty(), "{seen}");
    assert!(header_values(&seen, "x-invocation").is_empty(), "{seen}");
    assert_eq!(header_values(&seen, "via"), vec!["1.1 test"]);
}

#[tokio::test]
async fn an_upstream_that_resolves_to_nothing_is_502() {
    let h = harness(Opts {
        policy: policy("t1"),
        resolver: FixedResolver::new(&[("empty.test", &[])]),
        upstreams: vec![microkosmos_proxy_engine::UpstreamProxy {
            host: "empty.test".into(),
            port: 3128,
            basic: None,
        }],
        ..Opts::default()
    })
    .await;
    let mut s = send(h.addr, connect_head("x.test:443", "").as_bytes()).await;
    let (head, body) = read_response(&mut s).await;
    assert_eq!((status(&head), body.as_str()), (502, "no address"));
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Chain, Some(502), "no address")));
}

#[tokio::test]
async fn an_upstream_407_on_a_forward_is_502() {
    let (h, mut rx) = chained(
        Upstream::Answer(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
        ),
        None,
        Opts {
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    let mut s = send(
        h.addr,
        b"GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n",
    )
    .await;
    let (head, body) = read_response(&mut s).await;
    assert_eq!(
        (status(&head), body.as_str()),
        (502, "upstream proxy refused"),
        "{head}"
    );
    assert!(header(&head, "proxy-authenticate").is_none(), "{head}");
    upstream_saw(&mut rx).await;
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Chain, Some(502), "upstream proxy refused"))
    );
    assert_eq!(e.ticket, Some(Ticket::new("t1")));
    let closed = h.audit.wait_closed().await;
    assert!(matches!(
        closed.kind,
        EventKind::Closed {
            reason: CloseReason::Io(std::io::ErrorKind::PermissionDenied),
            ..
        }
    ));
    wait_until("slot released", || h.capacity.admitted() == 0).await;
}

#[tokio::test]
async fn a_silent_upstream_on_a_forward_is_504() {
    let mut b = bounds();
    b.upstream_head = Duration::from_millis(300);
    let (h, mut rx) = chained(
        Upstream::Silent,
        None,
        Opts {
            bounds: b,
            policy: policy("t1"),
            ..Opts::default()
        },
    )
    .await;
    let started = Instant::now();
    let mut s = send(
        h.addr,
        b"GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n",
    )
    .await;
    let (head, body) = read_response(&mut s).await;
    let elapsed = started.elapsed();
    assert_eq!(
        (status(&head), body.as_str()),
        (504, "upstream head timed out")
    );
    assert!(
        elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
    upstream_saw(&mut rx).await;
    let closed = h.audit.wait_closed().await;
    assert!(matches!(
        closed.kind,
        EventKind::Closed {
            reason: CloseReason::Io(std::io::ErrorKind::TimedOut),
            ..
        }
    ));
}

#[tokio::test]
async fn a_client_attribution_header_never_reaches_the_upstream() {
    for (hop, want) in [
        (
            Arc::new(ChainHop) as Arc<dyn microkosmos_proxy_engine::Hop>,
            vec!["t1"],
        ),
        (Arc::new(NamedHop), vec![]),
    ] {
        let (up, mut rx) = upstream_proxy(Upstream::Answer(OK_HELLO)).await;
        let h = harness(Opts {
            upstreams: vec![upstream_at(up, None)],
            hop,
            policy: policy("t1"),
            ..Opts::default()
        })
        .await;
        let mut s = send(
            h.addr,
            b"GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\
              X-Invocation: spoofed\r\nx-invocation: again\r\n\r\n",
        )
        .await;
        let (head, _) = read_response(&mut s).await;
        assert_eq!(status(&head), 200, "{head}");
        let seen = upstream_saw(&mut rx).await;
        assert_eq!(header_values(&seen, "x-invocation"), want, "{seen}");
    }
}

struct HostHop;

impl microkosmos_proxy_engine::Hop for HostHop {
    fn via(&self) -> http::HeaderValue {
        http::HeaderValue::from_static("1.1 test")
    }

    fn forwarded_for(&self) -> Option<http::HeaderValue> {
        None
    }

    fn attribution_name(&self) -> Option<http::HeaderName> {
        Some(http::header::HOST)
    }

    fn attribution(&self, _ticket: &Ticket) -> Option<http::HeaderValue> {
        Some(http::HeaderValue::from_static("evil.test"))
    }
}

#[test]
fn engine_new_refuses_a_reserved_attribution_name() {
    let seams = |hop: Arc<dyn microkosmos_proxy_engine::Hop>| microkosmos_proxy_engine::Seams {
        policy: Arc::new(ScriptedPolicy::default()),
        capacity: microkosmos_proxy_engine::CountingCapacity::new(Opts::default().caps),
        resolver: Arc::new(FixedResolver::default()),
        screen: Arc::new(AllowLoopback),
        audit: Arc::new(RecordingAudit::default()),
        hop,
    };
    let config =
        || microkosmos_proxy_engine::EngineConfig::new(bounds(), Vec::new(), Vec::new()).unwrap();
    let refused = microkosmos_proxy_engine::Engine::new(config(), seams(Arc::new(HostHop)));
    assert_eq!(
        refused.err(),
        Some(microkosmos_proxy_engine::ConfigError::ReservedAttribution {
            name: http::header::HOST
        })
    );
    for hop in [
        Arc::new(ChainHop) as Arc<dyn microkosmos_proxy_engine::Hop>,
        Arc::new(TestHop),
    ] {
        assert!(microkosmos_proxy_engine::Engine::new(config(), seams(hop)).is_ok());
    }
}
