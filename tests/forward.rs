//! Plain-HTTP forwarding under the connection discipline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use http::StatusCode;
use microkosmos_proxy_engine::{
    revocation, CloseReason, Decision, Direction, EventKind, PublicOnly, RequestKind, RevokeReason,
    RouteKind, Stage, Ticket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const MIB: usize = 1024 * 1024;

/// A raw origin on 127.0.0.1 that runs `handler` on every connection.
async fn origin<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            tokio::spawn(handler(s));
        }
    });
    addr
}

/// Reads one head, byte by byte.
async fn head_of(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while !out.ends_with(b"\r\n\r\n") {
        match s.read(&mut b).await {
            Ok(1) => out.push(b[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn line(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while !out.ends_with(b"\r\n") {
        match s.read(&mut b).await {
            Ok(1) => out.push(b[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).trim_end().to_owned()
}

/// Reads a body framed by `head`'s `Content-Length` or chunked coding; none is empty.
async fn body_of(s: &mut TcpStream, head: &str) -> Vec<u8> {
    if header(head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let mut out = Vec::new();
        loop {
            let size = usize::from_str_radix(line(s).await.split(';').next().unwrap(), 16).unwrap();
            if size == 0 {
                while !line(s).await.is_empty() {}
                return out;
            }
            let mut chunk = vec![0u8; size];
            s.read_exact(&mut chunk).await.unwrap();
            out.extend_from_slice(&chunk);
            line(s).await;
        }
    }
    let len: usize = header(head, "content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut out = vec![0u8; len];
    s.read_exact(&mut out).await.unwrap();
    out
}

fn headers_named<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .filter_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}

/// An origin that reports each request it receives and answers `reply` to it.
async fn recording_origin(
    reply: &'static str,
) -> (SocketAddr, mpsc::UnboundedReceiver<(String, Vec<u8>)>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let addr = origin(move |mut s| {
        let tx = tx.clone();
        async move {
            loop {
                let head = head_of(&mut s).await;
                if head.is_empty() {
                    return;
                }
                let body = body_of(&mut s, &head).await;
                let _ = tx.send((head, body));
                if s.write_all(reply.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    })
    .await;
    (addr, rx)
}

async fn received(rx: &mut mpsc::UnboundedReceiver<(String, Vec<u8>)>) -> (String, Vec<u8>) {
    bounded(rx.recv()).await.unwrap()
}

const OK_HELLO: &str = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

fn opts_for(policy: ScriptedPolicy) -> Opts {
    Opts {
        policy,
        resolver: FixedResolver::new(&[("origin.test", &[loopback()])]),
        ..Opts::default()
    }
}

async fn response_with_body(s: &mut TcpStream) -> (String, Vec<u8>) {
    let head = read_head(s).await;
    let body = bounded(body_of(s, &head)).await;
    (head, body)
}

fn close_reason(kind: &EventKind) -> Option<CloseReason> {
    match kind {
        EventKind::Closed { reason, .. } => Some(*reason),
        _ => None,
    }
}

#[tokio::test]
async fn forward_rewrites_to_origin_form_and_sets_host() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::new(vec![admit("t1")]))).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!("GET http://origin.test:{p}/a/b?q=1 HTTP/1.1\r\nHost: origin.test:{p}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    let (head, body) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    assert_eq!(body, b"hello");
    let (seen, _) = received(&mut rx).await;
    assert!(seen.starts_with("GET /a/b?q=1 HTTP/1.1\r\n"), "{seen}");
    assert_eq!(
        headers_named(&seen, "host"),
        vec![format!("origin.test:{p}")]
    );

    s.write_all(format!("GET http://origin.test:{p} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let (seen, _) = received(&mut rx).await;
    assert!(seen.starts_with("GET / HTTP/1.1\r\n"), "{seen}");

    let seen = h.policy.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        (seen[0].kind, seen[0].host.as_str(), seen[0].port),
        (RequestKind::Forward, "origin.test", p)
    );
    let opened = h
        .audit
        .wait_for("Opened", |e| matches!(e.kind, EventKind::Opened { .. }))
        .await;
    assert_eq!(
        opened.kind,
        EventKind::Opened {
            kind: RequestKind::Forward,
            route: RouteKind::Direct
        }
    );
    assert_eq!(opened.ticket, Some(Ticket::new("t1")));
    assert_eq!(opened.target, Some(("origin.test".to_string(), p)));
    let closed = h.audit.wait_closed().await;
    let EventKind::Closed {
        bytes_down, reason, ..
    } = closed.kind
    else {
        unreachable!()
    };
    assert_eq!((bytes_down, reason), (5, CloseReason::Done));
    assert_eq!(closed.ticket, Some(Ticket::new("t1")));
}

#[tokio::test]
async fn hop_by_hop_headers_are_removed_both_ways() {
    let (o, mut rx) = recording_origin(
        "HTTP/1.1 200 OK\r\nConnection: X-Resp\r\nX-Resp: 1\r\nKeep-Alive: timeout=5\r\n\
         Proxy-Authenticate: Basic\r\nProxy-Connection: keep-alive\r\nTrailer: X-T\r\n\
         Upgrade: foo\r\nTE: trailers\r\nX-Kept: z\r\nContent-Length: 2\r\n\r\nok",
    )
    .await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test:{p}\r\n\
             Connection: keep-alive, X-Custom, host\r\nX-Custom: 1\r\nKeep-Alive: 5\r\n\
             Proxy-Connection: keep-alive\r\nTE: trailers\r\nTrailer: X-T\r\n\
             Proxy-Authenticate: Basic\r\nX-Kept: y\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    let (head, body) = response_with_body(&mut s).await;
    assert_eq!(
        (status(&head), body.as_slice()),
        (200, &b"ok"[..]),
        "{head}"
    );
    let (seen, _) = received(&mut rx).await;
    for name in [
        "connection",
        "x-custom",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "proxy-authenticate",
        "upgrade",
    ] {
        assert!(headers_named(&seen, name).is_empty(), "{name} in {seen}");
    }
    assert_eq!(
        headers_named(&seen, "host"),
        vec![format!("origin.test:{p}")]
    );
    assert_eq!(headers_named(&seen, "x-kept"), vec!["y"]);
    for name in [
        "x-resp",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "trailer",
        "upgrade",
        "te",
    ] {
        assert!(headers_named(&head, name).is_empty(), "{name} in {head}");
    }
    assert!(
        !headers_named(&head, "connection")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("x-resp")),
        "{head}"
    );
    assert_eq!(headers_named(&head, "x-kept"), vec!["z"]);
}

#[tokio::test]
async fn proxy_authorization_never_reaches_the_origin() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\
             Proxy-Authorization: {BASIC_MAKNAE_TOKEN}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200);
    let (seen, _) = received(&mut rx).await;
    assert!(
        headers_named(&seen, "proxy-authorization").is_empty(),
        "{seen}"
    );
    assert!(!seen.contains("bWFrbmFlOnRva2Vu"), "{seen}");
    let decided = h.policy.seen();
    assert_eq!(decided[0].user.as_deref(), Some("maknae"));
    assert_eq!(decided[0].password.as_deref(), Some(&b"token"[..]));
}

#[tokio::test]
async fn via_is_appended_both_ways() {
    let (o, mut rx) =
        recording_origin("HTTP/1.1 200 OK\r\nVia: 1.0 o\r\nContent-Length: 0\r\n\r\n").await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!("GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\nVia: 1.0 a\r\n\r\n")
            .as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200);
    let (seen, _) = received(&mut rx).await;
    assert_eq!(
        headers_named(&seen, "via"),
        vec!["1.0 a", "1.1 test"],
        "{seen}"
    );
    assert_eq!(
        headers_named(&head, "via"),
        vec!["1.0 o", "1.1 test"],
        "{head}"
    );
}

#[tokio::test]
async fn each_request_on_a_connection_is_decided() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::new(vec![
        admit("t1"),
        Decision::Refuse {
            status: StatusCode::FORBIDDEN,
            reason: "no".into(),
        },
    ])))
    .await;
    let p = o.port();
    let request = format!("GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\r\n");
    let mut s = send(h.addr, request.as_bytes()).await;
    let (head, body) = response_with_body(&mut s).await;
    assert_eq!((status(&head), body.as_slice()), (200, &b"hello"[..]));
    received(&mut rx).await;
    s.write_all(request.as_bytes()).await.unwrap();
    let (head, body) = response_with_body(&mut s).await;
    assert_eq!((status(&head), body.as_slice()), (403, &b"no"[..]));
    assert_eq!(h.policy.seen().len(), 2);
    h.audit.wait_refused().await;
    let kinds = h.audit.kinds();
    assert!(matches!(kinds[0], EventKind::Opened { .. }), "{kinds:?}");
    assert_eq!(
        close_reason(&kinds[1]),
        Some(CloseReason::Done),
        "{kinds:?}"
    );
    assert_eq!(
        kinds[2],
        EventKind::Refused {
            stage: Stage::Policy,
            status: Some(StatusCode::FORBIDDEN),
            reason: "no".into()
        }
    );
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_stream() {
    let total = 32 * MIB;
    let (first_tx, mut first_rx) = mpsc::unbounded_channel::<()>();
    let o = origin(move |mut s| {
        let first_tx = first_tx.clone();
        async move {
            let head = head_of(&mut s).await;
            let len: usize = header(&head, "content-length").unwrap().parse().unwrap();
            let mut buf = vec![0u8; 65536];
            let mut seen = 0;
            while seen < len {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0);
                if seen == 0 {
                    let _ = first_tx.send(());
                }
                seen += n;
            }
            let _ = s
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {seen}\r\n\r\n").as_bytes())
                .await;
            let block = vec![7u8; MIB];
            for _ in 0..seen / MIB - 1 {
                s.write_all(&block).await.unwrap();
            }
            let _ = first_tx.send(());
            s.write_all(&block).await.unwrap();
            let _ = s.read(&mut buf).await;
        }
    })
    .await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "POST http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\nContent-Length: {total}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    let block = vec![1u8; MIB];
    for _ in 0..total / MIB - 1 {
        s.write_all(&block).await.unwrap();
    }
    bounded(first_rx.recv()).await.unwrap();
    s.write_all(&block).await.unwrap();

    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let mut buf = vec![0u8; 65536];
    let n = bounded(s.read(&mut buf)).await.unwrap();
    assert!(n > 0);
    assert!(
        first_rx.try_recv().is_err(),
        "the origin sent its last block before the client read its first"
    );
    let mut got = n;
    while got < total {
        let n = bounded(s.read(&mut buf)).await.unwrap();
        assert!(n > 0);
        got += n;
    }
    assert_eq!(got, total);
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
        (total as u64, total as u64, CloseReason::Done)
    );
}

#[tokio::test]
async fn one_framing_reaches_the_origin() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "POST http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 3\r\n\
             Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let (seen, body) = received(&mut rx).await;
    let framings = headers_named(&seen, "content-length").len()
        + headers_named(&seen, "transfer-encoding").len();
    assert_eq!(framings, 1, "{seen}");
    assert_eq!(body, b"hello");
}

#[tokio::test]
async fn a_chunked_get_body_reaches_the_origin() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\
             Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let (_, body) = received(&mut rx).await;
    assert_eq!(body, b"abc");
}

#[tokio::test]
async fn differing_content_lengths_are_400_and_recorded() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "POST http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 5\r\n\
             Content-Length: 6\r\n\r\nhello!"
        )
        .as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 400, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Head, Some(400), "unparsable head"))
    );
    assert!(h.policy.seen().is_empty());
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn forward_authority_rules() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    for (i, (target, reason)) in [
        (format!("http://user@origin.test:{p}/"), "invalid authority"),
        (
            format!("http://user:pw@origin.test:{p}/"),
            "invalid authority",
        ),
        ("http://origin.test:0/".to_string(), "invalid authority"),
        ("http://origin.test:65536/".to_string(), "invalid authority"),
        ("http://:80/".to_string(), "invalid authority"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut s = send(
            h.addr,
            format!("GET {target} HTTP/1.1\r\nHost: origin.test\r\n\r\n").as_bytes(),
        )
        .await;
        let head = read_head(&mut s).await;
        assert_eq!(status(&head), 400, "{target}: {head}");
        wait_until(&target, || h.audit.events().len() == i + 1).await;
        let last = h.audit.events().pop().unwrap();
        assert_eq!(
            refused(&last),
            Some((Stage::Head, Some(400), reason)),
            "{target}"
        );
    }
    assert!(h.policy.seen().is_empty());
    assert!(rx.try_recv().is_err());

    let mut s = send(
        h.addr,
        format!("GET http://ORIGIN.test.:{p}/ HTTP/1.1\r\nHost: elsewhere.test\r\n\r\n").as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let (seen, _) = received(&mut rx).await;
    assert_eq!(
        headers_named(&seen, "host"),
        vec![format!("origin.test:{p}")]
    );
    assert_eq!(h.policy.seen()[0].host, "origin.test");
}

#[tokio::test]
async fn forward_respects_screen_and_literals() {
    let h = harness(Opts {
        screen: std::sync::Arc::new(PublicOnly),
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let mut s = send(
        h.addr,
        b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 403, "{head}");
    let e = h.audit.wait_refused().await;
    let (stage, code, _) = refused(&e).unwrap();
    assert_eq!((stage, code), (Stage::Screen, Some(403)));
    assert_eq!(h.resolver.calls(), 0);
    assert!(!h
        .audit
        .kinds()
        .iter()
        .any(|k| matches!(k, EventKind::Opened { .. })));
}

#[tokio::test]
async fn refused_method_is_405() {
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let mut s = send(
        h.addr,
        b"TRACE http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n",
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 405, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Method, Some(405), "method refused"))
    );
    assert!(h.policy.seen().is_empty());
}

#[tokio::test]
async fn upstream_head_timeout_is_504() {
    let o = origin(|mut s| async move {
        let _ = head_of(&mut s).await;
        let mut b = [0u8; 1];
        let _ = s.read(&mut b).await;
    })
    .await;
    let mut b = bounds();
    b.upstream_head = Duration::from_millis(300);
    let h = harness(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let start = Instant::now();
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 504, "{head}");
    assert!(start.elapsed() < Duration::from_secs(3));
    let closed = h.audit.wait_closed().await;
    assert_eq!(
        close_reason(&closed.kind),
        Some(CloseReason::Io(std::io::ErrorKind::TimedOut))
    );
}

/// An origin that answers a chunked response and trickles one byte every 50 ms until its write fails.
async fn trickling_origin() -> (SocketAddr, mpsc::UnboundedReceiver<()>) {
    let (gone_tx, gone_rx) = mpsc::unbounded_channel();
    let o = origin(move |mut s| {
        let gone_tx = gone_tx.clone();
        async move {
            let _ = head_of(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            loop {
                if s.write_all(b"1\r\nx\r\n").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let _ = gone_tx.send(());
        }
    })
    .await;
    (o, gone_rx)
}

async fn trickle_request(h: &Harness, o: SocketAddr) -> TcpStream {
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    s
}

#[tokio::test]
async fn forward_lifetime_cuts_a_trickling_origin() {
    let (o, mut gone) = trickling_origin().await;
    let mut b = bounds();
    b.lifetime = Duration::from_secs(1);
    let h = harness(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let start = Instant::now();
    let mut s = trickle_request(&h, o).await;
    let got = read_to_close(&mut s).await;
    assert!(!got.is_empty());
    let closed = h.audit.wait_closed().await;
    assert_eq!(close_reason(&closed.kind), Some(CloseReason::Lifetime));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
    bounded(gone.recv()).await.unwrap();
}

#[tokio::test]
async fn forward_revocation_cuts_a_response() {
    let (o, mut gone) = trickling_origin().await;
    let (revoker, revoked) = revocation();
    let h = harness(opts_for(ScriptedPolicy::new(vec![Decision::Admit(
        admission("t", revoked),
    )])))
    .await;
    let mut s = trickle_request(&h, o).await;
    let mut b = [0u8; 16];
    assert!(bounded(s.read(&mut b)).await.unwrap() > 0);
    revoker.revoke(RevokeReason::Reclaimed);
    read_to_close(&mut s).await;
    let closed = h.audit.wait_closed().await;
    assert_eq!(close_reason(&closed.kind), Some(CloseReason::Reclaimed));
    bounded(gone.recv()).await.unwrap();
    assert_eq!(
        h.audit
            .kinds()
            .iter()
            .filter(|k| close_reason(k).is_some())
            .count(),
        1
    );
}

#[tokio::test]
async fn forward_drain_cuts_on_shutdown() {
    let (o, mut gone) = trickling_origin().await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let mut s = trickle_request(&h, o).await;
    let start = Instant::now();
    h.engine.shutdown();
    read_to_close(&mut s).await;
    let closed = h.audit.wait_closed().await;
    assert_eq!(close_reason(&closed.kind), Some(CloseReason::Shutdown));
    assert!(start.elapsed() < Duration::from_secs(3));
    bounded(gone.recv()).await.unwrap();
    bounded(h.serve).await.unwrap().unwrap();
    assert_eq!(
        h.audit
            .kinds()
            .iter()
            .filter(|k| close_reason(k).is_some())
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_stops_reading_stalls_out() {
    let total = 64 * MIB;
    let (gone_tx, mut gone) = mpsc::unbounded_channel();
    let o = origin(move |mut s| {
        let gone_tx = gone_tx.clone();
        async move {
            let _ = head_of(&mut s).await;
            let _ = s
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n").as_bytes())
                .await;
            let block = vec![9u8; MIB];
            for _ in 0..total / MIB {
                if s.write_all(&block).await.is_err() {
                    let _ = gone_tx.send(());
                    return;
                }
            }
        }
    })
    .await;
    let mut b = bounds();
    b.stall = Duration::from_secs(1);
    let h = harness(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let start = Instant::now();
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let closed = h.audit.wait_closed().await;
    assert_eq!(
        close_reason(&closed.kind),
        Some(CloseReason::Stall(Direction::Down))
    );
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(4)).contains(&start.elapsed()),
        "{:?}",
        start.elapsed()
    );
    bounded(gone.recv()).await.unwrap();
    let got = read_to_close(&mut s).await;
    assert!(got.len() < total, "{}", got.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_origin_that_stops_reading_stalls_out() {
    let total = 64 * MIB;
    let (gone_tx, mut gone) = mpsc::unbounded_channel();
    let o = origin(move |mut s| {
        let gone_tx = gone_tx.clone();
        async move {
            let _ = head_of(&mut s).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut buf = vec![0u8; 65536];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = gone_tx.send(());
        }
    })
    .await;
    let mut b = bounds();
    b.stall = Duration::from_secs(1);
    let h = harness(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let start = Instant::now();
    let s = send(
        h.addr,
        format!(
            "POST http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\nContent-Length: {total}\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let (mut r, mut w) = s.into_split();
    let writer = tokio::spawn(async move {
        let block = vec![3u8; MIB];
        for _ in 0..total / MIB {
            if w.write_all(&block).await.is_err() {
                return false;
            }
        }
        true
    });
    let closed = h.audit.wait_closed().await;
    assert_eq!(
        close_reason(&closed.kind),
        Some(CloseReason::Stall(Direction::Up))
    );
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(4)).contains(&start.elapsed()),
        "{:?}",
        start.elapsed()
    );
    read_to_close_half(&mut r).await;
    assert!(!bounded(writer).await.unwrap());
    bounded(gone.recv()).await.unwrap();
}

async fn read_to_close_half(r: &mut tokio::net::tcp::OwnedReadHalf) {
    bounded(async {
        let mut b = [0u8; 4096];
        loop {
            match r.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
}

#[tokio::test]
async fn non_chunked_request_coding_is_501() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let mut s = send(
        h.addr,
        format!(
            "POST http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 501, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(
        refused(&e),
        Some((Stage::Head, Some(501), "unsupported transfer-coding"))
    );
    assert!(h.policy.seen().is_empty());
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn non_chunked_response_coding_is_502() {
    let o = origin(|mut s| async move {
        let _ = head_of(&mut s).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nabc")
            .await;
    })
    .await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let (head, body) = read_response(&mut s).await;
    assert_eq!(status(&head), 502, "{head}");
    assert_eq!(body, "unsupported transfer-coding");
    let closed = h.audit.wait_closed().await;
    assert_eq!(
        close_reason(&closed.kind),
        Some(CloseReason::Io(std::io::ErrorKind::InvalidData))
    );
}

#[tokio::test]
async fn head_keeps_content_length() {
    let (o, mut rx) = recording_origin("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n").await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!("HEAD http://origin.test:{p}/ HTTP/1.1\r\nHost: o\r\n\r\n").as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    assert_eq!(header(&head, "content-length"), Some("1234"), "{head}");
    let (seen, _) = received(&mut rx).await;
    assert!(seen.starts_with("HEAD / HTTP/1.1\r\n"), "{seen}");
    h.audit.wait_closed().await;
}

#[tokio::test]
async fn a_client_that_leaves_mid_response_is_peer_closed() {
    let (o, mut gone) = trickling_origin().await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let mut s = trickle_request(&h, o).await;
    let mut b = [0u8; 16];
    assert!(bounded(s.read(&mut b)).await.unwrap() > 0);
    drop(s);
    let closed = h.audit.wait_closed().await;
    assert_eq!(close_reason(&closed.kind), Some(CloseReason::PeerClosed));
    bounded(gone.recv()).await.unwrap();
}

#[tokio::test]
async fn an_origin_that_dies_mid_response_is_upstream_closed() {
    let o = origin(|mut s| async move {
        let _ = head_of(&mut s).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
            .await;
    })
    .await;
    let h = harness(opts_for(ScriptedPolicy::default())).await;
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let got = read_to_close(&mut s).await;
    assert!(got.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let closed = h.audit.wait_closed().await;
    let EventKind::Closed {
        bytes_down, reason, ..
    } = closed.kind
    else {
        unreachable!()
    };
    assert_eq!((bytes_down, reason), (3, CloseReason::UpstreamClosed));
}

#[tokio::test]
async fn a_pipelined_refusal_carries_its_own_labels() {
    let (o, _rx) = recording_origin(OK_HELLO).await;
    let mut opts = opts_for(ScriptedPolicy::new(vec![
        admit("t1"),
        admit("t2"),
        Decision::Refuse {
            status: StatusCode::FORBIDDEN,
            reason: "no".into(),
        },
    ]));
    opts.caps.per_key = 1;
    let h = harness(opts).await;
    let p = o.port();
    let three = format!(
        "GET http://origin.test:{p}/ HTTP/1.1\r\nHost: o\r\n\r\n\
         GET http://origin.test:{p}/2 HTTP/1.1\r\nHost: o\r\n\r\n\
         GET http://other.test/ HTTP/1.1\r\nHost: o\r\n\r\n"
    );
    let mut s = send(h.addr, three.as_bytes()).await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 403, "{head}");
    let e = h.audit.wait_refused().await;
    assert_eq!(e.ticket, None);
    assert_eq!(e.target, Some(("other.test".to_string(), 80)));
    let closed: Vec<_> = h
        .audit
        .events()
        .into_iter()
        .filter(|e| close_reason(&e.kind).is_some())
        .collect();
    assert_eq!(closed.len(), 2);
    assert_eq!(closed[0].ticket, Some(Ticket::new("t1")));
    assert_eq!(closed[0].target, Some(("origin.test".to_string(), p)));
    assert_eq!(closed[1].ticket, Some(Ticket::new("t2")));
}

#[tokio::test]
async fn a_forward_that_finishes_inside_the_drain_is_done() {
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release = std::sync::Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let o = origin(move |mut s| {
        let release = release.clone();
        async move {
            let _ = head_of(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab")
                .await;
            if let Some(rx) = release.lock().await.take() {
                let _ = rx.await;
            }
            let _ = s.write_all(b"cd").await;
        }
    })
    .await;
    let mut b = bounds();
    b.drain = Duration::from_secs(3);
    let h = harness(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    h.engine.shutdown();
    tokio::time::sleep(Duration::from_millis(200)).await;
    release_tx.send(()).unwrap();
    let mut body = [0u8; 4];
    bounded(s.read_exact(&mut body)).await.unwrap();
    assert_eq!(&body, b"abcd");
    let closed = h.audit.wait_closed().await;
    assert_eq!(close_reason(&closed.kind), Some(CloseReason::Done));
    bounded(h.serve).await.unwrap().unwrap();
}

/// A client-facing stream that accepts `budget` bytes and then never again: a client that stopped reading.
struct Choked {
    inner: TcpStream,
    budget: usize,
    shut: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl tokio::io::AsyncRead for Choked {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Choked {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.budget == 0 {
            return std::task::Poll::Pending;
        }
        let n = buf.len().min(self.budget);
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, &buf[..n]);
        if let std::task::Poll::Ready(Ok(n)) = polled {
            self.budget -= n;
        }
        polled
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.shut.store(true, std::sync::atomic::Ordering::SeqCst);
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ChokedAcceptor(
    TcpListener,
    usize,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
);

impl microkosmos_proxy_engine::Acceptor for ChokedAcceptor {
    type Stream = Choked;

    fn accept(
        &mut self,
    ) -> microkosmos_proxy_engine::BoxFuture<
        '_,
        std::io::Result<(Choked, microkosmos_proxy_engine::Peer)>,
    > {
        Box::pin(async move {
            let (inner, remote) = self.0.accept().await?;
            let local = inner.local_addr()?;
            Ok((
                Choked {
                    inner,
                    budget: self.1,
                    shut: self.2.clone(),
                },
                microkosmos_proxy_engine::Peer::new(microkosmos_proxy_engine::PeerAddr::Tcp {
                    local,
                    remote,
                }),
            ))
        })
    }
}

/// An engine whose client-facing writes stop after 2 KiB, as if the client stopped reading, and a client.
async fn choked(opts: Opts) -> (Harness, TcpStream) {
    choked_after(opts, 2048, std::sync::Arc::default()).await
}

async fn choked_after(
    opts: Opts,
    budget: usize,
    shut: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (Harness, TcpStream) {
    let (engine, audit, policy, resolver, capacity) = engine(opts);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = engine.clone();
    let serve =
        tokio::spawn(async move { serving.serve(ChokedAcceptor(listener, budget, shut)).await });
    let client = TcpStream::connect(addr).await.unwrap();
    (
        Harness {
            addr,
            engine,
            audit,
            policy,
            resolver,
            capacity,
            serve,
        },
        client,
    )
}

#[tokio::test]
async fn a_response_tail_the_client_never_reads_stalls_out() {
    let len = 12 * 1024;
    let (gone_tx, mut gone) = mpsc::unbounded_channel();
    let o = origin(move |mut s| {
        let gone_tx = gone_tx.clone();
        async move {
            let _ = head_of(&mut s).await;
            let mut reply =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
            reply.extend(std::iter::repeat_n(b'z', len));
            let _ = s.write_all(&reply).await;
            let mut b = [0u8; 64];
            while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
            let _ = gone_tx.send(());
        }
    })
    .await;
    let mut b = bounds();
    b.stall = Duration::from_secs(1);
    let (h, mut s) = choked(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let start = Instant::now();
    s.write_all(
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let closed = h.audit.wait_closed().await;
    assert_eq!(
        close_reason(&closed.kind),
        Some(CloseReason::Stall(Direction::Down))
    );
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(4)).contains(&start.elapsed()),
        "{:?}",
        start.elapsed()
    );
    bounded(gone.recv()).await.unwrap();
    wait_until("peer slot released", || h.capacity.peers() == 0).await;
    let got = read_to_close(&mut s).await;
    assert!(got.len() < len, "{}", got.len());
}

#[tokio::test]
async fn a_refusal_the_client_never_reads_is_cut() {
    let mut b = bounds();
    b.stall = Duration::from_secs(1);
    let (h, mut s) = choked(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::new(vec![Decision::Refuse {
            status: StatusCode::FORBIDDEN,
            reason: "n".repeat(64 * 1024),
        }]))
    })
    .await;
    let start = Instant::now();
    s.write_all(b"GET http://origin.test/ HTTP/1.1\r\nHost: o\r\n\r\n")
        .await
        .unwrap();
    h.audit.wait_refused().await;
    wait_until("peer slot released", || h.capacity.peers() == 0).await;
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(4)).contains(&start.elapsed()),
        "{:?}",
        start.elapsed()
    );
    let got = read_to_close(&mut s).await;
    assert!(got.len() <= 2048, "{}", got.len());
    assert_eq!(h.audit.events().len(), 1);
}

#[tokio::test]
async fn a_slow_upload_longer_than_upstream_head_succeeds() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let mut b = bounds();
    b.upstream_head = Duration::from_millis(300);
    let h = harness(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let mut s = send(
        h.addr,
        format!(
            "POST http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\nContent-Length: 10\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.write_all(b"u").await.unwrap();
    }
    let (head, body) = response_with_body(&mut s).await;
    assert_eq!(
        (status(&head), body.as_slice()),
        (200, &b"hello"[..]),
        "{head}"
    );
    let (_, sent) = received(&mut rx).await;
    assert_eq!(sent, b"uuuuuuuuuu");
}

#[tokio::test]
async fn upstream_head_starts_when_the_body_is_sent() {
    let o = origin(|mut s| async move {
        let head = head_of(&mut s).await;
        let _ = body_of(&mut s, &head).await;
        let mut b = [0u8; 1];
        let _ = s.read(&mut b).await;
    })
    .await;
    let mut b = bounds();
    b.upstream_head = Duration::from_millis(300);
    let h = harness(Opts {
        bounds: b,
        ..opts_for(ScriptedPolicy::default())
    })
    .await;
    let mut s = send(
        h.addr,
        format!(
            "POST http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\nContent-Length: 3\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    s.write_all(b"abc").await.unwrap();
    let sent = Instant::now();
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 504, "{head}");
    let elapsed = sent.elapsed();
    assert!(
        elapsed >= Duration::from_millis(250) && elapsed < Duration::from_secs(2),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn a_closing_connection_shuts_its_client_stream_down() {
    let (o, _rx) = recording_origin(OK_HELLO).await;
    let shut = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (h, mut s) = choked_after(
        opts_for(ScriptedPolicy::default()),
        usize::MAX,
        shut.clone(),
    )
    .await;
    s.write_all(
        format!(
            "GET http://origin.test:{}/ HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
            o.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let got = read_to_close(&mut s).await;
    assert!(got.ends_with(b"hello"), "{}", String::from_utf8_lossy(&got));
    h.audit.wait_closed().await;
    wait_until("client stream shut down", || {
        shut.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
}

#[tokio::test]
async fn an_undelivered_connect_200_records_opened_then_closed() {
    let o = origin(move |mut s| async move {
        let mut b = [0u8; 64];
        while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
    })
    .await;
    let mut b = bounds();
    b.stall = Duration::from_secs(1);
    let mut opts = opts_for(ScriptedPolicy::new(vec![admit("t1")]));
    opts.bounds = b;
    let (h, mut s) = choked_after(opts, 10, std::sync::Arc::default()).await;
    s.write_all(connect_head(&format!("origin.test:{}", o.port()), "").as_bytes())
        .await
        .unwrap();
    wait_until("decided", || h.policy.seen().len() == 1).await;
    wait_until("connection ended", || h.capacity.peers() == 0).await;
    let events = h.audit.events();
    let target = Some(("origin.test".to_string(), o.port()));
    let [opened, closed] = &events[..] else {
        panic!("{events:#?}");
    };
    assert_eq!(
        opened.kind,
        EventKind::Opened {
            kind: RequestKind::Tunnel,
            route: RouteKind::Direct
        }
    );
    let EventKind::Closed {
        bytes_up,
        bytes_down,
        reason,
        ..
    } = closed.kind
    else {
        panic!("{events:#?}");
    };
    assert_eq!((bytes_up, bytes_down), (0, 0));
    assert!(
        matches!(
            reason,
            CloseReason::Stall(Direction::Down) | CloseReason::PeerClosed
        ),
        "{reason:?}"
    );
    for e in [opened, closed] {
        assert_eq!(e.ticket, Some(Ticket::new("t1")));
        assert_eq!(e.target, target);
    }
    assert_eq!(h.capacity.admitted(), 0);
}

#[tokio::test]
async fn a_client_attribution_header_never_reaches_an_origin() {
    for hop in [
        std::sync::Arc::new(ChainHop) as std::sync::Arc<dyn microkosmos_proxy_engine::Hop>,
        std::sync::Arc::new(NamedHop),
    ] {
        let (o, mut rx) = recording_origin(OK_HELLO).await;
        let mut opts = opts_for(ScriptedPolicy::new(vec![admit("t1")]));
        opts.hop = hop;
        let h = harness(opts).await;
        let p = o.port();
        let mut s = send(
            h.addr,
            format!(
                "GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\
                 X-Invocation: spoofed\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let (head, _) = response_with_body(&mut s).await;
        assert_eq!(status(&head), 200, "{head}");
        let (seen, _) = received(&mut rx).await;
        assert!(headers_named(&seen, "x-invocation").is_empty(), "{seen}");
    }
}

#[tokio::test]
async fn a_request_at_the_header_count_maximum_is_forwarded() {
    let (o, mut rx) = recording_origin(OK_HELLO).await;
    let mut opts = opts_for(ScriptedPolicy::new(vec![admit("t1")]));
    opts.bounds.head_max_count = 6_400;
    opts.bounds.head_max_bytes = 1 << 20;
    let h = harness(opts).await;
    let p = o.port();
    let mut req = format!("GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n");
    for i in 0..6_399 {
        req.push_str(&format!("x-{i}: v\r\n"));
    }
    req.push_str("\r\n");
    let mut s = send(h.addr, req.as_bytes()).await;
    let (head, body) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    assert_eq!(body, b"hello");
    let (seen, _) = received(&mut rx).await;
    assert_eq!(headers_named(&seen, "x-6398"), vec!["v"]);
}

async fn after_one_forward(then: &'static [u8]) -> Harness {
    let (o, _rx) = recording_origin(OK_HELLO).await;
    let mut opts = opts_for(ScriptedPolicy::new(vec![admit("t1")]));
    opts.bounds.head_read = Duration::from_millis(300);
    let h = harness(opts).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!("GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\r\n").as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    h.audit.wait_closed().await;
    s.write_all(then).await.unwrap();
    assert!(read_to_close(&mut s).await.is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    h
}

#[tokio::test]
async fn a_later_head_that_times_out_part_read_is_recorded() {
    let h = after_one_forward(b"GET http://origin.test/ HT").await;
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Head, None, "head timed out")));
    assert_eq!((e.ticket, e.target), (None, None));
}

#[tokio::test]
async fn a_silent_keepalive_after_a_forward_is_recorded() {
    let h = after_one_forward(b"").await;
    let kinds = h.audit.kinds();
    assert!(
        matches!(
            &kinds[..],
            [
                EventKind::Opened { .. },
                EventKind::Closed { .. },
                EventKind::Refused { .. }
            ]
        ),
        "{kinds:#?}"
    );
    assert_eq!(
        refused(&h.audit.events()[2]),
        Some((Stage::Head, None, "head timed out"))
    );
}

#[tokio::test]
async fn a_later_head_pipelined_with_the_first_that_times_out_is_recorded() {
    let (o, _rx) = recording_origin(OK_HELLO).await;
    let mut opts = opts_for(ScriptedPolicy::new(vec![admit("t1")]));
    opts.bounds.head_read = Duration::from_millis(300);
    let h = harness(opts).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "GET http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\r\n\
             GET http://origin.test/ HT"
        )
        .as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    assert!(read_to_close(&mut s).await.is_empty());
    let e = h.audit.wait_refused().await;
    assert_eq!(refused(&e), Some((Stage::Head, None, "head timed out")));
}

#[tokio::test]
async fn a_silent_keepalive_after_a_body_is_recorded() {
    let (o, _rx) = recording_origin(OK_HELLO).await;
    let mut opts = opts_for(ScriptedPolicy::new(vec![admit("t1")]));
    opts.bounds.head_read = Duration::from_millis(300);
    let h = harness(opts).await;
    let p = o.port();
    let mut s = send(
        h.addr,
        format!(
            "POST http://origin.test:{p}/ HTTP/1.1\r\nHost: origin.test\r\n\
             Content-Length: 8\r\n\r\n\r\n\r\nbody"
        )
        .as_bytes(),
    )
    .await;
    let (head, _) = response_with_body(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");
    assert!(read_to_close(&mut s).await.is_empty());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let kinds = h.audit.kinds();
    assert!(
        matches!(
            &kinds[..],
            [
                EventKind::Opened { .. },
                EventKind::Closed { .. },
                EventKind::Refused { .. }
            ]
        ),
        "{kinds:#?}"
    );
    assert_eq!(
        refused(&h.audit.events()[2]),
        Some((Stage::Head, None, "head timed out"))
    );
}
