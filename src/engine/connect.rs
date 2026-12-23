//! The connect stage: literal or resolve, loop guard, screen, connect; and the chained `CONNECT` handshake.

use std::net::{IpAddr, SocketAddr};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http::StatusCode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::forward::attribution_name;
use super::ConnCtx;
use crate::config::UpstreamProxy;
use crate::event::Stage;
use crate::revocation::{Revocation, RevokeReason};
use crate::seams::{Hop, Route, Ticket};
use crate::Credential;

pub(crate) struct Refusal {
    pub status: StatusCode,
    pub stage: Stage,
    pub reason: String,
}

fn refusal(status: StatusCode, stage: Stage, reason: impl Into<String>) -> Refusal {
    Refusal {
        status,
        stage,
        reason: reason.into(),
    }
}

/// The refusal for an admission revoked before its relay opened, at the stage it had reached.
pub(crate) fn revoked(ctx: &ConnCtx, reason: RevokeReason) -> Refusal {
    let (status, why) = match reason {
        RevokeReason::Revoked => (StatusCode::FORBIDDEN, "revoked"),
        RevokeReason::Reclaimed => (StatusCode::SERVICE_UNAVAILABLE, "reclaimed"),
    };
    refusal(status, ctx.progress.stage(), why)
}

/// Whether `target` is the listener itself: its accepted address, loopback or unspecified on its port.
fn is_loop(target: SocketAddr, local: Option<SocketAddr>) -> bool {
    let Some(local) = local else {
        return false;
    };
    let ip = target.ip().to_canonical();
    target.port() == local.port()
        && (ip == local.ip().to_canonical() || ip.is_loopback() || ip.is_unspecified())
}

/// Connects for `route`: to the target on a direct route, or to the upstream proxy on a chained one.
pub(crate) async fn open<'a>(
    route: &Route,
    host: &str,
    port: u16,
    ticket: &Ticket,
    revocation: &mut Revocation,
    ctx: &'a ConnCtx,
) -> Result<(TcpStream, Option<&'a UpstreamProxy>), Refusal> {
    let (host, port, screen, proxy) = match route {
        Route::Direct => (host, port, Some(ticket), None),
        Route::Chain(id) => {
            let Some(proxy) = ctx.config.upstreams().get(id.0) else {
                return Err(refusal(
                    StatusCode::BAD_GATEWAY,
                    Stage::Chain,
                    "no such upstream",
                ));
            };
            (proxy.host.as_str(), proxy.port, None, Some(proxy))
        }
    };
    let bound = ctx.config.bounds().connect;
    match timeout(bound, attempt(host, port, screen, revocation, ctx)).await {
        Ok(result) => result.map(|stream| (stream, proxy)),
        Err(_) => Err(refusal(
            StatusCode::GATEWAY_TIMEOUT,
            Stage::Connect,
            "connect timed out",
        )),
    }
}

/// Resolves `host` unless it is a literal, refuses the listener, screens for `screen`'s ticket if given, and connects.
async fn attempt(
    host: &str,
    port: u16,
    screen: Option<&Ticket>,
    revocation: &mut Revocation,
    ctx: &ConnCtx,
) -> Result<TcpStream, Refusal> {
    ctx.progress.reached(Stage::Connect);
    let candidates = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            let bound = ctx.config.bounds().resolve;
            let resolving = async { timeout(bound, ctx.seams.resolver.resolve(host, port)).await };
            match revocation.unless_fired(resolving).await {
                Err(r) => return Err(revoked(ctx, r)),
                Ok(Ok(Ok(found))) => found,
                Ok(Ok(Err(_))) => {
                    return Err(refusal(
                        StatusCode::BAD_GATEWAY,
                        Stage::Connect,
                        "resolve failed",
                    ))
                }
                Ok(Err(_)) => {
                    return Err(refusal(
                        StatusCode::GATEWAY_TIMEOUT,
                        Stage::Connect,
                        "resolve timed out",
                    ))
                }
            }
        }
    };
    let local = ctx.peer.local_addr();
    let mut first_refusal = None;
    let mut screened_in = false;
    for ip in candidates {
        let addr = SocketAddr::new(ip, port);
        if screen.is_some() {
            ctx.progress.reached(Stage::Screen);
        }
        let verdict = match screen {
            _ if is_loop(addr, local) => Err("loop".to_owned()),
            Some(ticket) => ctx.seams.screen.check(ticket, host, ip),
            None => Ok(()),
        };
        if let Err(reason) = verdict {
            first_refusal.get_or_insert(reason);
            continue;
        }
        screened_in = true;
        ctx.progress.reached(Stage::Connect);
        let connected = revocation
            .unless_fired(TcpStream::connect(addr))
            .await
            .map_err(|r| revoked(ctx, r))?;
        if let Ok(stream) = connected {
            if stream.set_nodelay(true).is_ok() {
                return Ok(stream);
            }
        }
    }
    if screened_in {
        Err(refusal(
            StatusCode::BAD_GATEWAY,
            Stage::Connect,
            "connect failed",
        ))
    } else {
        let reason = first_refusal.unwrap_or_else(|| "no address".to_owned());
        Err(match screen {
            Some(_) => refusal(StatusCode::FORBIDDEN, Stage::Screen, reason),
            None => chain_refusal(&reason),
        })
    }
}

/// `host:port`, with an IPv6 host in brackets.
fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

const PROXY_AUTHORIZATION: &[u8] = b"Proxy-Authorization: ";

/// `Basic <base64(user:password)>` in a buffer sized once, so the secret is never copied by a reallocation.
pub(crate) fn basic(user: &str, password: &Credential) -> Option<Zeroizing<Vec<u8>>> {
    let secret = password.expose();
    let mut plain = Zeroizing::new(Vec::with_capacity(user.len() + 1 + secret.len()));
    plain.extend_from_slice(user.as_bytes());
    plain.push(b':');
    plain.extend_from_slice(secret);
    let encoded_len = base64::encoded_len(plain.len(), true)?;
    let mut value = Zeroizing::new(vec![0u8; 6 + encoded_len]);
    value[..6].copy_from_slice(b"Basic ");
    STANDARD.encode_slice(&*plain, &mut value[6..]).ok()?;
    Some(value)
}

/// The raw `CONNECT` head for `authority`, Basic value included, in one buffer sized once.
fn connect_head(
    authority: &str,
    hop: &dyn Hop,
    ticket: &Ticket,
    upstream: &UpstreamProxy,
) -> Zeroizing<Vec<u8>> {
    let mut open = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    let mut field = |name: &[u8], value: &[u8]| {
        open.extend_from_slice(name);
        open.extend_from_slice(b": ");
        open.extend_from_slice(value);
        open.extend_from_slice(b"\r\n");
    };
    field(b"Via", hop.via().as_bytes());
    if let Some(value) = hop.forwarded_for() {
        field(b"Forwarded", value.as_bytes());
    }
    if let (Ok(Some(name)), Some(value)) = (attribution_name(hop), hop.attribution(ticket)) {
        field(name.as_str().as_bytes(), value.as_bytes());
    }
    let credential = upstream
        .basic
        .as_ref()
        .and_then(|(user, password)| basic(user, password));
    let secret_len = credential
        .as_ref()
        .map_or(0, |c| PROXY_AUTHORIZATION.len() + c.len() + 2);
    let mut head = Zeroizing::new(Vec::with_capacity(open.len() + secret_len + 2));
    head.extend_from_slice(&open);
    if let Some(credential) = credential {
        head.extend_from_slice(PROXY_AUTHORIZATION);
        head.extend_from_slice(&credential);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    head
}

/// Asks the upstream proxy for a tunnel to `host`:`port` under `chain`; the bytes it sent past its head.
pub(crate) async fn chain_tunnel(
    upstream: &mut TcpStream,
    proxy: &UpstreamProxy,
    host: &str,
    port: u16,
    ticket: &Ticket,
    revocation: &mut Revocation,
    ctx: &ConnCtx,
) -> Result<Bytes, Refusal> {
    ctx.progress.reached(Stage::Chain);
    let b = ctx.config.bounds();
    let head = connect_head(
        &authority(host, port),
        ctx.seams.hop.as_ref(),
        ticket,
        proxy,
    );
    let exchange = async {
        upstream
            .write_all(&head)
            .await
            .map_err(|_| chain_refusal("upstream proxy closed"))?;
        drop(head);
        reply(upstream, b.head_max_bytes, b.head_max_count).await
    };
    match timeout(b.chain, revocation.unless_fired(exchange)).await {
        Ok(Ok(result)) => result,
        Ok(Err(r)) => Err(revoked(ctx, r)),
        Err(_) => Err(refusal(
            StatusCode::GATEWAY_TIMEOUT,
            Stage::Chain,
            "upstream proxy timed out",
        )),
    }
}

fn chain_refusal(reason: &str) -> Refusal {
    refusal(StatusCode::BAD_GATEWAY, Stage::Chain, reason)
}

/// Reads the upstream proxy's reply head into at most `max` bytes; a `2xx` gives what followed it.
async fn reply<R: AsyncRead + Unpin>(
    upstream: &mut R,
    max: usize,
    max_headers: usize,
) -> Result<Bytes, Refusal> {
    let mut buf = vec![0u8; max];
    let mut filled = 0;
    loop {
        if filled == max {
            return Err(chain_refusal("upstream proxy head too large"));
        }
        let n = match upstream.read(&mut buf[filled..]).await {
            Ok(0) | Err(_) => return Err(chain_refusal("upstream proxy closed")),
            Ok(n) => n,
        };
        let scan = filled.saturating_sub(2);
        filled += n;
        if !ends_head(&buf[scan..filled]) {
            continue;
        }
        let mut headers = vec![httparse::EMPTY_HEADER; max_headers];
        return match status(&buf[..filled], &mut headers) {
            Ok(None) => continue,
            Ok(Some((200..=299, len))) => Ok(Bytes::copy_from_slice(&buf[len..filled])),
            Ok(Some(_)) => Err(chain_refusal("upstream proxy refused")),
            Err(httparse::Error::TooManyHeaders) => {
                Err(chain_refusal("upstream proxy head too large"))
            }
            Err(_) => Err(chain_refusal("upstream proxy head invalid")),
        };
    }
}

/// Whether `bytes` hold a blank line, the end of a head (`\n\n` or `\n\r\n`).
fn ends_head(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|w| w == b"\n\n") || bytes.windows(3).any(|w| w == b"\n\r\n")
}

/// A complete response head's status and length; `None` while it is partial.
fn status<'b>(
    bytes: &'b [u8],
    headers: &mut [httparse::Header<'b>],
) -> Result<Option<(u16, usize)>, httparse::Error> {
    let mut response = httparse::Response::new(headers);
    Ok(match response.parse(bytes)? {
        httparse::Status::Complete(len) => response.code.map(|code| (code, len)),
        httparse::Status::Partial => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestHop;

    impl Hop for TestHop {
        fn via(&self) -> http::HeaderValue {
            http::HeaderValue::from_static("1.1 e")
        }

        fn forwarded_for(&self) -> Option<http::HeaderValue> {
            Some(http::HeaderValue::from_static("for=a"))
        }

        fn attribution_name(&self) -> Option<http::HeaderName> {
            Some(http::HeaderName::from_static("x-t"))
        }

        fn attribution(&self, ticket: &Ticket) -> Option<http::HeaderValue> {
            http::HeaderValue::from_str(ticket.as_str()).ok()
        }
    }

    #[test]
    fn authorities_bracket_ipv6() {
        assert_eq!(authority("a.test", 443), "a.test:443");
        assert_eq!(authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(authority("192.0.2.1", 1), "192.0.2.1:1");
    }

    #[test]
    fn the_connect_head_is_built_in_one_unreallocated_buffer() {
        let mut up = UpstreamProxy {
            host: "p".into(),
            port: 1,
            basic: Some(("up".into(), Credential::new(b"pw".to_vec()))),
        };
        let head = connect_head("a.test:443", &TestHop, &Ticket::new("t1"), &up);
        assert_eq!(
            &head[..],
            &b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nVia: 1.1 e\r\nForwarded: for=a\r\nx-t: t1\r\nProxy-Authorization: Basic dXA6cHc=\r\n\r\n"[..]
        );
        assert_eq!(head.capacity(), head.len());
        up.basic = None;
        let head = connect_head("a.test:443", &TestHop, &Ticket::new("t1"), &up);
        assert!(head.ends_with(b"x-t: t1\r\n\r\n"));
        assert_eq!(head.capacity(), head.len());
    }

    struct Chunks(std::collections::VecDeque<&'static [u8]>);

    impl AsyncRead for Chunks {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if let Some(chunk) = self.0.pop_front() {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.0.push_front(&chunk[n..]);
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn reply_to(chunks: &[&'static [u8]], max: usize) -> Result<Bytes, String> {
        let mut r = Chunks(chunks.iter().copied().collect());
        reply(&mut r, max, 4).await.map_err(|r| r.reason)
    }

    type Row = (
        &'static [&'static [u8]],
        Result<&'static [u8], &'static str>,
    );

    #[tokio::test]
    async fn a_reply_head_is_found_across_reads() {
        let rows: [Row; 9] = [
            (&[b"HTTP/1.1 200 OK\r\n\r\nrest"], Ok(b"rest")),
            (&[b"HTTP/1.1 200 OK\r\n\r", b"\nrest"], Ok(b"rest")),
            (&[b"HTTP/1.1 200 OK\r\n", b"\r", b"\n"], Ok(b"")),
            (&[b"HTTP/1.1 200 OK\n", b"\nxy"], Ok(b"xy")),
            (&[b"\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n"], Ok(b"")),
            (&[b"HTTP/1.1 407 No\r\n\r\n"], Err("upstream proxy refused")),
            (&[b"garbage\r\n\r\n"], Err("upstream proxy head invalid")),
            (&[b"garbage"], Err("upstream proxy closed")),
            (
                &[b"HTTP/1.1 200 OK\r\na: 1\r\nb: 1\r\nc: 1\r\nd: 1\r\ne: 1\r\n\r\n"],
                Err("upstream proxy head too large"),
            ),
        ];
        for (chunks, want) in rows {
            let got = reply_to(chunks, 64).await;
            assert_eq!(got.as_deref().map_err(String::as_str), want, "{chunks:?}");
        }
        let trickle: Vec<&'static [u8]> = b"HTTP/1.1 200 OK\r\n\r\nz".chunks(1).collect();
        assert_eq!(reply_to(&trickle, 64).await.unwrap(), &b""[..]);
        assert_eq!(
            reply_to(&[b"HTTP/1.1 200 OK\r\nX: 0123456789\r\n"], 24).await,
            Err("upstream proxy head too large".into())
        );
        assert_eq!(
            reply_to(&[b"HTTP/1.1 200"], 64).await,
            Err("upstream proxy closed".into())
        );
    }

    struct HostHop;

    impl Hop for HostHop {
        fn via(&self) -> http::HeaderValue {
            http::HeaderValue::from_static("1.1 e")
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
    fn a_reserved_attribution_name_stays_out_of_the_connect_head() {
        let up = UpstreamProxy {
            host: "up".into(),
            port: 1,
            basic: None,
        };
        let head = connect_head("a.test:443", &HostHop, &Ticket::new("t1"), &up);
        assert_eq!(
            &head[..],
            &b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nVia: 1.1 e\r\n\r\n"[..]
        );
    }

    #[test]
    fn basic_is_sized_once() {
        for (user, pw, want) in [
            ("up", &b"pw"[..], "Basic dXA6cHc="),
            ("", b"", "Basic Og=="),
            ("u", b"p:w\xff", "Basic dTpwOnf/"),
        ] {
            let v = basic(user, &Credential::new(pw.to_vec())).unwrap();
            assert_eq!(&v[..], want.as_bytes(), "{user}");
            assert_eq!(v.capacity(), v.len());
        }
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_loop_guard_covers_the_listener_port_only() {
        let local = Some(sa("192.0.2.7:3128"));
        for target in [
            "192.0.2.7:3128",
            "[::ffff:192.0.2.7]:3128",
            "127.0.0.1:3128",
            "127.9.9.9:3128",
            "[::1]:3128",
            "[::ffff:127.0.0.1]:3128",
            "0.0.0.0:3128",
            "[::]:3128",
        ] {
            assert!(is_loop(sa(target), local), "{target}");
        }
        for target in [
            "192.0.2.7:3129",
            "127.0.0.1:80",
            "[::1]:443",
            "192.0.2.8:3128",
            "198.51.100.1:3128",
        ] {
            assert!(!is_loop(sa(target), local), "{target}");
        }
        assert!(is_loop(
            sa("192.0.2.7:3128"),
            Some(sa("[::ffff:192.0.2.7]:3128"))
        ));
        assert!(!is_loop(sa("127.0.0.1:3128"), None));
    }
}
