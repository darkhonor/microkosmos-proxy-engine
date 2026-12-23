//! The injected seams: policy, resolution, screening, audit and hop attribution.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use zeroize::Zeroizing;

use crate::event::Event;
use crate::peer::Peer;
use crate::revocation::Revocation;
use crate::Credential;

/// A boxed, sendable future; async seam methods return one.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Whether a request opens a tunnel or is forwarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestKind {
    /// A `CONNECT` tunnel.
    Tunnel,
    /// An absolute-form forwarded request.
    Forward,
}

/// Names one admission in every event; it must not be secret.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ticket(Arc<str>);

impl Ticket {
    /// Wraps `id`.
    pub fn new(id: impl Into<Arc<str>>) -> Ticket {
        Ticket(id.into())
    }

    /// The ticket text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The key a capacity slot is counted under.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CapacityKey(Arc<str>);

impl CapacityKey {
    /// Wraps `key`.
    pub fn new(key: impl Into<Arc<str>>) -> CapacityKey {
        CapacityKey(key.into())
    }

    /// The key text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An index into the configured upstream proxies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamId(pub usize);

/// How an admitted request reaches its target.
#[derive(Clone, Debug)]
pub enum Route {
    /// Straight to the target.
    Direct,
    /// Through the identified upstream proxy.
    Chain(UpstreamId),
}

/// Basic credentials a client presented.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ProxyCredential {
    /// The user name.
    pub user: String,
    /// The password, zeroized on drop.
    pub password: Credential,
}

impl ProxyCredential {
    /// Builds a credential, as a consumer testing its seams needs to.
    pub fn new(user: String, password: Credential) -> ProxyCredential {
        ProxyCredential { user, password }
    }
}

/// Parses a `Proxy-Authorization` value; anything but well-formed Basic is `None`.
pub(crate) fn decode_basic(value: &[u8]) -> Option<ProxyCredential> {
    let scheme = value.get(..5)?;
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let rest = value.get(5..)?;
    let encoded = rest.strip_prefix(b" ")?.trim_ascii_start();
    let mut buf = Zeroizing::new(vec![0u8; base64::decoded_len_estimate(encoded.len())]);
    let n = STANDARD.decode_slice(encoded, &mut buf).ok()?;
    let decoded = &buf[..n];
    let colon = decoded.iter().position(|&b| b == b':')?;
    let user = std::str::from_utf8(&decoded[..colon]).ok()?.to_owned();
    Some(ProxyCredential::new(
        user,
        Credential::new(decoded[colon + 1..].to_vec()),
    ))
}

/// A parsed proxy request offered to [`Policy`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ProxyRequest {
    /// Tunnel or forward.
    pub kind: RequestKind,
    /// The canonical target host.
    pub host: String,
    /// The target port.
    pub port: u16,
    /// The request method.
    pub method: http::Method,
    /// The request URI; `Some` for `Forward` only.
    pub uri: Option<http::Uri>,
    /// The client peer.
    pub peer: Peer,
    /// Presented Basic credentials, if any.
    pub credential: Option<ProxyCredential>,
}

impl ProxyRequest {
    /// Builds a request, as a consumer testing its [`Policy`] needs to.
    pub fn new(
        kind: RequestKind,
        host: String,
        port: u16,
        method: http::Method,
        uri: Option<http::Uri>,
        peer: Peer,
        credential: Option<ProxyCredential>,
    ) -> ProxyRequest {
        ProxyRequest {
            kind,
            host,
            port,
            method,
            uri,
            peer,
            credential,
        }
    }
}

/// What an admission grants.
pub struct Admission {
    /// The ticket named in every event.
    pub ticket: Ticket,
    /// The capacity key to count under.
    pub capacity_key: CapacityKey,
    /// Fires when the grant is withdrawn. Before the relay opens, the admission is refused and nothing more is
    /// sent upstream, though a chained tunnel's `CONNECT` head, with its attribution and credential, may already
    /// have gone; one that races the open is recorded as `Opened` then `Closed`, with no request byte sent after it.
    /// After, the relay closes.
    pub revocation: Revocation,
    /// How to reach the target.
    pub route: Route,
}

/// A policy verdict.
pub enum Decision {
    /// Allow the request.
    Admit(Admission),
    /// Ask the client to authenticate.
    Challenge {
        /// The realm to advertise. A realm that is not printable ASCII is refused with
        /// `500` and the audited reason `invalid realm`.
        realm: String,
    },
    /// Refuse the request.
    Refuse {
        /// The status to send.
        status: http::StatusCode,
        /// The audited reason.
        reason: String,
    },
}

/// Decides whether a request is admitted.
pub trait Policy: Send + Sync + 'static {
    /// Decides `req`.
    fn decide<'a>(&'a self, req: &'a ProxyRequest) -> BoxFuture<'a, Decision>;
}

/// Resolves host names to addresses.
pub trait Resolver: Send + Sync + 'static {
    /// Resolves `host` and `port`, in order of preference.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
}

/// Resolves through the operating system via `tokio::net::lookup_host`.
///
/// Residual (C14): the lookup runs on a blocking thread that outlives a timeout or a revocation, and the
/// platform resolver reads host configuration (/etc/hosts, nsswitch, HOSTALIASES, RES_OPTIONS, LOCALDOMAIN).
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let mut out: Vec<IpAddr> = Vec::new();
            for sa in tokio::net::lookup_host((host, port)).await? {
                if !out.contains(&sa.ip()) {
                    out.push(sa.ip());
                }
            }
            Ok(out)
        })
    }
}

/// Refuses resolved addresses the host should not reach.
pub trait Screen: Send + Sync + 'static {
    /// `Err(reason)` refuses `addr` for `host` under `ticket`.
    fn check(&self, ticket: &Ticket, host: &str, addr: IpAddr) -> Result<(), String>;
}

/// Admits only globally routable addresses, screening embedded IPv4 forms.
pub struct PublicOnly;

fn canonical(addr: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = addr else { return addr };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let o = v6.octets();
    let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    let s = v6.segments();
    if o[..12].iter().all(|&b| b == 0) && !v6.is_unspecified() && !v6.is_loopback() {
        return IpAddr::V4(tail);
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return IpAddr::V4(tail);
    }
    if s[0] == 0x2002 {
        return IpAddr::V4(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ));
    }
    addr
}

fn class_v4(a: Ipv4Addr) -> Option<&'static str> {
    let o = a.octets();
    Some(match o {
        [0, ..] => "unspecified",
        [127, ..] => "loopback",
        [169, 254, ..] => "link-local",
        [10, ..] => "private",
        [172, b, ..] if b & 0xf0 == 16 => "private",
        [192, 168, ..] => "private",
        [100, b, ..] if b & 0xc0 == 64 => "shared",
        [192, 0, 0, _] => "protocol",
        [198, 18 | 19, ..] => "benchmarking",
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => "documentation",
        [192, 88, 99, _] => "reserved",
        [224..=239, ..] => "multicast",
        [240..=255, ..] => "reserved",
        _ => return None,
    })
}

fn class_v6(a: Ipv6Addr) -> Option<&'static str> {
    let s = a.segments();
    Some(if a.is_unspecified() {
        "unspecified"
    } else if a.is_loopback() {
        "loopback"
    } else if s[0] & 0xffc0 == 0xfe80 {
        "link-local"
    } else if s[0] & 0xfe00 == 0xfc00 {
        "unique-local"
    } else if s[0] & 0xffc0 == 0xfec0 {
        "site-local"
    } else if s[0] & 0xff00 == 0xff00 {
        "multicast"
    } else if s[0] == 0x0100 && s[1..4] == [0, 0, 0] {
        "discard"
    } else if s[0] & 0xe000 != 0x2000 {
        "reserved"
    } else if s[0] == 0x2001 && s[1] == 0x0db8 {
        "documentation"
    } else if s[0] == 0x2001 && s[1] & 0xfe00 == 0 {
        "protocol"
    } else if s[0] == 0x3fff && s[1] & 0xf000 == 0 {
        "documentation"
    } else {
        return None;
    })
}

impl Screen for PublicOnly {
    fn check(&self, _ticket: &Ticket, _host: &str, addr: IpAddr) -> Result<(), String> {
        let class = match canonical(addr) {
            IpAddr::V4(a) => class_v4(a),
            IpAddr::V6(a) => class_v6(a),
        };
        match class {
            Some(c) => Err(format!("address is {c}")),
            None => Ok(()),
        }
    }
}

/// Receives audit events; implementations must not block and must not panic.
pub trait Audit: Send + Sync + 'static {
    /// Records `event`.
    fn record(&self, event: Event);
}

/// Supplies the headers the engine adds to requests it sends onward.
///
/// `Via` goes on every forwarded request; `Forwarded` and the attribution header go only on chained
/// requests, so an origin never receives them.
pub trait Hop: Send + Sync + 'static {
    /// The `Via` value, added to every forwarded request and response.
    fn via(&self) -> http::HeaderValue;

    /// The host's own address for `Forwarded: for=` (RFC 7239) on chained requests; constant per engine (design 6.6).
    fn forwarded_for(&self) -> Option<http::HeaderValue>;

    /// The attribution header's name, constant per engine; `None` sends no attribution.
    ///
    /// The engine strips this header from every request it forwards, on every route, so a client cannot supply
    /// it. `Engine::new` refuses a framing, hop-by-hop, `Host`, `Via` or `Forwarded` name.
    fn attribution_name(&self) -> Option<http::HeaderName>;

    /// The attribution value for `ticket`, sent under [`Hop::attribution_name`] on chained requests, if any.
    fn attribution(&self, ticket: &Ticket) -> Option<http::HeaderValue>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerAddr;

    fn refuse(s: &str) -> String {
        PublicOnly
            .check(&Ticket::new("t"), "h", s.parse().unwrap())
            .unwrap_err()
    }

    #[test]
    fn public_only_refuses_each_class() {
        let rows = [
            ("0.0.0.0", "unspecified"),
            ("0.1.2.3", "unspecified"),
            ("::", "unspecified"),
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("169.254.1.1", "link-local"),
            ("fe80::1", "link-local"),
            ("10.0.0.1", "private"),
            ("172.16.0.1", "private"),
            ("172.31.255.255", "private"),
            ("192.168.1.1", "private"),
            ("100.64.0.1", "shared"),
            ("100.127.255.255", "shared"),
            ("192.0.0.1", "protocol"),
            ("198.18.0.1", "benchmarking"),
            ("198.19.255.255", "benchmarking"),
            ("192.0.2.1", "documentation"),
            ("198.51.100.1", "documentation"),
            ("203.0.113.1", "documentation"),
            ("2001:db8::1", "documentation"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "reserved"),
            ("224.0.0.1", "multicast"),
            ("239.255.255.255", "multicast"),
            ("ff02::1", "multicast"),
            ("fc00::1", "unique-local"),
            ("fd12::1", "unique-local"),
            ("fec0::1", "site-local"),
            ("100::1", "discard"),
            ("::ffff:127.0.0.1", "loopback"),
            ("::ffff:10.1.1.1", "private"),
            ("::127.0.0.1", "loopback"),
            ("::a00:1", "private"),
            ("64:ff9b::a00:1", "private"),
            ("64:ff9b:1::a00:1", "reserved"),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "protocol"),
            ("2001:2::1", "protocol"),
            ("2001:1ff::1", "protocol"),
            ("::ffff:0:a00:1", "reserved"),
            ("3fff::1", "documentation"),
            ("3fff:fff::1", "documentation"),
            ("5f00::1", "reserved"),
            ("64::1", "reserved"),
            ("1:ff9b::1", "reserved"),
            ("100:0:0:1::1", "reserved"),
            ("fe00::1", "reserved"),
            ("fbff::1", "reserved"),
            ("1fff:ffff::1", "reserved"),
            ("febf:ffff::1", "link-local"),
            ("feff::1", "site-local"),
            ("ff00::1", "multicast"),
            ("192.88.99.1", "reserved"),
            ("64:ff9b::7f00:1", "loopback"),
            ("2002:c0a8:0101::", "private"),
            ("2002:7f00:1::", "loopback"),
            ("2002:c000:0200::", "documentation"),
        ];
        for (addr, class) in rows {
            assert_eq!(refuse(addr), format!("address is {class}"), "{addr}");
        }
    }

    #[test]
    fn public_only_admits_public() {
        for addr in [
            "1.1.1.1",
            "8.8.8.8",
            "172.15.255.255",
            "172.32.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "64:ff9b::101:101",
            "2002:101:101::",
            "::ffff:1.1.1.1",
            "::1.1.1.1",
            "2001:db9::1",
            "2000::1",
            "2a00:1450::1",
            "3fff:1000::1",
            "2001:200::1",
            "192.88.98.1",
            "192.88.100.1",
        ] {
            assert_eq!(
                PublicOnly.check(&Ticket::new("t"), "h", addr.parse().unwrap()),
                Ok(()),
                "{addr}"
            );
        }
    }

    #[test]
    fn decode_basic_cases() {
        let c = decode_basic(b"Basic bWFrbmFlOnRva2Vu").unwrap();
        assert_eq!(c.user, "maknae");
        assert_eq!(c.password.expose(), b"token");
        let c = decode_basic(b"basic bWFrbmFlOnRva2Vu").unwrap();
        assert_eq!(c.user, "maknae");
        assert!(decode_basic(b"BASIC bWFrbmFlOnRva2Vu").is_some());
        assert!(decode_basic(b"Bearer x").is_none());
        assert!(decode_basic(b"Basic !!!!").is_none());
        assert!(decode_basic(b"Basic bm9jb2xvbg==").is_none());
        assert_eq!(
            decode_basic(b"Basic  bWFrbmFlOnRva2Vu").unwrap().user,
            "maknae"
        );
        assert!(decode_basic(b"Basic").is_none());
        assert!(decode_basic(b"Basicbm9jb2xvbg==").is_none());
        let c = decode_basic(b"Basic dTpwOndk").unwrap();
        assert_eq!(c.user, "u");
        assert_eq!(c.password.expose(), b"p:wd");
        let c = decode_basic(b"Basic OnB3").unwrap();
        assert_eq!(c.user, "");
        assert_eq!(c.password.expose(), b"pw");
        assert!(decode_basic(b"Basic /zpw").is_none());
    }

    #[test]
    fn proxy_request_debug_redacts_password() {
        let req = ProxyRequest {
            kind: RequestKind::Tunnel,
            host: "example.com".into(),
            port: 443,
            method: http::Method::CONNECT,
            uri: None,
            peer: Peer::new(PeerAddr::Tcp {
                local: "127.0.0.1:1".parse().unwrap(),
                remote: "127.0.0.1:2".parse().unwrap(),
            }),
            credential: Some(ProxyCredential {
                user: "maknae".into(),
                password: Credential::new(b"hunter2".to_vec()),
            }),
        };
        let shown = format!("{req:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("redacted"));
    }

    #[test]
    fn ids_expose_their_text() {
        assert_eq!(Ticket::new("a").as_str(), "a");
        assert_eq!(CapacityKey::new("b").as_str(), "b");
    }

    #[tokio::test]
    async fn system_resolver_resolves_a_literal() {
        let ips = SystemResolver.resolve("127.0.0.1", 80).await.unwrap();
        assert_eq!(ips, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }
}
