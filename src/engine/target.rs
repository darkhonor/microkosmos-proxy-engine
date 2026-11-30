//! Request-target classification and host canonicalisation.

use std::net::{Ipv4Addr, Ipv6Addr};

use http::header::UPGRADE;
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::event::Stage;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Classified {
    Tunnel {
        host: String,
        port: u16,
    },
    Forward {
        host: String,
        port: u16,
        #[allow(dead_code)]
        uri: Uri,
    },
}

pub(crate) type Refusal = (StatusCode, Stage, &'static str);

pub(crate) fn classify(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    refused: &[Method],
) -> Result<Classified, Refusal> {
    if headers.contains_key(UPGRADE) || headers.contains_key("http2-settings") {
        return Err(bad("upgrade refused"));
    }
    if method == Method::CONNECT {
        if uri.scheme().is_some() || uri.path_and_query().is_some() {
            return Err(bad("CONNECT needs authority-form"));
        }
        let (host, port) = authority(uri, None).ok_or(bad("invalid authority"))?;
        return Ok(Classified::Tunnel { host, port });
    }
    let Some(scheme) = uri.scheme_str() else {
        return Err(bad("origin-form refused"));
    };
    if scheme.eq_ignore_ascii_case("https") {
        return Err(bad("https must use CONNECT"));
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(bad("unsupported scheme"));
    }
    let (host, port) = authority(uri, Some(80)).ok_or(bad("invalid authority"))?;
    if refused.contains(method) {
        return Err((
            StatusCode::METHOD_NOT_ALLOWED,
            Stage::Method,
            "method refused",
        ));
    }
    Ok(Classified::Forward {
        host,
        port,
        uri: uri.clone(),
    })
}

fn bad(reason: &'static str) -> Refusal {
    (StatusCode::BAD_REQUEST, Stage::Head, reason)
}

fn authority(uri: &Uri, default_port: Option<u16>) -> Option<(String, u16)> {
    let raw = uri.authority()?.as_str();
    if raw.contains('@') {
        return None;
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((host, port)) if !raw.ends_with(']') => (host, parse_port(port)?),
        _ => (raw, default_port?),
    };
    Some((canonical_host(host)?, port))
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|&p| p != 0)
}

pub(crate) fn canonical_host(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix('[') {
        let inner = rest.strip_suffix(']')?;
        return Some(inner.parse::<Ipv6Addr>().ok()?.to_string());
    }
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.len() > 253 {
        return None;
    }
    let mut last = "";
    for label in name.split('.') {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if label.is_empty() || label.len() > 63 || !label.bytes().all(allowed) {
            return None;
        }
        last = label;
    }
    if is_numeric(last) && name.parse::<Ipv4Addr>().is_err() {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

fn is_numeric(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Parses `bytes` as a request head and classifies it; panics if a classified target breaks an invariant.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_classify(bytes: &[u8]) {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = req.parse(bytes) else {
        return;
    };
    let (Some(method), Some(path)) = (req.method, req.path) else {
        return;
    };
    let (Ok(method), Ok(uri)) = (Method::from_bytes(method.as_bytes()), path.parse::<Uri>()) else {
        return;
    };
    let mut map = HeaderMap::new();
    for h in req.headers.iter() {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(h.name.as_bytes()),
            http::HeaderValue::from_bytes(h.value),
        ) {
            map.append(name, value);
        }
    }
    if let Ok(Classified::Tunnel { host, port } | Classified::Forward { host, port, .. }) =
        classify(&method, &uri, &map, &[Method::TRACE])
    {
        assert!(port != 0);
        let spelled = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        assert_eq!(canonical_host(&spelled).as_deref(), Some(host.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(method: &str, target: &str, headers: &[(&str, &str)]) -> Result<Classified, Refusal> {
        let mut map = HeaderMap::new();
        for (n, v) in headers {
            map.append(
                http::HeaderName::from_bytes(n.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        classify(
            &Method::from_bytes(method.as_bytes()).unwrap(),
            &target.parse().unwrap(),
            &map,
            &[Method::TRACE],
        )
    }

    fn tunnel(host: &str, port: u16) -> Result<Classified, Refusal> {
        Ok(Classified::Tunnel {
            host: host.into(),
            port,
        })
    }

    fn bad(reason: &'static str) -> Result<Classified, Refusal> {
        Err((StatusCode::BAD_REQUEST, Stage::Head, reason))
    }

    #[cfg(feature = "fuzzing")]
    #[test]
    fn fuzz_classify_takes_any_bytes() {
        for input in [
            &b""[..],
            b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
            b"GET http://[::1]:8080/ HTTP/1.1\r\nUpgrade: x\r\n\r\n",
            b"CONNECT a:0 HTTP/1.1\r\n\r\n",
            b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
            b"CONNECT a..b:443 HTTP/1.1\r\n\r\n",
            b"GET http://[2001:db8::1]/ HTTP/1.1\r\n\r\n",
            b"\xff\xfe\r\n\r\n",
        ] {
            fuzz_classify(input);
        }
    }

    #[test]
    fn canonical_host_rules() {
        assert_eq!(
            canonical_host("Example.COM").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            canonical_host("example.com.").as_deref(),
            Some("example.com")
        );
        assert_eq!(canonical_host("example.com.."), None);
        for (spellings, canonical) in [
            (&["[::1]", "[0:0:0:0:0:0:0:1]", "[0::1]"][..], "::1"),
            (
                &["[::ffff:127.0.0.1]", "[::ffff:7f00:1]"][..],
                "::ffff:127.0.0.1",
            ),
            (
                &["[2001:0db8::0001]", "[2001:DB8:0:0::1]"][..],
                "2001:db8::1",
            ),
        ] {
            for raw in spellings {
                assert_eq!(canonical_host(raw).as_deref(), Some(canonical), "{raw}");
            }
        }
        assert_eq!(
            canonical_host("A-b_c.Example9.com").as_deref(),
            Some("a-b_c.example9.com")
        );
        assert_eq!(canonical_host("localhost").as_deref(), Some("localhost"));
        assert_eq!(canonical_host("1.2.3.4.").as_deref(), Some("1.2.3.4"));
        assert_eq!(
            canonical_host("123.example").as_deref(),
            Some("123.example")
        );
        assert_eq!(
            canonical_host("example.0xg").as_deref(),
            Some("example.0xg")
        );
        let label = "a".repeat(63);
        assert_eq!(canonical_host(&label).as_deref(), Some(label.as_str()));
        let name = [label.as_str(); 4].join(".");
        assert_eq!(name.len(), 255);
        let longest = &name[..253];
        assert_eq!(canonical_host(longest).as_deref(), Some(longest));
        assert_eq!(
            canonical_host(&format!("{longest}.")).as_deref(),
            Some(longest)
        );
        for raw in [
            "a..b",
            ".a",
            "..",
            "a.b..",
            "127.1",
            "0x7f.1",
            "2130706433",
            "0177.0.0.1",
            "1.2.3.256",
            "example.123",
            "example.0X1f",
            "example.0x",
            "a%2eb",
            "a!b",
            "a$b",
            "a&b",
            "a'b",
            "a(b",
            "a*b",
            "a+b",
            "a,b",
            "a;b",
            "a=b",
            "a b",
            "a/b",
            "\u{e9}t\u{e9}",
        ] {
            assert_eq!(canonical_host(raw), None, "{raw:?}");
        }
        assert_eq!(canonical_host(&"a".repeat(64)), None);
        assert_eq!(canonical_host(&name[..254]), None);
        assert_eq!(canonical_host("[::1]").as_deref(), Some("::1"));
        assert_eq!(
            canonical_host("[2001:DB8::1]").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            canonical_host("[::ffff:127.0.0.1]").as_deref(),
            Some("::ffff:127.0.0.1")
        );
        assert_eq!(canonical_host("10.0.0.1").as_deref(), Some("10.0.0.1"));
        for raw in [
            "",
            ".",
            "[]",
            "[::1",
            "::1",
            "[nothex]",
            "a:b",
            "[fe80::1%25en0]",
            "x]",
        ] {
            assert_eq!(canonical_host(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn connect_takes_a_canonical_authority() {
        assert_eq!(
            run("CONNECT", "Example.com.:443", &[]),
            tunnel("example.com", 443)
        );
        assert_eq!(run("CONNECT", "[::1]:8443", &[]), tunnel("::1", 8443));
        assert_eq!(run("CONNECT", "h:1", &[]), tunnel("h", 1));
        assert_eq!(run("CONNECT", "h:65535", &[]), tunnel("h", 65535));
        assert_eq!(run("CONNECT", "h:00443", &[]), tunnel("h", 443));
    }

    #[test]
    fn malformed_connect_authorities_are_400() {
        for target in [
            "example.com",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:123456",
            "example.com:+443",
            "user@example.com:443",
            "user:pw@example.com:443",
            ".:443",
            "[::1]",
            "[nothex]:443",
        ] {
            assert_eq!(
                run("CONNECT", target, &[]),
                bad("invalid authority"),
                "{target}"
            );
        }
    }

    #[test]
    fn connect_must_be_authority_form() {
        assert_eq!(
            run("CONNECT", "/path", &[]),
            bad("CONNECT needs authority-form")
        );
        assert_eq!(
            run("CONNECT", "http://example.com:443/", &[]),
            bad("CONNECT needs authority-form")
        );
        assert_eq!(
            run("CONNECT", "http://example.com:443", &[]),
            bad("CONNECT needs authority-form")
        );
    }

    #[test]
    fn absolute_http_is_a_forward() {
        let uri: Uri = "http://Example.com/a?b".parse().unwrap();
        assert_eq!(
            run("GET", "http://Example.com/a?b", &[]),
            Ok(Classified::Forward {
                host: "example.com".into(),
                port: 80,
                uri
            })
        );
        let Ok(Classified::Forward { host, port, .. }) = run("POST", "HTTP://[::1]:8080/", &[])
        else {
            panic!("not a forward")
        };
        assert_eq!((host.as_str(), port), ("::1", 8080));
        let Ok(Classified::Forward { host, port, .. }) = run("GET", "http://[::1]/", &[]) else {
            panic!("not a forward")
        };
        assert_eq!((host.as_str(), port), ("::1", 80));
    }

    #[test]
    fn malformed_forward_authorities_are_400() {
        for target in [
            "http://user@example.com/",
            "http://example.com:0/",
            "http://example.com:65536/",
            "http://example.com:/",
        ] {
            assert_eq!(
                run("GET", target, &[]),
                bad("invalid authority"),
                "{target}"
            );
        }
    }

    #[test]
    fn other_forms_are_400() {
        assert_eq!(run("GET", "/", &[]), bad("origin-form refused"));
        assert_eq!(run("OPTIONS", "*", &[]), bad("origin-form refused"));
        assert_eq!(
            run("GET", "https://example.com/", &[]),
            bad("https must use CONNECT")
        );
        assert_eq!(
            run("GET", "HTTPS://example.com/", &[]),
            bad("https must use CONNECT")
        );
        assert_eq!(
            run("GET", "ftp://example.com/", &[]),
            bad("unsupported scheme")
        );
    }

    #[test]
    fn upgrades_are_400_on_any_form() {
        for (m, t) in [("CONNECT", "h:443"), ("GET", "http://h/")] {
            assert_eq!(
                run(m, t, &[("upgrade", "websocket")]),
                bad("upgrade refused")
            );
            assert_eq!(
                run(m, t, &[("HTTP2-Settings", "AAMAAABkAAQAAP__")]),
                bad("upgrade refused")
            );
        }
    }

    #[test]
    fn refused_forward_methods_are_405() {
        assert_eq!(
            run("TRACE", "http://h/", &[]),
            Err((
                StatusCode::METHOD_NOT_ALLOWED,
                Stage::Method,
                "method refused"
            ))
        );
        assert!(run("GET", "http://h/", &[]).is_ok());
    }
}
