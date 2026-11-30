//! Consumers can build the engine-built types to test their own seams.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::SystemTime;

use microkosmos_proxy_engine::{
    Credential, Event, EventKind, Peer, PeerAddr, ProxyCredential, ProxyRequest, RequestKind,
    Ticket,
};

fn peer() -> Peer {
    let a = "127.0.0.1:1".parse().unwrap();
    Peer::new(PeerAddr::Tcp {
        local: a,
        remote: "127.0.0.1:2".parse().unwrap(),
    })
}

#[test]
fn a_proxy_credential_is_built_from_its_parts() {
    let c = ProxyCredential::new("u".into(), Credential::new(b"pw".to_vec()));
    assert_eq!(c.user, "u");
    assert_eq!(c.password.expose(), b"pw");
}

#[test]
fn a_proxy_request_is_built_from_its_parts() {
    let uri: http::Uri = "http://a.test/x".parse().unwrap();
    let r = ProxyRequest::new(
        RequestKind::Forward,
        "a.test".into(),
        80,
        http::Method::GET,
        Some(uri.clone()),
        peer(),
        Some(ProxyCredential::new(
            "u".into(),
            Credential::new(b"p".to_vec()),
        )),
    );
    assert_eq!(r.kind, RequestKind::Forward);
    assert_eq!((r.host.as_str(), r.port), ("a.test", 80));
    assert_eq!(r.method, http::Method::GET);
    assert_eq!(r.uri, Some(uri));
    assert_eq!(r.peer, peer());
    assert_eq!(r.credential.unwrap().user, "u");
}

#[test]
fn an_event_is_built_from_its_parts() {
    let at = SystemTime::UNIX_EPOCH;
    let e = Event::new(
        at,
        Some(Ticket::new("t")),
        Some(peer()),
        Some(("h".into(), 1)),
        EventKind::Challenged,
    );
    assert_eq!(e.at, at);
    assert_eq!(e.ticket, Some(Ticket::new("t")));
    assert_eq!(e.peer, Some(peer()));
    assert_eq!(e.target, Some(("h".to_string(), 1)));
    assert_eq!(e.kind, EventKind::Challenged);
}
