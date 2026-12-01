use microkosmos_proxy_engine::TcpAcceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

#[test]
fn bounds_match_a_literal_copied_from_benches_connect_rs() {
    assert_eq!(
        format!("{:?}", bounds()),
        "Bounds { head_read: 10s, head_max_bytes: 16384, head_max_count: 64, decide: 5s, \
         challenges: 2, resolve: 5s, connect: 10s, chain: 10s, upstream_head: 30s, \
         idle: 300s, stall: 300s, lifetime: 3600s, drain: 1s, copy_buffer: 16384, \
         linger: 1s, lingering: 8 }"
    );
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).await.unwrap(), 1);
        head.push(b[0]);
    }
    String::from_utf8(head).unwrap().to_ascii_lowercase()
}

#[tokio::test]
async fn a_forwarded_request_carries_only_the_bench_via() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let seen = tokio::spawn(async move {
        let (mut s, _) = origin.accept().await.unwrap();
        let head = read_head(&mut s).await;
        s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        head
    });
    let engine = bench_engine().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });

    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(
        format!("GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    assert!(read_head(&mut c).await.starts_with("http/1.1 204"));
    let head = seen.await.unwrap();
    assert!(head.contains("\r\nvia: 1.1 bench\r\n"), "{head}");
    assert!(!head.contains("forwarded"), "{head}");
    assert_eq!(head.matches("\r\n").count(), 4, "{head}");
}

#[tokio::test]
async fn a_name_is_not_resolved() {
    let engine = bench_engine().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(async move { engine.serve(TcpAcceptor::new(listener, None)).await });
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(b"CONNECT localhost:9 HTTP/1.1\r\nHost: localhost:9\r\n\r\n")
        .await
        .unwrap();
    let head = read_head(&mut c).await;
    assert!(!head.starts_with("http/1.1 200"), "{head}");
}
