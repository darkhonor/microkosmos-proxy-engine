//! Test doubles: proxies that misbehave the ways the harness must report, and the sink's counter.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::sink::Counter;

async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap() == 0 {
            break;
        }
        head.push(b[0]);
    }
    String::from_utf8(head).unwrap()
}

/// Tunnels, but closes both sides when the client half-closes, as NGINX and Squid do.
pub(crate) async fn half_close_dropping() -> SocketAddr {
    let (listener, addr) = listen().await;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let head = read_head(&mut client).await;
                let target = head.split(' ').nth(1).unwrap().to_owned();
                let mut origin = TcpStream::connect(target).await.unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let (mut cr, mut cw) = client.split();
                let (mut or, mut ow) = origin.split();
                tokio::select! {
                    _ = tokio::io::copy(&mut cr, &mut ow) => {}
                    _ = tokio::io::copy(&mut or, &mut cw) => {}
                }
            });
        }
    });
    addr
}

/// Answers every `CONNECT` with `403 Forbidden`.
pub(crate) async fn refusing() -> SocketAddr {
    let (listener, addr) = listen().await;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                read_head(&mut client).await;
                let _ = client
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

/// Answers part of a reply head, then closes.
pub(crate) async fn truncating() -> SocketAddr {
    let (listener, addr) = listen().await;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                read_head(&mut client).await;
                let _ = client.write_all(b"HTTP/1.1 200 Conn").await;
            });
        }
    });
    addr
}

/// Accepts and never answers.
pub(crate) async fn silent() -> SocketAddr {
    let (listener, addr) = listen().await;
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((client, _)) = listener.accept().await {
            held.push(client);
        }
    });
    addr
}

/// Tunnels the first `n` `CONNECT`s, then holds every later connection without answering; counts
/// the held connections the client has closed.
pub(crate) async fn stalling_after(n: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let (listener, addr) = listen().await;
    let closed = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&closed);
    tokio::spawn(async move {
        let mut accepted = 0;
        while let Ok((mut client, _)) = listener.accept().await {
            accepted += 1;
            if accepted > n {
                let counted = Arc::clone(&counted);
                tokio::spawn(async move {
                    let mut rest = Vec::new();
                    let _ = client.read_to_end(&mut rest).await;
                    counted.fetch_add(1, Ordering::SeqCst);
                });
                continue;
            }
            tokio::spawn(async move {
                let head = read_head(&mut client).await;
                let target = head.split(' ').nth(1).unwrap().to_owned();
                let mut origin = TcpStream::connect(target).await.unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
            });
        }
    });
    (addr, closed)
}

/// Counts what the sink reads and the answers its exchanges wait for.
#[derive(Clone, Default)]
pub(crate) struct Counts(Arc<[AtomicU64; 2]>);

impl Counts {
    pub(crate) fn bytes(&self) -> u64 {
        self.0[0].load(Ordering::SeqCst)
    }

    pub(crate) fn answers(&self) -> u64 {
        self.0[1].load(Ordering::SeqCst)
    }
}

impl Counter for Counts {
    fn read(&self, n: usize) {
        self.0[0].fetch_add(n as u64, Ordering::SeqCst);
    }

    fn answered(&self) {
        self.0[1].fetch_add(1, Ordering::SeqCst);
    }
}

/// Answers every `CONNECT` with `reply`, then holds the connection open.
pub(crate) async fn replying(reply: Vec<u8>) -> SocketAddr {
    let (listener, addr) = listen().await;
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut client, _)) = listener.accept().await {
            read_head(&mut client).await;
            let _ = client.write_all(&reply).await;
            held.push(client);
        }
    });
    addr
}
