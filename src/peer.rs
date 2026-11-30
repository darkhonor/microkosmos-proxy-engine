//! Accepted connections and where they came from.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

use crate::seams::BoxFuture;

/// The transport addresses of an accepted connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerAddr {
    /// A TCP connection.
    Tcp {
        /// The local socket address.
        local: SocketAddr,
        /// The remote socket address.
        remote: SocketAddr,
    },
}

/// The client side of an accepted connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    addr: PeerAddr,
}

impl Peer {
    /// Wraps `addr`.
    pub fn new(addr: PeerAddr) -> Peer {
        Peer { addr }
    }

    /// The transport addresses.
    pub fn addr(&self) -> &PeerAddr {
        &self.addr
    }

    /// The local socket address, for TCP peers.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        match &self.addr {
            PeerAddr::Tcp { local, .. } => Some(*local),
        }
    }
}

/// A source of client connections.
pub trait Acceptor: Send + 'static {
    /// The accepted stream type.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Waits for the next connection; `Err` means the listener itself failed.
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(Self::Stream, Peer)>>;
}

/// An [`Acceptor`] over a bound TCP listener.
pub struct TcpAcceptor {
    listener: TcpListener,
    keepalive: Option<Duration>,
}

impl TcpAcceptor {
    /// Sets `TCP_NODELAY` on every connection and, when `Some`, keepalive.
    pub fn new(listener: TcpListener, keepalive: Option<Duration>) -> TcpAcceptor {
        TcpAcceptor {
            listener,
            keepalive,
        }
    }
}

async fn accept_with(
    listener: &TcpListener,
    mut setup: impl FnMut(&TcpStream) -> io::Result<SocketAddr>,
) -> io::Result<(TcpStream, Peer)> {
    loop {
        let (stream, remote) = listener.accept().await?;
        if let Ok(local) = setup(&stream) {
            return Ok((stream, Peer::new(PeerAddr::Tcp { local, remote })));
        }
    }
}

fn configure(stream: &TcpStream, keepalive: Option<Duration>) -> io::Result<SocketAddr> {
    stream.set_nodelay(true)?;
    if let Some(idle) = keepalive {
        let ka = TcpKeepalive::new().with_time(idle).with_interval(idle);
        SockRef::from(stream).set_tcp_keepalive(&ka)?;
    }
    stream.local_addr()
}

impl Acceptor for TcpAcceptor {
    type Stream = TcpStream;

    fn accept(&mut self) -> BoxFuture<'_, io::Result<(TcpStream, Peer)>> {
        let keepalive = self.keepalive;
        Box::pin(async move { accept_with(&self.listener, |s| configure(s, keepalive)).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_acceptor_sets_nodelay_and_reports_both_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let mut acceptor = TcpAcceptor::new(listener, Some(Duration::from_secs(30)));
        let client = TcpStream::connect(bound).await.unwrap();
        let (stream, peer) = acceptor.accept().await.unwrap();
        assert!(stream.nodelay().unwrap());
        assert_eq!(
            peer.addr(),
            &PeerAddr::Tcp {
                local: bound,
                remote: client.local_addr().unwrap()
            }
        );
        assert_eq!(peer.local_addr(), Some(bound));
        assert!(SockRef::from(&stream).keepalive().unwrap());
    }

    #[tokio::test]
    async fn no_keepalive_leaves_it_off() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let mut acceptor = TcpAcceptor::new(listener, None);
        let _client = TcpStream::connect(bound).await.unwrap();
        let (stream, _) = acceptor.accept().await.unwrap();
        assert!(!SockRef::from(&stream).keepalive().unwrap());
    }

    #[tokio::test]
    async fn a_failed_setup_drops_the_stream_and_accepts_the_next() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let first = TcpStream::connect(bound).await.unwrap();
        let second = TcpStream::connect(bound).await.unwrap();
        let mut calls = 0;
        let (_stream, peer) = accept_with(&listener, |s| {
            calls += 1;
            if calls == 1 {
                Err(io::Error::from(io::ErrorKind::InvalidInput))
            } else {
                s.local_addr()
            }
        })
        .await
        .unwrap();
        assert_eq!(calls, 2);
        assert_ne!(
            peer.addr(),
            &PeerAddr::Tcp {
                local: bound,
                remote: first.local_addr().unwrap()
            }
        );
        assert_eq!(
            peer.addr(),
            &PeerAddr::Tcp {
                local: bound,
                remote: second.local_addr().unwrap()
            }
        );
    }
}
