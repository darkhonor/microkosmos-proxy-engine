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

    /// Waits for the next connection.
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

impl Acceptor for TcpAcceptor {
    type Stream = TcpStream;

    fn accept(&mut self) -> BoxFuture<'_, io::Result<(TcpStream, Peer)>> {
        Box::pin(async move {
            let (stream, remote) = self.listener.accept().await?;
            stream.set_nodelay(true)?;
            if let Some(idle) = self.keepalive {
                let ka = TcpKeepalive::new().with_time(idle).with_interval(idle);
                SockRef::from(&stream).set_tcp_keepalive(&ka)?;
            }
            let local = stream.local_addr()?;
            Ok((stream, Peer::new(PeerAddr::Tcp { local, remote })))
        })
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
}
