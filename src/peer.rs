//! Accepted connections and where they came from.

use std::fmt;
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

    /// Waits for the next connection; `Err` means the listener failed, unless it is transient or a
    /// [`TcpAcceptor`] setup failure, which `serve` reports as `AcceptFailed` and survives.
    ///
    /// `serve` awaits each accept before the next, so per-connection async setup (a TLS handshake, say) must not run
    /// in `accept`.
    fn accept(&mut self) -> BoxFuture<'_, io::Result<(Self::Stream, Peer)>>;
}

/// An [`Acceptor`] over a bound TCP listener.
///
/// A connection whose `TCP_NODELAY` or keepalive cannot be set is kept, and the failure is reported as
/// [`EventKind::AcceptFailed`](crate::EventKind::AcceptFailed); one whose local address cannot be read is
/// dropped and reported the same way.
pub struct TcpAcceptor {
    listener: TcpListener,
    keepalive: Option<Duration>,
    kept: Option<(TcpStream, Peer)>,
}

impl TcpAcceptor {
    /// Sets `TCP_NODELAY` on every connection and, when `Some`, keepalive.
    pub fn new(listener: TcpListener, keepalive: Option<Duration>) -> TcpAcceptor {
        TcpAcceptor {
            listener,
            keepalive,
            kept: None,
        }
    }
}

/// Marks an accept error as one connection's setup failure, not the listener's.
#[derive(Debug)]
struct SetupFailed;

impl fmt::Display for SetupFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("accepted connection setup failed")
    }
}

impl std::error::Error for SetupFailed {}

fn setup_failed(e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), SetupFailed)
}

/// Whether `e` reports one connection's setup failure rather than the listener's.
pub(crate) fn is_setup_failure(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<SetupFailed>())
}

/// A connection's local address, and the best-effort option that could not be set.
type Setup = io::Result<(SocketAddr, Option<io::Error>)>;

/// Accepts one connection; a setup failure is returned as an error, and a kept connection is returned by the next call.
pub(crate) async fn accept_with(
    listener: &TcpListener,
    kept: &mut Option<(TcpStream, Peer)>,
    setup: impl FnOnce(&TcpStream) -> Setup,
) -> io::Result<(TcpStream, Peer)> {
    if let Some(accepted) = kept.take() {
        return Ok(accepted);
    }
    let (stream, remote) = listener.accept().await?;
    let (local, failed) = setup(&stream).map_err(|e| setup_failed(&e))?;
    let accepted = (stream, Peer::new(PeerAddr::Tcp { local, remote }));
    match failed {
        None => Ok(accepted),
        Some(e) => {
            *kept = Some(accepted);
            Err(setup_failed(&e))
        }
    }
}

fn configure(stream: &TcpStream, keepalive: Option<Duration>) -> Setup {
    let local = stream.local_addr()?;
    let keep = |idle: Duration| {
        let ka = TcpKeepalive::new().with_time(idle).with_interval(idle);
        SockRef::from(stream).set_tcp_keepalive(&ka)
    };
    let failed = stream
        .set_nodelay(true)
        .and_then(|()| keepalive.map_or(Ok(()), keep))
        .err();
    Ok((local, failed))
}

impl Acceptor for TcpAcceptor {
    type Stream = TcpStream;

    fn accept(&mut self) -> BoxFuture<'_, io::Result<(TcpStream, Peer)>> {
        let keepalive = self.keepalive;
        Box::pin(async move {
            accept_with(&self.listener, &mut self.kept, |s| configure(s, keepalive)).await
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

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
    async fn a_failed_local_address_drops_the_stream_and_is_reported() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let mut first = TcpStream::connect(bound).await.unwrap();
        let second = TcpStream::connect(bound).await.unwrap();
        let mut kept = None;
        let err = accept_with(&listener, &mut kept, |_| {
            Err(io::Error::from(io::ErrorKind::NotConnected))
        })
        .await
        .unwrap_err();
        assert!(is_setup_failure(&err));
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(kept.is_none());
        let mut b = [0u8; 1];
        assert_eq!(first.read(&mut b).await.unwrap(), 0);
        let (_stream, peer) = accept_with(&listener, &mut kept, |s| Ok((s.local_addr()?, None)))
            .await
            .unwrap();
        assert_eq!(
            peer.addr(),
            &PeerAddr::Tcp {
                local: bound,
                remote: second.local_addr().unwrap()
            }
        );
    }

    #[tokio::test]
    async fn a_failed_option_keeps_the_stream_for_the_next_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let client = TcpStream::connect(bound).await.unwrap();
        let mut kept = None;
        let err = accept_with(&listener, &mut kept, |s| {
            Ok((
                s.local_addr()?,
                Some(io::Error::from(io::ErrorKind::InvalidInput)),
            ))
        })
        .await
        .unwrap_err();
        assert!(is_setup_failure(&err));
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let (_stream, peer) = accept_with(&listener, &mut kept, |_| unreachable!())
            .await
            .unwrap();
        assert_eq!(
            peer.addr(),
            &PeerAddr::Tcp {
                local: bound,
                remote: client.local_addr().unwrap()
            }
        );
        assert!(kept.is_none());
    }

    #[test]
    fn listener_errors_are_not_setup_failures() {
        assert!(!is_setup_failure(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
        assert!(!is_setup_failure(&io::Error::other("x")));
        assert_eq!(
            setup_failed(&io::Error::from(io::ErrorKind::InvalidInput)).to_string(),
            "accepted connection setup failed"
        );
    }
}
