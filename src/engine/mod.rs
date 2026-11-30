//! The engine: accept, admit, decide, connect and relay.

mod connect;
mod forward;
mod service;
pub(crate) mod target;
#[cfg(test)]
mod testing;
mod wire;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use hyper::server::conn::http1;
use hyper_util::rt::TokioTimer;
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{sleep, sleep_until, Instant};

use crate::config::{ConfigError, EngineConfig};
use crate::discipline::{Capacity, Drain, DrainSignal};
use crate::event::{CloseReason, Direction, Event, EventKind, Stage};
use crate::peer::{is_setup_failure, Acceptor, Peer};
use crate::seams::{Audit, Hop, Policy, Resolver, Screen, Ticket};

#[cfg(feature = "fuzzing")]
pub use forward::fuzz_rewrite;
#[cfg(feature = "fuzzing")]
pub use target::fuzz_classify;

/// The seams an [`Engine`] calls.
pub struct Seams {
    /// Decides each request.
    pub policy: Arc<dyn Policy>,
    /// Admits peers and keys.
    pub capacity: Arc<dyn Capacity>,
    /// Resolves target names.
    pub resolver: Arc<dyn Resolver>,
    /// Screens target addresses.
    pub screen: Arc<dyn Screen>,
    /// Records events.
    pub audit: Arc<dyn Audit>,
    /// Supplies the headers added to forwarded requests.
    pub hop: Arc<dyn Hop>,
}

/// An HTTP/1.1 forward proxy; clones share one engine.
#[derive(Clone)]
pub struct Engine {
    inner: Arc<Inner>,
}

struct Inner {
    config: Arc<EngineConfig>,
    seams: Arc<Seams>,
    http: http1::Builder,
    drain: Drain,
    lingering: Arc<AtomicUsize>,
}

/// What one connection task shares with the supervisor and its service.
#[derive(Clone)]
pub(crate) struct ConnCtx {
    pub peer: Peer,
    pub config: Arc<EngineConfig>,
    pub seams: Arc<Seams>,
    pub drain: DrainSignal,
    pub progress: Arc<ConnProgress>,
    pub exchanges: mpsc::Sender<forward::Exchange>,
    pub delivery: Arc<wire::Delivery>,
}

/// How far a connection got, read by the supervisor if its task panics or is aborted.
#[derive(Default)]
pub(crate) struct ConnProgress {
    quiet: AtomicBool,
    opened: AtomicBool,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    labels: Mutex<Labels>,
}

#[derive(Default)]
struct Labels {
    stage: Option<Stage>,
    ticket: Option<Ticket>,
    target: Option<(String, u16)>,
    opened_at: Option<Instant>,
}

impl ConnProgress {
    fn labels(&self) -> MutexGuard<'_, Labels> {
        self.labels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn reached(&self, stage: Stage) {
        self.labels().stage = Some(stage);
    }

    pub(crate) fn set_target(&self, host: &str, port: u16) {
        self.labels().target = Some((host.to_owned(), port));
    }

    pub(crate) fn set_ticket(&self, ticket: Ticket) {
        self.labels().ticket = Some(ticket);
    }

    /// The client sent bytes.
    pub(crate) fn heard(&self) {
        self.quiet.store(false, Ordering::SeqCst);
    }

    /// A request ended without opening a relay: its labels must not reach a later head's events.
    pub(crate) fn forget(&self) {
        let mut l = self.labels();
        l.stage = Some(Stage::Head);
        l.ticket = None;
        l.target = None;
        drop(l);
        self.quiet.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_open(&self) -> bool {
        self.opened.load(Ordering::SeqCst)
    }

    /// Whether a request has ended and the client has sent nothing since.
    pub(crate) fn is_quiet(&self) -> bool {
        self.quiet.load(Ordering::SeqCst)
    }

    pub(crate) fn open(&self) {
        self.bytes_up.store(0, Ordering::SeqCst);
        self.bytes_down.store(0, Ordering::SeqCst);
        self.labels().opened_at = Some(Instant::now());
        self.opened.store(true, Ordering::SeqCst);
    }

    pub(crate) fn moved(&self, dir: Direction, n: usize) {
        let counter = match dir {
            Direction::Up => &self.bytes_up,
            Direction::Down => &self.bytes_down,
        };
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Ends the open relay; `None` if none was open.
    pub(crate) fn close(&self, up: u64, down: u64, reason: CloseReason) -> Option<EventKind> {
        if !self.opened.swap(false, Ordering::SeqCst) {
            return None;
        }
        let duration = self
            .labels()
            .opened_at
            .map_or(Duration::ZERO, |at| at.elapsed());
        Some(EventKind::Closed {
            bytes_up: up,
            bytes_down: down,
            duration,
            reason,
        })
    }

    fn close_counted(&self, reason: CloseReason) -> Option<EventKind> {
        let up = self.bytes_up.load(Ordering::SeqCst);
        let down = self.bytes_down.load(Ordering::SeqCst);
        self.close(up, down, reason)
    }

    fn stage(&self) -> Stage {
        self.labels().stage.unwrap_or(Stage::PeerCapacity)
    }
}

impl ConnCtx {
    pub(crate) fn record(&self, kind: EventKind) {
        let (ticket, target) = {
            let l = self.progress.labels();
            (l.ticket.clone(), l.target.clone())
        };
        self.seams.audit.record(Event {
            at: SystemTime::now(),
            ticket,
            peer: Some(self.peer.clone()),
            target,
            kind,
        });
    }

    fn abnormal(&self, err: &JoinError) -> Option<EventKind> {
        if err.is_panic() {
            self.progress
                .close_counted(CloseReason::Panicked)
                .or_else(|| {
                    Some(EventKind::Refused {
                        stage: self.progress.stage(),
                        status: None,
                        reason: "panicked".into(),
                    })
                })
        } else {
            self.progress.close_counted(CloseReason::Shutdown)
        }
    }
}

const PAUSE_MIN: Duration = Duration::from_millis(1);
const PAUSE_MAX: Duration = Duration::from_secs(1);

fn next_pause(pause: Duration) -> Duration {
    (pause * 2).min(PAUSE_MAX)
}

fn is_transient(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | Interrupted | WouldBlock
    ) || matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

type ConnFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

impl Engine {
    /// Builds an engine; nothing listens until [`Engine::serve`].
    ///
    /// A reserved [`Hop::attribution_name`] is refused.
    pub fn new(config: EngineConfig, seams: Seams) -> Result<Engine, ConfigError> {
        if let Err(name) = forward::attribution_name(seams.hop.as_ref()) {
            return Err(ConfigError::ReservedAttribution { name });
        }
        let b = config.bounds();
        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new())
            .header_read_timeout(b.head_read)
            .max_buf_size(b.head_max_bytes)
            .max_headers(b.head_max_count)
            .keep_alive(true);
        Ok(Engine {
            inner: Arc::new(Inner {
                config: Arc::new(config),
                seams: Arc::new(seams),
                http,
                drain: Drain::new(),
                lingering: Arc::new(AtomicUsize::new(0)),
            }),
        })
    }

    /// Starts the drain: `serve` stops accepting, gives live connections the drain bound, then aborts them.
    pub fn shutdown(&self) {
        self.inner.drain.start();
    }

    /// Refused connections lingering now.
    pub fn lingering(&self) -> usize {
        self.inner.lingering.load(Ordering::SeqCst)
    }

    /// Serves `acceptor` until [`Engine::shutdown`], then returns once every connection has ended.
    ///
    /// A listener error that is not transient is returned at once, and live connections run on under the
    /// supervisor; a supervisor that has ended is an error too.
    pub async fn serve<A: Acceptor>(&self, mut acceptor: A) -> io::Result<()> {
        let inner = &self.inner;
        let (tx, rx) = mpsc::unbounded_channel();
        let supervisor = tokio::spawn(supervise(
            rx,
            inner.drain.signal(),
            inner.config.bounds().drain,
        ));
        let mut drain = inner.drain.signal();
        let mut pause = PAUSE_MIN;
        loop {
            let accepted = tokio::select! {
                biased;
                _ = drain.started() => break,
                accepted = acceptor.accept() => accepted,
            };
            match accepted {
                Ok((stream, peer)) => {
                    pause = PAUSE_MIN;
                    let (exchanges, handed) = mpsc::channel(1);
                    let ctx = ConnCtx {
                        peer,
                        config: Arc::clone(&inner.config),
                        seams: Arc::clone(&inner.seams),
                        drain: inner.drain.signal(),
                        progress: Arc::new(ConnProgress::default()),
                        exchanges,
                        delivery: Arc::default(),
                    };
                    let conn: ConnFuture = Box::pin(service::run(
                        stream,
                        ctx.clone(),
                        inner.http.clone(),
                        Arc::clone(&inner.lingering),
                        handed,
                    ));
                    hand_off(&tx, conn, ctx)?;
                }
                Err(e) if is_setup_failure(&e) => self.accept_failed(&e),
                Err(e) if is_transient(&e) => {
                    self.accept_failed(&e);
                    tokio::select! {
                        biased;
                        _ = drain.started() => break,
                        _ = sleep(pause) => {}
                    }
                    pause = next_pause(pause);
                }
                Err(e) => return Err(e),
            }
        }
        drop(acceptor);
        drop(tx);
        let _ = supervisor.await;
        Ok(())
    }

    fn accept_failed(&self, e: &io::Error) {
        self.inner.seams.audit.record(Event {
            at: SystemTime::now(),
            ticket: None,
            peer: None,
            target: None,
            kind: EventKind::AcceptFailed { kind: e.kind() },
        });
    }
}

fn hand_off(
    tx: &mpsc::UnboundedSender<(ConnFuture, ConnCtx)>,
    conn: ConnFuture,
    ctx: ConnCtx,
) -> io::Result<()> {
    tx.send((conn, ctx))
        .map_err(|_| io::Error::other("the connection supervisor has ended"))
}

async fn supervise(
    mut rx: mpsc::UnboundedReceiver<(ConnFuture, ConnCtx)>,
    mut drain: DrainSignal,
    grace: Duration,
) {
    let mut tasks = JoinSet::new();
    let mut recorders = JoinSet::new();
    let mut watched = HashMap::new();
    let mut receiving = true;
    let mut armed = false;
    let mut aborted = false;
    let mut abort_at = pin!(sleep_until(Instant::now()));
    while receiving || !tasks.is_empty() {
        tokio::select! {
            msg = rx.recv(), if receiving => match msg {
                Some((conn, ctx)) if !aborted => {
                    let id = tasks.spawn(conn).id();
                    watched.insert(id, ctx);
                }
                Some(_) => {}
                None => receiving = false,
            },
            Some(joined) = tasks.join_next_with_id() => {
                let (id, err) = match joined {
                    Ok((id, ())) => (id, None),
                    Err(e) => (e.id(), Some(e)),
                };
                let ctx = watched.remove(&id);
                if let (Some(ctx), Some(err)) = (ctx, err) {
                    if let Some(kind) = ctx.abnormal(&err) {
                        recorders.spawn(async move { ctx.record(kind) });
                    }
                }
            }
            Some(_) = recorders.join_next() => {}
            _ = drain.started(), if !armed => {
                armed = true;
                let now = Instant::now();
                abort_at.as_mut().reset(now.checked_add(grace).unwrap_or(now));
            }
            _ = abort_at.as_mut(), if armed && !aborted => {
                aborted = true;
                tasks.abort_all();
            }
        }
    }
    while recorders.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_accept_errors_are_classified_on_this_platform() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
        ] {
            assert!(is_transient(&io::Error::from(kind)), "{kind:?}");
        }
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(
                is_transient(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
        for errno in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            assert!(
                !is_transient(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
        assert!(!is_transient(&io::Error::from(io::ErrorKind::InvalidInput)));
    }

    #[tokio::test]
    async fn a_dead_supervisor_is_an_error() {
        let audit: Arc<dyn Audit> = Arc::new(testing::Recording::default());
        let (ctx, _handed, _drain) = testing::ctx(testing::seams(audit, 1));
        let (tx, rx) = mpsc::unbounded_channel();
        hand_off(&tx, Box::pin(async {}), ctx.clone()).unwrap();
        drop(rx);
        let err = hand_off(&tx, Box::pin(async {}), ctx).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    struct NoKeepalive {
        listener: tokio::net::TcpListener,
        kept: Option<(tokio::net::TcpStream, Peer)>,
    }

    impl Acceptor for NoKeepalive {
        type Stream = tokio::net::TcpStream;

        fn accept(&mut self) -> crate::BoxFuture<'_, io::Result<(Self::Stream, Peer)>> {
            Box::pin(async move {
                crate::peer::accept_with(&self.listener, &mut self.kept, |s| {
                    Ok((
                        s.local_addr()?,
                        Some(io::Error::from_raw_os_error(libc::EINVAL)),
                    ))
                })
                .await
            })
        }
    }

    #[tokio::test]
    async fn a_connection_whose_keepalive_failed_is_served_and_reported() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let audit = Arc::new(testing::Recording::default());
        let engine = Engine::new(testing::config(), testing::seams(audit.clone(), 10)).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = engine.clone();
        let serve = tokio::spawn(async move {
            serving
                .serve(NoKeepalive {
                    listener,
                    kept: None,
                })
                .await
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"TRACE http://x.test/ HTTP/1.1\r\nHost: x.test\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut head))
            .await
            .unwrap()
            .unwrap();
        assert!(head.starts_with(b"HTTP/1.1 4"), "{head:?}");
        let failed = io::Error::from_raw_os_error(libc::EINVAL).kind();
        assert_eq!(audit.kinds()[0], EventKind::AcceptFailed { kind: failed });
        engine.shutdown();
        tokio::time::timeout(Duration::from_secs(10), serve)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn the_pause_doubles_to_one_second() {
        assert_eq!(next_pause(PAUSE_MIN), Duration::from_millis(2));
        assert_eq!(
            next_pause(Duration::from_millis(400)),
            Duration::from_millis(800)
        );
        assert_eq!(next_pause(Duration::from_millis(800)), PAUSE_MAX);
        assert_eq!(next_pause(PAUSE_MAX), PAUSE_MAX);
        let mut p = PAUSE_MIN;
        for _ in 0..20 {
            p = next_pause(p);
        }
        assert_eq!(p, PAUSE_MAX);
    }

    #[test]
    fn progress_closes_once_with_its_counts() {
        let p = ConnProgress::default();
        assert_eq!(p.close(1, 2, CloseReason::Done), None);
        p.open();
        p.moved(Direction::Up, 3);
        p.moved(Direction::Down, 4);
        p.moved(Direction::Up, 5);
        let Some(EventKind::Closed {
            bytes_up,
            bytes_down,
            reason,
            ..
        }) = p.close_counted(CloseReason::Shutdown)
        else {
            panic!("not closed")
        };
        assert_eq!(
            (bytes_up, bytes_down, reason),
            (8, 4, CloseReason::Shutdown)
        );
        assert_eq!(p.close_counted(CloseReason::Shutdown), None);
        p.open();
        let Some(EventKind::Closed { bytes_up, .. }) = p.close_counted(CloseReason::Done) else {
            panic!("not closed")
        };
        assert_eq!(bytes_up, 0);
    }

    #[test]
    fn stage_defaults_to_peer_capacity() {
        let p = ConnProgress::default();
        assert_eq!(p.stage(), Stage::PeerCapacity);
        p.reached(Stage::Policy);
        assert_eq!(p.stage(), Stage::Policy);
        assert!(!p.is_quiet());
        p.set_target("h", 1);
        p.set_ticket(Ticket::new("t"));
        p.forget();
        let l = p.labels();
        assert_eq!((l.target.clone(), l.ticket.clone()), (None, None));
        drop(l);
        assert_eq!(p.stage(), Stage::Head);
        assert!(p.is_quiet());
        p.heard();
        assert!(!p.is_quiet());
        assert!(!p.is_open());
        p.open();
        assert!(p.is_open());
    }
}
