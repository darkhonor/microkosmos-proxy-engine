//! One connection: pre-admission, the head phase, the decision and the tunnel.

use std::convert::Infallible;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{HeaderValue, Request, Response, StatusCode, Uri};
use hyper::body::Incoming;
use hyper::ext::ReasonPhrase;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, timeout, timeout_at, Instant};

use super::forward::{self, conclude, ExchangeClock, ForwardBody};
use super::target::{classify, Classified};
use super::wire::Wire;
use super::{connect, ConnCtx};
use crate::discipline::{rearm_at, Slot};
use crate::event::{CloseReason, Direction, EventKind, RouteKind, Stage};
use crate::revocation::{Revocation, RevokeReason};
use crate::seams::{
    decode_basic, Admission, CapacityKey, Decision, ProxyRequest, RequestKind, Ticket,
};
use crate::tunnel::{self, expired, revoked, CopyBounds};

const PEER_REFUSAL: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

type Body = ForwardBody;

struct ConnState {
    ctx: ConnCtx,
    challenges: AtomicU32,
    tunnel: Mutex<Option<Pending>>,
}

struct Pending {
    upgrade: OnUpgrade,
    upstream: TcpStream,
    prefix_down: Bytes,
    revocation: Revocation,
    _slot: Slot,
}

pub(crate) async fn run<S>(
    stream: S,
    ctx: ConnCtx,
    http: http1::Builder,
    lingering: Arc<AtomicUsize>,
    exchanges: mpsc::Receiver<forward::Exchange>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let reason = serve(stream, &ctx, http, lingering, exchanges).await;
    if let Some(kind) = ctx.progress.close_counted(reason) {
        ctx.record(kind);
    }
}

/// Serves one connection; the reason any relay it leaves open ended.
async fn serve<S>(
    stream: S,
    ctx: &ConnCtx,
    http: http1::Builder,
    lingering: Arc<AtomicUsize>,
    exchanges: mpsc::Receiver<forward::Exchange>,
) -> CloseReason
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ctx.progress.reached(Stage::PeerCapacity);
    let Some(_peer_slot) = ctx.seams.capacity.admit_peer(&ctx.peer) else {
        refuse_peer(stream, ctx, &lingering).await;
        return CloseReason::PeerClosed;
    };
    ctx.progress.reached(Stage::Head);
    let state = Arc::new(ConnState {
        ctx: ctx.clone(),
        challenges: AtomicU32::new(0),
        tunnel: Mutex::new(None),
    });
    let svc_state = Arc::clone(&state);
    let svc = service_fn(move |req| {
        let state = Arc::clone(&svc_state);
        async move { Ok::<_, Infallible>(handle(req, &state).await) }
    });
    let ended = {
        let mut conn = pin!(http
            .serve_connection(
                TokioIo::new(Wire {
                    inner: stream,
                    ctx: ctx.clone(),
                }),
                svc
            )
            .with_upgrades());
        watch(conn.as_mut(), |c| c.graceful_shutdown(), exchanges, ctx).await
    };
    let Some(ended) = ended else {
        return CloseReason::Stall(Direction::Down);
    };
    let pending = state
        .tunnel
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    match (pending, ended) {
        (Some(pending), _) => relay::<S>(pending, ctx).await,
        (None, Err(e)) => {
            if let Some((status, reason)) = head_refusal(&e, ctx.progress.is_quiet()) {
                ctx.record(EventKind::Refused {
                    stage: Stage::Head,
                    status,
                    reason: reason.into(),
                });
            }
        }
        (None, Ok(())) => {}
    }
    CloseReason::PeerClosed
}

fn head_refusal(e: &hyper::Error, quiet: bool) -> Option<(Option<StatusCode>, &'static str)> {
    if e.is_parse_too_large() {
        Some((None, "head too large"))
    } else if e.is_parse() {
        let status = hyper_answered(e).then_some(StatusCode::BAD_REQUEST);
        Some((status, "unparsable head"))
    } else if e.is_timeout() && !quiet {
        Some((None, "head timed out"))
    } else {
        None
    }
}

// hyper 1.x `Parse::Internal` Display text; if it changes, the match fails and the error is recorded as Some(400).
const HYPER_INTERNAL: &str = "internal error inside Hyper";

/// Whether hyper wrote a `400` for this parse error; it writes none for an HTTP/2 preface or an internal error.
fn hyper_answered(e: &hyper::Error) -> bool {
    !e.is_parse_version_h2() && !names_internal(&e.to_string())
}

fn names_internal(description: &str) -> bool {
    description.starts_with(HYPER_INTERNAL)
}

struct LingerGuard(Arc<AtomicUsize>);

impl Drop for LingerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn start_lingering(count: &Arc<AtomicUsize>, max: usize) -> Option<LingerGuard> {
    count
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < max).then_some(n + 1)
        })
        .ok()
        .map(|_| LingerGuard(Arc::clone(count)))
}

async fn refuse_peer<S>(mut stream: S, ctx: &ConnCtx, lingering: &Arc<AtomicUsize>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ctx.record(EventKind::Refused {
        stage: Stage::PeerCapacity,
        status: Some(StatusCode::SERVICE_UNAVAILABLE),
        reason: "peer over capacity".into(),
    });
    let b = ctx.config.bounds();
    let now = Instant::now();
    let deadline = now.checked_add(b.linger).unwrap_or(now);
    let sent = timeout_at(deadline, async {
        stream.write_all(PEER_REFUSAL).await?;
        stream.shutdown().await
    })
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return;
    }
    let Some(_lingering) = start_lingering(lingering, b.lingering) else {
        return;
    };
    let _ = timeout_at(deadline, discard(&mut stream, b.head_max_bytes)).await;
}

async fn discard<S: AsyncRead + Unpin>(stream: &mut S, max: usize) {
    let mut buf = [0u8; 4096];
    let mut seen = 0;
    while seen < max {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => seen += n,
        }
    }
}

struct Current {
    conn: Option<forward::ClientConn>,
    clock: Arc<ExchangeClock>,
    fired: Pin<Box<dyn Future<Output = RevokeReason> + Send>>,
}

impl Current {
    fn new(ex: forward::Exchange) -> Current {
        let mut revocation = ex.revocation;
        Current {
            conn: Some(ex.conn),
            clock: ex.clock,
            fired: Box::pin(async move { revocation.fired().await }),
        }
    }

    /// Drives the exchange's client connection; the reason it must be cut, if any.
    fn poll(&mut self, cx: &mut Context<'_>, now: Instant) -> Option<CloseReason> {
        if let Some(conn) = self.conn.as_mut() {
            if conn.as_mut().poll(cx).is_ready() {
                self.conn = None;
            }
        }
        if self.clock.ended() {
            return None;
        }
        if let Poll::Ready(r) = self.fired.as_mut().poll(cx) {
            return Some(revoked(r));
        }
        if self.clock.lapse(now) {
            cx.waker().wake_by_ref();
        }
        self.clock.expired(now).map(expired)
    }
}

/// Why the watchdog cuts the connection at `now`, if it must; `Some(None)` cuts with nothing to record.
fn due(current: Option<&Current>, ctx: &ConnCtx, now: Instant) -> Option<Option<CloseReason>> {
    if let Some(e) = current.and_then(|c| c.clock.expired(now)) {
        return Some(Some(expired(e)));
    }
    let stall = ctx.config.bounds().stall;
    if ctx.delivery.deadline(stall).is_some_and(|at| at <= now) {
        return Some(current.map(|_| CloseReason::Stall(Direction::Down)));
    }
    None
}

fn next_deadline(current: Option<&Current>, ctx: &ConnCtx) -> Option<Instant> {
    let wire = ctx.delivery.deadline(ctx.config.bounds().stall);
    let clock = current.map(|c| c.clock.next());
    match (wire, clock) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Serves `conn` while bounding each forwarded exchange and every response write; `None` if a bound cut the connection.
async fn watch<F>(
    mut conn: Pin<&mut F>,
    shutdown: impl Fn(Pin<&mut F>),
    mut exchanges: mpsc::Receiver<forward::Exchange>,
    ctx: &ConnCtx,
) -> Option<hyper::Result<()>>
where
    F: Future<Output = hyper::Result<()>>,
{
    let grace = ctx.config.bounds().drain;
    let mut drain = ctx.drain.clone();
    let mut started = pin!(drain.started());
    let mut drain_at: Option<Instant> = None;
    let mut current: Option<Current> = None;
    let mut sleep = pin!(sleep_until(Instant::now()));
    poll_fn(|cx| {
        let now = Instant::now();
        if drain_at.is_none() && started.as_mut().poll(cx).is_ready() {
            let at = now.checked_add(grace).unwrap_or(now);
            drain_at = Some(at);
            shutdown(conn.as_mut());
            if let Some(c) = &current {
                c.clock.drain_by(at);
            }
        }
        if let Poll::Ready(ended) = conn.as_mut().poll(cx) {
            if let Some(c) = current.take() {
                conclude(ctx, &c.clock, CloseReason::PeerClosed);
            }
            return Poll::Ready(Some(ended));
        }
        loop {
            if current.is_none() {
                let Poll::Ready(Some(ex)) = exchanges.poll_recv(cx) else {
                    break;
                };
                if let Some(at) = drain_at {
                    ex.clock.drain_by(at);
                }
                current = Some(Current::new(ex));
            }
            let Some(c) = current.as_mut() else {
                break;
            };
            if let Some(reason) = c.poll(cx, now) {
                conclude(ctx, &c.clock, reason);
                return Poll::Ready(None);
            }
            if !c.clock.ended() {
                break;
            }
            current = None;
        }
        loop {
            let now = Instant::now();
            if let Some(cut) = due(current.as_ref(), ctx, now) {
                if let (Some(reason), Some(c)) = (cut, &current) {
                    conclude(ctx, &c.clock, reason);
                }
                return Poll::Ready(None);
            }
            let Some(next) = next_deadline(current.as_ref(), ctx) else {
                break;
            };
            sleep.as_mut().reset(rearm_at(next, now));
            if sleep.as_mut().poll(cx).is_pending() {
                break;
            }
            if let Some(c) = &current {
                if c.clock.lapse(Instant::now()) {
                    cx.waker().wake_by_ref();
                }
            }
        }
        Poll::Pending
    })
    .await
}

fn response(status: StatusCode, body: Bytes) -> Response<Body> {
    let mut resp = Response::new(ForwardBody::fixed(body));
    *resp.status_mut() = status;
    resp
}

pub(crate) fn refuse(
    ctx: &ConnCtx,
    stage: Stage,
    status: StatusCode,
    reason: &str,
) -> Response<Body> {
    ctx.record(EventKind::Refused {
        stage,
        status: Some(status),
        reason: reason.to_owned(),
    });
    let mut resp = response(status, Bytes::copy_from_slice(reason.as_bytes()));
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    h.insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

fn clamp(status: StatusCode) -> StatusCode {
    if status.is_client_error() || status.is_server_error() {
        status
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

fn challenge_value(realm: &str) -> Option<HeaderValue> {
    if realm.chars().any(char::is_control) {
        return None;
    }
    let escaped = realm.replace('\\', "\\\\").replace('"', "\\\"");
    HeaderValue::from_str(&format!("Basic realm=\"{escaped}\"")).ok()
}

async fn handle(req: Request<Incoming>, state: &ConnState) -> Response<Body> {
    let resp = answer(req, state).await;
    if !state.ctx.progress.is_open() {
        state.ctx.progress.forget();
    }
    resp
}

async fn answer(req: Request<Incoming>, state: &ConnState) -> Response<Body> {
    let ctx = &state.ctx;
    ctx.progress.reads.headed(body_length(req.headers()));
    let classified = classify(
        req.method(),
        req.uri(),
        req.headers(),
        ctx.config.refused_methods(),
    );
    match classified {
        Err((status, stage, reason)) => refuse(ctx, stage, status, reason),
        Ok(Classified::Forward { host, port, uri }) => {
            ctx.progress.set_target(&host, port);
            if !forward::chunked_or_none(req.headers()) {
                return refuse(
                    ctx,
                    Stage::Head,
                    StatusCode::NOT_IMPLEMENTED,
                    "unsupported transfer-coding",
                );
            }
            let proxy_req = proxy_request(&req, RequestKind::Forward, host, port, Some(uri), ctx);
            let (admission, proxy_req) = match decide(proxy_req, state).await {
                Ok(admitted) => admitted,
                Err(resp) => return *resp,
            };
            let ProxyRequest {
                host, port, uri, ..
            } = proxy_req;
            let Some(uri) = uri else {
                return response(StatusCode::INTERNAL_SERVER_ERROR, Bytes::new());
            };
            forward::forward(req, Classified::Forward { host, port, uri }, admission, ctx).await
        }
        Ok(Classified::Tunnel { host, port }) => {
            ctx.progress.set_target(&host, port);
            let proxy_req = proxy_request(&req, RequestKind::Tunnel, host, port, None, ctx);
            let (admission, ProxyRequest { host, .. }) = match decide(proxy_req, state).await {
                Ok(admitted) => admitted,
                Err(resp) => return *resp,
            };
            let mut req = req;
            let upgrade = hyper::upgrade::on(&mut req);
            admitted(state, &host, port, admission, upgrade).await
        }
    }
}

/// The request body's length on the wire, if its framing gives one.
fn body_length(headers: &http::HeaderMap) -> Option<u64> {
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return None;
    }
    match headers.get(http::header::CONTENT_LENGTH) {
        None => Some(0),
        Some(v) => v.to_str().ok()?.trim().parse().ok(),
    }
}

fn proxy_request(
    req: &Request<Incoming>,
    kind: RequestKind,
    host: String,
    port: u16,
    uri: Option<Uri>,
    ctx: &ConnCtx,
) -> ProxyRequest {
    let credential = req
        .headers()
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| decode_basic(v.as_bytes()));
    ProxyRequest {
        kind,
        host,
        port,
        method: req.method().clone(),
        uri,
        peer: ctx.peer.clone(),
        credential,
    }
}

async fn decide(
    proxy_req: ProxyRequest,
    state: &ConnState,
) -> Result<(Admission, ProxyRequest), Box<Response<Body>>> {
    let ctx = &state.ctx;
    ctx.progress.reached(Stage::Policy);
    let decided = timeout(
        ctx.config.bounds().decide,
        ctx.seams.policy.decide(&proxy_req),
    )
    .await;
    let Ok(decision) = decided else {
        return Err(Box::new(refuse(
            ctx,
            Stage::Policy,
            StatusCode::SERVICE_UNAVAILABLE,
            "policy decision timed out",
        )));
    };
    match decision {
        Decision::Challenge { realm } => Err(Box::new(challenge(state, &realm))),
        Decision::Refuse { status, reason } => {
            Err(Box::new(refuse(ctx, Stage::Policy, clamp(status), &reason)))
        }
        Decision::Admit(admission) => Ok((admission, proxy_req)),
    }
}

/// Takes the admission's capacity slot.
pub(crate) fn take_slot(
    ctx: &ConnCtx,
    ticket: Ticket,
    key: &CapacityKey,
) -> Result<Slot, Box<Response<Body>>> {
    ctx.progress.set_ticket(ticket);
    ctx.progress.reached(Stage::Capacity);
    let Some(slot) = ctx.seams.capacity.admit(key) else {
        return Err(Box::new(refuse(
            ctx,
            Stage::Capacity,
            StatusCode::SERVICE_UNAVAILABLE,
            "over capacity",
        )));
    };
    Ok(slot)
}

fn challenge(state: &ConnState, realm: &str) -> Response<Body> {
    let ctx = &state.ctx;
    let Some(value) = challenge_value(realm) else {
        return refuse(
            ctx,
            Stage::Policy,
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid realm",
        );
    };
    let sent = state.challenges.fetch_add(1, Ordering::SeqCst);
    ctx.record(EventKind::Challenged);
    let mut resp = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED, Bytes::new());
    resp.headers_mut().insert(PROXY_AUTHENTICATE, value);
    if sent >= ctx.config.bounds().challenges {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

async fn admitted(
    state: &ConnState,
    host: &str,
    port: u16,
    admission: Admission,
    upgrade: OnUpgrade,
) -> Response<Body> {
    let ctx = &state.ctx;
    let Admission {
        ticket,
        capacity_key,
        revocation,
        route,
    } = admission;
    let slot = match take_slot(ctx, ticket.clone(), &capacity_key) {
        Ok(slot) => slot,
        Err(resp) => return *resp,
    };
    let (mut upstream, chain) = match connect::open(&route, host, port, &ticket, ctx).await {
        Ok(opened) => opened,
        Err(r) => return refuse(ctx, r.stage, r.status, &r.reason),
    };
    let (prefix_down, route) = match chain {
        None => (Bytes::new(), RouteKind::Direct),
        Some(proxy) => {
            match connect::chain_tunnel(&mut upstream, proxy, host, port, &ticket, ctx).await {
                Ok(prefix) => (prefix, RouteKind::Chain),
                Err(r) => return refuse(ctx, r.stage, r.status, &r.reason),
            }
        }
    };
    ctx.progress.open();
    ctx.record(EventKind::Opened {
        kind: RequestKind::Tunnel,
        route,
    });
    *state.tunnel.lock().unwrap_or_else(PoisonError::into_inner) = Some(Pending {
        upgrade,
        upstream,
        prefix_down,
        revocation,
        _slot: slot,
    });
    let mut resp = response(StatusCode::OK, Bytes::new());
    resp.extensions_mut()
        .insert(ReasonPhrase::from_static(b"Connection established"));
    resp
}

async fn relay<S>(pending: Pending, ctx: &ConnCtx)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Pending {
        upgrade,
        upstream,
        prefix_down,
        revocation,
        _slot,
    } = pending;
    let Ok(upgraded) = upgrade.await else {
        return;
    };
    let Ok(parts) = upgraded.downcast::<TokioIo<Wire<S>>>() else {
        return;
    };
    let b = ctx.config.bounds();
    let bounds = CopyBounds {
        idle: b.idle,
        stall: b.stall,
        lifetime: b.lifetime,
        drain: b.drain,
        buffer: b.copy_buffer,
    };
    let client = Counted {
        inner: parts.io.into_inner().inner,
        ctx,
        dir: Direction::Down,
    };
    let upstream = Counted {
        inner: upstream,
        ctx,
        dir: Direction::Up,
    };
    let out = tunnel::copy(
        client,
        upstream,
        parts.read_buf,
        prefix_down,
        &bounds,
        revocation,
        ctx.drain.clone(),
    )
    .await;
    if let Some(kind) = ctx.progress.close(out.bytes_up, out.bytes_down, out.reason) {
        ctx.record(kind);
    }
}

/// Counts bytes written through it into the connection's progress.
struct Counted<'a, S> {
    inner: S,
    ctx: &'a ConnCtx,
    dir: Direction,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = polled {
            self.ctx.progress.moved(self.dir, n);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing;
    use super::*;

    #[tokio::test]
    async fn a_relay_left_open_on_any_exit_is_closed() {
        let audit = Arc::new(testing::Recording::default());
        let (ctx, handed, _drain) = testing::ctx(testing::seams(audit.clone(), 0));
        ctx.progress.open();
        let (server, client) = tokio::io::duplex(1024);
        drop(client);
        let http = http1::Builder::new();
        timeout(
            std::time::Duration::from_secs(10),
            run(server, ctx.clone(), http, Arc::default(), handed),
        )
        .await
        .unwrap();
        assert!(!ctx.progress.is_open());
        let closed: Vec<_> = audit
            .kinds()
            .into_iter()
            .filter_map(|k| match k {
                EventKind::Closed { reason, .. } => Some(reason),
                _ => None,
            })
            .collect();
        assert_eq!(closed, vec![CloseReason::PeerClosed]);
    }

    #[test]
    fn statuses_outside_4xx_and_5xx_become_500() {
        for (given, sent) in [
            (100, 500),
            (101, 500),
            (200, 500),
            (204, 500),
            (302, 500),
            (399, 500),
            (400, 400),
            (407, 407),
            (499, 499),
            (500, 500),
            (503, 503),
            (599, 599),
        ] {
            let given = StatusCode::from_u16(given).unwrap();
            assert_eq!(clamp(given).as_u16(), sent, "{given}");
        }
    }

    #[test]
    fn realms_are_quoted_and_escaped() {
        assert_eq!(challenge_value("plain").unwrap(), "Basic realm=\"plain\"");
        assert_eq!(
            challenge_value(r#"a"b\c"#).unwrap(),
            r#"Basic realm="a\"b\\c""#
        );
        assert_eq!(challenge_value("").unwrap(), "Basic realm=\"\"");
        assert_eq!(
            challenge_value("ünï").unwrap().as_bytes(),
            "Basic realm=\"ünï\"".as_bytes()
        );
        for bad in ["a\rb", "a\nb", "a\tb", "a\u{0}b", "a\u{7f}b", "a\u{9b}b"] {
            assert_eq!(challenge_value(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn hyper_internal_errors_are_named_by_description() {
        assert!(names_internal(
            "internal error inside Hyper and/or its dependencies, please report"
        ));
        for other in [
            "invalid HTTP method parsed",
            "invalid HTTP version parsed (found HTTP2 preface)",
            "unexpected transfer-encoding parsed",
            "x internal error inside Hyper",
        ] {
            assert!(!names_internal(other), "{other}");
        }
    }

    #[test]
    fn lingering_is_capped_and_released() {
        let count = Arc::new(AtomicUsize::new(0));
        let a = start_lingering(&count, 2).unwrap();
        let b = start_lingering(&count, 2).unwrap();
        assert!(start_lingering(&count, 2).is_none());
        assert_eq!(count.load(Ordering::SeqCst), 2);
        drop(a);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let _c = start_lingering(&count, 2).unwrap();
        drop(b);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
}
