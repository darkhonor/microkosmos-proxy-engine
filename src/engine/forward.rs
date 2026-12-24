//! Plain-HTTP forwarding: the rewrite, the upstream exchange and the bodies the watchdog clocks.

use std::convert::Infallible;
use std::future::{poll_fn, Future};
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::MaxSizeReached;
use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, FORWARDED, HOST, PROXY_AUTHORIZATION,
    TRANSFER_ENCODING, VIA,
};
use http::uri::PathAndQuery;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1 as client;
use hyper_util::rt::TokioIo;
use tokio::time::Instant;

use super::target::Classified;
use super::{connect, ConnCtx};
use crate::config::Bounds;
use crate::discipline::{Deadlines, Expiry, Slot};
use crate::event::{CloseReason, Direction, EventKind, RouteKind, Stage};
use crate::revocation::Revocation;
use crate::seams::{Admission, Hop, RequestKind, Ticket};

/// How the rewritten request names its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetForm {
    Origin,
    Absolute,
}

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "transfer-encoding",
];

fn strip_hop_by_hop(headers: &mut HeaderMap, keep_length: bool) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter_map(|t| HeaderName::from_bytes(t.trim_ascii()).ok())
        .filter(|n| *n != HOST)
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    if !keep_length {
        headers.remove(CONTENT_LENGTH);
    }
}

/// Whether the engine refuses `name` as an attribution header: it frames the message, is hop-by-hop, or the
/// engine sets it itself.
pub(crate) fn reserved(name: &HeaderName) -> bool {
    HOP_BY_HOP.contains(&name.as_str()) || [CONTENT_LENGTH, HOST, VIA, FORWARDED].contains(name)
}

/// The hop's attribution name, unless it is reserved.
pub(crate) fn attribution_name(hop: &dyn Hop) -> Result<Option<HeaderName>, HeaderName> {
    match hop.attribution_name() {
        Some(name) if reserved(&name) => Err(name),
        named => Ok(named),
    }
}

/// The `Host` spelling of `host`:`port`: IPv6 bracketed, port 80 omitted.
fn host_text(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    }
}

fn path_and_query(uri: &Uri) -> PathAndQuery {
    let path = Some(uri.path())
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/");
    let pq = match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    };
    PathAndQuery::try_from(pq).unwrap_or_else(|_| PathAndQuery::from_static("/"))
}

/// The target as sent: origin form, or absolute form rebuilt from the canonical host and port.
fn target(uri: &Uri, host: &str, port: u16, form: TargetForm) -> Uri {
    let pq = path_and_query(uri);
    let origin = Uri::from(pq.clone());
    match form {
        TargetForm::Origin => origin,
        TargetForm::Absolute => Uri::builder()
            .scheme("http")
            .authority(host_text(host, port))
            .path_and_query(pq)
            .build()
            .unwrap_or(origin),
    }
}

/// Rewrites a forwarded request's head for `host`:`port`; `chain` carries the ticket on a chained route.
pub(crate) fn rewrite_request(
    parts: &mut http::request::Parts,
    host: &str,
    port: u16,
    form: TargetForm,
    hop: &dyn Hop,
    chain: Option<&Ticket>,
) -> Result<(), MaxSizeReached> {
    parts.uri = target(&parts.uri, host, port, form);
    parts.version = Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers, false);
    let attribution = attribution_name(hop).ok().flatten();
    if let Some(name) = &attribution {
        parts.headers.remove(name);
    }
    parts.headers.remove(HOST);
    if let Ok(value) = HeaderValue::from_str(&host_text(host, port)) {
        parts.headers.try_insert(HOST, value)?;
    }
    parts.headers.try_append(VIA, hop.via())?;
    if let Some(ticket) = chain {
        if let Some(value) = hop.forwarded_for() {
            parts.headers.try_append(FORWARDED, value)?;
        }
        if let (Some(name), Some(value)) = (attribution, hop.attribution(ticket)) {
            parts.headers.try_insert(name, value)?;
        }
    }
    Ok(())
}

/// Rewrites an origin's response head for the client; a `HEAD` response keeps its `Content-Length`.
pub(crate) fn rewrite_response(
    parts: &mut http::response::Parts,
    request_method: &Method,
    hop: &dyn Hop,
) -> Result<(), MaxSizeReached> {
    parts.version = Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers, request_method == Method::HEAD);
    parts.headers.try_append(VIA, hop.via())?;
    Ok(())
}

/// Whether `headers` name no transfer coding, or only `chunked`.
pub(crate) fn chunked_or_none(headers: &HeaderMap) -> bool {
    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    match (codings.next(), codings.next()) {
        (None, _) => true,
        (Some(only), None) => only
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"chunked"),
        _ => false,
    }
}

/// One exchange's deadlines, capacity slot and end, shared by its two bodies and the watchdog.
pub(crate) struct ExchangeClock {
    state: Mutex<ClockState>,
}

struct ClockState {
    deadlines: Deadlines,
    end: Option<CloseReason>,
    head_after: Duration,
    head_by: Option<Instant>,
    awaiting_head: bool,
    late: bool,
    slot: Option<Slot>,
}

impl ExchangeClock {
    pub(crate) fn new(start: Instant, b: &Bounds, slot: Slot) -> ExchangeClock {
        ExchangeClock {
            state: Mutex::new(ClockState {
                deadlines: Deadlines::new(start, b.idle, b.stall, b.lifetime),
                end: None,
                head_after: b.upstream_head,
                head_by: None,
                awaiting_head: true,
                late: false,
                slot: Some(slot),
            }),
        }
    }

    /// The request body has been handed to the origin: the wait for its response head starts.
    fn sent(&self, now: Instant) {
        let mut s = self.state();
        if s.head_by.is_none() {
            s.head_by = now.checked_add(s.head_after);
        }
    }

    fn answered(&self) {
        self.state().awaiting_head = false;
    }

    /// Marks the response head late if its deadline has passed; `true` the first time.
    pub(crate) fn lapse(&self, now: Instant) -> bool {
        let mut s = self.state();
        let due = s.awaiting_head && !s.late && s.head_by.is_some_and(|at| at <= now);
        s.late |= due;
        due
    }

    fn is_late(&self) -> bool {
        self.state().late
    }

    fn state(&self) -> MutexGuard<'_, ClockState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn passed(&self, dir: Direction, now: Instant) {
        let d = &mut self.state().deadlines;
        d.progressed(now);
        d.waiting(dir, now);
    }

    fn taken(&self, dir: Direction, now: Instant) {
        let d = &mut self.state().deadlines;
        d.wrote(dir, now);
        d.drained(dir);
    }

    fn settled(&self, dir: Direction) {
        self.state().deadlines.drained(dir);
    }

    /// Records why the exchange ended and releases its slot; `false` if it had already ended.
    fn finish(&self, reason: CloseReason) -> bool {
        let slot = {
            let mut s = self.state();
            if s.end.is_some() {
                return false;
            }
            s.end = Some(reason);
            s.slot.take()
        };
        drop(slot);
        true
    }

    pub(crate) fn ended(&self) -> bool {
        self.state().end.is_some()
    }

    pub(crate) fn next(&self) -> Instant {
        let s = self.state();
        let next = s.deadlines.next();
        match s.head_by {
            Some(at) if s.awaiting_head && !s.late => next.min(at),
            _ => next,
        }
    }

    pub(crate) fn expired(&self, now: Instant) -> Option<Expiry> {
        self.state().deadlines.expired(now)
    }

    pub(crate) fn drain_by(&self, at: Instant) {
        self.state().deadlines.drain_by(at);
    }
}

/// Ends the exchange once: records its `Closed` and clears its labels.
pub(crate) fn conclude(ctx: &ConnCtx, clock: &ExchangeClock, reason: CloseReason) {
    if clock.finish(reason) {
        if let Some(kind) = ctx.progress.close_counted(reason) {
            ctx.record(kind);
        }
        ctx.progress.forget();
    }
}

/// A forwarded body: counts and clocks each frame it passes.
pub(crate) struct Metered {
    inner: Incoming,
    ctx: ConnCtx,
    clock: Arc<ExchangeClock>,
    dir: Direction,
    held: bool,
    ended: bool,
}

impl Metered {
    fn new(inner: Incoming, ctx: &ConnCtx, clock: &Arc<ExchangeClock>, dir: Direction) -> Metered {
        Metered {
            inner,
            ctx: ctx.clone(),
            clock: Arc::clone(clock),
            dir,
            held: false,
            ended: false,
        }
    }

    fn failed(&self) -> CloseReason {
        match self.dir {
            Direction::Up => CloseReason::PeerClosed,
            Direction::Down => CloseReason::UpstreamClosed,
        }
    }
}

impl Body for Metered {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let now = Instant::now();
        if std::mem::take(&mut this.held) {
            this.clock.taken(this.dir, now);
        }
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref().filter(|d| !d.is_empty()) {
                    this.ctx.progress.moved(this.dir, data.len());
                    this.clock.passed(this.dir, now);
                    this.held = true;
                }
            }
            Poll::Ready(Some(Err(_))) => conclude(&this.ctx, &this.clock, this.failed()),
            Poll::Ready(None) => this.ended = true,
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Metered {
    fn drop(&mut self) {
        self.clock.settled(self.dir);
        match self.dir {
            Direction::Up => self.clock.sent(Instant::now()),
            Direction::Down if self.ended || self.inner.is_end_stream() => {
                self.ctx.delivery.await_flush(Arc::clone(&self.clock))
            }
            Direction::Down => {}
        }
    }
}

/// The body of every response the engine sends: a fixed reply or a relayed origin body.
pub(crate) struct ForwardBody(Kind);

enum Kind {
    Fixed(Full<Bytes>),
    Relayed(Metered),
}

impl ForwardBody {
    pub(crate) fn fixed(bytes: Bytes) -> ForwardBody {
        ForwardBody(Kind::Fixed(Full::new(bytes)))
    }
}

fn never(e: Infallible) -> hyper::Error {
    match e {}
}

impl Body for ForwardBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match &mut self.get_mut().0 {
            Kind::Fixed(f) => Pin::new(f)
                .poll_frame(cx)
                .map(|o| o.map(|r| r.map_err(never))),
            Kind::Relayed(m) => Pin::new(m).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.0 {
            Kind::Fixed(f) => f.is_end_stream(),
            Kind::Relayed(m) => m.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            Kind::Fixed(f) => f.size_hint(),
            Kind::Relayed(m) => m.size_hint(),
        }
    }
}

pub(crate) type ClientConn = Pin<Box<dyn Future<Output = hyper::Result<()>> + Send>>;

/// What `forward` hands the connection task's watchdog.
pub(crate) struct Exchange {
    pub conn: ClientConn,
    pub clock: Arc<ExchangeClock>,
    pub revocation: Revocation,
}

fn plain(status: StatusCode, reason: &'static str) -> Response<ForwardBody> {
    let mut resp = Response::new(ForwardBody::fixed(Bytes::from_static(reason.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    resp
}

/// Forwards one admitted request and returns the origin's response, or the engine's refusal.
pub(crate) async fn forward(
    req: Request<Incoming>,
    target: Classified,
    admission: Admission,
    ctx: &ConnCtx,
) -> Response<ForwardBody> {
    let Classified::Forward { host, port, .. } = target else {
        return plain(StatusCode::INTERNAL_SERVER_ERROR, "not a forward request");
    };
    let b = ctx.config.bounds();
    let Admission {
        ticket,
        capacity_key,
        mut revocation,
        route,
    } = admission;
    let slot = match super::service::take_slot(ctx, ticket.clone(), &capacity_key) {
        Ok(slot) => slot,
        Err(resp) => return *resp,
    };
    let opened = connect::open(&route, &host, port, &ticket, &mut revocation, ctx).await;
    let (upstream, chain) = match opened {
        Ok(opened) => opened,
        Err(r) => return super::service::refuse(ctx, r.stage, r.status, &r.reason),
    };
    let handshake = client::Builder::new()
        .max_buf_size(b.head_max_bytes)
        .max_headers(b.head_max_count)
        .handshake::<_, Metered>(TokioIo::new(upstream))
        .await;
    let Ok((mut sender, conn)) = handshake else {
        return super::service::refuse(
            ctx,
            Stage::Connect,
            StatusCode::BAD_GATEWAY,
            "upstream handshake failed",
        );
    };
    let (form, route) = match chain {
        None => (TargetForm::Origin, RouteKind::Direct),
        Some(_) => (TargetForm::Absolute, RouteKind::Chain),
    };
    let method = req.method().clone();
    let (mut parts, body) = req.into_parts();
    let credential = chain
        .and_then(|proxy| proxy.basic.as_ref())
        .and_then(|(user, password)| connect::basic(user, password))
        .and_then(|value| HeaderValue::from_bytes(&value).ok());
    let chunked = !body.is_end_stream() && body.size_hint().exact().is_none();
    let rewritten = rewrite_request(
        &mut parts,
        &host,
        port,
        form,
        ctx.seams.hop.as_ref(),
        chain.map(|_| &ticket),
    )
    .and_then(|()| match credential {
        Some(mut value) => {
            value.set_sensitive(true);
            parts
                .headers
                .try_insert(PROXY_AUTHORIZATION, value)
                .map(drop)
        }
        None => Ok(()),
    })
    .and_then(|()| match chunked {
        true => parts
            .headers
            .try_insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"))
            .map(drop),
        false => Ok(()),
    });
    if rewritten.is_err() {
        return super::service::refuse(
            ctx,
            Stage::Head,
            StatusCode::BAD_REQUEST,
            "too many headers",
        );
    }
    if let Err(r) = revocation.unless_fired(std::future::ready(())).await {
        let r = connect::revoked(ctx, r);
        return super::service::refuse(ctx, r.stage, r.status, &r.reason);
    }
    ctx.progress.open();
    ctx.record(EventKind::Opened {
        kind: RequestKind::Forward,
        route,
    });
    let clock = Arc::new(ExchangeClock::new(Instant::now(), b, slot));
    let body = Metered::new(body, ctx, &clock, Direction::Up);
    let _ = ctx
        .exchanges
        .send(Exchange {
            conn: Box::pin(conn),
            clock: Arc::clone(&clock),
            revocation,
        })
        .await;
    let mut pending = pin!(sender.send_request(Request::from_parts(parts, body)));
    let answered = poll_fn(|cx| {
        if clock.is_late() {
            Poll::Ready(None)
        } else {
            pending.as_mut().poll(cx).map(Some)
        }
    })
    .await;
    drop(sender);
    let resp = match answered {
        None => {
            conclude(ctx, &clock, CloseReason::Io(std::io::ErrorKind::TimedOut));
            return plain(StatusCode::GATEWAY_TIMEOUT, "upstream head timed out");
        }
        Some(Err(_)) => {
            conclude(ctx, &clock, CloseReason::UpstreamClosed);
            return plain(StatusCode::BAD_GATEWAY, "upstream failed");
        }
        Some(Ok(resp)) => resp,
    };
    clock.answered();
    if chain.is_some() && resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        let refused = super::service::refuse(
            ctx,
            Stage::Chain,
            StatusCode::BAD_GATEWAY,
            "upstream proxy refused",
        );
        conclude(
            ctx,
            &clock,
            CloseReason::Io(std::io::ErrorKind::PermissionDenied),
        );
        return refused;
    }
    if !chunked_or_none(resp.headers()) {
        conclude(
            ctx,
            &clock,
            CloseReason::Io(std::io::ErrorKind::InvalidData),
        );
        return plain(StatusCode::BAD_GATEWAY, "unsupported transfer-coding");
    }
    let (mut parts, body) = resp.into_parts();
    if rewrite_response(&mut parts, &method, ctx.seams.hop.as_ref()).is_err() {
        conclude(
            ctx,
            &clock,
            CloseReason::Io(std::io::ErrorKind::InvalidData),
        );
        return plain(StatusCode::BAD_GATEWAY, "upstream head too large");
    }
    Response::from_parts(
        parts,
        ForwardBody(Kind::Relayed(Metered::new(
            body,
            ctx,
            &clock,
            Direction::Down,
        ))),
    )
}

#[cfg(feature = "fuzzing")]
struct FuzzHop;

#[cfg(feature = "fuzzing")]
impl Hop for FuzzHop {
    fn via(&self) -> HeaderValue {
        HeaderValue::from_static("1.1 fuzz")
    }

    fn forwarded_for(&self) -> Option<HeaderValue> {
        Some(HeaderValue::from_static("for=fuzz"))
    }

    fn attribution_name(&self) -> Option<HeaderName> {
        Some(HeaderName::from_static("x-fuzz"))
    }

    fn attribution(&self, ticket: &Ticket) -> Option<HeaderValue> {
        HeaderValue::from_str(ticket.as_str()).ok()
    }
}

/// Parses `bytes` as a request head and rewrites it both ways; panics if a hop-by-hop header survives.
///
/// Returns whether `bytes` parsed and were checked.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_rewrite(bytes: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(bytes), Ok(httparse::Status::Complete(_))) {
        return false;
    }
    let mut map = HeaderMap::new();
    for h in req.headers.iter() {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_bytes(h.value),
        ) {
            map.append(name, value);
        }
    }
    let uri = req
        .path
        .and_then(|p| p.parse::<Uri>().ok())
        .unwrap_or_else(|| Uri::from_static("/"));
    let ticket = Ticket::new("fuzz-ticket");
    for (form, chain) in [
        (TargetForm::Origin, None),
        (TargetForm::Absolute, Some(&ticket)),
    ] {
        let mut request = Request::new(());
        *request.uri_mut() = uri.clone();
        *request.headers_mut() = map.clone();
        let (mut parts, ()) = request.into_parts();
        assert!(rewrite_request(&mut parts, "origin.test", 8080, form, &FuzzHop, chain).is_ok());
        assert_eq!(parts.headers.get_all(HOST).iter().count(), 1);
        assert!(clean(&parts.headers, false));
        assert!(parts.uri.path().starts_with('/'));
        let authority = parts.uri.authority().map(|a| a.as_str());
        let chained = chain.is_some();
        assert_eq!(authority, chained.then_some("origin.test:8080"));
        assert_eq!(
            parts
                .headers
                .get_all(FORWARDED)
                .iter()
                .any(|v| v == "for=fuzz"),
            chained
        );
        let attributed: Vec<_> = parts.headers.get_all("x-fuzz").iter().collect();
        if chained {
            assert_eq!(attributed, ["fuzz-ticket"]);
        } else {
            assert!(attributed.is_empty());
        }
    }
    for method in [Method::GET, Method::HEAD] {
        let mut response = Response::new(());
        *response.headers_mut() = map.clone();
        let (mut parts, ()) = response.into_parts();
        assert!(rewrite_response(&mut parts, &method, &FuzzHop).is_ok());
        assert!(clean(&parts.headers, method == Method::HEAD));
    }
    true
}

#[cfg(feature = "fuzzing")]
fn clean(headers: &HeaderMap, head: bool) -> bool {
    HOP_BY_HOP.iter().all(|name| !headers.contains_key(*name))
        && !headers.contains_key(http::header::PROXY_AUTHORIZATION)
        && (head || !headers.contains_key(CONTENT_LENGTH))
        && headers.get_all(VIA).iter().any(|v| v == "1.1 fuzz")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seams::Ticket;

    struct TestHop;

    impl Hop for TestHop {
        fn via(&self) -> HeaderValue {
            HeaderValue::from_static("1.1 engine")
        }

        fn forwarded_for(&self) -> Option<HeaderValue> {
            None
        }

        fn attribution_name(&self) -> Option<HeaderName> {
            None
        }

        fn attribution(&self, _ticket: &Ticket) -> Option<HeaderValue> {
            None
        }
    }

    fn request(uri: &str, headers: &[(&str, &str)]) -> http::request::Parts {
        let mut b = Request::builder().uri(uri).version(Version::HTTP_10);
        for (n, v) in headers {
            b = b.header(*n, *v);
        }
        b.body(()).unwrap().into_parts().0
    }

    fn values(h: &HeaderMap, name: &str) -> Vec<String> {
        h.get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn origin_form_keeps_path_and_query() {
        for (uri, want) in [
            ("http://a.test/x/y?q=1&r", "/x/y?q=1&r"),
            ("http://a.test", "/"),
            ("http://a.test/", "/"),
            ("http://a.test?q", "/?q"),
            ("http://a.test:81/%2e/", "/%2e/"),
        ] {
            let mut p = request(uri, &[]);
            rewrite_request(&mut p, "a.test", 81, TargetForm::Origin, &TestHop, None).unwrap();
            assert_eq!(p.uri.to_string(), want, "{uri}");
            assert!(p.uri.authority().is_none());
        }
    }

    #[test]
    fn absolute_form_is_rebuilt_from_the_canonical_target() {
        for (uri, host, port, want) in [
            ("http://a.test:81/x?q", "a.test", 81, "http://a.test:81/x?q"),
            ("http://A.Test./x", "a.test", 80, "http://a.test/x"),
            ("http://a.test:80", "a.test", 80, "http://a.test/"),
            (
                "http://[2001:db8::1]:8080",
                "2001:db8::1",
                8080,
                "http://[2001:db8::1]:8080/",
            ),
        ] {
            let mut p = request(uri, &[]);
            rewrite_request(&mut p, host, port, TargetForm::Absolute, &TestHop, None).unwrap();
            assert_eq!(p.uri.to_string(), want, "{uri}");
        }
    }

    struct ChainHop;

    impl Hop for ChainHop {
        fn via(&self) -> HeaderValue {
            HeaderValue::from_static("1.1 engine")
        }

        fn forwarded_for(&self) -> Option<HeaderValue> {
            Some(HeaderValue::from_static("for=h"))
        }

        fn attribution_name(&self) -> Option<HeaderName> {
            Some(HeaderName::from_static("x-inv"))
        }

        fn attribution(&self, ticket: &Ticket) -> Option<HeaderValue> {
            HeaderValue::from_str(ticket.as_str()).ok()
        }
    }

    #[test]
    fn chain_headers_go_only_on_a_chain() {
        let client = [("x-inv", "forged"), ("forwarded", "for=c")];
        let mut p = request("http://x/", &client);
        rewrite_request(&mut p, "x", 80, TargetForm::Origin, &ChainHop, None).unwrap();
        assert_eq!(values(&p.headers, "forwarded"), vec!["for=c"]);
        assert!(values(&p.headers, "x-inv").is_empty());
        assert_eq!(values(&p.headers, "via"), vec!["1.1 engine"]);

        let mut p = request("http://x/", &client);
        let ticket = Ticket::new("t1");
        rewrite_request(
            &mut p,
            "x",
            80,
            TargetForm::Absolute,
            &ChainHop,
            Some(&ticket),
        )
        .unwrap();
        assert_eq!(values(&p.headers, "forwarded"), vec!["for=c", "for=h"]);
        assert_eq!(values(&p.headers, "x-inv"), vec!["t1"]);
        assert_eq!(values(&p.headers, "via"), vec!["1.1 engine"]);
    }

    struct Reserved(&'static str);

    impl Hop for Reserved {
        fn via(&self) -> HeaderValue {
            HeaderValue::from_static("1.1 engine")
        }

        fn forwarded_for(&self) -> Option<HeaderValue> {
            None
        }

        fn attribution_name(&self) -> Option<HeaderName> {
            Some(HeaderName::from_static(self.0))
        }

        fn attribution(&self, _ticket: &Ticket) -> Option<HeaderValue> {
            Some(HeaderValue::from_static("injected"))
        }
    }

    const RESERVED: [&str; 13] = [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "upgrade",
        "transfer-encoding",
        "content-length",
        "host",
        "via",
        "forwarded",
    ];

    #[test]
    fn framing_hop_by_hop_and_engine_names_are_reserved() {
        for name in RESERVED {
            assert!(reserved(&HeaderName::from_static(name)), "{name}");
            assert_eq!(
                attribution_name(&Reserved(name)),
                Err(HeaderName::from_static(name))
            );
        }
        for name in ["x-invocation", "content-type", "authorization"] {
            assert!(!reserved(&HeaderName::from_static(name)), "{name}");
        }
        assert_eq!(attribution_name(&TestHop), Ok(None));
        assert_eq!(
            attribution_name(&ChainHop),
            Ok(Some(HeaderName::from_static("x-inv")))
        );
    }

    #[test]
    fn a_reserved_attribution_name_is_never_inserted() {
        let ticket = Ticket::new("t1");
        for name in RESERVED {
            let mut p = request("http://x/", &[]);
            rewrite_request(
                &mut p,
                "x",
                80,
                TargetForm::Absolute,
                &Reserved(name),
                Some(&ticket),
            )
            .unwrap();
            assert!(
                !p.headers.iter().any(|(_, v)| v == "injected"),
                "{name}: {:?}",
                p.headers
            );
        }
    }

    fn full() -> HeaderMap {
        let mut map = HeaderMap::new();
        let mut i = 0;
        while let Ok(name) = HeaderName::from_bytes(format!("x-{i}").as_bytes()) {
            if map.try_insert(name, HeaderValue::from_static("v")).is_err() {
                return map;
            }
            i += 1;
        }
        unreachable!()
    }

    #[test]
    fn a_full_header_map_is_an_error_not_a_panic() {
        let mut p = request("http://x/", &[]);
        p.headers = full();
        let ticket = Ticket::new("t1");
        assert!(rewrite_request(
            &mut p,
            "x",
            80,
            TargetForm::Absolute,
            &ChainHop,
            Some(&ticket)
        )
        .is_err());
        let mut r = Response::new(()).into_parts().0;
        r.headers = full();
        assert!(rewrite_response(&mut r, &Method::GET, &TestHop).is_err());
        let mut r = Response::new(()).into_parts().0;
        assert!(rewrite_response(&mut r, &Method::GET, &TestHop).is_ok());
    }

    #[test]
    fn host_is_built_from_host_and_port() {
        for (host, port, want) in [
            ("a.test", 80, "a.test"),
            ("a.test", 8080, "a.test:8080"),
            ("::1", 80, "[::1]"),
            ("2001:db8::1", 443, "[2001:db8::1]:443"),
            ("192.0.2.1", 1, "192.0.2.1:1"),
        ] {
            let mut p = request("http://x/", &[("host", "evil.test"), ("host", "b")]);
            rewrite_request(&mut p, host, port, TargetForm::Origin, &TestHop, None).unwrap();
            assert_eq!(values(&p.headers, "host"), vec![want], "{host}");
        }
    }

    #[test]
    fn request_hop_by_hop_headers_are_removed() {
        let mut p = request(
            "http://x/",
            &[
                ("connection", "keep-alive, X-A ,x-b"),
                ("connection", "host,\u{20}x-c"),
                ("x-a", "1"),
                ("x-b", "1"),
                ("x-c", "1"),
                ("x-d", "kept"),
                ("proxy-connection", "keep-alive"),
                ("keep-alive", "5"),
                ("proxy-authorization", "Basic eA=="),
                ("proxy-authenticate", "Basic"),
                ("te", "trailers"),
                ("trailer", "x"),
                ("upgrade", "h2c"),
                ("content-length", "5"),
                ("transfer-encoding", "chunked"),
                ("via", "1.0 a"),
            ],
        );
        rewrite_request(&mut p, "x", 80, TargetForm::Origin, &TestHop, None).unwrap();
        let mut names: Vec<_> = p.headers.keys().map(|k| k.as_str().to_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["host", "via", "x-d"]);
        assert_eq!(values(&p.headers, "via"), vec!["1.0 a", "1.1 engine"]);
        assert_eq!(p.version, Version::HTTP_11);
    }

    #[test]
    fn response_hop_by_hop_headers_are_removed() {
        let response = |headers: &[(&str, &str)]| {
            let mut b = Response::builder().version(Version::HTTP_10);
            for (n, v) in headers {
                b = b.header(*n, *v);
            }
            b.body(()).unwrap().into_parts().0
        };
        let all = [
            ("connection", "x-a"),
            ("x-a", "1"),
            ("x-d", "kept"),
            ("keep-alive", "5"),
            ("proxy-connection", "close"),
            ("proxy-authenticate", "Basic"),
            ("proxy-authorization", "Basic eA=="),
            ("te", "trailers"),
            ("trailer", "x"),
            ("upgrade", "h2c"),
            ("transfer-encoding", "chunked"),
            ("content-length", "5"),
        ];
        let mut p = response(&all);
        rewrite_response(&mut p, &Method::GET, &TestHop).unwrap();
        let mut names: Vec<_> = p.headers.keys().map(|k| k.as_str().to_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["via", "x-d"]);
        assert_eq!(p.version, Version::HTTP_11);

        let mut p = response(&all);
        rewrite_response(&mut p, &Method::HEAD, &TestHop).unwrap();
        assert_eq!(values(&p.headers, "content-length"), vec!["5"]);
        assert!(!p.headers.contains_key(TRANSFER_ENCODING));
    }

    #[test]
    fn connection_tokens_that_are_not_names_are_ignored() {
        let mut p = request(
            "http://x/",
            &[("connection", ",, bad name,\t"), ("x-d", "1")],
        );
        rewrite_request(&mut p, "x", 80, TargetForm::Origin, &TestHop, None).unwrap();
        assert!(p.headers.contains_key("x-d"));
    }

    #[test]
    fn only_a_single_chunked_coding_is_accepted() {
        let map = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(TRANSFER_ENCODING, HeaderValue::from_str(v).unwrap());
            }
            h
        };
        for ok in [&[][..], &["chunked"], &["Chunked"], &[" chunked "]] {
            assert!(chunked_or_none(&map(ok)), "{ok:?}");
        }
        for bad in [
            &["gzip, chunked"][..],
            &["gzip"],
            &["chunked", "chunked"],
            &["chunked, chunked"],
            &["identity"],
            &[""],
        ] {
            assert!(!chunked_or_none(&map(bad)), "{bad:?}");
        }
    }

    fn bounds() -> crate::config::Bounds {
        crate::config::Bounds {
            head_read: std::time::Duration::from_secs(1),
            head_max_bytes: 8192,
            head_max_count: 10,
            decide: std::time::Duration::from_secs(1),
            challenges: 1,
            resolve: std::time::Duration::from_secs(1),
            connect: std::time::Duration::from_secs(1),
            chain: std::time::Duration::from_secs(1),
            upstream_head: std::time::Duration::from_secs(1),
            idle: std::time::Duration::from_secs(50),
            stall: std::time::Duration::from_secs(5),
            lifetime: std::time::Duration::from_secs(100),
            drain: std::time::Duration::from_secs(1),
            copy_buffer: 1,
            linger: std::time::Duration::from_secs(1),
            lingering: 1,
        }
    }

    struct Release(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn the_head_deadline_starts_when_the_body_is_sent() {
        let s = std::time::Duration::from_secs(1);
        let mut b = bounds();
        b.upstream_head = s * 2;
        let t0 = Instant::now();
        let c = ExchangeClock::new(t0, &b, Slot::new(()));
        assert_eq!(c.next(), t0 + s * 50);
        assert!(!c.lapse(t0 + s * 40));
        c.sent(t0 + s * 3);
        assert_eq!(c.next(), t0 + s * 5);
        c.sent(t0 + s * 4);
        assert_eq!(c.next(), t0 + s * 5);
        assert!(!c.lapse(t0 + s * 4));
        assert!(!c.is_late());
        assert!(c.lapse(t0 + s * 5));
        assert!(c.is_late());
        assert!(!c.lapse(t0 + s * 6));
        assert_eq!(c.next(), t0 + s * 50);

        let c = ExchangeClock::new(t0, &b, Slot::new(()));
        c.sent(t0);
        c.answered();
        assert!(!c.lapse(t0 + s * 9));
        assert!(!c.is_late());
        assert_eq!(c.next(), t0 + s * 50);

        b.upstream_head = std::time::Duration::MAX;
        let c = ExchangeClock::new(t0, &b, Slot::new(()));
        c.sent(t0);
        assert_eq!(c.next(), t0 + s * 50);
        assert!(!c.lapse(t0 + s * 49));
    }

    #[test]
    fn the_clock_ends_once_and_clocks_frames() {
        let b = bounds();
        let s = std::time::Duration::from_secs(1);
        let t0 = Instant::now();
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let c = ExchangeClock::new(t0, &b, Slot::new(Release(Arc::clone(&released))));
        assert_eq!(c.next(), t0 + s * 50);
        c.passed(Direction::Down, t0 + s);
        assert_eq!(c.next(), t0 + s * 6);
        assert_eq!(c.expired(t0 + s * 6), Some(Expiry::Stall(Direction::Down)));
        c.taken(Direction::Down, t0 + s * 2);
        assert_eq!(c.expired(t0 + s * 6), None);
        assert_eq!(c.next(), t0 + s * 52);
        c.passed(Direction::Up, t0 + s * 3);
        c.settled(Direction::Up);
        assert_eq!(c.expired(t0 + s * 10), None);
        assert_eq!(c.next(), t0 + s * 53);
        c.drain_by(t0 + s * 7);
        assert_eq!(c.expired(t0 + s * 7), Some(Expiry::Drain));
        assert!(!c.ended());
        assert!(!released.load(std::sync::atomic::Ordering::SeqCst));
        assert!(c.finish(CloseReason::Done));
        assert!(released.load(std::sync::atomic::Ordering::SeqCst));
        assert!(c.ended());
        assert!(!c.finish(CloseReason::PeerClosed));
        assert_eq!(c.state().end, Some(CloseReason::Done));
    }

    #[cfg(feature = "fuzzing")]
    #[test]
    fn fuzz_rewrite_takes_any_bytes() {
        for (input, checked) in [
            (&b""[..], false),
            (b"GET / HTTP/1.1\r\nHost: a", false),
            (b"\xff\xfe", false),
            (b"GET http://a.test/ HTTP/1.1\r\nProxy-Authorization: x\r\nConnection: proxy-authorization, host\r\n\r\n", true),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", true),
            (b"GET * HTTP/1.1\r\nConnection: ,,\r\n\r\n", true),
            (b"GET / HTTP/1.1\r\nX-Fuzz: forged\r\nx-fuzz: again\r\n\r\n", true),
        ] {
            assert_eq!(fuzz_rewrite(input), checked, "{input:?}");
        }
    }

    #[cfg(feature = "fuzzing")]
    #[test]
    fn clean_names_each_violation() {
        let via = |h: &mut HeaderMap| h.append(VIA, HeaderValue::from_static("1.1 fuzz"));
        let mut ok = HeaderMap::new();
        via(&mut ok);
        assert!(clean(&ok, false));
        let mut no_via = HeaderMap::new();
        no_via.insert("x-a", HeaderValue::from_static("1"));
        assert!(!clean(&no_via, false));
        for name in HOP_BY_HOP
            .iter()
            .copied()
            .chain(["proxy-authorization", "content-length"])
        {
            let mut h = ok.clone();
            h.insert(HeaderName::from_static(name), HeaderValue::from_static("1"));
            assert!(!clean(&h, false), "{name}");
        }
        let mut cl = ok.clone();
        cl.insert(CONTENT_LENGTH, HeaderValue::from_static("1"));
        assert!(clean(&cl, true));
    }
}
