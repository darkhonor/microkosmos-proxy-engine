//! Audit events the engine emits.

use std::io;
use std::time::{Duration, SystemTime};

use http::StatusCode;

use crate::peer::Peer;
use crate::seams::{RequestKind, Ticket};

/// One audit record; it never carries secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Event {
    /// When the event occurred.
    pub at: SystemTime,
    /// The admission ticket, once one exists.
    pub ticket: Option<Ticket>,
    /// The client peer, when known.
    pub peer: Option<Peer>,
    /// The requested host and port, when known.
    pub target: Option<(String, u16)>,
    /// What happened.
    pub kind: EventKind,
}

impl Event {
    /// Builds an event, as a consumer testing its [`Audit`](crate::Audit) needs to.
    pub fn new(
        at: SystemTime,
        ticket: Option<Ticket>,
        peer: Option<Peer>,
        target: Option<(String, u16)>,
        kind: EventKind,
    ) -> Event {
        Event {
            at,
            ticket,
            peer,
            target,
            kind,
        }
    }
}

/// What an [`Event`] records.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventKind {
    /// The request was refused.
    Refused {
        /// Where it was refused.
        stage: Stage,
        /// The status sent, if any.
        status: Option<StatusCode>,
        /// The refusal reason.
        reason: String,
    },
    /// The client was challenged for credentials.
    Challenged,
    /// An upstream connection was established.
    Opened {
        /// Tunnel or forward.
        kind: RequestKind,
        /// Direct or chained.
        route: RouteKind,
    },
    /// A relay ended.
    Closed {
        /// Bytes relayed client to upstream.
        bytes_up: u64,
        /// Bytes relayed upstream to client.
        bytes_down: u64,
        /// How long the relay lasted.
        duration: Duration,
        /// Why it ended.
        reason: CloseReason,
    },
    /// Accepting a connection failed.
    AcceptFailed {
        /// The I/O error kind.
        kind: io::ErrorKind,
    },
}

/// The stage at which a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// Per-peer capacity.
    PeerCapacity,
    /// Request head parsing.
    Head,
    /// Method check.
    Method,
    /// Policy decision.
    Policy,
    /// Admission capacity.
    Capacity,
    /// Address screening.
    Screen,
    /// Upstream connect.
    Connect,
    /// Chained-proxy handshake.
    Chain,
}

/// Whether a route went direct or through an upstream proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteKind {
    /// Direct to the target.
    Direct,
    /// Through an upstream proxy.
    Chain,
}

/// A relay direction; `Up` is client to upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Client to upstream.
    Up,
    /// Upstream to client.
    Down,
}

/// Why a relay ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    /// Both directions finished.
    Done,
    /// The client closed.
    PeerClosed,
    /// The upstream closed.
    UpstreamClosed,
    /// The idle bound elapsed.
    Idle,
    /// One direction stalled.
    Stall(Direction),
    /// The lifetime bound elapsed.
    Lifetime,
    /// The grant was revoked.
    Revoked,
    /// The capacity was reclaimed.
    Reclaimed,
    /// The engine shut down.
    Shutdown,
    /// The connection task panicked.
    Panicked,
    /// An I/O error ended it.
    Io(io::ErrorKind),
}
