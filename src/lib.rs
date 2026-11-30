//! An HTTP/1.1 forward-proxy engine with injected policy, resolution, screening, audit and credential seams.

#![forbid(unsafe_code)]

mod config;
mod credential;
mod discipline;
mod engine;
mod event;
mod peer;
mod revocation;
mod seams;
mod tunnel;

pub use config::{Bounds, ConfigError, EngineConfig, UpstreamProxy};
pub use credential::Credential;
pub use discipline::{
    rearm_at, Capacity, CountingCapacity, CountingCaps, Deadlines, Drain, DrainSignal, Expiry, Slot,
};
#[cfg(feature = "fuzzing")]
pub use engine::{fuzz_classify, fuzz_rewrite};
pub use engine::{Engine, Seams};
pub use event::{CloseReason, Direction, Event, EventKind, RouteKind, Stage};
pub use peer::{Acceptor, Peer, PeerAddr, TcpAcceptor};
pub use revocation::{revocation, Revocation, RevokeReason, Revoker};
pub use seams::{
    Admission, Audit, BoxFuture, CapacityKey, Decision, Hop, Policy, ProxyCredential, ProxyRequest,
    PublicOnly, RequestKind, Resolver, Route, Screen, SystemResolver, Ticket, UpstreamId,
};
