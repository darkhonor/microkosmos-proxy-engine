//! Out-of-process `CONNECT` benchmark harness: the comparison of the engine with NGINX and Squid in
//! `docs/benchmarks.md`.
//!
//! Three programs, each its own process: `xb-sink` (the origin, [`sink`]), `xb-engine` (the engine
//! as `benches/connect.rs` builds it, [`engine`]) and `xb-load` (cases (a) to (d), [`load`]).
//! `run.sh` drives them against each proxy.
//!
//! # The measurement contract
//!
//! These behaviours are what the recorded figures measured. A change to any of them is a change to
//! what is measured, and needs a fresh A/B against the previous build.
//!
//! - Each program runs under `#[tokio::main]` with the default worker count.
//! - Every client socket and every socket the sink accepts has `TCP_NODELAY`.
//! - The `CONNECT` reply is read one byte at a time until `\r\n\r\n`; `HTTP/1.1 200` and
//!   `HTTP/1.0 200` open the tunnel.
//! - A one-byte exchange: framed, the 8-byte length and the payload byte are two writes;
//!   half-close, the byte is written and the socket shut down. Then one byte is read, and the
//!   socket is dropped.
//! - Bulk: 64 KiB writes; framed writes the length first; half-close shuts down after the last
//!   chunk; then the one-byte answer is read. The socket of (b) stays open until the run ends.
//! - The sink reads into a 64 KiB buffer. Half-close: it reads to end-of-stream, writes `k` and
//!   shuts down. Framed: it reads the 8-byte length and exactly that many bytes and writes `k`,
//!   then reads to end-of-stream, writes `k` again and shuts down; the second write makes the
//!   client's teardown an RST rather than a `TIME_WAIT`.
//! - Clocks: (a) and (d) time each exchange from before `connect` to after the answer; (b) from
//!   before `connect` to after the answer; (c) from after every tunnel is open to after every
//!   answer. 200 untimed warm-up exchanges precede (a); (d) runs after (c).
//! - Figures: (b) and (c) are payload GiB over elapsed seconds; (d) is exchanges over one wall
//!   clock across all workers.
//! - Each case runs under one watchdog ([`load::Scale::case_timeout`]) armed around the whole
//!   case, outside its clock; no operation has its own timeout.

pub mod cli;
pub mod engine;
#[cfg(test)]
mod fakes;
pub mod load;
pub mod sink;
