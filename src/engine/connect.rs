//! The direct connect stage: literal or resolve, loop guard, screen, connect.

use std::net::{IpAddr, SocketAddr};

use http::StatusCode;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::ConnCtx;
use crate::event::Stage;
use crate::seams::Ticket;

pub(crate) struct Refusal {
    pub status: StatusCode,
    pub stage: Stage,
    pub reason: String,
}

fn refusal(status: StatusCode, stage: Stage, reason: impl Into<String>) -> Refusal {
    Refusal {
        status,
        stage,
        reason: reason.into(),
    }
}

/// Whether `target` is the listener itself: its accepted address, loopback or unspecified on its port.
fn is_loop(target: SocketAddr, local: Option<SocketAddr>) -> bool {
    let Some(local) = local else {
        return false;
    };
    let ip = target.ip().to_canonical();
    target.port() == local.port()
        && (ip == local.ip().to_canonical() || ip.is_loopback() || ip.is_unspecified())
}

pub(crate) async fn direct(
    host: &str,
    port: u16,
    ticket: &Ticket,
    ctx: &ConnCtx,
) -> Result<TcpStream, Refusal> {
    let bound = ctx.config.bounds().connect;
    match timeout(bound, attempt(host, port, ticket, ctx)).await {
        Ok(result) => result,
        Err(_) => Err(refusal(
            StatusCode::GATEWAY_TIMEOUT,
            Stage::Connect,
            "connect timed out",
        )),
    }
}

async fn attempt(
    host: &str,
    port: u16,
    ticket: &Ticket,
    ctx: &ConnCtx,
) -> Result<TcpStream, Refusal> {
    ctx.progress.reached(Stage::Connect);
    let candidates = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => {
            let bound = ctx.config.bounds().resolve;
            match timeout(bound, ctx.seams.resolver.resolve(host, port)).await {
                Ok(Ok(found)) => found,
                Ok(Err(_)) => {
                    return Err(refusal(
                        StatusCode::BAD_GATEWAY,
                        Stage::Connect,
                        "resolve failed",
                    ))
                }
                Err(_) => {
                    return Err(refusal(
                        StatusCode::GATEWAY_TIMEOUT,
                        Stage::Connect,
                        "resolve timed out",
                    ))
                }
            }
        }
    };
    let local = ctx.peer.local_addr();
    let mut first_refusal = None;
    let mut screened_in = false;
    for ip in candidates {
        let addr = SocketAddr::new(ip, port);
        ctx.progress.reached(Stage::Screen);
        let verdict = if is_loop(addr, local) {
            Err("loop".to_owned())
        } else {
            ctx.seams.screen.check(ticket, host, ip)
        };
        if let Err(reason) = verdict {
            first_refusal.get_or_insert(reason);
            continue;
        }
        screened_in = true;
        ctx.progress.reached(Stage::Connect);
        if let Ok(stream) = TcpStream::connect(addr).await {
            if stream.set_nodelay(true).is_ok() {
                return Ok(stream);
            }
        }
    }
    if screened_in {
        Err(refusal(
            StatusCode::BAD_GATEWAY,
            Stage::Connect,
            "connect failed",
        ))
    } else {
        Err(refusal(
            StatusCode::FORBIDDEN,
            Stage::Screen,
            first_refusal.unwrap_or_else(|| "no address".to_owned()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_loop_guard_covers_the_listener_port_only() {
        let local = Some(sa("192.0.2.7:3128"));
        for target in [
            "192.0.2.7:3128",
            "[::ffff:192.0.2.7]:3128",
            "127.0.0.1:3128",
            "127.9.9.9:3128",
            "[::1]:3128",
            "[::ffff:127.0.0.1]:3128",
            "0.0.0.0:3128",
            "[::]:3128",
        ] {
            assert!(is_loop(sa(target), local), "{target}");
        }
        for target in [
            "192.0.2.7:3129",
            "127.0.0.1:80",
            "[::1]:443",
            "192.0.2.8:3128",
            "198.51.100.1:3128",
        ] {
            assert!(!is_loop(sa(target), local), "{target}");
        }
        assert!(is_loop(
            sa("192.0.2.7:3128"),
            Some(sa("[::ffff:192.0.2.7]:3128"))
        ));
        assert!(!is_loop(sa("127.0.0.1:3128"), None));
    }
}
