//! Real clients against the engine, on loopback.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::process::{Command, Output};

use common::*;
use microkosmos_proxy_engine::{Decision, EventKind, PeerAddr, RequestKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn have(tool: &str) -> bool {
    have_with(
        tool,
        std::env::var("INTEROP_REQUIRE").is_ok_and(|v| v == "1"),
    )
}

/// Whether `tool` runs; a missing tool skips its test, or fails it when `required`.
fn have_with(tool: &str, required: bool) -> bool {
    let ok = Command::new(tool)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(
        ok || !required,
        "`{tool}` is not installed and INTEROP_REQUIRE=1"
    );
    if !ok {
        eprintln!("skipping: `{tool}` is not installed");
    }
    ok
}

#[test]
fn a_missing_tool_skips() {
    assert!(!have_with("microkosmos-no-such-tool", false));
}

#[test]
#[should_panic(expected = "INTEROP_REQUIRE=1")]
fn a_missing_tool_fails_when_required() {
    have_with("microkosmos-no-such-tool", true);
}

fn clean(cmd: &mut Command) -> &mut Command {
    for var in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
}

async fn run(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || clean(&mut cmd).output().unwrap())
        .await
        .unwrap()
}

/// A plain-HTTP origin: `/repo.git/info/refs` is a dumb-HTTP ref advertisement, everything else says "origin-body".
async fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let target = head.split(' ').nth(1).unwrap_or("");
                let body = if target.contains("/info/refs") {
                    format!("{SHA}\trefs/heads/main\n")
                } else {
                    "origin-body".to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

fn curl(proxy: SocketAddr, origin: SocketAddr, args: &[&str]) -> Command {
    let mut c = Command::new("curl");
    c.args(["-sS", "--max-time", "10", "--proxy"])
        .arg(format!("http://{proxy}"))
        .args(args)
        .arg(format!("http://{origin}/x"));
    c
}

#[tokio::test]
async fn curl_tunnels_and_forwards() {
    if !have("curl") {
        return;
    }
    let h = harness(Opts::default()).await;
    let origin = origin().await;

    let out = run(curl(h.addr, origin, &["-p"])).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"origin-body");

    let out = run(curl(h.addr, origin, &[])).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"origin-body");

    let seen = h.policy.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].kind, RequestKind::Tunnel);
    assert_eq!(seen[1].kind, RequestKind::Forward);
    assert!(seen.iter().all(|s| s.port == origin.port()));
}

#[tokio::test]
async fn curl_answers_the_407_challenge() {
    if !have("curl") {
        return;
    }
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![
            Decision::Challenge {
                realm: "maknae".into(),
            },
            admit("t"),
        ]),
        ..Opts::default()
    })
    .await;
    let origin = origin().await;

    let out = run(curl(
        h.addr,
        origin,
        &["-p", "--proxy-user", "maknae:token", "--proxy-anyauth"],
    ))
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"origin-body");

    let seen = h.policy.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].user.is_none());
    assert_eq!(seen[1].user.as_deref(), Some("maknae"));
    assert_eq!(seen[1].password.as_deref(), Some(&b"token"[..]));
}

fn remote_port(peer: &microkosmos_proxy_engine::Peer) -> u16 {
    match peer.addr() {
        PeerAddr::Tcp { remote, .. } => remote.port(),
        _ => 0,
    }
}

#[tokio::test]
async fn git_uses_the_proxy_with_anyauth() {
    if !have("git") {
        return;
    }
    let h = harness(Opts {
        policy: ScriptedPolicy::new(vec![
            Decision::Challenge {
                realm: "maknae".into(),
            },
            admit("t"),
        ]),
        ..Opts::default()
    })
    .await;
    let origin = origin().await;

    let mut git = Command::new("git");
    git.arg("-c")
        .arg(format!("http.proxy=http://maknae:token@{}", h.addr))
        .args(["-c", "http.proxyAuthMethod=anyauth", "ls-remote"])
        .arg(format!("http://{origin}/repo.git"));
    let out = run(git).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!("{SHA}\trefs/heads/main")),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let opened = h
        .audit
        .wait_for("Opened", |e| matches!(e.kind, EventKind::Opened { .. }))
        .await;
    let challenged = h
        .audit
        .wait_for("Challenged", |e| e.kind == EventKind::Challenged)
        .await;
    assert_eq!(
        remote_port(challenged.peer.as_ref().unwrap()),
        remote_port(opened.peer.as_ref().unwrap())
    );
    assert!(h
        .policy
        .seen()
        .iter()
        .any(|s| s.user.as_deref() == Some("maknae")));
}
