//! The three binaries, run as processes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Output, Stdio};

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `program` and returns the address from its first stderr line, `<what> on <addr>`.
fn start(program: &str, args: &[&str]) -> (Running, SocketAddr) {
    let mut child = Command::new(program)
        .args(args)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line.trim().rsplit(' ').next().unwrap().parse().unwrap();
    (Running(child), addr)
}

fn output(program: &str, args: &[&str]) -> Output {
    Command::new(program).args(args).output().unwrap()
}

fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).unwrap(), 1);
        head.push(b[0]);
    }
    String::from_utf8(head).unwrap()
}

#[test]
fn xb_sink_and_xb_engine_carry_a_framed_exchange() {
    let (_sink, origin) = start(env!("CARGO_BIN_EXE_xb-sink"), &["127.0.0.1:0", "framed"]);
    let (_engine, proxy) = start(env!("CARGO_BIN_EXE_xb-engine"), &["127.0.0.1:0"]);
    let mut s = TcpStream::connect(proxy).unwrap();
    write!(s, "CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n").unwrap();
    assert!(read_head(&mut s).starts_with("HTTP/1.1 200"));
    s.write_all(&1u64.to_le_bytes()).unwrap();
    s.write_all(b"x").unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"k");
}

#[test]
fn xb_sink_defaults_to_half_close() {
    let (_sink, origin) = start(env!("CARGO_BIN_EXE_xb-sink"), &["127.0.0.1:0"]);
    let mut s = TcpStream::connect(origin).unwrap();
    s.write_all(b"x").unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"k");
}

#[test]
fn bad_arguments_print_the_usage_and_fail() {
    for (program, args, usage) in [
        (env!("CARGO_BIN_EXE_xb-load"), &[][..], "usage: xb-load"),
        (
            env!("CARGO_BIN_EXE_xb-sink"),
            &["127.0.0.1:0", "frame"][..],
            "usage: xb-sink",
        ),
        (
            env!("CARGO_BIN_EXE_xb-engine"),
            &["127.0.0.1:0", "x"][..],
            "usage: xb-engine",
        ),
    ] {
        let out = output(program, args);
        assert!(!out.status.success(), "{program}");
        assert!(out.stdout.is_empty(), "{program}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(usage), "{program}: {stderr}");
    }
}

#[test]
fn xb_load_reports_a_failed_case_on_stderr() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = closed.local_addr().unwrap().to_string();
    drop(closed);
    let out = output(env!("CARGO_BIN_EXE_xb-load"), &["--framed", &origin]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.starts_with("xb-load: case (a)"), "{stderr}");
}
