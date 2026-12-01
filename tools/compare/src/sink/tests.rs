use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::fakes::Counts;

async fn start(mode: Mode) -> (SocketAddr, Counts) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counts = Counts::default();
    tokio::spawn(serve_with(listener, mode, counts.clone()));
    (addr, counts)
}

async fn nothing_within(s: &mut TcpStream, wait: Duration) {
    let mut b = [0u8; 1];
    let read = tokio::time::timeout(wait, s.read(&mut b)).await;
    assert!(read.is_err(), "the sink answered early: {read:?}");
}

async fn read_to_end(s: &mut TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).await.unwrap();
    rest
}

#[test]
fn the_read_buffer_is_64_kib() {
    assert_eq!(CHUNK, 65536);
}

#[tokio::test]
async fn half_close_answers_after_end_of_stream_then_closes() {
    let (addr, counts) = start(Mode::HalfClose).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"abc").await.unwrap();
    nothing_within(&mut s, Duration::from_millis(100)).await;
    s.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut s).await, b"k");
    assert_eq!(counts.bytes(), 3);
    assert_eq!(counts.answers(), 1);
}

#[tokio::test]
async fn framed_answers_after_the_length_without_a_close_then_again_after_end_of_stream() {
    let (addr, counts) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&5u64.to_le_bytes()).await.unwrap();
    s.write_all(b"abcd").await.unwrap();
    nothing_within(&mut s, Duration::from_millis(100)).await;
    s.write_all(b"e").await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"k");
    nothing_within(&mut s, Duration::from_millis(100)).await;
    assert_eq!(counts.answers(), 1);
    s.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut s).await, b"k");
    assert_eq!(counts.bytes(), 13);
    assert_eq!(counts.answers(), 1);
}

#[tokio::test]
async fn framed_reads_a_large_frame_across_many_reads() {
    let (addr, counts) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let len = 300 * 1024 + 7;
    s.write_all(&(len as u64).to_le_bytes()).await.unwrap();
    s.write_all(&vec![0xa5u8; len]).await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"k");
    assert_eq!(counts.bytes(), 8 + len as u64);
}

#[tokio::test]
async fn framed_bytes_after_the_frame_wait_for_end_of_stream() {
    let (addr, counts) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&1u64.to_le_bytes()).await.unwrap();
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    s.write_all(b"trailing").await.unwrap();
    s.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut s).await, b"k");
    assert_eq!(counts.bytes(), 17);
}

#[tokio::test]
async fn framed_length_zero_answers_at_once() {
    let (addr, _) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&0u64.to_le_bytes()).await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"k");
}

#[tokio::test]
async fn framed_length_of_exactly_one_tib_is_accepted() {
    let (addr, counts) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&(1u64 << 40).to_le_bytes()).await.unwrap();
    s.write_all(b"x").await.unwrap();
    nothing_within(&mut s, Duration::from_millis(100)).await;
    assert_eq!(counts.bytes(), 9);
}

#[tokio::test]
async fn framed_length_above_one_tib_closes_without_an_answer() {
    let (addr, counts) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&((1u64 << 40) + 1).to_le_bytes())
        .await
        .unwrap();
    assert_eq!(read_to_end(&mut s).await, b"");
    assert_eq!(counts.answers(), 0);
}

#[tokio::test]
async fn framed_short_length_closes_without_an_answer() {
    let (addr, counts) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&[1, 2, 3]).await.unwrap();
    s.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut s).await, b"");
    assert_eq!(counts.answers(), 0);
}

#[tokio::test]
async fn framed_end_of_stream_inside_the_frame_closes_without_an_answer() {
    let (addr, counts) = start(Mode::Framed).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&4u64.to_le_bytes()).await.unwrap();
    s.write_all(b"ab").await.unwrap();
    s.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut s).await, b"");
    assert_eq!(counts.answers(), 0);
}

#[tokio::test]
async fn a_client_that_connects_and_closes_leaves_the_sink_serving() {
    for mode in [Mode::HalfClose, Mode::Framed] {
        let (addr, counts) = start(mode).await;
        drop(TcpStream::connect(addr).await.unwrap());
        let mut s = TcpStream::connect(addr).await.unwrap();
        if mode == Mode::Framed {
            s.write_all(&0u64.to_le_bytes()).await.unwrap();
        }
        s.shutdown().await.unwrap();
        assert_eq!(&read_to_end(&mut s).await[..1], b"k");
        let dropped_client_answered = u64::from(mode == Mode::HalfClose);
        assert_eq!(counts.answers(), 1 + dropped_client_answered);
    }
}

#[tokio::test]
async fn accepted_sockets_have_nodelay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        tx.send(s).unwrap();
    });
    let _c = TcpStream::connect(addr).await.unwrap();
    let s = rx.await.unwrap();
    assert!(
        !s.nodelay().unwrap(),
        "the default must differ for this to test anything"
    );
    assert!(super::accepted(s).nodelay().unwrap());
}
