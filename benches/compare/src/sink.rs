//! The sink origin: reads what it is sent, then answers one byte.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How the sink knows an exchange is complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The client half-closes; the sink answers on end-of-stream.
    HalfClose,
    /// The client sends an 8-byte little-endian length first; the sink answers once it has read
    /// that many bytes, then answers again on end-of-stream.
    Framed,
}

/// Serves `listener` until the process ends.
pub async fn serve(listener: TcpListener, mode: Mode) -> io::Result<()> {
    serve_with(listener, mode, NoCount).await
}

pub(crate) trait Counter: Clone + Send + Sync + 'static {
    fn read(&self, n: usize);
    fn answered(&self);
}

#[derive(Clone, Copy)]
pub(crate) struct NoCount;

impl Counter for NoCount {
    fn read(&self, _n: usize) {}
    fn answered(&self) {}
}

const CHUNK: usize = 64 * 1024;
const MAX_FRAME: u64 = 1 << 40;
const ANSWER: &[u8] = b"k";

pub(crate) async fn serve_with<C: Counter>(
    listener: TcpListener,
    mode: Mode,
    counter: C,
) -> io::Result<()> {
    loop {
        let s = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        tokio::spawn(answer(accepted(s), mode, counter.clone()));
    }
}

fn accepted(s: TcpStream) -> TcpStream {
    let _ = s.set_nodelay(true);
    s
}

async fn answer<C: Counter>(mut s: TcpStream, mode: Mode, counter: C) {
    let mut buf = vec![0u8; CHUNK];
    if mode == Mode::Framed {
        let mut len = [0u8; 8];
        if s.read_exact(&mut len).await.is_err() {
            return;
        }
        counter.read(len.len());
        let mut left = u64::from_le_bytes(len);
        if left > MAX_FRAME {
            return;
        }
        while left > 0 {
            let want = left.min(CHUNK as u64) as usize;
            match s.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    counter.read(n);
                    left -= n as u64;
                }
            }
        }
        if s.write_all(ANSWER).await.is_ok() {
            counter.answered();
        }
    }
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => counter.read(n),
        }
    }
    let tail = s.write_all(ANSWER).await;
    if mode == Mode::HalfClose && tail.is_ok() {
        counter.answered();
    }
    let _ = s.shutdown().await;
}

#[cfg(test)]
pub(crate) mod counts {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use super::Counter;

    #[derive(Clone, Default)]
    pub(crate) struct Counts(Arc<[AtomicU64; 2]>);

    impl Counts {
        pub(crate) fn bytes(&self) -> u64 {
            self.0[0].load(Ordering::SeqCst)
        }

        pub(crate) fn answers(&self) -> u64 {
            self.0[1].load(Ordering::SeqCst)
        }
    }

    impl Counter for Counts {
        fn read(&self, n: usize) {
            self.0[0].fetch_add(n as u64, Ordering::SeqCst);
        }

        fn answered(&self) {
            self.0[1].fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::counts::Counts;
    use super::*;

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
}
