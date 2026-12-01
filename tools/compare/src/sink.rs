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
mod tests;
