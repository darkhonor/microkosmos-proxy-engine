//! The client-facing stream: whether hyper has written bytes it has not yet flushed, and since when.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use super::forward::{conclude, ExchangeClock};
use super::ConnCtx;
use crate::event::CloseReason;

/// Delivery state of one connection's responses.
#[derive(Default)]
pub(crate) struct Delivery {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    since: Option<Instant>,
    awaiting: Option<Arc<ExchangeClock>>,
}

impl Delivery {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wrote(&self, progressed: bool, now: Instant) {
        let mut s = self.state();
        if progressed || s.since.is_none() {
            s.since = Some(now);
        }
    }

    fn flushed(&self) -> Option<Arc<ExchangeClock>> {
        let mut s = self.state();
        s.since = None;
        s.awaiting.take()
    }

    /// The exchange whose body has ended concludes `Done` at the next completed flush.
    pub(crate) fn await_flush(&self, clock: Arc<ExchangeClock>) {
        self.state().awaiting = Some(clock);
    }

    /// When unflushed bytes have waited `stall` without a write making progress; `None` if nothing is unflushed.
    pub(crate) fn deadline(&self, stall: Duration) -> Option<Instant> {
        self.state().since.and_then(|at| at.checked_add(stall))
    }
}

/// Wraps the client stream handed to hyper, reporting writes and flushes to the connection's [`Delivery`].
pub(crate) struct Wire<S> {
    pub inner: S,
    pub ctx: ConnCtx,
}

impl<S> Wire<S> {
    fn wrote(&self, polled: &Poll<io::Result<usize>>, len: usize) {
        if len == 0 {
            return;
        }
        let progressed = matches!(polled, Poll::Ready(Ok(n)) if *n > 0);
        self.ctx.delivery.wrote(progressed, Instant::now());
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Wire<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.ctx.progress.heard();
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Wire<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.wrote(&polled, buf.len());
        polled
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(&polled, bufs.iter().map(|b| b.len()).sum());
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        if let Poll::Ready(Ok(())) = polled {
            if let Some(clock) = self.ctx.delivery.flushed() {
                conclude(&self.ctx, &clock, CloseReason::Done);
            }
        }
        polled
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stall_clock_runs_only_while_bytes_are_unflushed() {
        let s = Duration::from_secs(1);
        let d = Delivery::default();
        let t0 = Instant::now();
        assert_eq!(d.deadline(s), None);
        d.wrote(false, t0);
        assert_eq!(d.deadline(s), Some(t0 + s));
        d.wrote(false, t0 + s / 2);
        assert_eq!(d.deadline(s), Some(t0 + s));
        d.wrote(true, t0 + s / 2);
        assert_eq!(d.deadline(s), Some(t0 + s + s / 2));
        assert!(d.flushed().is_none());
        assert_eq!(d.deadline(s), None);
        d.wrote(false, t0 + s * 5);
        assert_eq!(d.deadline(s), Some(t0 + s * 6));
        assert_eq!(d.deadline(Duration::MAX), None);
    }
}
