//! The drain broadcaster: one start, seen by every holder of a signal.

use tokio::sync::watch;

/// Starts a drain; every [`DrainSignal`] sees it.
#[derive(Debug)]
pub struct Drain {
    tx: watch::Sender<bool>,
}

/// A handle that observes a [`Drain`].
#[derive(Clone, Debug)]
pub struct DrainSignal {
    rx: watch::Receiver<bool>,
}

impl Drain {
    /// A drain that has not started.
    pub fn new() -> Self {
        Self {
            tx: watch::channel(false).0,
        }
    }

    /// A signal for this drain, started already if the drain has.
    pub fn signal(&self) -> DrainSignal {
        DrainSignal {
            rx: self.tx.subscribe(),
        }
    }

    /// Starts the drain; calling it again changes nothing.
    pub fn start(&self) {
        self.tx.send_replace(true);
    }
}

impl Default for Drain {
    fn default() -> Self {
        Self::new()
    }
}

impl DrainSignal {
    /// Whether the drain has started; a dropped [`Drain`] counts as started.
    pub fn is_started(&self) -> bool {
        *self.rx.borrow() || self.rx.has_changed().is_err()
    }

    /// Resolves once the drain has started or been dropped, at once if it already has.
    pub async fn started(&mut self) {
        let _ = self.rx.wait_for(|started| *started).await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn drain_start_is_seen_by_every_signal() {
        let drain = Drain::new();
        let (mut a, mut b) = (drain.signal(), drain.signal());
        assert!(!a.is_started() && !b.is_started());
        let wait_a = tokio::spawn(async move {
            a.started().await;
            a.is_started()
        });
        let wait_b = tokio::spawn(async move {
            b.started().await;
            b.is_started()
        });
        tokio::task::yield_now().await;
        drain.start();
        assert!(wait_a.await.unwrap_or(false));
        assert!(wait_b.await.unwrap_or(false));
    }

    #[tokio::test]
    async fn started_stays_pending_until_start() {
        let drain = Drain::new();
        let mut s = drain.signal();
        let pending = tokio::time::timeout(Duration::from_millis(20), s.started()).await;
        assert!(pending.is_err());
        assert!(!s.is_started());
    }

    #[tokio::test]
    async fn a_dropped_drain_counts_as_started() {
        let drain = Drain::new();
        let mut s = drain.signal();
        assert!(!s.is_started());
        drop(drain);
        s.started().await;
        assert!(s.is_started());
    }

    #[tokio::test]
    async fn drain_start_is_idempotent() {
        let drain = Drain::new();
        let mut s = drain.signal();
        drain.start();
        drain.start();
        assert!(s.is_started());
        s.started().await;
        assert!(s.is_started());
    }

    #[tokio::test]
    async fn a_signal_made_after_start_is_started() {
        let drain = Drain::new();
        drain.start();
        let mut late = drain.signal();
        assert!(late.is_started());
        late.started().await;
        assert!(late.clone().is_started());
    }
}
