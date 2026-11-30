//! A one-shot, fail-closed signal that ends a relay.

use tokio::sync::watch;

/// Why a relay was told to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeReason {
    /// The grant was withdrawn.
    Revoked,
    /// The capacity was taken back.
    Reclaimed,
}

/// The sending half; dropping it unfired revokes.
#[derive(Debug)]
pub struct Revoker {
    tx: watch::Sender<Option<RevokeReason>>,
}

/// The receiving half held by a relay.
#[derive(Clone, Debug)]
pub struct Revocation {
    rx: Option<watch::Receiver<Option<RevokeReason>>>,
}

/// Creates a linked [`Revoker`] and [`Revocation`].
pub fn revocation() -> (Revoker, Revocation) {
    let (tx, rx) = watch::channel(None);
    (Revoker { tx }, Revocation { rx: Some(rx) })
}

impl Revoker {
    /// Fires with `reason`; the first reason wins.
    pub fn revoke(&self, reason: RevokeReason) {
        self.tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(reason);
                true
            } else {
                false
            }
        });
    }
}

impl Drop for Revoker {
    fn drop(&mut self) {
        self.revoke(RevokeReason::Revoked);
    }
}

impl Revocation {
    /// A revocation that never fires.
    pub fn never() -> Revocation {
        Revocation { rx: None }
    }

    /// Resolves once with the reason; cancel-safe.
    pub async fn fired(&mut self) -> RevokeReason {
        let Some(rx) = self.rx.as_mut() else {
            return std::future::pending().await;
        };
        loop {
            if let Some(reason) = *rx.borrow_and_update() {
                return reason;
            }
            if rx.changed().await.is_err() {
                return RevokeReason::Revoked;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn revoke_fires_with_its_reason() {
        for reason in [RevokeReason::Revoked, RevokeReason::Reclaimed] {
            let (tx, mut rx) = revocation();
            tx.revoke(reason);
            assert_eq!(rx.fired().await, reason);
            assert_eq!(rx.fired().await, reason);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_reason_wins() {
        let (tx, mut rx) = revocation();
        tx.revoke(RevokeReason::Reclaimed);
        tx.revoke(RevokeReason::Revoked);
        assert_eq!(rx.fired().await, RevokeReason::Reclaimed);
        drop(tx);
        assert_eq!(rx.fired().await, RevokeReason::Reclaimed);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_revoker_fires_revoked() {
        let (tx, mut rx) = revocation();
        let waiter = tokio::spawn(async move { rx.fired().await });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiter.is_finished());
        drop(tx);
        assert_eq!(waiter.await.unwrap(), RevokeReason::Revoked);
    }

    #[tokio::test(start_paused = true)]
    async fn never_stays_pending() {
        let mut rx = Revocation::never();
        let res = tokio::time::timeout(Duration::from_secs(3600), rx.fired()).await;
        assert!(res.is_err());
    }
}
