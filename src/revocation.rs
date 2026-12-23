//! A one-shot, fail-closed signal that ends a relay.

use std::future::Future;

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

    /// Runs `work` unless the revocation has fired or fires first; it is polled before `work` on every wake.
    pub(crate) async fn unless_fired<F: Future>(
        &mut self,
        work: F,
    ) -> Result<F::Output, RevokeReason> {
        tokio::select! {
            biased;
            reason = self.fired() => Err(reason),
            done = work => Ok(done),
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
    async fn unless_fired_never_starts_work_once_fired() {
        let (tx, mut rx) = revocation();
        tx.revoke(RevokeReason::Reclaimed);
        for _ in 0..64 {
            let mut started = false;
            let out = rx.unless_fired(async { started = true }).await;
            assert_eq!(out, Err(RevokeReason::Reclaimed));
            assert!(!started);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unless_fired_cuts_work_short_and_stays_usable() {
        let (tx, mut rx) = revocation();
        assert_eq!(rx.unless_fired(async { 7 }).await, Ok(7));
        let waiting = tokio::spawn(async move {
            let out = rx
                .unless_fired(tokio::time::sleep(Duration::from_secs(3600)))
                .await;
            (out, rx)
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished());
        tx.revoke(RevokeReason::Revoked);
        let (out, mut rx) = waiting.await.unwrap();
        assert_eq!(out, Err(RevokeReason::Revoked));
        assert_eq!(rx.fired().await, RevokeReason::Revoked);
    }

    #[tokio::test(start_paused = true)]
    async fn unless_fired_on_never_runs_work() {
        let out = Revocation::never()
            .unless_fired(tokio::time::sleep(Duration::from_secs(3600)))
            .await;
        assert_eq!(out, Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn never_stays_pending() {
        let mut rx = Revocation::never();
        let res = tokio::time::timeout(Duration::from_secs(3600), rx.fired()).await;
        assert!(res.is_err());
    }
}
