//! RAII capacity slots and the counting implementation.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::peer::{Peer, PeerAddr};
use crate::seams::CapacityKey;

/// A held unit of capacity; dropping it releases the capacity.
pub struct Slot {
    _guard: Box<dyn Send + Sync>,
}

impl Slot {
    /// Wraps `guard`, which is dropped with the slot.
    pub fn new(guard: impl Send + Sync + 'static) -> Slot {
        Slot {
            _guard: Box::new(guard),
        }
    }
}

impl fmt::Debug for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Slot")
    }
}

/// Admits peers before authentication and keys after it.
pub trait Capacity: Send + Sync + 'static {
    /// A slot for `peer`, or `None` when the peer is over capacity.
    fn admit_peer(&self, peer: &Peer) -> Option<Slot>;

    /// A slot for `key`, or `None` when the key or the total is over capacity.
    fn admit(&self, key: &CapacityKey) -> Option<Slot>;
}

/// The limits of a [`CountingCapacity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountingCaps {
    /// Peers admitted at once.
    pub peer_total: u64,
    /// Peers admitted at once from one IP address; `None` is unlimited.
    pub per_peer_ip: Option<u64>,
    /// Keyed slots held at once.
    pub total: u64,
    /// Keyed slots held at once under one key.
    pub per_key: u64,
}

#[derive(Debug, Default)]
struct Counts {
    peers: u64,
    peer_ips: HashMap<IpAddr, u64>,
    admitted: u64,
    keys: HashMap<CapacityKey, u64>,
}

/// A [`Capacity`] that counts held slots against fixed limits.
pub struct CountingCapacity {
    inner: Arc<Shared>,
}

struct Shared {
    caps: CountingCaps,
    counts: Mutex<Counts>,
}

struct PeerGuard {
    shared: Arc<Shared>,
    ip: Option<IpAddr>,
}

struct KeyGuard {
    shared: Arc<Shared>,
    key: CapacityKey,
}

fn peer_ip(peer: &Peer) -> Option<IpAddr> {
    match peer.addr() {
        PeerAddr::Tcp { remote, .. } => Some(remote.ip().to_canonical()),
    }
}

impl fmt::Debug for CountingCapacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = self
            .inner
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("CountingCapacity")
            .field("caps", &self.inner.caps)
            .field("peers", &c.peers)
            .field("admitted", &c.admitted)
            .field("keys_held", &c.keys.len())
            .field("peer_ips_held", &c.peer_ips.len())
            .finish()
    }
}

impl Shared {
    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl CountingCapacity {
    /// A counter with `caps`.
    pub fn new(caps: CountingCaps) -> Arc<CountingCapacity> {
        Arc::new(CountingCapacity {
            inner: Arc::new(Shared {
                caps,
                counts: Mutex::new(Counts::default()),
            }),
        })
    }

    /// Peers currently admitted.
    pub fn peers(&self) -> u64 {
        self.inner.counts().peers
    }

    /// Keyed slots currently held.
    pub fn admitted(&self) -> u64 {
        self.inner.counts().admitted
    }

    /// Distinct keys with a held slot.
    pub fn keys_held(&self) -> usize {
        self.inner.counts().keys.len()
    }

    /// Distinct peer IPs with a held slot.
    pub fn peer_ips_held(&self) -> usize {
        self.inner.counts().peer_ips.len()
    }

    fn take_peer(&self, ip: Option<IpAddr>) -> Option<Slot> {
        let shared = &self.inner;
        let mut c = shared.counts();
        if c.peers >= shared.caps.peer_total {
            return None;
        }
        let limited = ip.zip(shared.caps.per_peer_ip);
        if let Some((ip, max)) = limited {
            if c.peer_ips.get(&ip).copied().unwrap_or(0) >= max {
                return None;
            }
        }
        c.peers += 1;
        if let Some((ip, _)) = limited {
            *c.peer_ips.entry(ip).or_insert(0) += 1;
        }
        Some(Slot::new(PeerGuard {
            shared: Arc::clone(shared),
            ip: limited.map(|(ip, _)| ip),
        }))
    }

    fn take_key(&self, key: &CapacityKey) -> Option<Slot> {
        let shared = &self.inner;
        let mut c = shared.counts();
        if c.admitted >= shared.caps.total
            || c.keys.get(key).copied().unwrap_or(0) >= shared.caps.per_key
        {
            return None;
        }
        c.admitted += 1;
        *c.keys.entry(key.clone()).or_insert(0) += 1;
        Some(Slot::new(KeyGuard {
            shared: Arc::clone(shared),
            key: key.clone(),
        }))
    }
}

impl Capacity for CountingCapacity {
    fn admit_peer(&self, peer: &Peer) -> Option<Slot> {
        self.take_peer(peer_ip(peer))
    }

    fn admit(&self, key: &CapacityKey) -> Option<Slot> {
        self.take_key(key)
    }
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        let mut c = self.shared.counts();
        c.peers = c.peers.saturating_sub(1);
        if let Some(ip) = self.ip {
            if let Some(n) = c.peer_ips.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    c.peer_ips.remove(&ip);
                }
            }
        }
    }
}

impl Drop for KeyGuard {
    fn drop(&mut self) {
        let mut c = self.shared.counts();
        c.admitted = c.admitted.saturating_sub(1);
        if let Some(n) = c.keys.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                c.keys.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn peer(ip: &str) -> Peer {
        let remote = SocketAddr::new(ip.parse().unwrap(), 5000);
        let local: SocketAddr = "127.0.0.1:3128".parse().unwrap();
        Peer::new(PeerAddr::Tcp { local, remote })
    }

    fn caps(peer_total: u64, per_peer_ip: Option<u64>, total: u64, per_key: u64) -> CountingCaps {
        CountingCaps {
            peer_total,
            per_peer_ip,
            total,
            per_key,
        }
    }

    #[test]
    fn peer_total_refuses_the_next_peer() {
        let c = CountingCapacity::new(caps(2, None, 9, 9));
        let _a = c.admit_peer(&peer("192.0.2.1")).unwrap();
        let _b = c.admit_peer(&peer("192.0.2.2")).unwrap();
        assert!(c.admit_peer(&peer("192.0.2.3")).is_none());
        assert_eq!(c.peers(), 2);
    }

    #[test]
    fn per_peer_ip_refuses_only_that_ip() {
        let c = CountingCapacity::new(caps(9, Some(1), 9, 9));
        let _a = c.admit_peer(&peer("192.0.2.1")).unwrap();
        assert!(c.admit_peer(&peer("192.0.2.1")).is_none());
        assert!(c.admit_peer(&peer("::ffff:192.0.2.1")).is_none());
        let _b = c.admit_peer(&peer("192.0.2.2")).unwrap();
        assert_eq!(c.peer_ips_held(), 2);
    }

    #[test]
    fn per_peer_ip_none_is_unlimited() {
        let c = CountingCapacity::new(caps(9, None, 9, 9));
        let held: Vec<_> = (0..5)
            .map(|_| c.admit_peer(&peer("192.0.2.1")).unwrap())
            .collect();
        assert_eq!(c.peers(), 5);
        assert_eq!(c.peer_ips_held(), 0);
        drop(held);
        assert_eq!(c.peers(), 0);
    }

    #[test]
    fn total_and_per_key_both_bound_admit() {
        let c = CountingCapacity::new(caps(9, None, 3, 2));
        let a = CapacityKey::new("a");
        let b = CapacityKey::new("b");
        let _a1 = c.admit(&a).unwrap();
        let _a2 = c.admit(&a).unwrap();
        assert!(c.admit(&a).is_none());
        let _b1 = c.admit(&b).unwrap();
        assert!(c.admit(&b).is_none());
        assert_eq!(c.admitted(), 3);
        assert_eq!(c.keys_held(), 2);
    }

    #[test]
    fn a_full_peer_ip_does_not_consume_the_total() {
        let c = CountingCapacity::new(caps(2, Some(1), 9, 9));
        let _a = c.admit_peer(&peer("192.0.2.1")).unwrap();
        assert!(c.admit_peer(&peer("192.0.2.1")).is_none());
        assert_eq!(c.peers(), 1);
        let _b = c.admit_peer(&peer("192.0.2.2")).unwrap();
    }

    #[test]
    fn dropping_a_slot_releases_it() {
        let c = CountingCapacity::new(caps(9, Some(9), 9, 9));
        let p = c.admit_peer(&peer("192.0.2.1")).unwrap();
        let k = c.admit(&CapacityKey::new("a")).unwrap();
        assert_eq!((c.peers(), c.admitted()), (1, 1));
        drop(p);
        drop(k);
        assert_eq!(c.peers(), 0);
        assert_eq!(c.admitted(), 0);
        assert_eq!(c.keys_held(), 0);
        assert_eq!(c.peer_ips_held(), 0);
    }

    #[cfg(panic = "unwind")]
    #[tokio::test]
    async fn a_slot_dropped_during_unwind_is_released() {
        let c = CountingCapacity::new(caps(9, None, 9, 9));
        let slot = c.admit(&CapacityKey::new("a")).unwrap();
        let task = tokio::spawn(async move {
            let _held = slot;
            panic!("task panics holding a slot");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert_eq!(c.admitted(), 0);
    }

    #[test]
    fn slot_drops_its_guard() {
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let slot = Slot::new(Flag(Arc::clone(&dropped)));
        assert!(!dropped.load(Ordering::SeqCst));
        drop(slot);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn slot_debug_names_the_type() {
        assert_eq!(format!("{:?}", Slot::new(())), "Slot");
    }

    #[test]
    fn it_coerces_to_a_trait_object() {
        let c = CountingCapacity::new(caps(9, None, 9, 9));
        let d: Arc<dyn Capacity> = c.clone();
        let _s = d.admit(&CapacityKey::new("a")).unwrap();
        let _p = d.admit_peer(&peer("192.0.2.1")).unwrap();
        assert_eq!((c.admitted(), c.peers()), (1, 1));
    }

    #[test]
    fn debug_shows_counts_never_keys_or_ips() {
        let c = CountingCapacity::new(caps(9, Some(9), 9, 9));
        let _s = c.admit(&CapacityKey::new("secret-identity")).unwrap();
        let _p = c.admit_peer(&peer("192.0.2.77")).unwrap();
        let out = format!("{c:?}");
        assert!(!out.contains("secret-identity") && !out.contains("192.0.2.77"));
        assert!(out.contains("admitted: 1") && out.contains("peers: 1"));
    }

    #[test]
    fn a_poisoned_lock_still_counts() {
        let c = CountingCapacity::new(caps(9, None, 9, 9));
        let c2 = Arc::clone(&c);
        let _ = std::thread::spawn(move || {
            let _g = c2.inner.counts.lock().unwrap();
            panic!("poison");
        })
        .join();
        let s = c.admit(&CapacityKey::new("a")).unwrap();
        assert_eq!(c.admitted(), 1);
        drop(s);
        assert_eq!(c.admitted(), 0);
    }
}
