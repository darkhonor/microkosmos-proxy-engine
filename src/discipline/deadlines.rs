//! The deadline set one tunnel or exchange runs under.

use std::time::Duration;

use tokio::time::Instant;

use crate::event::Direction;

/// Which deadline fired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    /// No payload byte moved for the idle period.
    Idle,
    /// A direction held unwritten bytes for the stall period without a write making progress.
    Stall(Direction),
    /// The exchange outlived its lifetime.
    Lifetime,
    /// The drain deadline passed.
    Drain,
}

/// Idle, per-direction stall, lifetime and drain deadlines; pure, owning no timer.
#[derive(Clone, Debug)]
pub struct Deadlines {
    idle: Duration,
    stall: Duration,
    far: Instant,
    idle_at: Instant,
    lifetime_at: Instant,
    drain_at: Option<Instant>,
    stall_up: Option<Instant>,
    stall_down: Option<Instant>,
}

/// `deadline`, or at least 1 ms ahead of `now` if it is not later, so a fire with nothing expired cannot spin.
pub fn rearm_at(deadline: Instant, now: Instant) -> Instant {
    deadline.max(now + Duration::from_millis(1))
}

impl Deadlines {
    /// Starts the idle and lifetime clocks at `start`.
    pub fn new(start: Instant, idle: Duration, stall: Duration, lifetime: Duration) -> Self {
        let far = start
            .checked_add(Duration::from_secs(100 * 365 * 24 * 3600))
            .unwrap_or(start);
        let mut d = Self {
            idle,
            stall,
            far,
            idle_at: far,
            lifetime_at: far,
            drain_at: None,
            stall_up: None,
            stall_down: None,
        };
        d.idle_at = d.after(start, idle);
        d.lifetime_at = d.after(start, lifetime);
        d
    }

    fn after(&self, now: Instant, d: Duration) -> Instant {
        now.checked_add(d).unwrap_or(self.far)
    }

    fn stall_slot(&mut self, dir: Direction) -> &mut Option<Instant> {
        match dir {
            Direction::Up => &mut self.stall_up,
            Direction::Down => &mut self.stall_down,
        }
    }

    /// A payload byte moved: resets the idle clock.
    pub fn progressed(&mut self, now: Instant) {
        self.idle_at = self.after(now, self.idle);
    }

    /// `dir` holds bytes not yet written: starts its stall clock if it is stopped.
    pub fn waiting(&mut self, dir: Direction, now: Instant) {
        let at = self.after(now, self.stall);
        self.stall_slot(dir).get_or_insert(at);
    }

    /// A write in `dir` made progress: restarts its stall clock if running, and resets idle.
    pub fn wrote(&mut self, dir: Direction, now: Instant) {
        let restarted = self.after(now, self.stall);
        if let Some(at) = self.stall_slot(dir) {
            *at = restarted;
        }
        self.progressed(now);
    }

    /// Nothing is pending in `dir`: stops its stall clock.
    pub fn drained(&mut self, dir: Direction) {
        *self.stall_slot(dir) = None;
    }

    /// Sets the drain deadline; the earliest one wins.
    pub fn drain_by(&mut self, at: Instant) {
        self.drain_at = Some(self.drain_at.map_or(at, |cur| cur.min(at)));
    }

    /// The earliest live deadline.
    pub fn next(&self) -> Instant {
        [self.stall_up, self.stall_down, self.drain_at]
            .into_iter()
            .flatten()
            .chain([self.idle_at, self.lifetime_at])
            .min()
            .unwrap_or(self.lifetime_at)
    }

    /// The deadline that is due at `now`; when several are, stall, lifetime, drain, then idle.
    pub fn expired(&self, now: Instant) -> Option<Expiry> {
        let due = |at: Instant| at <= now;
        if self.stall_up.is_some_and(due) {
            Some(Expiry::Stall(Direction::Up))
        } else if self.stall_down.is_some_and(due) {
            Some(Expiry::Stall(Direction::Down))
        } else if due(self.lifetime_at) {
            Some(Expiry::Lifetime)
        } else if self.drain_at.is_some_and(due) {
            Some(Expiry::Drain)
        } else if due(self.idle_at) {
            Some(Expiry::Idle)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn secs(n: u64) -> Duration {
        S * n as u32
    }

    fn set(t0: Instant) -> Deadlines {
        Deadlines::new(t0, secs(10), secs(5), secs(100))
    }

    #[test]
    fn idle_fires_after_no_progress() {
        let t0 = Instant::now();
        let d = set(t0);
        assert_eq!(d.expired(t0 + secs(9)), None);
        assert_eq!(d.expired(t0 + secs(10)), Some(Expiry::Idle));
    }

    #[test]
    fn progress_resets_idle() {
        let t0 = Instant::now();
        let mut d = set(t0);
        d.progressed(t0 + secs(8));
        assert_eq!(d.expired(t0 + secs(10)), None);
        assert_eq!(d.expired(t0 + secs(18)), Some(Expiry::Idle));
    }

    #[test]
    fn a_quiet_direction_is_not_a_stall() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(50), secs(5), secs(100));
        d.waiting(Direction::Up, t0);
        d.drained(Direction::Up);
        assert_eq!(d.expired(t0 + secs(20)), None);
    }

    #[test]
    fn stall_fires_for_the_waiting_direction_only() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(50), secs(5), secs(100));
        d.waiting(Direction::Down, t0);
        assert_eq!(d.expired(t0 + secs(4)), None);
        assert_eq!(
            d.expired(t0 + secs(5)),
            Some(Expiry::Stall(Direction::Down))
        );
        let mut d = Deadlines::new(t0, secs(50), secs(5), secs(100));
        d.waiting(Direction::Up, t0);
        assert_eq!(d.expired(t0 + secs(5)), Some(Expiry::Stall(Direction::Up)));
    }

    #[test]
    fn waiting_again_does_not_restart_the_clock() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(50), secs(5), secs(100));
        d.waiting(Direction::Up, t0);
        d.waiting(Direction::Up, t0 + secs(3));
        assert_eq!(d.expired(t0 + secs(5)), Some(Expiry::Stall(Direction::Up)));
    }

    #[test]
    fn a_write_restarts_the_stall_clock() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(50), secs(5), secs(100));
        d.waiting(Direction::Up, t0);
        d.wrote(Direction::Up, t0 + secs(4));
        assert_eq!(d.expired(t0 + secs(5)), None);
        assert_eq!(d.expired(t0 + secs(9)), Some(Expiry::Stall(Direction::Up)));
    }

    #[test]
    fn a_write_resets_idle_and_leaves_a_stopped_clock_stopped() {
        let t0 = Instant::now();
        let mut d = set(t0);
        d.wrote(Direction::Down, t0 + secs(8));
        assert_eq!(d.expired(t0 + secs(17)), None);
        assert_eq!(d.expired(t0 + secs(18)), Some(Expiry::Idle));
        assert_eq!(d.next(), t0 + secs(18));
    }

    #[test]
    fn wrote_restarts_only_its_own_direction() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(50), secs(5), secs(100));
        d.waiting(Direction::Up, t0);
        d.waiting(Direction::Down, t0);
        d.wrote(Direction::Up, t0 + secs(4));
        assert_eq!(
            d.expired(t0 + secs(5)),
            Some(Expiry::Stall(Direction::Down))
        );
    }

    #[test]
    fn drained_stops_the_stall_clock() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(50), secs(5), secs(100));
        d.waiting(Direction::Up, t0);
        d.drained(Direction::Up);
        assert_eq!(d.expired(t0 + secs(6)), None);
        d.waiting(Direction::Up, t0 + secs(6));
        assert_eq!(d.expired(t0 + secs(10)), None);
        assert_eq!(d.expired(t0 + secs(11)), Some(Expiry::Stall(Direction::Up)));
    }

    #[test]
    fn lifetime_caps_everything() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(10), secs(5), secs(30));
        for i in 1..=5 {
            d.progressed(t0 + secs(i * 5));
        }
        assert_eq!(d.expired(t0 + secs(29)), None);
        assert_eq!(d.expired(t0 + secs(30)), Some(Expiry::Lifetime));
    }

    #[test]
    fn drain_by_takes_the_earliest() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(50), secs(50), secs(100));
        d.drain_by(t0 + secs(20));
        d.drain_by(t0 + secs(30));
        assert_eq!(d.expired(t0 + secs(19)), None);
        assert_eq!(d.expired(t0 + secs(20)), Some(Expiry::Drain));
        d.drain_by(t0 + secs(10));
        assert_eq!(d.expired(t0 + secs(10)), Some(Expiry::Drain));
    }

    #[test]
    fn next_is_the_earliest_live_deadline() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(40), secs(5), secs(100));
        assert_eq!(d.next(), t0 + secs(40));
        d.drain_by(t0 + secs(30));
        assert_eq!(d.next(), t0 + secs(30));
        d.waiting(Direction::Down, t0 + secs(2));
        assert_eq!(d.next(), t0 + secs(7));
        d.waiting(Direction::Up, t0 + secs(1));
        assert_eq!(d.next(), t0 + secs(6));
        d.drained(Direction::Up);
        d.drained(Direction::Down);
        d.drain_by(t0 + secs(200));
        assert_eq!(d.next(), t0 + secs(30));
        let d = Deadlines::new(t0, secs(200), secs(5), secs(100));
        assert_eq!(d.next(), t0 + secs(100));
    }

    #[test]
    fn precedence_when_due_together() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, secs(5), secs(5), secs(5));
        d.drain_by(t0 + secs(5));
        d.waiting(Direction::Up, t0);
        d.waiting(Direction::Down, t0);
        let now = t0 + secs(5);
        assert_eq!(d.expired(now), Some(Expiry::Stall(Direction::Up)));
        d.drained(Direction::Up);
        assert_eq!(d.expired(now), Some(Expiry::Stall(Direction::Down)));
        d.drained(Direction::Down);
        assert_eq!(d.expired(now), Some(Expiry::Lifetime));
        let mut d = Deadlines::new(t0, secs(5), secs(5), secs(50));
        d.drain_by(t0 + secs(5));
        assert_eq!(d.expired(now), Some(Expiry::Drain));
        let d = Deadlines::new(t0, secs(5), secs(5), secs(50));
        assert_eq!(d.expired(now), Some(Expiry::Idle));
    }

    #[test]
    fn huge_durations_do_not_panic() {
        let t0 = Instant::now();
        let mut d = Deadlines::new(t0, Duration::MAX, Duration::MAX, Duration::MAX);
        d.progressed(t0 + secs(1));
        d.waiting(Direction::Up, t0 + secs(1));
        d.wrote(Direction::Up, t0 + secs(2));
        d.drain_by(t0 + secs(3));
        assert_eq!(d.expired(t0 + secs(2)), None);
        assert_eq!(d.next(), t0 + secs(3));
        d.drained(Direction::Up);
        assert_eq!(d.expired(t0 + secs(2)), None);
    }

    #[test]
    fn rearm_at_never_returns_the_past() {
        let now = Instant::now();
        let ms = Duration::from_millis(1);
        assert_eq!(rearm_at(now + secs(3), now), now + secs(3));
        assert_eq!(rearm_at(now, now), now + ms);
        assert_eq!(rearm_at(now - ms, now), now + ms);
        assert_eq!(rearm_at(now + ms, now), now + ms);
    }
}
