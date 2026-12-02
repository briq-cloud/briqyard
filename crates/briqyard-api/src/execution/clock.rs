//! Read-only kernel clock qualification for host authority transitions.
use super::Clock;
use std::time::{Duration, Instant};

pub struct QualifiedClock {
    pub interval: Clock,
    pub valid_until: Instant,
}
pub trait ClockSource: Send + Sync {
    fn qualified(&self) -> Option<QualifiedClock>;
}
/// No fallback to an unqualified wall clock on unsupported systems or clock loss.
pub struct KernelClock;
impl ClockSource for KernelClock {
    fn qualified(&self) -> Option<QualifiedClock> {
        let sample = ClockSample::read()?;
        Some(QualifiedClock {
            interval: sample.interval()?,
            valid_until: sample.monotonic.checked_add(Duration::from_secs(1))?,
        })
    }
}
/// Wall time and monotonic anchor from the same bracketed kernel observation.
#[derive(Clone)]
pub struct ClockSample {
    pub wall: Duration,
    pub monotonic: Instant,
    pub uncertainty: Duration,
}
/// The common wall-time interval at one immutable monotonic origin. Accepted
/// observations may narrow this evidence, but never replace or widen it.
struct ClockEvidence {
    origin: Instant,
    lower: Duration,
    upper: Duration,
}
impl ClockEvidence {
    fn first(sample: &ClockSample) -> Option<Self> {
        Some(Self {
            origin: sample.monotonic,
            lower: sample.wall.checked_sub(sample.uncertainty)?,
            upper: sample.wall.checked_add(sample.uncertainty)?,
        })
    }
    fn admit(&mut self, sample: &ClockSample) -> Option<()> {
        let elapsed = sample.monotonic.checked_duration_since(self.origin)?;
        let lower = sample
            .wall
            .checked_sub(sample.uncertainty)?
            .checked_sub(elapsed)?;
        let upper = sample
            .wall
            .checked_add(sample.uncertainty)?
            .checked_sub(elapsed)?;
        let lower = self.lower.max(lower);
        let upper = self.upper.min(upper);
        if lower > upper {
            return None;
        }
        self.lower = lower;
        self.upper = upper;
        Some(())
    }
}
/// Every accepted interval must share evidence with all earlier intervals. Overlap with
/// the first interval alone permits contradictory later samples. A refusal is remembered:
/// ADR 0124 ends that state only at a restart.
struct Qualifier {
    evidence: Option<ClockEvidence>,
    refused: bool,
}
impl Qualifier {
    const fn new() -> Self {
        Self {
            evidence: None,
            refused: false,
        }
    }
    fn admit(&mut self, sample: &ClockSample) -> Option<()> {
        let Some(previous) = self.evidence.as_mut() else {
            self.evidence = Some(ClockEvidence::first(sample)?);
            return Some(());
        };
        if previous.admit(sample).is_none() {
            self.refused = true;
            return None;
        }
        Some(())
    }
}
static QUALIFIER: std::sync::Mutex<Qualifier> = std::sync::Mutex::new(Qualifier::new());
impl ClockSample {
    /// The peer's qualified UTC interval must intersect the time that could actually
    /// have elapsed between two compatible local kernel observations.
    pub fn bracket_peer(&self, after: &Self, peer: Clock) -> Option<Clock> {
        self.interval()?;
        let local = after.interval()?;
        let elapsed = after.monotonic.checked_duration_since(self.monotonic)?;
        if elapsed >= Duration::from_secs(5) || peer.uncertainty > 5 {
            return None;
        }
        let mut evidence = ClockEvidence::first(self)?;
        evidence.admit(after)?;
        let earliest = evidence.lower;
        let latest = evidence.upper.checked_add(elapsed)?;
        let peer_earliest = Duration::from_secs(peer.now.checked_sub(peer.uncertainty)?);
        let peer_latest = Duration::from_secs(peer.now.checked_add(peer.uncertainty)?);
        (peer_earliest <= latest && peer_latest >= earliest).then_some(local)
    }

    pub fn interval(&self) -> Option<Clock> {
        // Whole seconds: `now` is the floored wall time, so the true time is
        // within one second above it. The margin is the error rounded up plus
        // that second, a constant: the lower bound `now - uncertainty` then
        // never falls as the fractional second advances, so a later reading
        // never sees a bound below the one an earlier reading issued from.
        let seconds = self
            .uncertainty
            .as_secs()
            .checked_add(u64::from(self.uncertainty.subsec_nanos() > 0))?
            .checked_add(1)?;
        (seconds <= 5).then_some(Clock {
            now: self.wall.as_secs(),
            uncertainty: seconds,
        })
    }
    pub fn lower_ms(&self) -> Option<u64> {
        self.wall
            .checked_sub(self.uncertainty)?
            .as_millis()
            .try_into()
            .ok()
    }
    pub fn upper_ms(&self) -> Option<u64> {
        self.wall
            .checked_add(self.uncertainty)?
            .as_millis()
            .checked_add(1)?
            .try_into()
            .ok()
    }
    #[cfg(target_os = "linux")]
    pub fn read() -> Option<Self> {
        use nix::libc;
        let began = Instant::now();
        // modes=0 observes only: this never adjusts the system clock.
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        let state = unsafe { libc::adjtimex(&mut tx) };
        let ended = Instant::now();
        if state != libc::TIME_OK || tx.status & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0 {
            return None;
        }
        let sample = Self::from_reading(
            tx.time.tv_sec,
            tx.time.tv_usec,
            tx.offset,
            tx.maxerror,
            tx.esterror,
            tx.status & libc::STA_NANO != 0,
            began,
            ended.checked_duration_since(began)?,
        )?;
        QUALIFIER.lock().ok()?.admit(&sample)?;
        Some(sample)
    }
    /// Whether this process ever refused a sample as contradicting the retained evidence.
    pub fn refused_a_sample() -> bool {
        QUALIFIER.lock().map_or(true, |q| q.refused)
    }
    pub(super) fn follows(&self, previous: &Self) -> bool {
        let Some(elapsed) = self.monotonic.checked_duration_since(previous.monotonic) else {
            return false;
        };
        let Some(expected) = previous.wall.checked_add(elapsed) else {
            return false;
        };
        let difference = self.wall.abs_diff(expected);
        previous
            .uncertainty
            .checked_add(self.uncertainty)
            .is_some_and(|bound| difference <= bound)
    }
    #[cfg(any(target_os = "linux", test))]
    #[allow(clippy::too_many_arguments)]
    fn from_reading(
        seconds: i64,
        fraction: i64,
        offset: i64,
        maxerror: i64,
        esterror: i64,
        nanos: bool,
        began: Instant,
        bracket: Duration,
    ) -> Option<Self> {
        let unit = if nanos { 1 } else { 1_000 };
        let fraction = u64::try_from(fraction).ok()?.checked_mul(unit)?;
        if fraction >= 1_000_000_000 {
            return None;
        }
        let wall = Duration::from_secs(seconds.try_into().ok()?)
            .checked_add(Duration::from_nanos(fraction))?;
        // maxerror and esterror remain microseconds with STA_NANO.
        let error = u64::try_from(maxerror)
            .ok()?
            .checked_add(u64::try_from(esterror).ok()?)?
            .checked_mul(1_000)?;
        let offset = u64::try_from(offset.checked_abs()?)
            .ok()?
            .checked_mul(unit)?;
        let uncertainty = Duration::from_nanos(error.checked_add(offset)?.checked_add(unit)?)
            .checked_add(bracket)?
            .checked_add(Duration::from_secs(1))?;
        if uncertainty > Duration::from_secs(5) {
            return None;
        }
        Some(Self {
            wall,
            monotonic: began,
            uncertainty,
        })
    }
    #[cfg(not(target_os = "linux"))]
    pub fn read() -> Option<Self> {
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_time_must_fit_two_compatible_local_samples_in_order() {
        let before = ClockSample {
            wall: Duration::from_millis(100_400),
            monotonic: Instant::now(),
            uncertainty: Duration::from_millis(50),
        };
        let mut after = ClockSample {
            wall: Duration::from_millis(100_900),
            monotonic: before.monotonic + Duration::from_millis(500),
            uncertainty: before.uncertainty,
        };
        let peer = Clock {
            now: 100,
            uncertainty: 1,
        };
        let local = after.interval().unwrap();
        assert!(before.bracket_peer(&after, peer).is_some_and(|clock| {
            clock.now == local.now && clock.uncertainty == local.uncertainty
        }));
        assert!(after.bracket_peer(&before, peer).is_none());
        assert!(before
            .bracket_peer(
                &after,
                Clock {
                    now: 98,
                    uncertainty: 1
                }
            )
            .is_none());
        assert!(before
            .bracket_peer(
                &after,
                Clock {
                    now: 102,
                    uncertainty: 1
                }
            )
            .is_none());
        after.wall = Duration::from_millis(99_900);
        assert!(before.bracket_peer(&after, peer).is_none());
    }

    #[test]
    fn forward_and_backward_steps_do_not_replace_monotonic_anchor() {
        let first = ClockSample {
            wall: Duration::from_secs(100),
            monotonic: Instant::now(),
            uncertainty: Duration::from_millis(100),
        };
        let mut next = first.clone();
        next.monotonic += Duration::from_secs(1);
        next.wall += Duration::from_secs(1);
        assert!(next.follows(&first));
        next.wall += Duration::from_secs(10);
        assert!(!next.follows(&first));
        next.wall = Duration::from_secs(90);
        assert!(!next.follows(&first));
    }
    #[test]
    fn repeated_subthreshold_steps_cannot_accumulate_authority() {
        let anchor = ClockSample {
            wall: Duration::from_secs(100),
            monotonic: Instant::now(),
            uncertainty: Duration::from_secs(1),
        };
        let mut previous = anchor.clone();
        let mut evidence = ClockEvidence::first(&anchor).unwrap();
        for step in 1..=60 {
            let sample = ClockSample {
                wall: anchor.wall + Duration::from_secs(step * 2),
                monotonic: anchor.monotonic + Duration::from_secs(step),
                uncertainty: Duration::from_secs(1),
            };
            // Every +1s step passes the flawed moving-anchor predicate.
            assert!(sample.follows(&previous));
            assert_eq!(sample.follows(&anchor), step <= 2);
            assert_eq!(evidence.admit(&sample).is_some(), step <= 2);
            if sample.follows(&anchor) {
                // Its lower bound cannot outrun the original upper bound
                // advanced by monotonic elapsed time.
                assert!(sample.lower_ms().unwrap() <= anchor.upper_ms().unwrap() + step * 1000);
            }
            previous = sample;
        }
    }
    #[test]
    fn opposite_sides_of_original_interval_cannot_release_live_protection() {
        let anchor = ClockSample {
            wall: Duration::from_secs(100),
            monotonic: Instant::now(),
            uncertainty: Duration::from_secs(4),
        };
        let dispatch = ClockSample {
            wall: Duration::from_millis(104_900),
            monotonic: anchor.monotonic + Duration::from_secs(10),
            uncertainty: Duration::from_millis(1100),
        };
        let release = ClockSample {
            wall: Duration::from_millis(136_200),
            monotonic: anchor.monotonic + Duration::from_millis(31_100),
            uncertainty: Duration::from_millis(1100),
        };
        assert!(dispatch.follows(&anchor));
        assert!(release.follows(&anchor));
        assert!(release.lower_ms().unwrap() - 5000 > 130_000);
        let mut evidence = ClockEvidence::first(&anchor).unwrap();
        evidence.admit(&dispatch).unwrap();
        let retained = (evidence.lower, evidence.upper);
        assert!(evidence.admit(&release).is_none());
        assert_eq!((evidence.lower, evidence.upper), retained);
        let consistent = ClockSample {
            wall: dispatch.wall + Duration::from_millis(21_100),
            monotonic: release.monotonic,
            uncertainty: dispatch.uncertainty,
        };
        assert!(evidence.admit(&consistent).is_some());
    }
    #[test]
    fn a_refused_sample_is_remembered_and_a_consistent_one_is_not_a_refusal() {
        let anchor = ClockSample {
            wall: Duration::from_millis(100_000),
            monotonic: Instant::now(),
            uncertainty: Duration::from_millis(100),
        };
        let mut qualifier = Qualifier::new();
        assert!(qualifier.admit(&anchor).is_some());
        let consistent = ClockSample {
            wall: anchor.wall + Duration::from_secs(10),
            monotonic: anchor.monotonic + Duration::from_secs(10),
            uncertainty: anchor.uncertainty,
        };
        assert!(qualifier.admit(&consistent).is_some());
        assert!(!qualifier.refused);
        let stepped = ClockSample {
            wall: anchor.wall + Duration::from_secs(40),
            monotonic: anchor.monotonic + Duration::from_secs(20),
            uncertainty: anchor.uncertainty,
        };
        assert!(qualifier.admit(&stepped).is_none());
        assert!(qualifier.refused);
        assert!(qualifier.admit(&consistent).is_some());
        assert!(qualifier.refused, "a later good sample does not clear it");
    }
    #[test]
    fn interval_rounds_outward_and_refuses_excess_error() {
        let mut sample = ClockSample {
            wall: Duration::from_millis(10_900),
            monotonic: Instant::now(),
            uncertainty: Duration::from_millis(200),
        };
        assert_eq!(sample.interval().unwrap().uncertainty, 2);
        assert_eq!(sample.lower_ms(), Some(10_700));
        assert_eq!(sample.upper_ms(), Some(11_101));
        sample.uncertainty = Duration::from_secs(5);
        assert!(sample.interval().is_none());
    }
    /// A permit is issued at the lower bound of one reading and verified against a
    /// later reading. The lower bound must never fall as wall time advances, or a
    /// permit issued in one part of a second is "not yet valid" in a later part of
    /// the same second (about 150 ms of staging host error made 1 admission in 4 fail).
    #[test]
    fn lower_bound_never_falls_and_always_contains_the_wall_error() {
        for error_ms in [1, 155, 700, 1_000, 1_999, 3_000] {
            let uncertainty = Duration::from_millis(1_000 + error_ms);
            let mut previous = 0;
            for ms in (100_000..104_000).step_by(5) {
                let sample = ClockSample {
                    wall: Duration::from_millis(ms),
                    monotonic: Instant::now(),
                    uncertainty,
                };
                let Some(clock) = sample.interval() else {
                    continue;
                };
                let earliest = clock.now - clock.uncertainty;
                assert!(earliest >= previous, "{error_ms} ms error, wall {ms} ms");
                previous = earliest;
                assert!(earliest * 1000 <= sample.lower_ms().unwrap());
                // upper_ms rounds one millisecond outward on top of the error.
                assert!((clock.now + clock.uncertainty) * 1000 + 1 >= sample.upper_ms().unwrap());
            }
            assert!(previous > 0, "{error_ms} ms error left no interval");
        }
    }
    #[test]
    fn units_negatives_overflow_and_error_ceiling_fail_closed() {
        let at = Instant::now();
        let read = |nano, max, offset| {
            ClockSample::from_reading(100, 0, offset, max, 1000, nano, at, Duration::ZERO)
        };
        let micro = read(false, 1000, -1000).unwrap();
        let nano = read(true, 1000, -1_000_000).unwrap();
        assert_eq!(
            micro.uncertainty - nano.uncertainty,
            Duration::from_nanos(999)
        );
        for (nano, max, offset) in [
            (true, -1, 0),
            (false, i64::MAX, 0),
            (true, 1, i64::MIN),
            (false, 5_000_000, 0),
        ] {
            assert!(read(nano, max, offset).is_none());
        }
        assert!(ClockSample::from_reading(-1, 0, 0, 0, 0, true, at, Duration::ZERO).is_none());
        assert!(
            ClockSample::from_reading(100, 1_000_000_000, 0, 0, 0, true, at, Duration::ZERO)
                .is_none()
        );
    }
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unsupported_clock_fails_closed() {
        assert!(KernelClock.qualified().is_none());
    }
}
