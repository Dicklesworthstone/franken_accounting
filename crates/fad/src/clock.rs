//! The daemon's clock boundary (plan §7.1a).
//!
//! The sampler, the judge and the timers are [`fa::clock`]'s, which
//! `fa sweep now` uses too. The daemon keeps one judge while it runs: a
//! rejected jump never becomes a new trusted baseline, so a lasting step (an
//! NTP correction, a suspended host) stays uncorroborated until the daemon
//! restarts and samples a new one. The tests below hold that behaviour.

pub use fa::clock::{ClockError, SystemClock};
pub(crate) use fa::clock::{Deadline, Judge, Observation, deadline_after, timer};

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::types::Time;

    fn sample(utc_ns: u64, monotonic_ns: u64) -> Observation {
        Observation {
            utc_ns,
            before_ns: monotonic_ns,
            after_ns: monotonic_ns,
        }
    }

    #[test]
    fn startup_and_restart_are_uncorroborated_and_jumps_do_not_reset_the_baseline() {
        let mut judge = Judge::new(5);
        assert_eq!(judge.observe(sample(1_000, 0)), Ok(false));
        assert_eq!(judge.observe(sample(1_100, 100)), Ok(true));
        assert_eq!(judge.observe(sample(2_000, 200)), Ok(false));
        assert_eq!(judge.observe(sample(2_100, 300)), Ok(false));
        assert_eq!(judge.observe(sample(1_400, 400)), Ok(true));
        assert_eq!(Judge::new(5).observe(sample(1_400, 400)), Ok(false));
        assert_eq!(judge.observe(sample(900, 500)), Ok(false));
        assert_eq!(
            judge.observe(sample(1_600, 499)),
            Err(ClockError::MonotonicRollback)
        );
    }

    /// The refusal tells an operator to restart after a lasting step; this
    /// is the behaviour that advice depends on.
    #[test]
    fn a_lasting_step_stays_uncorroborated_until_a_new_baseline() {
        let mut judge = Judge::new(5);
        assert_eq!(judge.observe(sample(1_000, 0)), Ok(false));
        assert_eq!(judge.observe(sample(1_100, 100)), Ok(true));
        // The wall clock steps forward 50 and keeps the new offset.
        for monotonic in [200, 300, 10_000, 1_000_000] {
            assert_eq!(
                judge.observe(sample(1_050 + monotonic, monotonic)),
                Ok(false),
                "at monotonic {monotonic}"
            );
        }
        // A restarted daemon's judge corroborates the stepped clock again.
        let mut restarted = Judge::new(5);
        assert_eq!(restarted.observe(sample(1_001_050, 1_000_000)), Ok(false));
        assert_eq!(restarted.observe(sample(1_001_150, 1_000_100)), Ok(true));
    }

    #[test]
    fn sampling_uncertainty_drift_edges_and_wide_signed_deltas_are_exact() {
        let mut judge = Judge::new(5);
        assert_eq!(
            judge.observe(Observation {
                utc_ns: 1_000,
                before_ns: 10,
                after_ns: 20
            }),
            Ok(false)
        );
        // Elapsed bracket [90, 110], expanded to [85, 115].
        assert_eq!(
            judge.observe(Observation {
                utc_ns: 1_115,
                before_ns: 110,
                after_ns: 120
            }),
            Ok(true)
        );
        assert_eq!(judge.observe(sample(1_126, 130)), Ok(false));
        let mut wide = Judge::new(0);
        assert_eq!(wide.observe(sample(u64::MAX, 0)), Ok(false));
        assert_eq!(wide.observe(sample(0, u64::MAX)), Ok(false));
        assert_eq!(
            deadline_after(Time::from_nanos(u64::MAX - 2), 3),
            Err(ClockError::DeadlineOverflow)
        );
        assert_eq!(
            deadline_after(Time::from_nanos(u64::MAX - 2), 2),
            Ok(Time::from_nanos(u64::MAX))
        );
    }
}
