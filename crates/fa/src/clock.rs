//! This host's clock, sampled and judged before it enters a book (plan
//! §7.1a; `fa-r8zg.33`). The daemon and `fa sweep now` share it.
//!
//! UTC is sampled between two reads of the caller's monotonic timer. The
//! pure judge compares elapsed UTC with that sampling bracket since its first
//! observation, its baseline; a rejected jump never becomes a new trusted
//! baseline. A daemon keeps one judge while it runs, so a lasting step (an NTP
//! correction, a suspended host) stays uncorroborated until it restarts. A
//! command has no past, so it takes both samples itself ([`observe_twice`]).
//!
//! This is local clock corroboration, not authentication of physical UTC.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use asupersync::Cx;
use asupersync::time::{TimerDriverHandle, TimerHandle};
use asupersync::types::Time;

/// How long a command waits between its two samples.
pub const COMMAND_SAMPLE_INTERVAL_NS: u64 = 200_000_000;
/// How far UTC may disagree with the monotonic timer over that wait.
pub const COMMAND_CLOCK_DRIFT_NS: u64 = 50_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClockError {
    MissingTimeCapability,
    Cancelled,
    BeforeUnixEpoch,
    UtcOverflow,
    MonotonicRollback,
    DeadlineOverflow,
    InvalidPolicy(String),
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTimeCapability => f.write_str(
                "reading the clock requires an explicit Cx time capability and timer driver",
            ),
            Self::Cancelled => f.write_str("timed work was cancelled"),
            Self::BeforeUnixEpoch => f.write_str("the UTC observation precedes the Unix epoch"),
            Self::UtcOverflow => f.write_str("the UTC observation exceeds u64 nanoseconds"),
            Self::MonotonicRollback => f.write_str("the monotonic clock moved backwards"),
            Self::DeadlineOverflow => f.write_str("the next deadline exceeds u64 nanoseconds"),
            Self::InvalidPolicy(why) => write!(f, "invalid time policy: {why}"),
        }
    }
}

impl core::error::Error for ClockError {}

/// The timer driver of `cx`, or a refusal when it carries none.
pub fn timer(cx: &Cx) -> Result<TimerDriverHandle, ClockError> {
    cx.checkpoint().map_err(|_| ClockError::Cancelled)?;
    cx.timer_driver().ok_or(ClockError::MissingTimeCapability)
}

pub fn deadline_after(now: Time, nanos: u64) -> Result<Time, ClockError> {
    now.as_nanos()
        .checked_add(nanos)
        .map(Time::from_nanos)
        .ok_or(ClockError::DeadlineOverflow)
}

/// The UTC sample was taken between these two monotonic readings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub utc_ns: u64,
    pub before_ns: u64,
    pub after_ns: u64,
}

/// The only production UTC reader. A timer-less or stripped context is
/// refused before reading SystemTime; no ambient fallback.
#[derive(Debug, Default)]
pub struct SystemClock;

impl SystemClock {
    pub fn observe(&mut self, cx: &Cx) -> Result<Observation, ClockError> {
        let driver = timer(cx)?;
        let before_ns = driver.now().as_nanos();
        let utc = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClockError::BeforeUnixEpoch)?;
        let after_ns = driver.now().as_nanos();
        let utc_ns = u64::try_from(utc.as_nanos()).map_err(|_| ClockError::UtcOverflow)?;
        Ok(Observation {
            utc_ns,
            before_ns,
            after_ns,
        })
    }
}

#[derive(Debug)]
pub struct Judge {
    baseline: Option<Observation>,
    last_monotonic_ns: Option<u64>,
    drift_ns: u64,
}

impl Judge {
    #[must_use]
    pub fn new(drift_ns: u64) -> Self {
        Self {
            baseline: None,
            last_monotonic_ns: None,
            drift_ns,
        }
    }

    /// The first observation supplies a baseline but is uncorroborated.
    /// Later UTC elapsed time must fall inside the elapsed monotonic
    /// sampling bracket, expanded by the configured drift bound. i128
    /// subtraction preserves both signs across the entire u64 input range.
    pub fn observe(&mut self, sample: Observation) -> Result<bool, ClockError> {
        if sample.after_ns < sample.before_ns
            || self
                .last_monotonic_ns
                .is_some_and(|last| sample.before_ns < last)
        {
            return Err(ClockError::MonotonicRollback);
        }
        self.last_monotonic_ns = Some(sample.after_ns);
        let Some(baseline) = self.baseline else {
            self.baseline = Some(sample);
            return Ok(false);
        };
        let elapsed = i128::from(sample.utc_ns) - i128::from(baseline.utc_ns);
        let lower = i128::from(sample.before_ns)
            - i128::from(baseline.after_ns)
            - i128::from(self.drift_ns);
        let upper = i128::from(sample.after_ns) - i128::from(baseline.before_ns)
            + i128::from(self.drift_ns);
        Ok(elapsed > 0 && lower <= elapsed && elapsed <= upper)
    }
}

/// Whether `second` corroborates `first`: UTC advanced by what the monotonic
/// timer measured between them, within `drift_ns`.
pub fn corroborates(
    first: Observation,
    second: Observation,
    drift_ns: u64,
) -> Result<bool, ClockError> {
    let mut judge = Judge::new(drift_ns);
    judge.observe(first)?;
    judge.observe(second)
}

/// Two samples `interval_ns` apart, for a caller that lives for one command.
/// Returns the second sample and whether it corroborates the first. That
/// shows the clock did not jump during the interval, never that it is right.
pub async fn observe_twice(
    cx: &Cx,
    interval_ns: u64,
    drift_ns: u64,
) -> Result<(Observation, bool), ClockError> {
    let first = SystemClock.observe(cx)?;
    let wake = deadline_after(timer(cx)?.now(), interval_ns)?;
    Deadline::new(cx, wake)?.await?;
    let second = SystemClock.observe(cx)?;
    Ok((second, corroborates(first, second, drift_ns)?))
}

/// A timer explicitly bound to the supplied Cx driver. Dropping it cancels
/// its registration. It never uses Sleep's ambient/global fallback and
/// rechecks the true deadline when a timer-wheel horizon wakes it early.
pub struct Deadline<'a> {
    cx: &'a Cx,
    driver: TimerDriverHandle,
    at: Time,
    handle: Option<TimerHandle>,
}

impl<'a> Deadline<'a> {
    pub fn new(cx: &'a Cx, at: Time) -> Result<Self, ClockError> {
        Ok(Self {
            cx,
            driver: timer(cx)?,
            at,
            handle: None,
        })
    }
}

impl Future for Deadline<'_> {
    type Output = Result<(), ClockError>;

    fn poll(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Self::Output> {
        if self.cx.checkpoint().is_err() {
            return Poll::Ready(Err(ClockError::Cancelled));
        }
        if self.driver.now() >= self.at {
            if let Some(handle) = self.handle.take() {
                let _ = self.driver.cancel(&handle);
            }
            return Poll::Ready(Ok(()));
        }
        // update() deliberately returns an already-spent handle unchanged.
        // A horizon wake may have spent our registration before the true
        // deadline, so always register a new one after cancelling the old.
        if let Some(handle) = self.handle.take() {
            let _ = self.driver.cancel(&handle);
        }
        self.handle = Some(self.driver.register(self.at, task.waker().clone()));
        Poll::Pending
    }
}

impl Drop for Deadline<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = self.driver.cancel(&handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(utc_ns: u64, monotonic_ns: u64) -> Observation {
        Observation {
            utc_ns,
            before_ns: monotonic_ns,
            after_ns: monotonic_ns,
        }
    }

    /// A command's evidence is its pair of samples: one alone proves nothing,
    /// a jump between them is refused, two that agree corroborate.
    #[test]
    fn a_command_needs_two_agreeing_samples() {
        let at = 1_000 * COMMAND_SAMPLE_INTERVAL_NS;
        let first = sample(at, 0);
        assert_eq!(
            Judge::new(COMMAND_CLOCK_DRIFT_NS).observe(first),
            Ok(false),
            "one sample is only a baseline"
        );
        let second = |jump: i64| {
            sample(
                (at + COMMAND_SAMPLE_INTERVAL_NS)
                    .checked_add_signed(jump)
                    .unwrap(),
                COMMAND_SAMPLE_INTERVAL_NS,
            )
        };
        let drift = i64::try_from(COMMAND_CLOCK_DRIFT_NS).unwrap();
        for (jump, agreed) in [
            (0, true),
            (drift, true),
            (-drift, true),
            (drift + 1, false),
            (-drift - 1, false),
            (3_600_000_000_000, false),
        ] {
            assert_eq!(
                corroborates(first, second(jump), COMMAND_CLOCK_DRIFT_NS),
                Ok(agreed),
                "jump {jump} ns"
            );
        }
        assert_eq!(
            corroborates(second(0), first, COMMAND_CLOCK_DRIFT_NS),
            Err(ClockError::MonotonicRollback)
        );
    }

    /// The production pair on the runtime a book owns: the wait really passes
    /// and the second sample is the one returned.
    #[test]
    fn a_book_runtime_can_wait_between_the_two_samples() {
        let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
        let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let before = SystemClock.observe(&cx).unwrap();
        // The generous drift keeps a clock step on the test host out of this
        // test, which is about the wait.
        let (second, agreed) = runtime
            .block_on(observe_twice(&cx, 20_000_000, u64::MAX / 4))
            .unwrap();
        assert!(second.before_ns >= before.after_ns + 20_000_000);
        assert!(agreed || second.utc_ns <= before.utc_ns);
    }
}
