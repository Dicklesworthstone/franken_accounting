//! The daemon's owned timed-work driver (fa-ffo; plan §5.4, §7.1a, §7.6).
//!
//! Launch explicitly opts into a trusted-local book-key bootstrap. This is
//! not authenticated Steward issuance, and holding the writer lease alone
//! never grants System authority. Requests cannot configure or mint it.
//!
//! Each cycle journals one clock observation, then performs at most one
//! expiry transaction, one reversal transaction, and a bounded batch of
//! approved recurring posts under the latest corroborated tick. `sweep_batch` bounds committed effects, not input
//! discovery: the current kernel still scans candidate rows eagerly.

pub mod registers;

use core::fmt;

use asupersync::Cx;
use asupersync::fs::Vfs;
use asupersync::types::Time;
use fa::{AsyncBook, Book, BookError, Capability, Op, Outcome, Profile};
use fa_cli::json::{Json, obj, s};
use fa_cli::verbs::Daemon;
use fa_journal::sweep::{ClockGap, SweepIndexAdvance};
use fa_journal::{Refusal, ReversalBatch, SweepBatch, SweepReadWitness, Tick, Ticked};
use fa_model::Id128;
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use crate::clock::{self, ClockError, Judge, Observation, SystemClock};

/// Registry-selected policy; no client request can change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub tick_ns: u64,
    pub sweep_batch: usize,
    pub clock_drift_ns: u64,
}

impl Policy {
    pub fn from_registry(d: &Daemon) -> Result<Self, ClockError> {
        let policy = Self {
            tick_ns: d.tick_ns,
            sweep_batch: d.sweep_batch,
            clock_drift_ns: d.clock_drift_ns,
        };
        policy.validate()?;
        Ok(policy)
    }

    fn validate(self) -> Result<(), ClockError> {
        if self.tick_ns == 0 {
            return Err(ClockError::InvalidPolicy("tick_ns must be positive".into()));
        }
        if !(1..=fa_model::limits::MAX_BATCH_ENTRIES).contains(&self.sweep_batch) {
            return Err(ClockError::InvalidPolicy(format!(
                "sweep_batch must be in 1..={}",
                fa_model::limits::MAX_BATCH_ENTRIES
            )));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum TimedError {
    Clock(ClockError),
    Book(BookError),
    Refused(Refusal),
    Authority(String),
    StaleTick,
}

impl fmt::Display for TimedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clock(e) => e.fmt(f),
            Self::Book(e) => e.fmt(f),
            Self::Refused(e) => write!(f, "{}: {}", e.code, e.message),
            Self::Authority(why) => write!(f, "daemon System bootstrap refused: {why}"),
            Self::StaleTick => f.write_str(
                "the returned tick is not a fresh latest observation; no requested effect ran",
            ),
        }
    }
}

impl core::error::Error for TimedError {}

impl From<ClockError> for TimedError {
    fn from(e: ClockError) -> Self {
        Self::Clock(e)
    }
}

impl From<BookError> for TimedError {
    fn from(e: BookError) -> Self {
        Self::Book(e)
    }
}

fn admitted<T>(outcome: Outcome<T>) -> Result<T, TimedError> {
    outcome
        .map_err(TimedError::Book)?
        .map_err(TimedError::Refused)
}

/// Only the existing timing adapters vary between the synchronous facade
/// and a caller-owned lab book. Both execute the same cycle below; the lab
/// adapter never constructs a production Runtime.
pub(crate) trait TimedBook {
    fn latest_tick(&self, cx: &Cx) -> Result<Option<Tick>, BookError>;
    fn corroborated_tick_at(&self, cx: &Cx, at: CommitSeq) -> Result<Option<Tick>, BookError>;
    async fn record_tick(
        &mut self,
        cx: &Cx,
        ns: u64,
        ok: bool,
        cap: &Capability,
    ) -> Outcome<Ticked>;
    async fn sweep_expiry(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<(Option<SweepBatch>, SweepReadWitness)>;
    async fn sweep_reversals(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<Option<ReversalBatch>>;
    async fn sweep_recurring(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
        history: &mut Option<fa::RecurringHistory>,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>>;
    async fn advance_sweep_index(&mut self, cx: &Cx) -> Result<SweepIndexAdvance, BookError>;
}

fn daemon_read_cap() -> Result<Capability, BookError> {
    Capability::embedded(fa_model::principal_vid("fad"), &["read"])
        .map_err(|error| BookError::Kernel(fa_journal::KernelError::Corrupt(error.to_string())))
}

impl TimedBook for Book {
    fn latest_tick(&self, cx: &Cx) -> Result<Option<Tick>, BookError> {
        let cap = daemon_read_cap()?;
        Book::latest_tick_with(self, cx, &cap)?
            .map_err(|refusal| BookError::Kernel(fa_journal::KernelError::Corrupt(refusal.message)))
    }

    fn corroborated_tick_at(&self, cx: &Cx, at: CommitSeq) -> Result<Option<Tick>, BookError> {
        let cap = daemon_read_cap()?;
        Book::corroborated_tick_at_with(self, cx, &cap, at)?
            .map_err(|refusal| BookError::Kernel(fa_journal::KernelError::Corrupt(refusal.message)))
    }

    async fn record_tick(
        &mut self,
        cx: &Cx,
        ns: u64,
        ok: bool,
        cap: &Capability,
    ) -> Outcome<Ticked> {
        Book::record_tick(self, cx, ns, ok, cap).await
    }

    async fn sweep_expiry(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<(Option<SweepBatch>, SweepReadWitness)> {
        Book::sweep_expiry_with_witness(self, cx, cap, max).await
    }

    async fn sweep_reversals(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<Option<ReversalBatch>> {
        Book::sweep_reversals(self, cx, cap, max).await
    }

    async fn sweep_recurring(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
        history: &mut Option<fa::RecurringHistory>,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>> {
        Book::sweep_recurring_with_history(self, cx, cap, max, history).await
    }

    async fn advance_sweep_index(&mut self, cx: &Cx) -> Result<SweepIndexAdvance, BookError> {
        Book::advance_sweep_index_report(self, cx).await
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> TimedBook for AsyncBook<V, B> {
    fn latest_tick(&self, cx: &Cx) -> Result<Option<Tick>, BookError> {
        AsyncBook::latest_tick(self, &PurposeContexts::narrow_runtime_root(cx))
    }

    fn corroborated_tick_at(&self, cx: &Cx, at: CommitSeq) -> Result<Option<Tick>, BookError> {
        AsyncBook::corroborated_tick_at(self, &PurposeContexts::narrow_runtime_root(cx), at)
    }

    async fn record_tick(
        &mut self,
        cx: &Cx,
        ns: u64,
        ok: bool,
        cap: &Capability,
    ) -> Outcome<Ticked> {
        AsyncBook::record_tick(self, &PurposeContexts::narrow_runtime_root(cx), ns, ok, cap).await
    }

    async fn sweep_expiry(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<(Option<SweepBatch>, SweepReadWitness)> {
        AsyncBook::sweep_expiry_with_witness(
            self,
            &PurposeContexts::narrow_runtime_root(cx),
            cap,
            max,
        )
        .await
    }

    async fn sweep_reversals(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<Option<ReversalBatch>> {
        AsyncBook::sweep_reversals(self, &PurposeContexts::narrow_runtime_root(cx), cap, max).await
    }

    async fn sweep_recurring(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
        history: &mut Option<fa::RecurringHistory>,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>> {
        AsyncBook::sweep_recurring_with_history(
            self,
            &PurposeContexts::narrow_runtime_root(cx),
            cap,
            max,
            history,
        )
        .await
    }

    async fn advance_sweep_index(&mut self, cx: &Cx) -> Result<SweepIndexAdvance, BookError> {
        AsyncBook::advance_sweep_index_report(self, &PurposeContexts::narrow_runtime_root(cx)).await
    }
}

/// Record a paged sweep index advance for status; whether it reached head.
fn noted(
    advanced: Result<SweepIndexAdvance, BookError>,
    current: &mut Option<bool>,
    error: &mut Option<String>,
    rebuilt: &mut bool,
) -> bool {
    match advanced {
        Ok(report) => {
            *current = Some(true);
            *error = None;
            *rebuilt |= report.rebuilt;
            true
        }
        Err(failure) => {
            *current = Some(false);
            *error = Some(failure.to_string());
            false
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Cycle {
    pub corroborated: bool,
    pub expired: usize,
    pub reversed: usize,
    pub blocked_reversals: usize,
    pub recurring: usize,
    pub blocked_recurring: usize,
    /// Whether the paged sweep index reached the cycle's final head.
    pub sweep_index_current: bool,
}

/// Timed work owned by the daemon's serving region. Dropping the server
/// drops this state; no worker, thread, or background task outlives it.
pub struct TimedWork {
    policy: Policy,
    // Timing System authority exists only after explicit --bootstrap-system.
    capability: Option<Capability>,
    judge: Judge,
    next: Option<Time>,
    cycles: u64,
    last_tick_utc_ns: Option<u64>,
    last_tick_monotonic_ok: Option<bool>,
    // The last tick lies too long after the last corroborated one. Only a
    // person ends that (fa schedule confirm-clock); the daemon never does.
    clock_gap: Option<ClockGap>,
    error: Option<String>,
    // The latest observation, by the loop or for a critical command,
    // journaled a new corroborated tick (fa-jve5). A hold counts from the
    // latest corroborated tick (`sweep::tick_before`), so until this holds
    // that tick may be arbitrarily old, however regularly the loop is still
    // scheduled. That is so after launch, since the first observation only
    // sets the judge's baseline, after an observation that failed or was not
    // corroborated, and for as long as a stepped host clock keeps every tick
    // uncorroborated.
    fresh_record: bool,
    // The last attempt to advance the paged sweep index, and why it failed.
    // A failure never stops the cycle (discovery falls back to the exact
    // scan), so it is reported here instead of being dropped.
    sweep_index_current: Option<bool>,
    sweep_index_error: Option<String>,
    // Either advance in this cycle can reconstruct the index. Keep that fact
    // even when the post-effects advance subsequently carries it normally.
    sweep_index_rebuilt: bool,
    // Actual expiry discovery/validation work from the last timer cycle.
    // None when that cycle did not complete an admitted expiry sweep.
    expiry_reads: Option<SweepReadWitness>,
    // A verified native prefix, owned by this serving region. On restart it
    // is absent; no mutable schedule projection supplies its initial truth.
    recurring_history: Option<fa::RecurringHistory>,
    registers: Option<registers::RegisterWork>,
    register_wake: bool,
}

impl TimedWork {
    /// Call only after an explicit `serve --bootstrap-system` launch and
    /// successful opening with the supplied book keys. This grants the
    /// intrinsic actor exactly witness/post on this book in the trusted
    /// local posture. It does not authenticate a remote caller or journal
    /// an issuance, and the lease is not an input to this constructor.
    pub fn bootstrap(cx: &Cx, book: &Book, policy: Policy) -> Result<Self, TimedError> {
        Self::bootstrap_for_book(cx, book.context().book_id, policy)
    }

    pub(crate) fn bootstrap_for_book(
        cx: &Cx,
        book: Id128,
        policy: Policy,
    ) -> Result<Self, TimedError> {
        policy.validate()?;
        let now = clock::timer(cx)?.now();
        clock::deadline_after(now, policy.tick_ns)?;
        let system = fa_journal::rows::system_principal(book);
        let capability = Capability::new(system, Profile::System, &[Op::Witness, Op::Post], system)
            .and_then(|cap| cap.for_books(&[book]))
            .map_err(|e| TimedError::Authority(e.to_string()))?;
        Ok(Self {
            policy,
            capability: Some(capability),
            judge: Judge::new(policy.clock_drift_ns),
            next: Some(now),
            cycles: 0,
            last_tick_utc_ns: None,
            last_tick_monotonic_ok: None,
            clock_gap: None,
            error: None,
            fresh_record: false,
            sweep_index_current: None,
            sweep_index_error: None,
            sweep_index_rebuilt: false,
            expiry_reads: None,
            recurring_history: None,
            registers: None,
            register_wake: false,
        })
    }

    /// Run derived-cache maintenance with its own book-scoped service
    /// authority, without enabling TimeEvidence, expiries, or reversals.
    pub fn maintenance_only(
        cx: &Cx,
        policy: Policy,
        periods: Vec<String>,
    ) -> Result<Self, registers::ConfigurationError> {
        Self::maintenance_only_with_measures(
            cx,
            policy,
            periods,
            registers::MeasureSelection::Native,
        )
    }

    /// Maintain the explicit projection selection without timed accounting effects.
    pub fn maintenance_only_with_measures(
        cx: &Cx,
        policy: Policy,
        periods: Vec<String>,
        measures: registers::MeasureSelection,
    ) -> Result<Self, registers::ConfigurationError> {
        policy
            .validate()
            .map_err(|_| registers::ConfigurationError("invalid daemon maintenance policy"))?;
        let now = clock::timer(cx)
            .map_err(|_| {
                registers::ConfigurationError("register maintenance requires a timer capability")
            })?
            .now();
        let next = clock::deadline_after(now, policy.tick_ns)
            .map_err(|_| registers::ConfigurationError("register maintenance deadline overflow"))?;
        Ok(Self {
            policy,
            capability: None,
            judge: Judge::new(policy.clock_drift_ns),
            next: Some(next),
            cycles: 0,
            last_tick_utc_ns: None,
            last_tick_monotonic_ok: None,
            clock_gap: None,
            error: None,
            fresh_record: false,
            sweep_index_current: None,
            sweep_index_error: None,
            sweep_index_rebuilt: false,
            expiry_reads: None,
            recurring_history: None,
            registers: Some(registers::RegisterWork::for_measures(periods, measures)?),
            register_wake: false,
        })
    }

    #[must_use]
    pub fn timing_enabled(&self) -> bool {
        self.capability.is_some()
    }

    /// The clock fad hands a command (fa-jve5). `Recorded` tells the command
    /// that the daemon's record already covers it, so it takes no reading of
    /// its own. A critical command is covered once `before_command` journaled
    /// a fresh tick for it (`ticked_for_command`); `fa schedule sweep` would
    /// otherwise record a second one. Any other command, such as `fa post`
    /// or `fa reserve` counting a timed hold from the latest record
    /// (fa-o9b7), is covered only while the loop is still scheduled to record
    /// the next one and the latest observation recorded a new corroborated
    /// tick (`fresh_record`). Otherwise the record a hold counts from may be
    /// stale while fad keeps serving: one left days before this launch, one
    /// left by a loop stopped by cancellation or a timer error, or one left
    /// before cycles that keep failing or stay uncorroborated. Such a
    /// command gets `Off` and records a reading of its own, as on a host
    /// without a daemon.
    #[must_use]
    pub(crate) fn command_clock(
        work: Option<&Self>,
        ticked_for_command: bool,
    ) -> fa_cli::cli::DaemonClock {
        match work {
            Some(work)
                if work.timing_enabled()
                    && (ticked_for_command || (work.next.is_some() && work.fresh_record)) =>
            {
                fa_cli::cli::DaemonClock::Recorded
            }
            _ => fa_cli::cli::DaemonClock::Off,
        }
    }

    /// Explicit local-launch selection of derived period maintenance. No
    /// wire request can reach this builder or broaden these exact codes.
    /// Existing launchers remain timing-only until they call this method.
    pub fn with_register_maintenance(
        self,
        periods: Vec<String>,
    ) -> Result<Self, registers::ConfigurationError> {
        self.with_register_maintenance_measures(periods, registers::MeasureSelection::Native)
    }

    /// Add explicit native, functional, or combined derived-cache maintenance.
    pub fn with_register_maintenance_measures(
        mut self,
        periods: Vec<String>,
        measures: registers::MeasureSelection,
    ) -> Result<Self, registers::ConfigurationError> {
        if self.registers.is_some() {
            return Err(registers::ConfigurationError(
                "register maintenance is already configured",
            ));
        }
        self.registers = Some(registers::RegisterWork::for_measures(periods, measures)?);
        Ok(self)
    }

    #[must_use]
    pub fn register_maintenance(&self) -> Option<&registers::RegisterWork> {
        self.registers.as_ref()
    }

    pub(crate) fn deadline(&self) -> Option<Time> {
        self.next.map(|next| {
            if self.register_wake {
                Time::from_nanos(0)
            } else {
                next
            }
        })
    }

    /// The serving region observed a request advance the committed frontier.
    /// Coalesce notifications; a cache publication never notifies itself.
    /// Only periods explicitly selected at launch can be advanced.
    pub(crate) fn notify_commit(&mut self) {
        if self.registers.is_some() && self.next.is_some() {
            self.register_wake = true;
        }
    }

    /// An early commit wake runs one cache attempt without sampling UTC,
    /// sweeping, or postponing the regular timer. If that timer is already
    /// due, the normal cycle below consumes the notification and does both.
    pub(crate) async fn run_register_wake<B: registers::RegisterBook>(
        &mut self,
        cx: &Cx,
        book: &mut B,
    ) -> bool {
        if !core::mem::take(&mut self.register_wake) {
            return false;
        }
        if cx.checkpoint().is_err() {
            self.next = None;
            return true;
        }
        let Some(next) = self.next else {
            return false;
        };
        let Ok(timer) = clock::timer(cx) else {
            return false;
        };
        if timer.now() >= next {
            return false;
        }
        if let Some(registers) = self.registers.as_mut() {
            registers.run_cycle(cx, book).await;
        }
        true
    }

    pub(crate) async fn run_due<B: TimedBook + registers::RegisterBook>(
        &mut self,
        cx: &Cx,
        book: &mut B,
    ) {
        if self.run_register_wake(cx, book).await {
            return;
        }
        if self.capability.is_some() {
            let sample = SystemClock.observe(cx);
            let _ = self.run_maintained_observation(cx, book, sample).await;
            return;
        }
        if cx.checkpoint().is_err() {
            self.next = None;
            return;
        }
        if let Some(registers) = self.registers.as_mut() {
            registers.run_cycle(cx, book).await;
        }
        let _ = self.schedule_next(cx);
    }

    /// Journal a fresh, locally corroborated observation for an already
    /// admitted critical command. This does not sweep, advance registers, or
    /// postpone the periodic deadline: only the requested command may follow.
    pub(crate) async fn before_command(
        &mut self,
        cx: &Cx,
        book: &mut Book,
    ) -> Result<Ticked, TimedError> {
        let sample = SystemClock.observe(cx);
        self.command_observation(cx, book, sample).await
    }

    pub(crate) async fn command_observation<B: TimedBook>(
        &mut self,
        cx: &Cx,
        book: &mut B,
        sample: Result<Observation, ClockError>,
    ) -> Result<Ticked, TimedError> {
        let result = match sample {
            Ok(sample) => self.record_observation(cx, book, sample).await,
            Err(error) => {
                self.fresh_record = false;
                Err(error.into())
            }
        };
        let recorded = result
            .as_ref()
            .is_ok_and(|(ticked, _)| !ticked.already_recorded);
        let result = result.and_then(|(ticked, corroborated)| {
            if ticked.already_recorded {
                return Err(TimedError::StaleTick);
            }
            // A startup sample or a clock jump is recorded honestly, but cannot
            // supply corroborated time for a critical publication. Retrying
            // waits for the real clock to corroborate; no synthetic increment.
            // A lasting step (an NTP correction, a suspended host) never
            // corroborates against the startup baseline, which a running
            // daemon never moves (clock.rs); only a restart takes a new one.
            if corroborated {
                Ok(ticked)
            } else if let Some(gap) = self.clock_gap {
                Err(TimedError::Refused(gap.refusal()))
            } else {
                Err(TimedError::Refused(Refusal::new(
                    fa_journal::refusal::code::TICK_UNCORROBORATED,
                    fa_journal::exit::REFUSAL,
                    "the fresh daemon TimeEvidence tick is not corroborated; the requested operation was not run",
                    "plan §7.1a; fa-7uhr (fresh time evidence before critical publication)",
                    "wait for the daemon's next locally corroborated clock observation, then retry the same command; inspect fad status for timed_work_error. If ticks stay uncorroborated, the host clock was stepped (an NTP correction or a suspend) away from the daemon's startup baseline, which is never re-baselined while it runs: restart fad to take a new baseline",
                )))
            }
        });
        self.error = result.as_ref().err().map(ToString::to_string);
        // Even an uncorroborated tick is a committed observation. Its consumer
        // still performs current-authority admission at the new frontier.
        if recorded {
            self.notify_commit();
        }
        result
    }

    /// One shared production/lab path. Cache maintenance is independent of
    /// UTC corroboration: it consumes committed facts, never authorizes an
    /// expiry or reversal. Preserve timing errors and per-period errors
    /// separately, and never attempt maintenance after cancellation.
    pub(crate) async fn run_maintained_observation<B: TimedBook + registers::RegisterBook>(
        &mut self,
        cx: &Cx,
        book: &mut B,
        sample: Result<Observation, ClockError>,
    ) -> Result<Cycle, TimedError> {
        let result = self.run_observation(cx, book, sample).await;
        if self.next.is_some()
            && let Some(registers) = self.registers.as_mut()
        {
            registers.run_cycle(cx, book).await;
            // A fold may exceed the tick interval. Rearm AFTER it,
            // otherwise continuously-due maintenance can starve I/O.
            self.schedule_next(cx)?;
        }
        result
    }

    fn schedule_next(&mut self, cx: &Cx) -> Result<(), TimedError> {
        match clock::timer(cx)
            .and_then(|driver| clock::deadline_after(driver.now(), self.policy.tick_ns))
        {
            Ok(next) => self.next = Some(next),
            Err(error) => {
                self.next = None;
                self.error = Some(error.to_string());
                return Err(error.into());
            }
        }
        Ok(())
    }

    /// The production sampler and the actual virtual-time lab feed the
    /// same admission path. Each call is one cycle, never a catch-up drain.
    pub(crate) async fn run_observation<B: TimedBook>(
        &mut self,
        cx: &Cx,
        book: &mut B,
        sample: Result<Observation, ClockError>,
    ) -> Result<Cycle, TimedError> {
        self.expiry_reads = None;
        self.sweep_index_rebuilt = false;
        self.fresh_record = false;
        self.cycles = self.cycles.saturating_add(1);
        let result = match sample {
            Ok(sample) => self.cycle(cx, book, sample).await,
            Err(error) => Err(error.into()),
        };
        self.error = result.as_ref().err().map(ToString::to_string);
        // Delay from completion. Missed intervals never become an
        // unbounded burst; the next read/accept always has a chance to run.
        self.schedule_next(cx)?;
        result
    }

    async fn cycle<B: TimedBook>(
        &mut self,
        cx: &Cx,
        book: &mut B,
        sample: Observation,
    ) -> Result<Cycle, TimedError> {
        let (_ticked, corroborated) = self.record_observation(cx, book, sample).await?;
        let mut cycle = Cycle {
            corroborated,
            ..Cycle::default()
        };
        if !corroborated {
            return Ok(cycle);
        }
        let capability = self
            .capability
            .as_ref()
            .ok_or_else(|| TimedError::Authority("timed accounting effects are disabled".into()))?;
        // Both kernel paths also witness current tick corroboration and
        // current capability policy inside their own transactions.
        cx.checkpoint().map_err(|_| ClockError::Cancelled)?;
        // The disposable paged index turns candidate discovery into a read of
        // the committed delta instead of a whole-book scan (fa-gpd4,
        // fa-0hs4.11). It is derived state: failed maintenance still allows
        // discovery from a servable index plus tail, or the exact scan.
        cycle.sweep_index_current = noted(
            book.advance_sweep_index(cx).await,
            &mut self.sweep_index_current,
            &mut self.sweep_index_error,
            &mut self.sweep_index_rebuilt,
        );
        let (batch, reads) = admitted(
            book.sweep_expiry(cx, capability, self.policy.sweep_batch)
                .await,
        )?;
        self.expiry_reads = Some(reads);
        if let Some(batch) = batch {
            cycle.expired = batch.expired.len();
        }
        cx.checkpoint().map_err(|_| ClockError::Cancelled)?;
        if let Some(batch) = admitted(
            book.sweep_reversals(cx, capability, self.policy.sweep_batch)
                .await,
        )? {
            cycle.reversed = batch.minted.len();
            cycle.blocked_reversals = batch.blocked.len();
        }
        cx.checkpoint().map_err(|_| ClockError::Cancelled)?;
        if let Some(batch) = admitted(
            book.sweep_recurring(
                cx,
                capability,
                self.policy.sweep_batch,
                &mut self.recurring_history,
            )
            .await,
        )? {
            cycle.recurring = batch.posted.len();
            cycle.blocked_recurring = batch.blocked.len();
        }
        // Carry the index over this cycle's own effects, so the next cycle
        // reads only what commits in between.
        if cycle.expired + cycle.reversed + cycle.recurring > 0 {
            cycle.sweep_index_current = noted(
                book.advance_sweep_index(cx).await,
                &mut self.sweep_index_current,
                &mut self.sweep_index_error,
                &mut self.sweep_index_rebuilt,
            );
        }
        Ok(cycle)
    }

    async fn record_observation<B: TimedBook>(
        &mut self,
        cx: &Cx,
        book: &mut B,
        sample: Observation,
    ) -> Result<(Ticked, bool), TimedError> {
        self.fresh_record = false;
        clock::timer(cx)?;
        let capability = self
            .capability
            .as_ref()
            .ok_or_else(|| TimedError::Authority("timed accounting effects are disabled".into()))?;
        let corroborated = self.judge.observe(sample)?;
        let ticked = admitted(
            book.record_tick(cx, sample.utc_ns, corroborated, capability)
                .await,
        )?;
        // An idempotent retry may return an old tick. It is not current
        // clock evidence, even if that old tick was corroborated.
        if book.latest_tick(cx)? != Some(ticked.tick) {
            return Err(TimedError::StaleTick);
        }
        // The kernel can downgrade an observation under its retained clock
        // skew law. Judge the committed evidence, not only the caller's flag.
        let baseline = book.corroborated_tick_at(cx, ticked.recorded_at)?;
        let corroborated = corroborated && baseline == Some(ticked.tick);
        self.clock_gap = ClockGap::between(baseline, Some(ticked.tick));
        self.last_tick_utc_ns = Some(ticked.tick.observed_utc_ns);
        self.last_tick_monotonic_ok = Some(corroborated);
        self.fresh_record = corroborated && !ticked.already_recorded;
        Ok((ticked, corroborated))
    }
}

/// Fixed-shape status fields, including for an unconfigured/stopped daemon.
#[must_use]
pub fn status_fields(work: Option<&TimedWork>) -> Vec<(&'static str, Json)> {
    let number = |n: Option<u64>| n.map_or(Json::Null, |n| Json::Int(i128::from(n)));
    vec![
        (
            "timed_work_enabled",
            Json::Bool(work.is_some_and(TimedWork::timing_enabled)),
        ),
        (
            "timed_authority",
            work.filter(|w| w.timing_enabled())
                .map_or(Json::Null, |_| s("trusted-local-book-keys")),
        ),
        (
            "tick_ns",
            number(
                work.filter(|w| w.timing_enabled())
                    .map(|w| w.policy.tick_ns),
            ),
        ),
        (
            "sweep_batch",
            work.filter(|w| w.timing_enabled())
                .map_or(Json::Null, |w| Json::Int(w.policy.sweep_batch as i128)),
        ),
        (
            "clock_drift_ns",
            number(
                work.filter(|w| w.timing_enabled())
                    .map(|w| w.policy.clock_drift_ns),
            ),
        ),
        (
            "timed_cycles",
            Json::Int(i128::from(
                work.filter(|w| w.timing_enabled()).map_or(0, |w| w.cycles),
            )),
        ),
        (
            "last_tick_utc_ns",
            number(work.and_then(|w| w.last_tick_utc_ns)),
        ),
        (
            "last_tick_monotonic_ok",
            work.and_then(|w| w.last_tick_monotonic_ok)
                .map_or(Json::Null, Json::Bool),
        ),
        (
            "clock_gap_days",
            number(work.and_then(|w| w.clock_gap).map(|gap| gap.days())),
        ),
        (
            "timed_work_error",
            work.and_then(|w| w.error.as_deref()).map_or(Json::Null, s),
        ),
        (
            "sweep_index_current",
            work.and_then(|w| w.sweep_index_current)
                .map_or(Json::Null, Json::Bool),
        ),
        (
            "sweep_index_error",
            work.and_then(|w| w.sweep_index_error.as_deref())
                .map_or(Json::Null, s),
        ),
        (
            "sweep_index",
            work.and_then(|w| {
                w.expiry_reads
                    .map(|reads| expiry_index_path(reads, w.sweep_index_rebuilt))
            })
            .map_or(Json::Null, s),
        ),
        (
            "expiry_reads",
            work.and_then(|w| w.expiry_reads)
                .map_or(Json::Null, expiry_read_fields),
        ),
        (
            "register_maintenance",
            work.and_then(|w| w.registers.as_ref())
                .map_or(Json::Null, registers::RegisterWork::status),
        ),
    ]
}

fn expiry_index_path(reads: SweepReadWitness, rebuilt: bool) -> &'static str {
    if !reads.used_index {
        "fallback"
    } else if rebuilt {
        "rebuilt"
    } else {
        "verified"
    }
}

fn expiry_read_fields(reads: SweepReadWitness) -> Json {
    obj(vec![
        ("used_index", Json::Bool(reads.used_index)),
        ("pages_read", Json::Int(reads.pages_read as i128)),
        ("candidates_read", Json::Int(reads.candidates_read as i128)),
        (
            "substrate_rows_read",
            Json::Int(reads.substrate_rows_read as i128),
        ),
        (
            "delta_batches_read",
            Json::Int(reads.delta_batches_read as i128),
        ),
        (
            "unrelated_entries_decoded",
            Json::Int(reads.unrelated_entries_decoded as i128),
        ),
    ])
}

/// Human status carries the authority posture and failures too.
#[must_use]
pub fn status_text(work: Option<&TimedWork>) -> String {
    let Some(work) = work else {
        return "timed work disabled".into();
    };
    let mut text = if work.timing_enabled() {
        let grade = match (work.clock_gap, work.last_tick_monotonic_ok) {
            (Some(gap), _) => format!(
                "the last tick is {} days after the last confirmed one; no automatic expiry or reversal effects until a person runs fa schedule confirm-clock --reason <why>",
                gap.days()
            ),
            (None, None) => "awaiting first observation".into(),
            (None, Some(false)) => {
                "last tick uncorroborated; no automatic expiry or reversal effects".into()
            }
            (None, Some(true)) => "last tick corroborated by the local monotonic clock".into(),
        };
        format!(
            "timed work uses trusted-local book-key System bootstrap; interval {} ns, at most {} expiry and {} reversal effects per cycle; {grade}",
            work.policy.tick_ns, work.policy.sweep_batch, work.policy.sweep_batch,
        )
    } else {
        "timed accounting effects disabled; no System authority was bootstrapped for clock, expiry or reversal work".into()
    };
    if let Some(error) = &work.error {
        text.push_str(&format!("; last cycle refused: {error}"));
    }
    if let Some(error) = &work.sweep_index_error {
        text.push_str(&format!("; paged sweep index did not advance ({error})"));
        if work.expiry_reads.is_some_and(|reads| !reads.used_index) {
            text.push_str("; expiry discovery fell back to the full scan");
        }
    }
    if let Some(reads) = work.expiry_reads {
        text.push_str(&format!(
            "; expiry discovery: index={}, path={}, pages={}, candidates={}, substrate rows={}",
            reads.used_index,
            expiry_index_path(reads, work.sweep_index_rebuilt),
            reads.pages_read,
            reads.candidates_read,
            reads.substrate_rows_read,
        ));
    }
    if let Some(registers) = &work.registers {
        text.push_str(&format!("; {}", registers.status_text()));
    } else {
        text.push_str("; register maintenance disabled");
    }
    text
}

#[cfg(test)]
mod tests;
