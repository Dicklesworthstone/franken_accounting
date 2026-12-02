//! Account-subtree certified period activity (plan §14.2, FA-INV-10.whole-entry,
//! bead fa-0x0.1).
//!
//! Serves period activity and a scope-bound retained-history certificate to a
//! capability carrying an `accounts` subtree caveat:
//! - projects the authorized account reach at the admitted chart epoch and
//!   recorded prefix before loading any leg or entry payload;
//! - folds only visible account legs into exact per-unit amounts (never
//!   loading unrelated entry payloads);
//! - keeps partially visible (mixed-scope) entries unobservable without
//!   explicit `partial_view` authority (never exposing entry identities or
//!   sibling accounts in the output or certificate);
//! - binds the resolved subtree, chart epoch, periods, and scope commitment
//!   into the certificate and refuses verification against a different reach.

use asupersync::fs::Vfs;
use fa_journal::genesis::BookContext;
use fa_journal::{KernelError, Refusal, exit};
use fa_model::{Id128, Reader, Writer, domain_digest};
use fa_policy::{AccountScope, Capability, Op};
use fa_registers::{
    ResolvedAccountSubtree, ScopedPeriodActivity, ScopedReadWork, TrialBalance,
    resolve_account_subtree_at, scoped_period_activity,
};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError, Outcome, RetainedCertificate};

pub const SCOPED_PERIOD_ACTIVITY_CERTIFICATE_FORMAT: &[u8] =
    b"fa:scoped-period-activity-certificate:v1";
pub const SCOPED_PERIOD_ACTIVITY_OUTPUT_FORMAT: &str = "fa:scoped-period-activity:v1";
pub const SCOPED_PERIOD_ACTIVITY_SCOPE_DOMAIN: &[u8] = b"fa:scoped-period-activity-scope:v1";
const DIGEST_DOMAIN: &[u8] = b"fa:scoped-period-activity-certificate-digest:v1";
const OUTPUT_DIGEST_DOMAIN: &[u8] = b"fa:report-output:v1";
pub const MAX_SCOPED_CERTIFICATE_BYTES: usize = crate::certificate::MAX_CERTIFICATE_BYTES;
const MAX_PERIODS: usize = 65_536;
const MAX_ROOTS: usize = 256;
const MAX_ACCOUNTS: usize = 65_536;

/// Independently supplied expected reach for verifying a delivered
/// [`ScopedPeriodActivityCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedPeriodActivityExpectation {
    pub periods: Vec<String>,
    pub account_roots: Vec<String>,
}

/// A certified account-subtree period-activity report paired with its
/// scope-bound certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedScopedPeriodActivity {
    pub report: ScopedPeriodActivity,
    pub certificate: ScopedPeriodActivityCertificate,
}

/// Retained-history replay certificate for an account-subtree period-activity
/// fold. Explicitly non-whole-book: binds the authorized account roots,
/// resolved accounts at the admitted chart epoch, selected periods,
/// capability commitment, and exact scope commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedPeriodActivityCertificate {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub known_at: CommitSeq,
    pub chart_epoch: CommitSeq,
    pub periods: Vec<String>,
    pub account_roots: Vec<String>,
    pub visible_accounts: Vec<VId>,
    pub subtree_digest: [u8; 32],
    pub scope_commitment: [u8; 32],
    pub producer: VId,
    pub capability_commitment: [u8; 32],
    pub output: Vec<u8>,
    pub output_digest: [u8; 32],
    pub digest: [u8; 32],
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::certificate::code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        message,
        "plan §14.2 / FA-INV-10.whole-entry / FA-INV-11 (scoped period-activity certificate binds its exact reach)",
        "verify the complete scoped period-activity certificate against its original book and matching account-subtree reach",
    )
}

fn encode_err(error: impl std::fmt::Display) -> Refusal {
    invalid(error.to_string())
}

fn canonical_sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

/// Canonical domain-separated commitment to the authorized period-activity
/// reach (`book_id`, `known_at`, `chart_epoch`, `periods`, `account_roots`,
/// `visible_accounts`, `subtree_digest`).
pub fn compute_scope_commitment(
    book_id: Id128,
    known_at: CommitSeq,
    chart_epoch: CommitSeq,
    periods: &[String],
    account_roots: &[String],
    visible_accounts: &[VId],
    subtree_digest: &[u8; 32],
) -> Result<[u8; 32], Refusal> {
    let mut w = Writer::new();
    w.fixed(&book_id.0)
        .u64(known_at.0)
        .u64(chart_epoch.0)
        .list(periods, |w, p| {
            w.str(p);
        })
        .list(account_roots, |w, r| {
            w.str(r);
        })
        .list(visible_accounts, |w, v| {
            w.u128(v.0);
        })
        .fixed(subtree_digest);
    let bytes = w.finish().map_err(encode_err)?;
    Ok(domain_digest(
        SCOPED_PERIOD_ACTIVITY_SCOPE_DOMAIN,
        &[&bytes],
    ))
}

/// Canonical output encoding of a scoped period-activity fold. Contains ONLY
/// visible subtree accounts and exact per-unit amounts — never any entry
/// identity (`VId`/`entry_digest`) or sibling account, and explicitly tagged
/// `whole_book = false`.
pub fn encode_scoped_output(
    book_id: Id128,
    tb: &TrialBalance,
    account_roots: &[String],
    scope_commitment: &[u8; 32],
) -> Result<Vec<u8>, Refusal> {
    let mut w = Writer::new();
    w.str(SCOPED_PERIOD_ACTIVITY_OUTPUT_FORMAT)
        .fixed(&book_id.0)
        .u64(tb.known_at.0)
        .bool(false) // whole_book = false (never labelled whole-book)
        .list(&tb.periods, |w, p| {
            w.str(p);
        })
        .list(account_roots, |w, root| {
            w.str(root);
        })
        .fixed(scope_commitment)
        .list(&tb.rows, |w, row| {
            w.u128(row.account.0)
                .str(&row.code)
                .str(&row.name)
                .u8(row.account_type.0)
                .u32(row.unit_id)
                .i128(row.debits)
                .i128(row.credits)
                .i128(row.debits_pending)
                .i128(row.credits_pending);
        });
    let totals: Vec<(&u32, &(i128, i128))> = tb.unit_totals.iter().collect();
    w.list(&totals, |w, (unit, (d, c))| {
        w.u32(**unit).i128(*d).i128(*c);
    });
    let pending: Vec<(&u32, &(i128, i128))> = tb.pending_unit_totals.iter().collect();
    w.list(&pending, |w, (unit, (d, c))| {
        w.u32(**unit).i128(*d).i128(*c);
    });
    let bytes = w.finish().map_err(encode_err)?;
    if bytes.len() > MAX_SCOPED_CERTIFICATE_BYTES {
        return Err(invalid(
            "scoped period-activity output exceeds 64 MiB limit",
        ));
    }
    Ok(bytes)
}

impl ScopedPeriodActivityCertificate {
    fn body_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut w = Writer::new();
        w.bytes(SCOPED_PERIOD_ACTIVITY_CERTIFICATE_FORMAT)
            .fixed(&self.book_id.0)
            .fixed(&self.branch_id.0)
            .u64(self.known_at.0)
            .u64(self.chart_epoch.0)
            .list(&self.periods, |w, p| {
                w.str(p);
            })
            .list(&self.account_roots, |w, r| {
                w.str(r);
            })
            .list(&self.visible_accounts, |w, v| {
                w.u128(v.0);
            })
            .fixed(&self.subtree_digest)
            .fixed(&self.scope_commitment)
            .u128(self.producer.0)
            .fixed(&self.capability_commitment)
            .bytes(&self.output)
            .fixed(&self.output_digest);
        w.finish().map_err(encode_err)
    }

    pub fn validate(&self) -> Result<(), Refusal> {
        if self.branch_id != Id128::TRUNK
            || self.periods.is_empty()
            || self.periods.len() > MAX_PERIODS
            || self.periods.iter().any(|p| p.is_empty() || p.len() > 128)
            || !self.periods.windows(2).all(|w| w[0] < w[1])
            || self.account_roots.is_empty()
            || self.account_roots.len() > MAX_ROOTS
            || self
                .account_roots
                .iter()
                .any(|r| r.is_empty() || r.len() > 128)
            || !self.account_roots.windows(2).all(|w| w[0] < w[1])
            || self.visible_accounts.len() > MAX_ACCOUNTS
            || !self.visible_accounts.windows(2).all(|w| w[0] < w[1])
        {
            return Err(invalid(
                "scoped period-activity certificate has invalid branch, periods, or account scope",
            ));
        }
        let expected_scope = compute_scope_commitment(
            self.book_id,
            self.known_at,
            self.chart_epoch,
            &self.periods,
            &self.account_roots,
            &self.visible_accounts,
            &self.subtree_digest,
        )?;
        if expected_scope != self.scope_commitment {
            return Err(invalid(
                "scoped period-activity certificate scope commitment mismatch",
            ));
        }
        if domain_digest(OUTPUT_DIGEST_DOMAIN, &[&self.output]) != self.output_digest {
            return Err(invalid(
                "scoped period-activity certificate output digest mismatch",
            ));
        }
        let body = self.body_bytes()?;
        if domain_digest(DIGEST_DOMAIN, &[&body]) != self.digest {
            return Err(invalid(
                "scoped period-activity certificate digest mismatch",
            ));
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.validate()?;
        let mut bytes = self.body_bytes()?;
        bytes.extend_from_slice(&self.digest);
        if bytes.len() > MAX_SCOPED_CERTIFICATE_BYTES {
            return Err(invalid(
                "scoped period-activity certificate exceeds 64 MiB limit",
            ));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_SCOPED_CERTIFICATE_BYTES {
            return Err(invalid(
                "scoped period-activity certificate exceeds 64 MiB limit",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.bytes(64, "scoped period-activity format")
            .map_err(encode_err)?
            != SCOPED_PERIOD_ACTIVITY_CERTIFICATE_FORMAT
        {
            return Err(invalid(
                "not a supported scoped period-activity certificate",
            ));
        }
        let book_id = Id128(r.fixed("scoped book_id").map_err(encode_err)?);
        let branch_id = Id128(r.fixed("scoped branch_id").map_err(encode_err)?);
        let known_at = CommitSeq(r.u64("scoped known_at").map_err(encode_err)?);
        let chart_epoch = CommitSeq(r.u64("scoped chart_epoch").map_err(encode_err)?);
        let period_count = r.count(MAX_PERIODS, "scoped periods").map_err(encode_err)?;
        let mut periods = Vec::with_capacity(period_count);
        for _ in 0..period_count {
            periods.push(r.str(128, "scoped period code").map_err(encode_err)?.into());
        }
        let root_count = r
            .count(MAX_ROOTS, "scoped account roots")
            .map_err(encode_err)?;
        let mut account_roots = Vec::with_capacity(root_count);
        for _ in 0..root_count {
            account_roots.push(
                r.str(128, "scoped account root")
                    .map_err(encode_err)?
                    .into(),
            );
        }
        let account_count = r
            .count(MAX_ACCOUNTS, "scoped visible accounts")
            .map_err(encode_err)?;
        let mut visible_accounts = Vec::with_capacity(account_count);
        for _ in 0..account_count {
            visible_accounts.push(VId(r.u128("scoped account vid").map_err(encode_err)?));
        }
        let subtree_digest = r.fixed("scoped subtree digest").map_err(encode_err)?;
        let scope_commitment = r.fixed("scoped scope commitment").map_err(encode_err)?;
        let producer = VId(r.u128("scoped producer").map_err(encode_err)?);
        let capability_commitment = r
            .fixed("scoped capability commitment")
            .map_err(encode_err)?;
        let output = r
            .bytes(MAX_SCOPED_CERTIFICATE_BYTES, "scoped output")
            .map_err(encode_err)?
            .to_vec();
        let output_digest = r.fixed("scoped output digest").map_err(encode_err)?;
        let digest = r.fixed("scoped digest").map_err(encode_err)?;
        r.finish().map_err(encode_err)?;

        let cert = Self {
            book_id,
            branch_id,
            known_at,
            chart_epoch,
            periods,
            account_roots,
            visible_accounts,
            subtree_digest,
            scope_commitment,
            producer,
            capability_commitment,
            output,
            output_digest,
            digest,
        };
        cert.validate()?;
        if cert.canonical_bytes()?.as_slice() != bytes {
            return Err(invalid("noncanonical scoped period-activity certificate"));
        }
        Ok(cert)
    }

    #[must_use]
    pub fn format(&self) -> &'static [u8] {
        SCOPED_PERIOD_ACTIVITY_CERTIFICATE_FORMAT
    }
}

struct ScopedActivityRequest<'a> {
    periods: &'a [String],
    known_at: Option<CommitSeq>,
    produce: bool,
}

/// Admit an account-subtree period-activity read or certification before
/// loading any leg or entry payload, returning the resolved subtree and
/// admitted recorded sequence.
fn admit_and_resolve<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    principal: VId,
    capability: &Capability,
    request: ScopedActivityRequest<'_>,
) -> Outcome<(ResolvedAccountSubtree, Vec<String>)> {
    let query = cx.query();
    query.checkpoint().map_err(BookError::Context)?;
    let authority =
        match fa_journal::policy::admit_account_scoped_reads(db, book, principal, capability)? {
            Ok(authority) => authority,
            Err(refusal) => return Ok(Err(refusal)),
        };
    if request.produce
        && let Err(denial) =
            fa_policy::require(capability, Op::Produce, "certifying scoped period activity")
                .and_then(|()| fa_policy::admit_direct_write(capability))
    {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    let Some(roots) = capability.accounts() else {
        return Ok(Err(Refusal::new(
            fa_journal::refusal::code::CAPABILITY,
            exit::SAFETY,
            "scoped period activity requires a capability with an `accounts` subtree caveat",
            "plan §14.2 / bead fa-0x0.1",
            "use an account-subtree capability, or call the whole-book period activity path",
        )));
    };
    let canonical_periods = canonical_sorted(request.periods.to_vec());
    if canonical_periods.is_empty() {
        return Err(fa_registers::RegisterError::InvalidSelection(
            "select at least one period".into(),
        )
        .into());
    }
    let observes = match request.known_at {
        Some(seq) => fa_policy::Observes::At(seq),
        None => fa_policy::Observes::Head,
    };
    if let Err(denial) = fa_policy::admit::reach_recorded(capability, observes) {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    if let Err(denial) = fa_policy::admit::reach_periods(capability, Some(&canonical_periods)) {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    let head = db.frontier().map_err(KernelError::from)?;
    let at = request.known_at.unwrap_or(head);
    if at > head {
        return Err(fa_registers::RegisterError::InvalidSelection(format!(
            "known-at sequence {} is beyond book head {}",
            at.0, head.0
        ))
        .into());
    }

    // Project the authorized account reach FIRST (walking strictly downward
    // from the caveat's own roots at `at`), then judge all scope caveats
    // (`known_at_most`, `periods`, `effective_through`, `accounts`) BEFORE
    // reading any leg or entry payload.
    let mut work = ScopedReadWork::default();
    let roots: Vec<_> = roots.iter().cloned().collect();
    let subtree = resolve_account_subtree_at(db, Some(&query), book, &roots, at, &mut work)?;
    let scope = AccountScope::compiled(subtree.members.clone());
    let period_refs: Vec<&str> = canonical_periods.iter().map(String::as_str).collect();
    let visible_accounts = subtree.account_vids();
    if let Err(refusal) =
        authority.scoped_periods(book, at, &period_refs, &scope, &visible_accounts)
    {
        return Ok(Err(refusal));
    }
    Ok(Ok((subtree, canonical_periods)))
}

fn build_certificate(
    book_id: Id128,
    principal: VId,
    capability: &Capability,
    report: &ScopedPeriodActivity,
) -> Result<ScopedPeriodActivityCertificate, Refusal> {
    let visible_accounts = report.subtree.account_vids();
    let scope_commitment = compute_scope_commitment(
        book_id,
        report.subtree.known_at,
        report.subtree.chart_epoch,
        &report.trial_balance.periods,
        &report.subtree.roots,
        &visible_accounts,
        &report.subtree.subtree_digest,
    )?;
    let output = encode_scoped_output(
        book_id,
        &report.trial_balance,
        &report.subtree.roots,
        &scope_commitment,
    )?;
    let output_digest = domain_digest(OUTPUT_DIGEST_DOMAIN, &[&output]);
    let capability_commitment = capability
        .commitment()
        .map_err(|e| invalid(format!("capability commitment: {e}")))?;
    let mut cert = ScopedPeriodActivityCertificate {
        book_id,
        branch_id: Id128::TRUNK,
        known_at: report.subtree.known_at,
        chart_epoch: report.subtree.chart_epoch,
        periods: report.trial_balance.periods.clone(),
        account_roots: report.subtree.roots.clone(),
        visible_accounts,
        subtree_digest: report.subtree.subtree_digest,
        scope_commitment,
        producer: principal,
        capability_commitment,
        output,
        output_digest,
        digest: [0; 32],
    };
    let body = cert.body_bytes()?;
    cert.digest = domain_digest(DIGEST_DOMAIN, &[&body]);
    cert.validate()?;
    Ok(cert)
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Fold period activity strictly for an account-subtree capability at
    /// `known_at` (`None` = HEAD) without loading unrelated entry payloads.
    pub fn scoped_period_activity(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<ScopedPeriodActivity> {
        let (subtree, canonical_periods) = match admit_and_resolve(
            &self.db,
            cx,
            &self.context,
            principal,
            capability,
            ScopedActivityRequest {
                periods,
                known_at,
                produce: false,
            },
        )? {
            Ok(admitted) => admitted,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let allow_partial_view = capability.holds(Op::PartialView);
        let report = scoped_period_activity(
            &self.db,
            Some(&cx.query()),
            &self.context,
            &canonical_periods,
            &subtree,
            allow_partial_view,
        )?;
        Ok(Ok(report))
    }

    /// Certify period activity for an account-subtree capability, binding its
    /// exact resolved subtree, chart epoch, periods, and scope commitment into
    /// a [`ScopedPeriodActivityCertificate`].
    pub fn certify_scoped_period_activity(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        periods: &[String],
        known_at: Option<CommitSeq>,
    ) -> Outcome<CertifiedScopedPeriodActivity> {
        let (subtree, canonical_periods) = match admit_and_resolve(
            &self.db,
            cx,
            &self.context,
            principal,
            capability,
            ScopedActivityRequest {
                periods,
                known_at,
                produce: true,
            },
        )? {
            Ok(admitted) => admitted,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let allow_partial_view = capability.holds(Op::PartialView);
        let report = scoped_period_activity(
            &self.db,
            Some(&cx.query()),
            &self.context,
            &canonical_periods,
            &subtree,
            allow_partial_view,
        )?;
        let certificate =
            match build_certificate(self.context.book_id, principal, capability, &report) {
                Ok(cert) => cert,
                Err(refusal) => return Ok(Err(refusal)),
            };
        Ok(Ok(CertifiedScopedPeriodActivity {
            report,
            certificate,
        }))
    }

    /// Verify and replay a [`ScopedPeriodActivityCertificate`] against the book
    /// at its bound coordinate, refusing whenever the caller's reach or
    /// independently supplied expectation disagrees with the certificate's
    /// bound scope commitment.
    pub fn replay_scoped_period_activity(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ScopedPeriodActivityCertificate,
        expected: Option<&ScopedPeriodActivityExpectation>,
    ) -> Outcome<ScopedPeriodActivity> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        let authority = match fa_journal::policy::admit_account_scoped_reads(
            &self.db,
            &self.context,
            principal,
            capability,
        )? {
            Ok(authority) => authority,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(denial) = fa_policy::admit::reach_recorded(
            capability,
            fa_policy::Observes::At(certificate.known_at),
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(denial) = fa_policy::admit::reach_periods(capability, Some(&certificate.periods))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = certificate.validate() {
            return Ok(Err(refusal));
        }
        if certificate.book_id != self.context.book_id {
            return Ok(Err(invalid(
                "scoped period-activity certificate belongs to another book",
            )));
        }
        let head = self.db.frontier().map_err(KernelError::from)?;
        if certificate.known_at > head {
            return Ok(Err(invalid(format!(
                "scoped certificate known_at {} is beyond book head {}",
                certificate.known_at.0, head.0
            ))));
        }

        // If an independent expectation was supplied, require an exact match
        // on periods and account subtree roots BEFORE loading leg payloads.
        if let Some(expect) = expected {
            let expected_periods = canonical_sorted(expect.periods.clone());
            let expected_roots = canonical_sorted(expect.account_roots.clone());
            if expected_periods != certificate.periods
                || expected_roots != certificate.account_roots
            {
                return Ok(Err(invalid(
                    "scoped period-activity certificate reach differs from expected periods or account roots",
                )));
            }
        }

        // If the verifying caller carries an `accounts` caveat, its own
        // authorized reach MUST match the certificate's bound roots (never
        // verify a certificate produced for a different subtree).
        if let Some(caller_roots) = capability.accounts()
            && caller_roots.iter().ne(&certificate.account_roots)
        {
            return Ok(Err(invalid(
                "caller account-subtree reach differs from the certificate's bound scope",
            )));
        }

        // Resolve the certificate's bound roots at its bound recorded prefix
        // and verify the caller's temporal/period/account caveats cover it.
        let mut work = ScopedReadWork::default();
        let subtree = resolve_account_subtree_at(
            &self.db,
            Some(&query),
            &self.context,
            &certificate.account_roots,
            certificate.known_at,
            &mut work,
        )?;
        let scope = AccountScope::compiled(subtree.members.clone());
        let period_refs: Vec<&str> = certificate.periods.iter().map(String::as_str).collect();
        let visible_accounts = subtree.account_vids();
        if let Err(refusal) = authority.scoped_periods(
            &self.context,
            certificate.known_at,
            &period_refs,
            &scope,
            &visible_accounts,
        ) {
            return Ok(Err(refusal));
        }

        // Verify the resolved subtree and scope commitment match the
        // certificate's bound chart epoch and scope commitment exactly.
        let recomputed_scope = match compute_scope_commitment(
            self.context.book_id,
            subtree.known_at,
            subtree.chart_epoch,
            &certificate.periods,
            &subtree.roots,
            &visible_accounts,
            &subtree.subtree_digest,
        ) {
            Ok(commitment) => commitment,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if subtree.chart_epoch != certificate.chart_epoch
            || visible_accounts != certificate.visible_accounts
            || subtree.subtree_digest != certificate.subtree_digest
            || recomputed_scope != certificate.scope_commitment
        {
            return Ok(Err(invalid(
                "resolved account subtree or scope commitment differs from the certificate",
            )));
        }

        let allow_partial_view = capability.holds(Op::PartialView);
        let replayed = scoped_period_activity(
            &self.db,
            Some(&query),
            &self.context,
            &certificate.periods,
            &subtree,
            allow_partial_view,
        )?;
        let replayed_output = match encode_scoped_output(
            self.context.book_id,
            &replayed.trial_balance,
            &subtree.roots,
            &recomputed_scope,
        ) {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if replayed_output != certificate.output {
            return Ok(Err(invalid(
                "replayed scoped period-activity output differs from the certificate",
            )));
        }
        Ok(Ok(replayed))
    }

    /// Retain a verified [`ScopedPeriodActivityCertificate`] in the book's
    /// certificate store under current account-subtree `Read + Produce`
    /// direct-write authority.
    pub async fn retain_scoped_period_activity(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ScopedPeriodActivityCertificate,
    ) -> Outcome<RetainedCertificate> {
        if let Err(refusal) = fa_journal::policy::admit_account_scoped_reads(
            &self.db,
            &self.context,
            principal,
            capability,
        )? {
            return Ok(Err(refusal));
        }
        if let Err(denial) = fa_policy::require(
            capability,
            Op::Produce,
            "retaining a scoped period-activity certificate",
        )
        .and_then(|()| fa_policy::admit_direct_write(capability))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let verified_at = self.head(cx)?;
        if let Err(refusal) =
            self.replay_scoped_period_activity(cx, principal, capability, certificate, None)?
        {
            return Ok(Err(refusal));
        }
        let context = self.context().clone();
        crate::certificate_store::retain_scoped_period_activity(
            &mut self.db,
            cx,
            &context,
            certificate,
            verified_at,
        )
        .await
    }

    /// Read a retained [`ScopedPeriodActivityCertificate`] by digest under
    /// current read authority, refusing if the caller's temporal, period, or
    /// account-subtree reach excludes the retained certificate.
    pub fn read_scoped_period_activity(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        digest: &[u8; 32],
    ) -> Outcome<ScopedPeriodActivityCertificate> {
        let authority = match fa_journal::policy::admit_account_scoped_reads(
            &self.db,
            &self.context,
            principal,
            capability,
        )? {
            Ok(authority) => authority,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let head = self.db.frontier().map_err(KernelError::from)?;
        let cert = match crate::certificate_store::read_scoped_period_activity(
            &self.db,
            &cx.query(),
            &self.context,
            digest,
            head,
        )? {
            Ok(cert) => cert,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(caller_roots) = capability.accounts()
            && caller_roots.iter().ne(&cert.account_roots)
        {
            return Ok(Err(invalid(
                "caller account-subtree reach differs from the retained certificate's bound scope",
            )));
        }
        let scope = AccountScope::compiled(cert.visible_accounts.iter().copied().collect());
        let period_refs: Vec<&str> = cert.periods.iter().map(String::as_str).collect();
        if let Err(refusal) = authority.scoped_periods(
            &self.context,
            cert.known_at,
            &period_refs,
            &scope,
            &cert.visible_accounts,
        ) {
            return Ok(Err(refusal));
        }
        Ok(Ok(cert))
    }
}
