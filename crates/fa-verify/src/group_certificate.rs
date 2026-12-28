//! Member-book group certificates, read independently of the producer
//! (bead fa-txeu, fa-bfrg part B; plan §12.4 and §14.5).
//!
//! A group that keeps one book per company certifies a month's consolidated
//! statements (`fa consolidate --period <m> --input … --certify`) and a range
//! of certified months (`fa consolidate --for <range> --input …
//! --month-certificates … --certify`) in its group book. The host can
//! regenerate every byte of either certificate from the original books
//! (`--certificate <file>`). This is the offline half. It needs only the
//! certificate, the group book's complete prefix with its records (`fa proof
//! prefix --with-record`) and that prefix's checkpoint, signed by a key the
//! recipient trusts (`fa proof signed-checkpoint`).
//!
//! ```text
//! month certificate = "fa:group-statement-certificate:v1" ‖ u128 approval vid ‖ u64 approved_at
//!                   ‖ bytes(proposal) ‖ [32] proposal digest ‖ bytes(approval record)
//! month proposal    = "fa:group-statement-approval:v1" ‖ [16] book ‖ u64 known_at
//!                   ‖ [32] run digest ‖ [32] elimination journal digest
//!                   ‖ [32] reporting journal digest ‖ [32] review digest ‖ [32] Workpaper
//!                   ‖ u128 uploader ‖ u64 uploaded_at ‖ u128 reviewer ‖ u64 reviewed_at
//!                   ‖ bytes(review attestation) ‖ u64 security policy epoch
//! range certificate = "fa:group-range-certificate:v1" ‖ u128 approval vid ‖ u64 approved_at
//!                   ‖ bytes(proposal) ‖ [32] proposal digest ‖ bytes(approval record)
//!                   ‖ list(bytes(month certificate))
//! range proposal    = "fa:group-range-approval:v1" ‖ [16] book ‖ str range
//!                   ‖ list(str period ‖ [32] month certificate digest ‖ u64 month approved_at)
//!                   ‖ u64 security policy epoch
//! proposal digest   = BLAKE3(proposal tag ‖ u32 len ‖ proposal)  (fa-model domain_digest)
//! certificate digest = BLAKE3(certificate tag ‖ u32 len ‖ certificate)
//! ```
//!
//! What passes, for a month:
//! - the certificate and its proposal decode with every length checked and no
//!   trailing bytes, and the embedded proposal digest is the recomputed one;
//! - the embedded approval record derives the certificate's approval identity,
//!   names the proposal's book and policy epoch, and approves exactly that
//!   digest (FA-INV-10);
//! - the record is signed, as the current kernel requires, by a key generation
//!   its principal registered in the group book. The chain is read from the
//!   complete prefix in commit order, as `fa-verify prefix` reads it: from
//!   generation 0, each generation proving possession and each later one
//!   endorsed. The signature is that generation's Ed25519 signature of the
//!   approval's digest, judged by the check bundles use;
//! - the prefix is the proposal's book, and its checkpoint covers the
//!   certificate's stated approval sequence;
//! - as recorded: a Human profile and the Approve op, an approver who is not
//!   the Workpaper's uploader, and an approval stated after the review.
//!
//! For a range, the same for the range's own approval, and each embedded month
//! certificate as above. There are at least two months, and the proposal's rows
//! are the embedded certificates in order: each row's digest and approval
//! sequence are its certificate's. Every month is of the range's book. The
//! range approval is stated after every month's, by no one who uploaded a
//! month's Workpaper.
//!
//! With one exported run per month (`--month-run`, in the range's order),
//! each run carries its group run preimage and recomputes its month
//! certificate's run digest and period. The months report in one unit on the
//! same income statement lines. Each translated member in two consecutive
//! months opens the later with the reporting retained earnings and
//! cumulative CTA it closed the earlier with.
//!
//! No claim:
//! - A signature proves possession of a key, not that a person approved, and
//!   two keys do not prove two people.
//! - Approval sequences are the certificate's statements. Approvals are not
//!   journal leaves, so the prefix shows neither that the approval record was
//!   recorded in the group book, nor which generation was current at
//!   approval, nor the order of the approvals. The host checked all three at
//!   commit. A generation its principal later rotated out or retired still
//!   verifies: the check is as strong as the keeping of every generation the
//!   approver ever registered.
//! - The profile, op and uploader exclusion are read as recorded. The kernel
//!   judged capability, scope and separation of duties at commit.
//! - A certificate is judged without its statements. A month's proposal binds the group run
//!   digest, which `fa consolidate` prints as `run_digest` and pins with
//!   `--expect-run`. It commits to the translated run's digest together with
//!   the consolidation's specification, group and evidence. Only a run
//!   exported with `--include-group` carries those, and then
//!   `fa-verify multi-book --expect-group-run` recomputes the digest and so
//!   ties that run to this certificate.
//! - A range certificate states no figure. Given each month's such run,
//!   [`verify_range_figures`] (`group-range-certificate --month-run`) ties
//!   every month to its run and sums the income statement and its
//!   eliminations as `fa consolidate --for` does. A reader compares those
//!   sums with the host's report. Only translated members' reporting equity
//!   is followed from month to month. A translated member's opening in the
//!   range's first month, or in the month it enters, is its run's own.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::attestation_signatures::prefix_key_chains;
use crate::blake3::hex;
use crate::bundle::Grade;
use crate::bundle::approvals::{ApprovalRecord, SIGNED_BYTES, signature_grade};
use crate::codec::{DecodeError, Reader};
use crate::multi_book::{VerifiedElimination, VerifiedTranslatedMultiBook};
use crate::principal_keys::{KeyGeneration, framed};
use crate::proof::Checkpoint;

const MONTH_PROPOSAL: &[u8] = b"fa:group-statement-approval:v1";
const MONTH_CERTIFICATE: &[u8] = b"fa:group-statement-certificate:v1";
const RANGE_PROPOSAL: &[u8] = b"fa:group-range-approval:v1";
const RANGE_CERTIFICATE: &[u8] = b"fa:group-range-certificate:v1";
/// fa-policy `Profile::Human.tag()`.
pub const HUMAN_PROFILE: u8 = 0;
/// fa-policy `Op::Approve.tag()`.
pub const APPROVE_OP: u8 = 4;
/// The host reads at most this much proposal from a certificate file.
const MAX_PROPOSAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_MONTH_BYTES: usize = MAX_PROPOSAL_BYTES + SIGNED_BYTES + 256;
const MAX_MONTHS: usize = 4_096;
const MAX_LABEL_BYTES: usize = 256;
/// A range row: a length-prefixed period, a digest and a sequence.
const MIN_ROW_BYTES: usize = 4 + 32 + 8;

/// Why a group certificate did not verify: the predicate that failed, and
/// what it found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupCertificateError {
    pub predicate: &'static str,
    pub message: String,
}

impl fmt::Display for GroupCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.predicate, self.message)
    }
}

impl core::error::Error for GroupCertificateError {}

impl From<DecodeError> for GroupCertificateError {
    fn from(e: DecodeError) -> Self {
        fail("group_certificate_decode", e.to_string())
    }
}

fn fail(predicate: &'static str, message: impl Into<String>) -> GroupCertificateError {
    GroupCertificateError {
        predicate,
        message: message.into(),
    }
}

/// An approval that passed: whose, when the certificate says it was given,
/// and the key generation that signed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupApproval {
    pub vid: u128,
    pub approver: u128,
    pub approved_at: u64,
    pub key_generation: u32,
}

/// A month certificate that verified, with what its proposal binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGroupCertificate {
    pub book_id: [u8; 16],
    pub known_at: u64,
    pub run_digest: [u8; 32],
    pub elimination_journal_digest: [u8; 32],
    pub reporting_journal_digest: [u8; 32],
    pub review_digest: [u8; 32],
    pub workpaper: [u8; 32],
    pub uploader: u128,
    pub uploaded_at: u64,
    pub reviewer: u128,
    pub reviewed_at: u64,
    pub security_policy_epoch: u64,
    pub proposal_digest: [u8; 32],
    pub certificate_digest: [u8; 32],
    pub approval: GroupApproval,
}

/// One month of a verified range: the period its row names and its
/// certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGroupMonth {
    pub period: String,
    pub certificate: VerifiedGroupCertificate,
}

/// A range certificate that verified, with each of its months.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGroupRange {
    pub book_id: [u8; 16],
    pub range: String,
    pub months: Vec<VerifiedGroupMonth>,
    pub security_policy_epoch: u64,
    pub proposal_digest: [u8; 32],
    pub certificate_digest: [u8; 32],
    pub approval: GroupApproval,
}

/// Verify a month's group certificate against the group book's complete
/// prefix `prefix` (`fa:acc-prefix-proof:v2`) and its trusted checkpoint.
pub fn verify_group_certificate(
    certificate: &[u8],
    prefix: &[u8],
    anchor: &Checkpoint,
) -> Result<VerifiedGroupCertificate, GroupCertificateError> {
    let month = Month::decode(certificate)?;
    let chains = chains(prefix, anchor)?;
    month.judge(anchor, &chains)
}

/// Verify a range's group certificate and every month certificate it embeds
/// against the group book's complete prefix and its trusted checkpoint.
pub fn verify_group_range_certificate(
    certificate: &[u8],
    prefix: &[u8],
    anchor: &Checkpoint,
) -> Result<VerifiedGroupRange, GroupCertificateError> {
    let range = Range::decode(certificate)?;
    let chains = chains(prefix, anchor)?;
    range.judge(anchor, &chains)
}

/// A range's figures, recomputed from its months' exported runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRangeFigures {
    /// Each income statement line summed over the months, by code in
    /// statement order.
    pub income: Vec<(&'static str, i128)>,
    /// The months' income eliminations summed as `fa consolidate --for`
    /// sums them: one per code and description, in order of first use, with
    /// each member account's debits and credits summed. The minority's share
    /// of the range's income is so the sum of the months' rounded shares.
    pub income_eliminations: Vec<VerifiedElimination>,
    /// Member translations a month carried from the month before: each
    /// opened with the reporting retained earnings and cumulative CTA the
    /// month before closed with.
    pub carried: usize,
    /// Member translations in a month but not in the month before. Their
    /// opening is not compared with any month.
    pub entered: usize,
    /// The range's equity is its last month's.
    pub consolidated_total_equity: i128,
    pub non_controlling_interest_equity: i128,
}

/// Recompute a verified range's figures from its months' verified runs, one
/// per month in the range's order. Each run carries its group run preimage
/// (`fa consolidate --include-group`) and is its month certificate's run and
/// period. Each member translation in two consecutive months opens the later
/// with what it closed the earlier. Then the income statement and its
/// eliminations are summed and the last month's equity is the range's.
pub fn verify_range_figures(
    range: &VerifiedGroupRange,
    runs: &[VerifiedTranslatedMultiBook],
) -> Result<VerifiedRangeFigures, GroupCertificateError> {
    if runs.len() != range.months.len() {
        return Err(fail(
            "group_range_month_runs",
            format!(
                "{} runs for the {} months of {}: give one --month-run per month, in the range's order",
                runs.len(),
                range.months.len(),
                range.range
            ),
        ));
    }
    let overflow = || {
        fail(
            "group_range_overflow",
            "a range sum overflows an exact amount",
        )
    };
    let mut income: Vec<(&'static str, i128)> = Vec::new();
    let mut eliminations: Vec<VerifiedElimination> = Vec::new();
    let (mut carried, mut entered) = (0, 0);
    let mut previous: Option<&VerifiedTranslatedMultiBook> = None;
    for (month, run) in range.months.iter().zip(runs) {
        let period = month.period.as_str();
        let Some(group_run) = run.group_run_digest else {
            return Err(fail(
                "group_range_month_run_required",
                format!(
                    "the run given for {period} carries no group run preimage: export it with fa consolidate --period {period} --output <file> --include-group"
                ),
            ));
        };
        if group_run != month.certificate.run_digest || run.period != month.period {
            return Err(fail(
                "group_range_month_run",
                format!(
                    "the run given for {period} is group run {} of {}, not the run {} its month certificate approved",
                    hex(&group_run),
                    run.period,
                    hex(&month.certificate.run_digest)
                ),
            ));
        }
        if let Some(prior) = previous {
            if run.reporting_unit != prior.reporting_unit {
                return Err(fail(
                    "group_range_unit",
                    format!(
                        "{period} reports in unit {}, the month before in unit {}",
                        run.reporting_unit, prior.reporting_unit
                    ),
                ));
            }
            for member in &run.members {
                let Some(closed) = prior
                    .members
                    .iter()
                    .find(|closed| closed.entity_id == member.entity_id)
                else {
                    entered += 1;
                    continue;
                };
                let closing = (
                    closed.ending_retained_earnings_reporting,
                    closed.ending_cumulative_cta_credit,
                );
                let opening = (
                    member.prior_retained_earnings_reporting,
                    member.prior_cumulative_cta_credit,
                );
                if opening != closing {
                    return Err(fail(
                        "group_range_equity_roll",
                        format!(
                            "member {} opened {period} with retained earnings {} and CTA credit {}, but closed {} with {} and {}",
                            hex(&member.entity_id),
                            opening.0,
                            opening.1,
                            prior.period,
                            closing.0,
                            closing.1
                        ),
                    ));
                }
                carried += 1;
            }
            if run.income.len() != income.len()
                || run
                    .income
                    .iter()
                    .zip(&income)
                    .any(|((code, _), (kept, _))| code != kept)
            {
                return Err(fail(
                    "group_range_income",
                    format!(
                        "the income statement of {period} has other lines than {}",
                        prior.period
                    ),
                ));
            }
            for ((_, sum), (_, value)) in income.iter_mut().zip(&run.income) {
                *sum = sum.checked_add(*value).ok_or_else(overflow)?;
            }
        } else {
            income.clone_from(&run.income);
        }
        for entry in &run.income_eliminations {
            let index = if let Some(index) = eliminations
                .iter()
                .position(|kept| kept.code == entry.code && kept.description == entry.description)
            {
                index
            } else {
                eliminations.push(VerifiedElimination {
                    code: entry.code.clone(),
                    description: entry.description.clone(),
                    legs: Vec::new(),
                });
                eliminations.len() - 1
            };
            let legs = &mut eliminations[index].legs;
            for leg in &entry.legs {
                if let Some(kept) = legs.iter_mut().find(|kept| {
                    kept.entity_id == leg.entity_id && kept.account_id == leg.account_id
                }) {
                    kept.debits = kept.debits.checked_add(leg.debits).ok_or_else(overflow)?;
                    kept.credits = kept.credits.checked_add(leg.credits).ok_or_else(overflow)?;
                } else {
                    legs.push(*leg);
                }
            }
        }
        previous = Some(run);
    }
    let last = previous.ok_or_else(|| fail("group_range_month_runs", "a range has no month"))?;
    Ok(VerifiedRangeFigures {
        income,
        income_eliminations: eliminations,
        carried,
        entered,
        consolidated_total_equity: last.consolidated_total_equity,
        non_controlling_interest_equity: last.non_controlling_interest_equity,
    })
}

/// Every key chain of the complete prefix, which must itself verify and keep
/// the signature law throughout.
fn chains(
    prefix: &[u8],
    anchor: &Checkpoint,
) -> Result<BTreeMap<u128, Vec<KeyGeneration>>, GroupCertificateError> {
    match prefix_key_chains(prefix, anchor) {
        Err(e) => Err(fail(
            "group_certificate_prefix",
            format!("the complete prefix does not verify against the checkpoint: {e}"),
        )),
        Ok(Err(why)) => Err(fail(
            "group_certificate_prefix",
            format!("the prefix breaks the signature law: {why}"),
        )),
        Ok(Ok(chains)) => Ok(chains),
    }
}

fn digest_mismatch(
    what: &str,
    embedded: &[u8; 32],
    recomputed: &[u8; 32],
) -> GroupCertificateError {
    fail(
        "group_certificate_proposal",
        format!(
            "the {what} names proposal digest {}, and its proposal's digest is {}",
            hex(embedded),
            hex(recomputed)
        ),
    )
}

fn text(bytes: &[u8], what: &str) -> Result<String, GroupCertificateError> {
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        fail(
            "group_certificate_decode",
            format!("the {what} is not UTF-8"),
        )
    })
}

/// A decoded month certificate, its digests recomputed.
struct Month<'a> {
    approval_vid: u128,
    approved_at: u64,
    record: &'a [u8],
    book_id: [u8; 16],
    known_at: u64,
    run_digest: [u8; 32],
    elimination_journal_digest: [u8; 32],
    reporting_journal_digest: [u8; 32],
    review_digest: [u8; 32],
    workpaper: [u8; 32],
    uploader: u128,
    uploaded_at: u64,
    reviewer: u128,
    reviewed_at: u64,
    epoch: u64,
    proposal_digest: [u8; 32],
    certificate_digest: [u8; 32],
}

impl<'a> Month<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Self, GroupCertificateError> {
        let Some(body) = bytes.strip_prefix(MONTH_CERTIFICATE) else {
            return Err(fail(
                "group_certificate_decode",
                "not a month's group certificate (fa:group-statement-certificate:v1)",
            ));
        };
        let mut r = Reader::new(body);
        let approval_vid = r.u128("group_certificate.approval")?;
        let approved_at = r.u64("group_certificate.approved_at")?;
        let proposal = r.bytes(MAX_PROPOSAL_BYTES, "group_certificate.proposal")?;
        let embedded = r.fixed("group_certificate.proposal_digest")?;
        let record = r.bytes(SIGNED_BYTES, "group_certificate.approval_record")?;
        r.finish("group certificate")?;
        let proposal_digest = framed(MONTH_PROPOSAL, &[proposal]);
        if embedded != proposal_digest {
            return Err(digest_mismatch("certificate", &embedded, &proposal_digest));
        }
        let Some(fields) = proposal.strip_prefix(MONTH_PROPOSAL) else {
            return Err(fail(
                "group_certificate_decode",
                "the proposal is not a group statement proposal (fa:group-statement-approval:v1)",
            ));
        };
        let mut p = Reader::new(fields);
        let book_id = p.fixed("group_proposal.book")?;
        let known_at = p.u64("group_proposal.known_at")?;
        let run_digest = p.fixed("group_proposal.run_digest")?;
        let elimination_journal_digest = p.fixed("group_proposal.elimination_journal")?;
        let reporting_journal_digest = p.fixed("group_proposal.reporting_journal")?;
        let review_digest = p.fixed("group_proposal.review_digest")?;
        let workpaper = p.fixed("group_proposal.workpaper")?;
        let uploader = p.u128("group_proposal.uploader")?;
        let uploaded_at = p.u64("group_proposal.uploaded_at")?;
        let reviewer = p.u128("group_proposal.reviewer")?;
        let reviewed_at = p.u64("group_proposal.reviewed_at")?;
        // The review's attestation is bound by the digest; nothing here
        // reads inside it.
        p.bytes(MAX_PROPOSAL_BYTES, "group_proposal.review_attestation")?;
        let epoch = p.u64("group_proposal.security_policy_epoch")?;
        p.finish("group proposal")?;
        Ok(Self {
            approval_vid,
            approved_at,
            record,
            book_id,
            known_at,
            run_digest,
            elimination_journal_digest,
            reporting_journal_digest,
            review_digest,
            workpaper,
            uploader,
            uploaded_at,
            reviewer,
            reviewed_at,
            epoch,
            proposal_digest,
            certificate_digest: framed(MONTH_CERTIFICATE, &[bytes]),
        })
    }

    fn judge(
        &self,
        anchor: &Checkpoint,
        chains: &BTreeMap<u128, Vec<KeyGeneration>>,
    ) -> Result<VerifiedGroupCertificate, GroupCertificateError> {
        same_book(anchor, &self.book_id)?;
        let stated = Approved {
            record: self.record,
            vid: self.approval_vid,
            approved_at: self.approved_at,
            book_id: &self.book_id,
            epoch: self.epoch,
            digest: &self.proposal_digest,
        };
        let record = recorded(&stated, anchor)?;
        if record.principal == self.uploader {
            return Err(fail(
                "group_certificate_approval",
                format!(
                    "principal {:032x} uploaded the Workpaper and approved its own group statements",
                    self.uploader
                ),
            ));
        }
        if self.approved_at <= self.reviewed_at {
            return Err(fail(
                "group_certificate_approval",
                format!(
                    "the approval is stated at sequence {}, not after the Workpaper review at {}",
                    self.approved_at, self.reviewed_at
                ),
            ));
        }
        let approval = signed(&record, &stated, chains)?;
        Ok(VerifiedGroupCertificate {
            book_id: self.book_id,
            known_at: self.known_at,
            run_digest: self.run_digest,
            elimination_journal_digest: self.elimination_journal_digest,
            reporting_journal_digest: self.reporting_journal_digest,
            review_digest: self.review_digest,
            workpaper: self.workpaper,
            uploader: self.uploader,
            uploaded_at: self.uploaded_at,
            reviewer: self.reviewer,
            reviewed_at: self.reviewed_at,
            security_policy_epoch: self.epoch,
            proposal_digest: self.proposal_digest,
            certificate_digest: self.certificate_digest,
            approval,
        })
    }
}

/// A decoded range certificate, its months decoded and its digests
/// recomputed.
struct Range<'a> {
    approval_vid: u128,
    approved_at: u64,
    record: &'a [u8],
    book_id: [u8; 16],
    range: String,
    /// `(period, month certificate digest, month approved_at)`, in order.
    rows: Vec<(String, [u8; 32], u64)>,
    epoch: u64,
    months: Vec<Month<'a>>,
    proposal_digest: [u8; 32],
    certificate_digest: [u8; 32],
}

impl<'a> Range<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Self, GroupCertificateError> {
        let Some(body) = bytes.strip_prefix(RANGE_CERTIFICATE) else {
            return Err(fail(
                "group_certificate_decode",
                "not a range's group certificate (fa:group-range-certificate:v1)",
            ));
        };
        let mut r = Reader::new(body);
        let approval_vid = r.u128("group_range.approval")?;
        let approved_at = r.u64("group_range.approved_at")?;
        let proposal = r.bytes(MAX_PROPOSAL_BYTES, "group_range.proposal")?;
        let embedded = r.fixed("group_range.proposal_digest")?;
        let record = r.bytes(SIGNED_BYTES, "group_range.approval_record")?;
        let count = r.count(MAX_MONTHS, 4, "group_range.months")?;
        let mut months = Vec::with_capacity(count);
        for _ in 0..count {
            months.push(Month::decode(
                r.bytes(MAX_MONTH_BYTES, "group_range.month")?,
            )?);
        }
        r.finish("group range certificate")?;
        let proposal_digest = framed(RANGE_PROPOSAL, &[proposal]);
        if embedded != proposal_digest {
            return Err(digest_mismatch(
                "range certificate",
                &embedded,
                &proposal_digest,
            ));
        }
        let Some(fields) = proposal.strip_prefix(RANGE_PROPOSAL) else {
            return Err(fail(
                "group_certificate_decode",
                "the proposal is not a group range proposal (fa:group-range-approval:v1)",
            ));
        };
        let mut p = Reader::new(fields);
        let book_id = p.fixed("group_range_proposal.book")?;
        let range = text(
            p.bytes(MAX_LABEL_BYTES, "group_range_proposal.range")?,
            "range",
        )?;
        let n = p.count(MAX_MONTHS, MIN_ROW_BYTES, "group_range_proposal.months")?;
        let mut rows = Vec::with_capacity(n);
        for _ in 0..n {
            let period = text(
                p.bytes(MAX_LABEL_BYTES, "group_range_proposal.period")?,
                "period",
            )?;
            rows.push((
                period,
                p.fixed("group_range_proposal.certificate_digest")?,
                p.u64("group_range_proposal.approved_at")?,
            ));
        }
        let epoch = p.u64("group_range_proposal.security_policy_epoch")?;
        p.finish("group range proposal")?;
        Ok(Self {
            approval_vid,
            approved_at,
            record,
            book_id,
            range,
            rows,
            epoch,
            months,
            proposal_digest,
            certificate_digest: framed(RANGE_CERTIFICATE, &[bytes]),
        })
    }

    fn judge(
        &self,
        anchor: &Checkpoint,
        chains: &BTreeMap<u128, Vec<KeyGeneration>>,
    ) -> Result<VerifiedGroupRange, GroupCertificateError> {
        same_book(anchor, &self.book_id)?;
        if self.range.is_empty() || self.rows.len() < 2 {
            return Err(fail(
                "group_range_months",
                format!(
                    "a range certificate names its range and binds at least two certified months; this one names {:?} and {} month(s)",
                    self.range,
                    self.rows.len()
                ),
            ));
        }
        if self.rows.len() != self.months.len() {
            return Err(fail(
                "group_range_months",
                format!(
                    "the proposal lists {} month(s) and the certificate embeds {}",
                    self.rows.len(),
                    self.months.len()
                ),
            ));
        }
        // What needs no key first: the rows, the range's own record, its
        // approver and its order. Then every signature, months first.
        let mut uploaders = BTreeSet::new();
        let mut latest = 0;
        // A month counts once: its figures are summed (verify_range_figures).
        let mut periods = BTreeSet::new();
        let mut certificates = BTreeSet::new();
        for ((period, digest, approved_at), month) in self.rows.iter().zip(&self.months) {
            if !periods.insert(period.as_str()) || !certificates.insert(*digest) {
                return Err(fail(
                    "group_range_months",
                    format!(
                        "the proposal binds {period} or its certificate {} twice; a range binds each month once",
                        hex(digest)
                    ),
                ));
            }
            if month.book_id != self.book_id {
                return Err(fail(
                    "group_range_months",
                    format!(
                        "{period} is a certificate of book {}, not the range's book {}",
                        hex(&month.book_id),
                        hex(&self.book_id)
                    ),
                ));
            }
            if month.certificate_digest != *digest || month.approved_at != *approved_at {
                return Err(fail(
                    "group_range_months",
                    format!(
                        "the proposal binds {period} as certificate {} approved at {approved_at}; the embedded certificate is {} approved at {}",
                        hex(digest),
                        hex(&month.certificate_digest),
                        month.approved_at
                    ),
                ));
            }
            uploaders.insert(month.uploader);
            latest = latest.max(month.approved_at);
        }
        let stated = Approved {
            record: self.record,
            vid: self.approval_vid,
            approved_at: self.approved_at,
            book_id: &self.book_id,
            epoch: self.epoch,
            digest: &self.proposal_digest,
        };
        let record = recorded(&stated, anchor)?;
        if uploaders.contains(&record.principal) {
            return Err(fail(
                "group_certificate_approval",
                format!(
                    "principal {:032x} uploaded a month's Workpaper and approved the range",
                    record.principal
                ),
            ));
        }
        if self.approved_at <= latest {
            return Err(fail(
                "group_certificate_approval",
                format!(
                    "the range approval is stated at sequence {}, not after every month's approval (the latest at {latest})",
                    self.approved_at
                ),
            ));
        }
        let mut months = Vec::with_capacity(self.months.len());
        for ((period, _, _), month) in self.rows.iter().zip(&self.months) {
            let certificate = month
                .judge(anchor, chains)
                .map_err(|e| GroupCertificateError {
                    predicate: e.predicate,
                    message: format!("{period}: {}", e.message),
                })?;
            months.push(VerifiedGroupMonth {
                period: period.clone(),
                certificate,
            });
        }
        let approval = signed(&record, &stated, chains)?;
        Ok(VerifiedGroupRange {
            book_id: self.book_id,
            range: self.range.clone(),
            months,
            security_policy_epoch: self.epoch,
            proposal_digest: self.proposal_digest,
            certificate_digest: self.certificate_digest,
            approval,
        })
    }
}

fn same_book(anchor: &Checkpoint, book_id: &[u8; 16]) -> Result<(), GroupCertificateError> {
    if anchor.book_id == *book_id && anchor.branch_id != [0; 16] {
        // Key chains and certified approvals are the trunk's.
        return Err(fail(
            "group_certificate_prefix",
            format!(
                "the prefix and its checkpoint are of branch {} of the group book, not its trunk: export both from the trunk",
                hex(&anchor.branch_id)
            ),
        ));
    }
    if anchor.book_id == *book_id {
        return Ok(());
    }
    Err(fail(
        "group_certificate_prefix",
        format!(
            "the prefix and its checkpoint are of book {}, and the certificate of book {}: export both from the group book",
            hex(&anchor.book_id),
            hex(book_id)
        ),
    ))
}

/// What a certificate states about its approval.
struct Approved<'a> {
    record: &'a [u8],
    vid: u128,
    approved_at: u64,
    book_id: &'a [u8; 16],
    epoch: u64,
    digest: &'a [u8; 32],
}

/// The embedded approval record against what its certificate states, as
/// recorded, and the prefix covering the stated approval.
fn recorded(
    stated: &Approved<'_>,
    anchor: &Checkpoint,
) -> Result<ApprovalRecord, GroupCertificateError> {
    let record = ApprovalRecord::decode(stated.record)?;
    let refuse = |message: String| -> Result<ApprovalRecord, GroupCertificateError> {
        Err(fail("group_certificate_approval", message))
    };
    if record.vid() != stated.vid {
        return refuse(format!(
            "the approval record is approval {:032x}, and the certificate names {:032x}",
            record.vid(),
            stated.vid
        ));
    }
    if record.book_id != *stated.book_id {
        return refuse(format!(
            "the approval is of book {}, and the proposal of book {}",
            hex(&record.book_id),
            hex(stated.book_id)
        ));
    }
    if record.approved_digest != *stated.digest {
        return refuse(format!(
            "the approval approves {}, not the certificate's proposal {} (FA-INV-10)",
            hex(&record.approved_digest),
            hex(stated.digest)
        ));
    }
    if record.epoch != stated.epoch {
        return refuse(format!(
            "the approval is of security policy epoch {}, and the proposal binds epoch {}",
            record.epoch, stated.epoch
        ));
    }
    if record.profile != HUMAN_PROFILE || record.op != APPROVE_OP {
        return refuse(format!(
            "the approval records profile {} and op {}; a group certificate needs a Human ({HUMAN_PROFILE}) Approve ({APPROVE_OP})",
            record.profile, record.op
        ));
    }
    if anchor.through_seq < stated.approved_at {
        return Err(fail(
            "group_certificate_prefix",
            format!(
                "the checkpoint ends at sequence {}, before the approval the certificate states at {}: export the prefix and checkpoint after it",
                anchor.through_seq, stated.approved_at
            ),
        ));
    }
    Ok(record)
}

/// The approval's signature against its principal's chain in the prefix.
fn signed(
    record: &ApprovalRecord,
    stated: &Approved<'_>,
    chains: &BTreeMap<u128, Vec<KeyGeneration>>,
) -> Result<GroupApproval, GroupCertificateError> {
    let Some(signature) = &record.signature else {
        return Err(fail(
            "group_certificate_signature",
            format!(
                "approval {:032x} is unsigned, and a group certificate's approval is signed by a registered key",
                stated.vid
            ),
        ));
    };
    let Some(chain) = chains.get(&record.principal) else {
        return Err(fail(
            "group_certificate_signature",
            format!(
                "principal {:032x} registered no signing key in the group book's prefix",
                record.principal
            ),
        ));
    };
    if let Some(key) = usize::try_from(signature.generation)
        .ok()
        .and_then(|g| chain.get(g))
        && key.book_id != record.book_id
    {
        return Err(fail(
            "group_certificate_signature",
            format!(
                "key generation {} is registered for book {}, not the approval's book {}",
                signature.generation,
                hex(&key.book_id),
                hex(&record.book_id)
            ),
        ));
    }
    match signature_grade(record, signature, Some(chain.as_slice()), true, chains) {
        Grade::Pass => Ok(GroupApproval {
            vid: stated.vid,
            approver: record.principal,
            approved_at: stated.approved_at,
            key_generation: signature.generation,
        }),
        Grade::Fail(why) | Grade::Unrun(why) => Err(fail(
            "group_certificate_signature",
            format!("approval {:032x}: {why}", stated.vid),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Writer;
    use crate::multi_book::{VerifiedEliminationLeg, VerifiedMemberCocycle};

    const BOOK: [u8; 16] = [7; 16];
    const EPOCH: u64 = 7;
    const UPLOADER: u128 = 10;
    const APPROVER: u128 = 12;
    const REVIEWED_AT: u64 = 6;

    /// An unsigned (version 1) approval record.
    fn record(
        book: [u8; 16],
        principal: u128,
        profile: u8,
        op: u8,
        digest: [u8; 32],
        epoch: u64,
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(1)
            .fixed(&book)
            .u128(principal)
            .u8(profile)
            .fixed(&[3; 32])
            .fixed(&digest)
            .u64(epoch)
            .u8(op)
            .u16(0);
        w.buf
    }

    fn proposal(book: [u8; 16]) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(MONTH_PROPOSAL)
            .fixed(&book)
            .u64(3)
            .fixed(&[1; 32])
            .fixed(&[2; 32])
            .fixed(&[3; 32])
            .fixed(&[4; 32])
            .fixed(&[5; 32])
            .u128(UPLOADER)
            .u64(5)
            .u128(11)
            .u64(REVIEWED_AT)
            .bytes(b"review attestation")
            .u64(EPOCH);
        w.buf
    }

    /// A month certificate naming `digest` for `proposal`, approved by
    /// `record` at `approved_at`.
    fn certificate(proposal: &[u8], digest: &[u8; 32], record: &[u8], approved_at: u64) -> Vec<u8> {
        let vid = ApprovalRecord::decode(record).unwrap().vid();
        let mut w = Writer::default();
        w.fixed(MONTH_CERTIFICATE)
            .u128(vid)
            .u64(approved_at)
            .bytes(proposal)
            .fixed(digest)
            .bytes(record);
        w.buf
    }

    fn checkpoint(book: [u8; 16], through_seq: u64) -> Checkpoint {
        Checkpoint {
            book_id: book,
            branch_id: [0; 16],
            through_seq,
            leaf_count: 1,
            root: [0; 32],
        }
    }

    fn named(e: GroupCertificateError, predicate: &str, what: &str) {
        assert_eq!(e.predicate, predicate, "{e}");
        assert!(e.message.contains(what), "expected {what:?} in {e}");
    }

    fn refused<T>(result: Result<T, GroupCertificateError>) -> GroupCertificateError {
        match result {
            Ok(_) => panic!("a planted defect was accepted"),
            Err(e) => e,
        }
    }

    /// A month certificate decodes with every field in place, refuses
    /// trailing, missing and foreign bytes, and binds its proposal digest.
    #[test]
    fn a_month_certificate_decodes_strictly_and_binds_its_proposal() {
        let p = proposal(BOOK);
        let digest = framed(MONTH_PROPOSAL, &[&p]);
        let r = record(BOOK, APPROVER, HUMAN_PROFILE, APPROVE_OP, digest, EPOCH);
        let c = certificate(&p, &digest, &r, 9);
        let month = Month::decode(&c).unwrap();
        assert_eq!(
            (
                month.book_id,
                month.known_at,
                month.uploader,
                month.reviewed_at,
                month.epoch
            ),
            (BOOK, 3, UPLOADER, REVIEWED_AT, EPOCH)
        );
        assert_eq!(month.run_digest, [1; 32]);
        assert_eq!(month.workpaper, [5; 32]);
        assert_eq!(month.proposal_digest, digest);
        assert_eq!(month.certificate_digest, framed(MONTH_CERTIFICATE, &[&c]));

        let mut trailing = c.clone();
        trailing.push(0);
        let foreign = [RANGE_CERTIFICATE, &c[MONTH_CERTIFICATE.len()..]].concat();
        for bad in [trailing, c[..c.len() - 1].to_vec(), foreign] {
            let e = refused(Month::decode(&bad));
            assert_eq!(e.predicate, "group_certificate_decode", "{e}");
        }
        // One changed proposal byte (its epoch) no longer has the digest the
        // certificate names.
        let mut altered = p.clone();
        *altered.last_mut().unwrap() ^= 1;
        let e = refused(Month::decode(&certificate(&altered, &digest, &r, 9)));
        named(e, "group_certificate_proposal", "proposal digest");
        // A proposal with one more byte, its digest recomputed, still decodes
        // only to its end.
        let mut longer = p.clone();
        longer.push(0);
        let longer_digest = framed(MONTH_PROPOSAL, &[&longer]);
        let e = refused(Month::decode(&certificate(&longer, &longer_digest, &r, 9)));
        named(e, "group_certificate_decode", "trailing");
    }

    /// Every check on the embedded approval that needs no key is named by
    /// its own planted defect; a record that passes them all still needs a
    /// signature.
    #[test]
    fn the_embedded_approval_is_checked_against_what_the_certificate_states() {
        let p = proposal(BOOK);
        let digest = framed(MONTH_PROPOSAL, &[&p]);
        let chains = BTreeMap::new();
        let judge = |r: &[u8], approved_at: u64, anchor: &Checkpoint| {
            let c = certificate(&p, &digest, r, approved_at);
            refused(Month::decode(&c).and_then(|m| m.judge(anchor, &chains)))
        };
        let at = checkpoint(BOOK, 100);
        let good = record(BOOK, APPROVER, HUMAN_PROFILE, APPROVE_OP, digest, EPOCH);
        named(
            judge(&good, 9, &at),
            "group_certificate_signature",
            "unsigned",
        );

        let cases = [
            (
                record([8; 16], APPROVER, HUMAN_PROFILE, APPROVE_OP, digest, EPOCH),
                "is of book",
            ),
            (
                record(BOOK, APPROVER, HUMAN_PROFILE, APPROVE_OP, [9; 32], EPOCH),
                "FA-INV-10",
            ),
            (
                record(BOOK, APPROVER, HUMAN_PROFILE, APPROVE_OP, digest, EPOCH + 1),
                "epoch 8",
            ),
            (
                record(BOOK, APPROVER, 1, APPROVE_OP, digest, EPOCH),
                "profile 1",
            ),
            (
                record(BOOK, APPROVER, HUMAN_PROFILE, 1, digest, EPOCH),
                "op 1",
            ),
            (
                record(BOOK, UPLOADER, HUMAN_PROFILE, APPROVE_OP, digest, EPOCH),
                "approved its own",
            ),
        ];
        for (r, what) in cases {
            named(judge(&r, 9, &at), "group_certificate_approval", what);
        }
        named(
            judge(&good, REVIEWED_AT, &at),
            "group_certificate_approval",
            "not after the Workpaper review",
        );
        named(
            judge(&good, 9, &checkpoint(BOOK, 8)),
            "group_certificate_prefix",
            "before the approval",
        );
        named(
            judge(&good, 9, &checkpoint([8; 16], 100)),
            "group_certificate_prefix",
            "export both from the group book",
        );
        let branch = Checkpoint {
            branch_id: [1; 16],
            ..checkpoint(BOOK, 100)
        };
        named(
            judge(&good, 9, &branch),
            "group_certificate_prefix",
            "not its trunk",
        );

        // The certificate names another approval than the record it embeds.
        let mut c = certificate(&p, &digest, &good, 9);
        c[MONTH_CERTIFICATE.len()] ^= 1;
        let e = refused(Month::decode(&c).and_then(|m| m.judge(&at, &chains)));
        named(e, "group_certificate_approval", "the certificate names");
    }

    fn range_certificate(
        rows: &[(&str, [u8; 32], u64)],
        months: &[Vec<u8>],
        approved_at: u64,
        approver: u128,
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(RANGE_PROPOSAL)
            .fixed(&BOOK)
            .bytes(b"FY2026-P03..FY2026-P04")
            .count(rows.len());
        for (period, digest, at) in rows {
            w.bytes(period.as_bytes()).fixed(digest).u64(*at);
        }
        w.u64(EPOCH);
        let proposal = w.buf;
        let digest = framed(RANGE_PROPOSAL, &[&proposal]);
        let r = record(BOOK, approver, HUMAN_PROFILE, APPROVE_OP, digest, EPOCH);
        let vid = ApprovalRecord::decode(&r).unwrap().vid();
        let mut w = Writer::default();
        w.fixed(RANGE_CERTIFICATE)
            .u128(vid)
            .u64(approved_at)
            .bytes(&proposal)
            .fixed(&digest)
            .bytes(&r)
            .count(months.len());
        for month in months {
            w.bytes(month);
        }
        w.buf
    }

    /// A range's rows are its embedded months, in order and of its book; it
    /// binds at least two; its approver uploaded no month's Workpaper and is
    /// stated after every month's approval. Each defect is named before any
    /// key is needed.
    #[test]
    fn a_range_binds_its_embedded_months_in_order() {
        let p = proposal(BOOK);
        let digest = framed(MONTH_PROPOSAL, &[&p]);
        let month = |at: u64| {
            certificate(
                &p,
                &digest,
                &record(BOOK, APPROVER, HUMAN_PROFILE, APPROVE_OP, digest, EPOCH),
                at,
            )
        };
        let (march, april) = (month(9), month(20));
        let row =
            |period: &'static str, c: &[u8], at: u64| (period, framed(MONTH_CERTIFICATE, &[c]), at);
        let rows = [row("FY2026-P03", &march, 9), row("FY2026-P04", &april, 20)];
        let months = [march.clone(), april.clone()];
        let chains = BTreeMap::new();
        let at = checkpoint(BOOK, 100);
        let judge = |c: &[u8]| refused(Range::decode(c).and_then(|r| r.judge(&at, &chains)));

        let decoded_bytes = range_certificate(&rows, &months, 30, 13);
        let decoded = Range::decode(&decoded_bytes).unwrap();
        assert_eq!(decoded.range, "FY2026-P03..FY2026-P04");
        assert_eq!(decoded.rows.len(), 2);
        assert_eq!(decoded.months.len(), 2);
        // Everything that needs no key passes; the first signature checked,
        // March's, is missing.
        named(
            judge(&decoded_bytes),
            "group_certificate_signature",
            "FY2026-P03: approval",
        );
        named(
            judge(&range_certificate(&rows, &months, 30, UPLOADER)),
            "group_certificate_approval",
            "uploaded a month's Workpaper",
        );
        named(
            judge(&range_certificate(&rows, &months, 20, 13)),
            "group_certificate_approval",
            "the latest at 20",
        );

        named(
            judge(&range_certificate(&rows[..1], &months[..1], 30, 13)),
            "group_range_months",
            "at least two",
        );
        named(
            judge(&range_certificate(&rows, &months[..1], 30, 13)),
            "group_range_months",
            "embeds 1",
        );
        let swapped = [months[1].clone(), months[0].clone()];
        named(
            judge(&range_certificate(&rows, &swapped, 30, 13)),
            "group_range_months",
            "FY2026-P03",
        );
        let late = [rows[0], (rows[1].0, rows[1].1, 21)];
        named(
            judge(&range_certificate(&late, &months, 30, 13)),
            "group_range_months",
            "approved at 21",
        );
        // A month is summed once: neither its period nor its certificate may
        // be bound twice.
        let twice = [march.clone(), march.clone()];
        named(
            judge(&range_certificate(&[rows[0], rows[0]], &twice, 30, 13)),
            "group_range_months",
            "FY2026-P03 or its certificate",
        );
        let renamed = [rows[0], ("FY2026-P04", rows[0].1, rows[0].2)];
        named(
            judge(&range_certificate(&renamed, &twice, 30, 13)),
            "group_range_months",
            "FY2026-P04 or its certificate",
        );
        let other_book = certificate(
            &proposal([8; 16]),
            &framed(MONTH_PROPOSAL, &[&proposal([8; 16])]),
            &record(
                [8; 16],
                APPROVER,
                HUMAN_PROFILE,
                APPROVE_OP,
                framed(MONTH_PROPOSAL, &[&proposal([8; 16])]),
                EPOCH,
            ),
            9,
        );
        let foreign = [row("FY2026-P03", &other_book, 9), rows[1]];
        named(
            judge(&range_certificate(
                &foreign,
                &[other_book.clone(), april.clone()],
                30,
                13,
            )),
            "group_range_months",
            "not the range's book",
        );
        let mut extra = range_certificate(&rows, &months, 30, 13);
        extra.push(0);
        named(judge(&extra), "group_certificate_decode", "trailing");
    }

    fn approval() -> GroupApproval {
        GroupApproval {
            vid: 1,
            approver: APPROVER,
            approved_at: 9,
            key_generation: 0,
        }
    }

    /// A verified month whose certificate approved group run `[run; 32]`.
    fn verified_month(period: &str, run: u8) -> VerifiedGroupMonth {
        VerifiedGroupMonth {
            period: period.to_owned(),
            certificate: VerifiedGroupCertificate {
                book_id: BOOK,
                known_at: 3,
                run_digest: [run; 32],
                elimination_journal_digest: [2; 32],
                reporting_journal_digest: [3; 32],
                review_digest: [4; 32],
                workpaper: [5; 32],
                uploader: UPLOADER,
                uploaded_at: 5,
                reviewer: 11,
                reviewed_at: REVIEWED_AT,
                security_policy_epoch: EPOCH,
                proposal_digest: [6; 32],
                certificate_digest: [run.wrapping_add(100); 32],
                approval: approval(),
            },
        }
    }

    /// A translated member that opened and closed with these reporting
    /// retained earnings and cumulative CTA credits.
    fn member(entity: u8, opened: (i128, i128), closed: (i128, i128)) -> VerifiedMemberCocycle {
        VerifiedMemberCocycle {
            entity_id: [entity; 16],
            period: "local".to_owned(),
            functional_unit: 2,
            reporting_unit: 1,
            line_count: 0,
            rate_pinned_line_count: 0,
            recorded_line_count: 0,
            translation_certificate_checked: false,
            total_assets_reporting: 0,
            total_liabilities_reporting: 0,
            prior_retained_earnings_reporting: opened.0,
            prior_cumulative_cta_credit: opened.1,
            ending_retained_earnings_reporting: closed.0,
            delta_cta_credit: closed.1 - opened.1,
            ending_cumulative_cta_credit: closed.1,
        }
    }

    fn leg(entity: u8, account: u128, debits: i128, credits: i128) -> VerifiedEliminationLeg {
        VerifiedEliminationLeg {
            entity_id: [entity; 16],
            account_id: account,
            debits,
            credits,
        }
    }

    fn elimination(
        code: &str,
        description: &str,
        legs: &[VerifiedEliminationLeg],
    ) -> VerifiedElimination {
        VerifiedElimination {
            code: code.to_owned(),
            description: description.to_owned(),
            legs: legs.to_vec(),
        }
    }

    /// A month's verified run for group run `[group_run; 32]`.
    fn month_run(
        period: &str,
        group_run: u8,
        members: Vec<VerifiedMemberCocycle>,
        [revenue, expense, net_income]: [i128; 3],
        income_eliminations: Vec<VerifiedElimination>,
    ) -> VerifiedTranslatedMultiBook {
        VerifiedTranslatedMultiBook {
            plan_checked: false,
            sources_checked: false,
            run_digest: [!group_run; 32],
            group_run_digest: Some([group_run; 32]),
            source_input_digest: [0; 32],
            translation_plan_digest: [0; 32],
            group_bytes_digest: [0; 32],
            group_member_count: 3,
            period: period.to_owned(),
            reporting_unit: 1,
            consolidated_total_equity: 100 * i128::from(group_run),
            non_controlling_interest_equity: i128::from(group_run),
            income: vec![
                ("revenue", revenue),
                ("expense", expense),
                ("net_income", net_income),
            ],
            income_eliminations,
            members,
            intercompany_carries: Vec::new(),
            ownership_nci_bps: BTreeMap::new(),
        }
    }

    /// A range's figures are its months' runs summed, each run its month
    /// certificate's, and each translated member in two consecutive months
    /// opens the later with what it closed the earlier.
    #[test]
    fn a_range_sums_its_months_runs_and_carries_their_equity() {
        let range = VerifiedGroupRange {
            book_id: BOOK,
            range: "FY2026-P03..FY2026-P04".to_owned(),
            months: vec![
                verified_month("FY2026-P03", 1),
                verified_month("FY2026-P04", 2),
            ],
            security_policy_epoch: EPOCH,
            proposal_digest: [8; 32],
            certificate_digest: [9; 32],
            approval: approval(),
        };
        // The minority's share of each month's income, rounded in its month.
        let minority = |share| {
            elimination(
                "ELIM-NCI-INCOME",
                "minority's share",
                &[leg(1, 0x5900, share, 0), leg(2, 0x3900, 0, share)],
            )
        };
        let service = |description, amount| {
            elimination(
                "ELIM-IC-service",
                description,
                &[leg(1, 8, amount, 0), leg(2, 9, 0, amount)],
            )
        };
        let march = month_run(
            "FY2026-P03",
            1,
            vec![member(2, (0, 0), (40, -3))],
            [100, 60, 40],
            vec![minority(7), service("service", 20)],
        );
        let april = month_run(
            "FY2026-P04",
            2,
            vec![member(2, (40, -3), (95, 4)), member(3, (5, 0), (6, 0))],
            [150, 95, 55],
            vec![service("service", 5), minority(11), service("fees", 3)],
        );
        let figures = verify_range_figures(&range, &[march.clone(), april.clone()]).unwrap();
        assert_eq!(
            figures.income,
            [("revenue", 250), ("expense", 155), ("net_income", 95)]
        );
        assert_eq!(
            figures.income_eliminations,
            [
                minority(18),
                service("service", 25),
                // The same code with another description stays apart, as
                // `fa consolidate --for` keeps it.
                service("fees", 3),
            ]
        );
        // Member 2 carried from March into April; member 3 entered in April.
        assert_eq!((figures.carried, figures.entered), (1, 1));
        assert_eq!(
            (
                figures.consolidated_total_equity,
                figures.non_controlling_interest_equity
            ),
            (200, 2)
        );

        let sum =
            |runs: &[VerifiedTranslatedMultiBook]| refused(verify_range_figures(&range, runs));
        named(
            sum(std::slice::from_ref(&march)),
            "group_range_month_runs",
            "1 runs for the 2 months",
        );
        named(
            sum(&[april.clone(), march.clone()]),
            "group_range_month_run",
            "the run given for FY2026-P03",
        );
        let mut bare = april.clone();
        bare.group_run_digest = None;
        named(
            sum(&[march.clone(), bare]),
            "group_range_month_run_required",
            "--include-group",
        );
        let mut misdated = april.clone();
        misdated.period = "FY2026-P05".to_owned();
        named(
            sum(&[march.clone(), misdated]),
            "group_range_month_run",
            "of FY2026-P05",
        );
        let mut converted = april.clone();
        converted.reporting_unit = 2;
        named(
            sum(&[march.clone(), converted]),
            "group_range_unit",
            "unit 2",
        );
        // A cent of retained earnings, or of CTA, that does not carry.
        for opened in [(41, -3), (40, -2)] {
            let mut broken = april.clone();
            broken.members[0] = member(2, opened, (95, 4));
            named(
                sum(&[march.clone(), broken]),
                "group_range_equity_roll",
                "but closed FY2026-P03 with 40 and -3",
            );
        }
        let mut relabelled = april.clone();
        relabelled.income[1].0 = "costs";
        named(
            sum(&[march.clone(), relabelled]),
            "group_range_income",
            "other lines",
        );
        let mut huge = april.clone();
        huge.income[0].1 = i128::MAX;
        named(
            sum(&[march.clone(), huge]),
            "group_range_overflow",
            "overflows",
        );
        let mut huge_leg = april;
        huge_leg.income_eliminations[1].legs[0].debits = i128::MAX;
        named(sum(&[march, huge_leg]), "group_range_overflow", "overflows");
    }
}
