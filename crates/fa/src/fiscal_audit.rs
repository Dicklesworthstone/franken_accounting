//! Pinned CPA populations (§15.6). A year restricts the flow of postings.
//! A stock, such as receivables, instead inherits the closing day and keeps
//! its entire opening and settlement history. Neither is an ADS extract.

use asupersync::fs::Vfs;
use fa_journal::refusal::{Refusal, exit};
use fa_journal::{BookContext, KernelError};
use fa_lantern::{LanternError, Params, ProcedureRun, Snapshot, catalog};
use fa_model::{AccountType, Id128, Writer, domain_digest};
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, Outcome};

pub mod code {
    /// No full registered year or unambiguous population at this prefix.
    pub const FISCAL_SCOPE_UNAVAILABLE: &str = "FA-REF-210";
    /// The retained prefix or ordered population differs from the reviewed one.
    pub const FISCAL_REPLAY_MISMATCH: &str = "FA-REF-211";
}

#[derive(Clone, Debug)]
pub struct FiscalRequest {
    pub year: i32,
    pub known_at: CommitSeq,
    pub engagement: Option<String>,
    /// From a separately verified checkpoint covering exactly known_at.
    pub expected_chain: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct FiscalScope {
    pub request: FiscalRequest,
    pub book: Id128,
    pub principal: VId,
    pub calendar: String,
    pub calendar_digest: [u8; 32],
    pub periods: Vec<String>,
    pub from: DateDay,
    pub through: DateDay,
    /// Commitments to the observed journal and terms, not a signature.
    pub journal_digest: [u8; 32],
    pub substrate_chain_commitment: [u8; 32],
    pub engagement_digest: Option<[u8; 32]>,
    pub scope_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
pub enum FiscalFamily {
    Jet,
    Benford(Option<AccountType>),
}

impl FiscalFamily {
    fn selection(self) -> Result<(&'static str, Option<AccountType>), Refusal> {
        match self {
            Self::Jet => Ok(("jet", None)),
            // Zero is the underlying procedure's wildcard. Embedded callers
            // must request that explicitly with None, just like CLI callers.
            Self::Benford(Some(tag)) if tag.name().is_none() => Err(Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                exit::USAGE,
                "unknown account type for a fiscal digit test",
                "plan §11.3",
                "select a registered account type or omit the scope",
            )),
            Self::Benford(tag) => Ok(("benford", tag)),
        }
    }
}

pub struct FiscalRuns {
    pub scope: FiscalScope,
    pub population: FiscalPopulation,
    pub runs: Vec<ProcedureRun>,
    pub refused: Vec<(String, LanternError)>,
}

pub struct FiscalReceivables {
    pub scope: FiscalScope,
    pub account: fa_journal::rows::AccountRow,
    pub stock: crate::OpenItemSnapshot,
}

#[derive(Clone, Debug)]
pub struct FiscalPopulation {
    pub selection: String,
    pub count: usize,
    pub population_digest: [u8; 32],
    pub result_digest: [u8; 32],
}

impl FiscalScope {
    /// Preserve the sampler's canonical order, units, sampling law, seed,
    /// interval and selected identities in its native digests.
    pub fn receivables(
        &self,
        count: usize,
        population: &[u8; 32],
        sample: &[u8; 32],
    ) -> FiscalPopulation {
        self.bind("ar-open".into(), count, population, sample)
    }

    fn bind(
        &self,
        selection: String,
        count: usize,
        ordered: &[u8; 32],
        result: &[u8; 32],
    ) -> FiscalPopulation {
        let population_digest = domain_digest(
            b"fa:fiscal-population:v1",
            &[
                &self.scope_digest,
                selection.as_bytes(),
                &(count as u64).to_le_bytes(),
                ordered,
            ],
        );
        FiscalPopulation {
            selection,
            count,
            population_digest,
            result_digest: domain_digest(b"fa:fiscal-result:v1", &[&population_digest, result]),
        }
    }
}

fn invalid() -> Refusal {
    Refusal::new(
        code::FISCAL_SCOPE_UNAVAILABLE,
        exit::REFUSAL,
        "the requested fiscal year is unavailable at this recorded sequence",
        "plan §7.1 and §15.6",
        "select a complete registered fiscal year and a retained numeric sequence",
    )
}

fn encode(w: Writer) -> Result<Vec<u8>, KernelError> {
    w.finish().map_err(|e| KernelError::Model(e.into()))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    async fn fiscal_snapshot(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: &FiscalRequest,
    ) -> Outcome<(FiscalScope, Snapshot)> {
        let at = request.known_at;
        let admit = |db: &fgdb::Database<V>, book: &BookContext| {
            Self::admit_whole_book_projection_read(db, book, capability, Some(at))
        };
        if let Err(refusal) = self.query(cx, admit)? {
            return Ok(Err(refusal));
        }
        if at.0 == 0 || at > self.head(cx)? {
            return Ok(Err(invalid()));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            if let Err(refusal) = admit(db, book)? {
                return Ok(Err(refusal));
            }
            // At a positive, hydrated sequence this is the same Chronicle
            // identity used in the signed TransparencyCheckpoint (§13.2).
            let Some(marker) = fa_journal::rows::marker_at(db, at)? else {
                return Ok(Err(invalid()));
            };
            let chain = marker.marker_oid.0;
            if request
                .expected_chain
                .is_some_and(|expected| expected != chain)
            {
                return Ok(Err(Refusal::new(
                    code::FISCAL_REPLAY_MISMATCH,
                    exit::REFUSAL,
                    "the recorded prefix differs from the supplied checkpoint commitment",
                    "plan §13.2 and §15.6",
                    "verify the checkpoint independently and use its book and through_seq",
                )));
            }
            let Some(spec) = fa_journal::genesis::read_book_spec_at(db, at)? else {
                return Ok(Err(invalid()));
            };
            let Ok((from, through)) = spec.calendar.year_bounds(request.year) else {
                return Ok(Err(invalid()));
            };
            let creation =
                fa_journal::period_creation::PeriodCreation::from_spec(&spec, request.year)?;
            let periods: Vec<_> = creation
                .periods
                .iter()
                .map(|(p, _)| p.code.clone())
                .collect();
            let engagement_digest = if let Some(name) = &request.engagement {
                let profile = fa_journal::engagement::engagement_profile_at(db, book, name, at)?;
                let Some(profile) = profile.filter(|p| {
                    p.firm_principal == capability.holder()
                        && periods
                            .iter()
                            .all(|code| p.scope_periods.binary_search(code).is_ok())
                }) else {
                    return Ok(Err(Refusal::new(
                        fa_journal::refusal::code::CAPABILITY,
                        exit::SAFETY,
                        "the requested fiscal engagement is not authorized",
                        "plan §15.6",
                        "use the opening firm principal and an engagement covering the full year",
                    )));
                };
                Some(profile.digest()?)
            } else {
                None
            };
            fa_journal::entry_history::verify_entry_history(db, cx, book, Some(at))?;
            let registered = fa_journal::period::verify_periods(db, book, Some(at))?;
            if !registered.is_green() {
                return Err(
                    KernelError::Corrupt("fiscal period verification failed".into()).into(),
                );
            }
            if !periods.iter().all(|code| {
                registered.periods.iter().any(|p| {
                    p.code == *code && p.fiscal_year == request.year && p.stored_state.is_some()
                })
            }) {
                return Ok(Err(invalid()));
            }
            let snapshot = Snapshot::read(db, &cx.query(), book, Some(at), None)?;
            let calendar_digest = domain_digest(
                b"fa:fiscal-calendar:v1",
                &[&spec.canonical_bytes()?, &creation.canonical_bytes()?],
            );
            let mut w = Writer::new();
            w.fixed(&book.book_id.0)
                .fixed(&Id128::TRUNK.0)
                .u128(capability.holder().0)
                .u64(at.0)
                .fixed(&chain)
                .fixed(&snapshot.inputs_digest)
                .fixed(&calendar_digest)
                .i32(from.0)
                .i32(through.0)
                .opt(engagement_digest.as_ref(), |w, digest| {
                    w.fixed(digest);
                });
            let scope = FiscalScope {
                request: request.clone(),
                book: book.book_id,
                principal: capability.holder(),
                calendar: creation.calendar,
                calendar_digest,
                periods,
                from,
                through,
                journal_digest: snapshot.inputs_digest,
                substrate_chain_commitment: chain,
                engagement_digest,
                scope_digest: domain_digest(b"fa:fiscal-scope:v1", &[&encode(w)?]),
            };
            Ok(Ok((scope, snapshot)))
        })
    }

    /// Resolve the role, account and every application of relief from the
    /// same admitted snapshot. Unlike a flow, do not drop opening items.
    pub async fn fiscal_receivables(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: &FiscalRequest,
    ) -> Outcome<FiscalReceivables> {
        let (scope, mut snapshot) = match self.fiscal_snapshot(cx, capability, request).await? {
            Ok(pair) => pair,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.query(cx, |_, book| {
            let mut holders = snapshot.roles.accounts_with("receivable").into_iter();
            let (Some(id), None) = (holders.next(), holders.next()) else {
                return Ok(Err(Refusal::new(
                    code::FISCAL_SCOPE_UNAVAILABLE,
                    exit::REFUSAL,
                    "a fiscal AR population requires one receivable account at the recorded sequence",
                    "plan §15.6",
                    "inspect fa chart roles and select a prefix with one receivable account",
                )));
            };
            let account = snapshot.accounts.remove(&id).ok_or_else(|| {
                KernelError::Corrupt("the receivable role has no chart account".into())
            })?;
            let entries = snapshot.entries.into_iter()
                .map(|e| (e.vid, e.entry, e.recorded_at))
                .collect();
            let stock = fa_registers::open_items::history::snapshot_of(
                book, entries, Some(id), scope.through, request.known_at,
            )?;
            Ok(Ok(FiscalReceivables { scope, account, stock }))
        })
    }

    pub async fn fiscal_procedures(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: &FiscalRequest,
        family: FiscalFamily,
        budget: Option<u64>,
    ) -> Outcome<FiscalRuns> {
        let (name, account_type) = match family.selection() {
            Ok(selection) => selection,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let (scope, mut snapshot) = match self.fiscal_snapshot(cx, capability, request).await? {
            Ok(pair) => pair,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.query(cx, |_, book| {
            // Keep roles, approvals, evidence and transitions folded from the
            // full prefix. Only the analytical entry stream is restricted.
            snapshot.entries.retain(|e| {
                e.posts()
                    && (scope.from..=scope.through).contains(&e.entry.proposal.effective_date)
                    && scope.periods.contains(&e.period)
            });
            let mut entries = Writer::new();
            entries.list(&snapshot.entries, |w, e| {
                w.u128(e.vid.0)
                    .fixed(&e.entry.entry_digest)
                    .u64(e.recorded_at.0);
            });
            snapshot.inputs_digest = domain_digest(
                b"fa:fiscal-entries:v1",
                &[&scope.scope_digest, &encode(entries)?],
            );
            let mut runs = Vec::new();
            let mut refused = Vec::new();
            let mut results = Writer::new();
            let prefix = format!("{name}.");
            for row in catalog::registered()?
                .into_iter()
                .filter(|r| r.id.starts_with(&prefix))
            {
                results.str(&row.id).u16(row.version);
                snapshot.coordinate.effective_through = (!matches!(
                    row.effective_through,
                    fa_registry::procedures::EffectiveThrough::NotTaken
                ))
                .then_some(scope.through);
                let mut params = Params::defaults(&row.id)?;
                if let Some(tag) = account_type {
                    params = params.set("account_type", i128::from(tag.0))?;
                }
                let procedure = catalog::build(&row.id, params, catalog::Inputs::default())?;
                match fa_lantern::run_over_metered(
                    &snapshot,
                    book,
                    procedure.as_ref(),
                    budget,
                    Some(&cx.query()),
                ) {
                    Ok(run) => {
                        results
                            .u8(1)
                            .fixed(&run.parameters_digest)
                            .fixed(&run.findings_digest)
                            .fixed(&run.decision_card_digest);
                        runs.push(run);
                    }
                    Err(
                        error @ (LanternError::RoleUnassigned { .. }
                        | LanternError::Parameter { .. }),
                    ) => {
                        results.u8(0).str(&error.to_string());
                        refused.push((row.id, error));
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            let outcome = domain_digest(b"fa:fiscal-family:v1", &[&encode(results)?]);
            let population = match family {
                FiscalFamily::Jet => scope.bind(
                    "jet-whole".into(),
                    snapshot.entries.len(),
                    &snapshot.inputs_digest,
                    &outcome,
                ),
                FiscalFamily::Benford(tag) => {
                    // The live account projection precedes the registered
                    // side, currency and digit-specific magnitude filters.
                    let mut projection = Writer::new();
                    let mut count = 0;
                    for e in snapshot.live_postings()? {
                        for (i, leg) in e.entry.proposal.legs.iter().enumerate() {
                            let row = snapshot.accounts.get(&leg.account_ref).ok_or_else(|| {
                                KernelError::Corrupt("fiscal leg has no account".into())
                            })?;
                            if tag.is_none_or(|t| row.account_type == t.0) {
                                projection
                                    .u128(e.vid.0)
                                    .u64(i as u64)
                                    .fixed(&e.entry.entry_digest);
                                count += 1;
                            }
                        }
                    }
                    let ordered = domain_digest(b"fa:fiscal-legs:v1", &[&encode(projection)?]);
                    let kind = tag.and_then(AccountType::name).unwrap_or("all");
                    scope.bind(format!("benford-{kind}"), count, &ordered, &outcome)
                }
            };
            Ok(Ok(FiscalRuns {
                scope,
                population,
                runs,
                refused,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_omission_selects_all_accounts() {
        assert_eq!(
            FiscalFamily::Benford(None).selection().unwrap(),
            ("benford", None)
        );
        for raw in 0..=u8::MAX {
            let tag = AccountType(raw);
            let selection = FiscalFamily::Benford(Some(tag)).selection();
            if AccountType::ALL.iter().any(|(id, ..)| *id == raw) {
                assert_eq!(selection.unwrap(), ("benford", Some(tag)));
            } else {
                assert_eq!(selection.unwrap_err().exit, exit::USAGE, "tag {raw}");
            }
        }
    }
}
