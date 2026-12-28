//! P-cell sweeps through the real binary (docs/FORENSIC_CASE_STUDIES_PLAN.md
//! §3.3, §2.6 rule 6; bead fa-yugf.17, A7c).
//!
//! All cells of one entry are decided on one book by `fa post --dry-run`,
//! which admits exactly as a commit does for a Human principal. The book
//! replays its history up to the entry's step; before each transition of
//! the entry's period, the cells of the state it leaves are decided, and
//! past the entry's step the sweep drives the period itself (open,
//! soft-close, close, lock) through the states the remaining cells need.
//! The first cell of each distinct outcome is committed as its
//! representative (`fa commit --plan` for an admit, a real `fa post` for a
//! refusal), which must agree with its dry run (`commit_agrees=ok|fail`).
//! Every cell is posted under its own key, so a committed representative
//! never turns a later dry run into a retry.

use std::collections::BTreeSet;

use fa_oracles::cases::Case;
use fa_oracles::cases::book::{BranchAttribute, IntentDef, StepDef, StepKind};
use fa_oracles::cases::branch::{self, Enumeration};
use fa_oracles::cases::date::Day;
use fa_oracles::cases::expect::{Expectation, ExpectationType, Target};
use fa_oracles::cases::intent_json;
use fa_oracles::cases::log::StepRecord;
use fa_oracles::cases::reference::{CellSetting, period_state};
use fa_oracles::cases::stub;
use fa_oracles::cases::sweep::{PeriodState, SweepCell, SweepGroup, coresident as coresident_book};
use fa_oracles::cases::tiers::{Tier, tiers};
use fa_oracles::cases::verdict::{RowLine, RowVerdict, cell_label};
use fa_oracles::json::Json;

use super::evaluate::project;
use super::run::{BookRun, Call, assertion_statement, reproduce, tmp};
use super::signing_key::{attesting_key, signing_key};

fn s(x: &str) -> String {
    x.to_string()
}

/// A planted divergence (the negative test): extra arguments for the
/// commit of the representative of the cell with this key.
pub struct Plant {
    pub cell: Vec<String>,
    pub commit_args: Vec<String>,
}

/// One swept cell: its row, and the argv that reproduces it when it fails.
pub struct SweptCell {
    pub row: RowLine,
    pub reproduce: Option<String>,
}

/// One group's sweep: its cells in sweep order, the sweep book's step
/// records and its log lines.
pub struct Swept {
    pub cells: Vec<SweptCell>,
    pub steps: Vec<StepRecord>,
    pub lines: Vec<String>,
}

const fn next_state(s: PeriodState) -> Option<PeriodState> {
    match s {
        PeriodState::Future => Some(PeriodState::Open),
        PeriodState::Open => Some(PeriodState::SoftClosed),
        PeriodState::SoftClosed => Some(PeriodState::Closed),
        PeriodState::Closed => Some(PeriodState::Locked),
        PeriodState::Locked => None,
    }
}

/// The state a step moves `period` to, if it is one of its transitions.
fn transition_of(step: &StepDef, period: &str) -> Option<PeriodState> {
    if step.reference != period {
        return None;
    }
    match step.step_kind()? {
        StepKind::PeriodOpen => Some(PeriodState::Open),
        StepKind::PeriodSoftClose => Some(PeriodState::SoftClosed),
        StepKind::PeriodClose => Some(PeriodState::Closed),
        StepKind::PeriodLock => Some(PeriodState::Locked),
        _ => None,
    }
}

struct Sweeper<'r, 'c> {
    run: &'r mut BookRun<'c>,
    group: &'r SweepGroup,
    plant: Option<&'r Plant>,
    /// Outcomes already represented by a committed cell.
    represented: BTreeSet<String>,
    /// The unreviewed placeholder's oid, once added.
    unreviewed: Option<String>,
    out: Vec<SweptCell>,
}

impl Sweeper<'_, '_> {
    /// Decides every remaining cell of `state`, in order.
    fn decide_state(
        &mut self,
        cells: &mut std::collections::VecDeque<&SweepCell>,
        state: PeriodState,
    ) {
        while cells.front().is_some_and(|c| c.state == state) {
            if let Some(c) = cells.pop_front() {
                self.decide(c, state);
            }
        }
    }

    /// The oid of an AgentUpload placeholder no one reviewed: a stub of its
    /// own (`<fact>~unreviewed`), since the entry's placeholder is reviewed
    /// and a document's identity is its bytes.
    fn unreviewed_placeholder(&mut self, fact: &str) -> Option<String> {
        if self.unreviewed.is_none() {
            let bytes = stub::placeholder(&format!("{fact}~unreviewed"));
            let file = self.run.write(&format!("{fact}-unreviewed.stub"), &bytes);
            let call = self.run.call(
                0,
                &format!("{fact}~unreviewed"),
                "document",
                vec![
                    s("document"),
                    s("add"),
                    file,
                    s("--kind"),
                    s("Other"),
                    s("--json"),
                ],
            );
            self.unreviewed = call.str_field("document", "oid");
        }
        self.unreviewed.clone()
    }

    fn decide(&mut self, cell: &SweepCell, state: PeriodState) {
        let book = self.run.book;
        let pairs: Vec<(String, String)> = cell
            .attrs
            .iter()
            .zip(&cell.key)
            .map(|(a, v)| (a.as_str().to_string(), v.clone()))
            .collect();
        // A CF row's cell is its parent's default cell with one attribute
        // changed (A5b); it is decided like a P cell and printed as CF.
        let cf = self
            .run
            .case
            .expectations
            .as_ref()
            .and_then(|s| s.get(&cell.expectation))
            .is_some_and(|e| e.kind == ExpectationType::Cf);
        let mut row = RowLine {
            verdict: RowVerdict::Unrun,
            id: cell.expectation.clone(),
            kind: if cf { "CF" } else { "P" }.into(),
            variant: self.group.variant.clone(),
            target: Some(cell.target.clone()),
            cell: cell_label(&pairs),
            projection: Vec::new(),
            reason: None,
        };
        let Some(it) = book.intents.iter().find(|i| i.id == self.group.intent) else {
            row.verdict = RowVerdict::Fail;
            row.reason = Some(format!(
                "expected intent {} observed none",
                self.group.intent
            ));
            self.out.push(SweptCell {
                row,
                reproduce: None,
            });
            return;
        };
        if it.is_allocation() {
            self.decide_allocation(cell, state, row, it);
            return;
        }
        let mut intent = it.clone();
        intent.idempotency_key = Some(cell.idempotency_key.clone());
        let mut evidence = it
            .evidence
            .as_deref()
            .and_then(|e| self.run.documents.get(e).cloned());
        // A ManualAssertion cell's reason code: the cell is planned by
        // `fa document attest manual --plan-out` instead of a dry run.
        let mut asserted: Option<String> = None;
        // A draft self-promotion cell (A8b): planned into a draft of the
        // principal's own, which the principal then promotes.
        let mut draft = false;
        // An entry approval cell (A0): the principal's own approval attached
        // at post.
        let mut approval = false;
        for (attr, value) in cell.attrs.iter().zip(&cell.key) {
            match attr {
                BranchAttribute::ApprovalEncoding if value == "draft_self_promotion" => {
                    draft = true;
                }
                BranchAttribute::ApprovalEncoding if value == "entry_approval" => {
                    approval = true;
                }
                // No approval attached: the plain post (a CF's cell, A5b).
                BranchAttribute::ApprovalEncoding if value == "none" => {}
                BranchAttribute::ApprovalEncoding => {
                    row.reason =
                        Some(cell.pending.clone().unwrap_or_else(|| {
                            format!("needs:A0 (approval_encoding={value} cells)")
                        }));
                    self.out.push(SweptCell {
                        row,
                        reproduce: None,
                    });
                    return;
                }
                BranchAttribute::EntryClass => intent.class.clone_from(value),
                // W-P-04 (§6.4): the entry posted as one Reclassification of
                // the earlier posting the cell names, under its own reason
                // or the book's default one.
                BranchAttribute::ReclassificationTarget => {
                    let Some(target) = branch::reclassification_target(book, value) else {
                        row.verdict = RowVerdict::Fail;
                        row.reason = Some(format!(
                            "expected `{value}` to name one posting of the book observed none"
                        ));
                        self.out.push(SweptCell {
                            row,
                            reproduce: None,
                        });
                        return;
                    };
                    intent.class = s("Reclassification");
                    intent.target = Some(target);
                    intent.target_kind = Some(s("reclassifies"));
                    if intent.reason.is_none() {
                        intent.reason = book
                            .defaults
                            .iter()
                            .find(|d| d.attribute == "reason")
                            .map(|d| d.rule.clone());
                    }
                    row.projection.push(("class".into(), s("Reclassification")));
                }
                // A re-dating CF (§6.4 W-P-03-CF-01): the entry posted
                // effective on the named day. The cell's period state stays
                // that of the entry's own period, which the sweep drives.
                BranchAttribute::EffectiveDate if Day::parse(value).is_some() => {
                    intent.effective_date.clone_from(value);
                }
                BranchAttribute::PeriodStateAtCommit => {}
                BranchAttribute::EvidenceAttached => match value.as_str() {
                    "none" => evidence = None,
                    "placeholder_reviewed" => {}
                    "placeholder_unreviewed" => {
                        evidence = self.unreviewed_placeholder(&it.fact);
                    }
                    other if other.starts_with("manual_assertion(") && other.ends_with(')') => {
                        evidence = None;
                        asserted =
                            Some(other["manual_assertion(".len()..other.len() - 1].to_string());
                    }
                    other => {
                        row.reason = Some(format!("needs:A7c (evidence_attached={other} cells)"));
                        self.out.push(SweptCell {
                            row,
                            reproduce: None,
                        });
                        return;
                    }
                },
                other => {
                    row.reason = Some(format!("needs:A7c ({} cells)", other.as_str()));
                    self.out.push(SweptCell {
                        row,
                        reproduce: None,
                    });
                    return;
                }
            }
        }
        row.projection.push(("state".into(), state.as_str().into()));
        let vids = self.run.vids.clone();
        let doc = match intent_json::render(book, &intent, &|t| vids.get(t).cloned()) {
            Ok(doc) => doc,
            Err(e) => {
                row.verdict = RowVerdict::Fail;
                row.reason = Some(format!(
                    "expected the cell's intent to render observed {e:?}"
                ));
                self.out.push(SweptCell {
                    row,
                    reproduce: None,
                });
                return;
            }
        };
        let name = format!("{}.json", cell.idempotency_key);
        let file = self.run.write(&name, doc.to_string().as_bytes());
        let plan = self.run.work.join(format!("{}.plan", cell.idempotency_key));
        let post_args = |extra: &[String], dry: bool| {
            let mut args = vec![
                s("post"),
                s("--intent"),
                file.clone(),
                s("--as"),
                intent.principal.clone(),
            ];
            if dry {
                args.extend([s("--dry-run"), s("--plan-out"), plan.display().to_string()]);
            }
            if let Some(e) = &evidence {
                args.extend([s("--evidence"), e.clone()]);
            }
            args.extend(extra.iter().cloned());
            args.push(s("--json"));
            args
        };
        // The asserted route records the assertion over the sealed proposal
        // and plans it; a second `fa post` would reseal it, and the
        // assertion would no longer cover it.
        // An earlier cell's approval may have registered the principal's key.
        let attesting = attesting_key(&self.run.dir, &intent.principal);
        let attest_args = |code: &str| {
            let mut args = vec![
                s("document"),
                s("attest"),
                s("manual"),
                s("--intent"),
                file.clone(),
                s("--reason"),
                code.to_string(),
                s("--statement"),
                assertion_statement(&it.fact),
                s("--plan-out"),
                plan.display().to_string(),
                s("--as"),
                intent.principal.clone(),
                s("--json"),
            ];
            args.extend(attesting.iter().cloned());
            args
        };
        let reference = format!("{}/{}", cell.target, row.cell);
        // The entry-approval route (A0, §6.4 W-P-01(b)): the proposal sealed
        // with `--review-out`, approved by the principal himself, and posted
        // carrying that approval by dry run.
        let approved = if approval && asserted.is_none() && !draft {
            let review = self
                .run
                .work
                .join(format!("{}.review", cell.idempotency_key));
            let sealed = self.run.call(
                0,
                &reference,
                "post",
                post_args(&[s("--review-out"), review.display().to_string()], false),
            );
            let digests = sealed
                .str_field("post_reviewed", "review_digest")
                .zip(sealed.str_field("post_reviewed", "proposal_digest"));
            Some(match digests {
                Some((review_digest, proposal)) => {
                    let Some(vid) = self.run.approve_as(0, &intent.principal, &proposal) else {
                        row.verdict = RowVerdict::Fail;
                        row.reason = Some(
                            "expected the principal's approval of the sealed proposal observed none"
                                .into(),
                        );
                        self.out.push(SweptCell {
                            row,
                            reproduce: None,
                        });
                        return;
                    };
                    self.run.call(
                        0,
                        &reference,
                        "post",
                        vec![
                            s("post"),
                            s("--review"),
                            review.display().to_string(),
                            s("--digest"),
                            review_digest,
                            s("--approval"),
                            vid,
                            s("--dry-run"),
                            s("--plan-out"),
                            plan.display().to_string(),
                            s("--as"),
                            intent.principal.clone(),
                            s("--json"),
                        ],
                    )
                }
                None => sealed,
            })
        } else if approval {
            row.reason = Some("needs:A7c (an entry approval with a draft or an assertion)".into());
            self.out.push(SweptCell {
                row,
                reproduce: None,
            });
            return;
        } else {
            None
        };
        let dry = match (approved, &asserted, draft) {
            (Some(call), _, _) => call,
            (None, Some(_), true) => {
                row.reason = Some("needs:A7c (a manual assertion planned into a draft)".into());
                self.out.push(SweptCell {
                    row,
                    reproduce: None,
                });
                return;
            }
            (None, Some(code), false) => {
                self.run.call(0, &reference, "document", attest_args(code))
            }
            // The draft route (§6.4 W-P-01(a)): `fa draft new` by the
            // principal, the intent planned into it with `fa post --draft`,
            // then the principal's own `fa draft promote`. A refused plan is
            // the cell's first refusal; the owner's promotion of the empty
            // draft is refused too and is logged, not counted.
            (None, None, true) => {
                let name = cell.idempotency_key.clone();
                let promote = vec![
                    s("draft"),
                    s("promote"),
                    name.clone(),
                    s("--as"),
                    intent.principal.clone(),
                    s("--yes"),
                    s("--json"),
                ];
                let opened = self.run.call(
                    0,
                    &reference,
                    "draft",
                    vec![
                        s("draft"),
                        s("new"),
                        name.clone(),
                        s("--as"),
                        intent.principal.clone(),
                        s("--json"),
                    ],
                );
                if opened.exit == 0 {
                    let planned = self.run.call(
                        0,
                        &reference,
                        "post",
                        post_args(&[s("--draft"), name], false),
                    );
                    let promoted = self.run.call(0, &reference, "draft", promote);
                    if planned.exit == 0 { promoted } else { planned }
                } else {
                    opened
                }
            }
            (None, None, false) => self.run.call(0, &reference, "post", post_args(&[], true)),
        };
        let observed = outcome(&dry);
        // Representatives per route: an asserted admit is committed from
        // its own plan even when a plain post already showed an admit. A
        // draft cell has no separate commit: its promotion is the commit.
        let route = if draft {
            "draft"
        } else if approval {
            "approval"
        } else if asserted.is_some() {
            "attest"
        } else {
            "post"
        };
        if draft || approval {
            row.projection.push(("route".into(), route.into()));
        }
        row.projection.push(("refusal".into(), observed.clone()));
        row.projection.push(("exit".into(), dry.exit.to_string()));
        if !cell.record_consistent {
            row.projection
                .push(("record_consistent".into(), "false".into()));
        }
        let mut fails: Vec<String> = Vec::new();
        let mut repro: Vec<String> = Vec::new();
        // A draft or entry-approval cell is decided by its own route, with no
        // representative commit.
        if !draft && !approval && self.represented.insert(format!("{route}:{observed}")) {
            let extra: Vec<String> = self
                .plant
                .filter(|p| p.cell == cell.key)
                .map(|p| p.commit_args.clone())
                .unwrap_or_default();
            let committed = if observed == "admitted" {
                let mut args = vec![
                    s("commit"),
                    s("--plan"),
                    plan.display().to_string(),
                    s("--as"),
                    intent.principal.clone(),
                ];
                args.extend(extra);
                args.push(s("--json"));
                self.run.call(0, &reference, "commit", args)
            } else if let Some(code) = &asserted {
                // Refused, so no plan was written: the same command again.
                let mut args = attest_args(code);
                args.extend(extra);
                self.run.call(0, &reference, "document", args)
            } else {
                self.run
                    .call(0, &reference, "post", post_args(&extra, false))
            };
            let agrees = outcome(&committed) == observed;
            row.projection.push((
                "commit_agrees".into(),
                if agrees { "ok" } else { "fail" }.into(),
            ));
            if !agrees {
                fails.push(format!(
                    "expected {observed} observed {}",
                    outcome(&committed)
                ));
                repro.push(reproduce(&committed));
            }
        }
        self.conclude(cell, state, row, &observed, &dry, (fails, repro));
    }

    /// An allocation's P cell (§6.4 W-P-01(b) on F6b): its preparer seals
    /// the allocation review (`fa allocate --review-out`), then approves it
    /// himself by the cell's route. Route A approves the review itself (`fa
    /// allocate approve`); route B records a generic approval of the sealed
    /// proposal (`fa approve --proposal`) and cites it when the review is
    /// planned (`fa allocate --review … --approval … --dry-run`). An approval
    /// route decides its own cell, with no representative commit; a refused
    /// review is the cell's first refusal.
    fn decide_allocation(
        &mut self,
        cell: &SweepCell,
        state: PeriodState,
        mut row: RowLine,
        it: &IntentDef,
    ) {
        let mut route = None;
        for (attr, value) in cell.attrs.iter().zip(&cell.key) {
            match attr {
                BranchAttribute::PeriodStateAtCommit => {}
                BranchAttribute::ApprovalsRecorded => {
                    match value
                        .split_once('(')
                        .and_then(|(r, rest)| Some((r, rest.strip_suffix(')')?)))
                    {
                        Some((r @ ("allocation_review_approval" | "proposal_approval"), who)) => {
                            route = Some((r == "allocation_review_approval", who.to_string()));
                        }
                        _ => {
                            row.reason = Some(format!(
                                "needs:A7c (approvals_recorded={value} on an allocation)"
                            ));
                            self.out.push(SweptCell {
                                row,
                                reproduce: None,
                            });
                            return;
                        }
                    }
                }
                other => {
                    row.reason = Some(format!(
                        "needs:A7c ({} cells on an allocation)",
                        other.as_str()
                    ));
                    self.out.push(SweptCell {
                        row,
                        reproduce: None,
                    });
                    return;
                }
            }
        }
        let Some((review_route, approver)) = route else {
            row.reason =
                Some("needs:A7c (an allocation cell with no approvals_recorded route)".into());
            self.out.push(SweptCell {
                row,
                reproduce: None,
            });
            return;
        };
        row.projection.push(("state".into(), state.as_str().into()));
        let reference = format!("{}/{}", cell.target, row.cell);
        let mut args =
            match self
                .run
                .allocate_args(it, &cell.idempotency_key, &cell.idempotency_key)
            {
                Ok(args) => args,
                Err(why) => {
                    row.verdict = RowVerdict::Fail;
                    row.reason = Some(why);
                    self.out.push(SweptCell {
                        row,
                        reproduce: None,
                    });
                    return;
                }
            };
        let review = self
            .run
            .work
            .join(format!("{}.review", cell.idempotency_key))
            .display()
            .to_string();
        args.extend([s("--review-out"), review.clone(), s("--json")]);
        let sealed = self.run.call(0, &reference, "allocate", args);
        let digests = sealed
            .str_field("allocation_reviewed", "review_digest")
            .zip(sealed.str_field("allocation_reviewed", "proposal_digest"));
        let decided = match digests {
            None => sealed,
            Some((digest, _)) if review_route => {
                let key = signing_key(&self.run.dir, &approver);
                self.run.call(
                    0,
                    &reference,
                    "allocate",
                    vec![
                        s("allocate"),
                        s("approve"),
                        s("--review"),
                        review,
                        s("--digest"),
                        digest,
                        s("--as"),
                        approver,
                        s("--sign-key"),
                        key,
                        s("--json"),
                    ],
                )
            }
            Some((digest, proposal)) => {
                let Some(vid) = self.run.approve_as(0, &approver, &proposal) else {
                    row.verdict = RowVerdict::Fail;
                    row.reason = Some(
                        "expected the approver's approval of the sealed proposal observed none"
                            .into(),
                    );
                    self.out.push(SweptCell {
                        row,
                        reproduce: None,
                    });
                    return;
                };
                let plan = self.run.work.join(format!("{}.plan", cell.idempotency_key));
                self.run.call(
                    0,
                    &reference,
                    "allocate",
                    vec![
                        s("allocate"),
                        s("--review"),
                        review,
                        s("--digest"),
                        digest,
                        s("--approval"),
                        vid,
                        s("--dry-run"),
                        s("--plan-out"),
                        plan.display().to_string(),
                        s("--as"),
                        it.principal.clone(),
                        s("--json"),
                    ],
                )
            }
        };
        let observed = outcome(&decided);
        let route = if review_route {
            "allocate-approve"
        } else {
            "proposal-approval"
        };
        row.projection.push(("route".into(), route.into()));
        row.projection.push(("refusal".into(), observed.clone()));
        row.projection
            .push(("exit".into(), decided.exit.to_string()));
        if !cell.record_consistent {
            row.projection
                .push(("record_consistent".into(), "false".into()));
        }
        self.conclude(
            cell,
            state,
            row,
            &observed,
            &decided,
            (Vec::new(), Vec::new()),
        );
    }

    /// A decided cell's verdict: the observed first refusal against the
    /// authored one, then (A4r) the reference oracle's verdict on the same
    /// cell; `checks` carries the failures and reproductions found so far.
    fn conclude(
        &mut self,
        cell: &SweepCell,
        state: PeriodState,
        mut row: RowLine,
        observed: &str,
        dry: &Call,
        checks: (Vec<String>, Vec<String>),
    ) {
        let book = self.run.book;
        let (mut fails, mut repro) = checks;
        if fails.is_empty()
            && let Some(want) = cell.expect.as_deref()
        {
            let want = if want == "admit" { "admitted" } else { want };
            if want != observed {
                fails.push(format!(
                    "expected refusal={want} observed refusal={observed}"
                ));
                repro.push(reproduce(dry));
            }
        }
        if fails.is_empty() {
            match (&cell.pending, &cell.expect) {
                (Some(p), _) => row.reason = Some(p.clone()),
                (None, None) => {
                    row.reason = Some("needs:A5b (the cell's authored outcome)".into());
                }
                (None, Some(_)) => {
                    // A4r: the reference oracle decides the same cell. Branch
                    // cells run on the empty variant only (A7c's combination
                    // rule), so an agreeing reference completes the cell.
                    let value = |a: BranchAttribute| {
                        cell.attrs
                            .iter()
                            .zip(&cell.key)
                            .find(|(x, _)| **x == a)
                            .map(|(_, v)| v.clone())
                    };
                    let reclassifies = value(BranchAttribute::ReclassificationTarget)
                        .and_then(|v| branch::reclassification_target(book, &v));
                    let setting = CellSetting {
                        entry_class: value(BranchAttribute::EntryClass)
                            .or_else(|| reclassifies.as_ref().map(|_| s("Reclassification"))),
                        period_state: period_state(state.as_str()),
                        evidence: value(BranchAttribute::EvidenceAttached),
                        key: Some(cell.idempotency_key.clone()),
                        approval_encoding: value(BranchAttribute::ApprovalEncoding),
                        reclassifies,
                        effective_date: value(BranchAttribute::EffectiveDate)
                            .filter(|v| Day::parse(v).is_some()),
                    };
                    let kernel = (observed != "admitted").then_some(observed);
                    // A CF's reference reads its parent's refusal and law row.
                    let expectation = self.run.case.expectations.as_ref().and_then(|s| {
                        let e = s.get(&cell.expectation)?;
                        if e.kind == ExpectationType::Cf {
                            s.get(e.fields.str("parent")?)
                        } else {
                            Some(e)
                        }
                    });
                    let (token, fail) = match expectation {
                        Some(e) => {
                            let (token, fail, _) = super::evaluate::reference(
                                self.run,
                                e,
                                &self.group.intent,
                                &setting,
                                kernel,
                                false,
                                cell.reference_verdict.as_deref(),
                            );
                            (token, fail)
                        }
                        None => (
                            "disagree".to_string(),
                            Some(format!("expected {} observed none", cell.expectation)),
                        ),
                    };
                    row.projection.push(("ref".into(), token));
                    if let Some(why) = fail {
                        row.verdict = RowVerdict::Fail;
                        row.reason = Some(why);
                        repro.push(reproduce(dry));
                    } else {
                        row.verdict = RowVerdict::Pass;
                    }
                }
            }
        } else {
            row.verdict = RowVerdict::Fail;
            row.reason = Some(fails.join("; "));
        }
        self.out.push(SweptCell {
            row,
            reproduce: (!repro.is_empty()).then(|| repro.join("\n")),
        });
    }
}

/// A call's outcome: `admitted`, its refusal id, or its exit.
fn outcome(call: &Call) -> String {
    if call.exit == 0 {
        return "admitted".into();
    }
    call.refusal_id()
        .unwrap_or_else(|| format!("exit={}", call.exit))
}

/// Sweeps one entry's cells on a book of its own.
pub fn sweep<'c>(
    case: &'c Case,
    group: &SweepGroup,
    texts: &'c [(&'c str, &'c str)],
    plant: Option<&Plant>,
) -> Swept {
    let book = case.books.get(&group.variant).expect("the variant");
    let work = tmp(&format!("{}-sweep-{}", case.header.id, group.intent));
    let mut run = BookRun::new(case, book, work, texts);
    run.build();
    let it = book.intents.iter().find(|i| i.id == group.intent);
    let period = it
        .and_then(|it| book.periods.iter().find(|p| p.contains(&it.effective_date)))
        .map(|p| p.code.clone())
        .unwrap_or_default();
    let entry_seq = book
        .steps
        .iter()
        .find(|s| {
            matches!(s.step_kind(), Some(StepKind::Intent | StepKind::Allocate))
                && s.reference == group.intent
        })
        .map_or(i128::MAX, |s| s.seq);
    // The history's own principals for the transitions it lacks.
    let closer = book
        .steps
        .iter()
        .find(|s| transition_of(s, &s.reference).is_some() && s.principal.is_some())
        .and_then(|s| s.principal.clone());
    let approvers = book
        .steps
        .iter()
        .find(|s| s.step_kind() == Some(StepKind::PeriodLock))
        .and_then(|s| s.approvers.clone());
    let mut cells: std::collections::VecDeque<&SweepCell> = group.cells.iter().collect();
    let mut sw = Sweeper {
        run: &mut run,
        group,
        plant,
        represented: BTreeSet::new(),
        unreviewed: None,
        out: Vec::new(),
    };
    let mut state = PeriodState::Future;
    for step in &book.steps {
        if sw.run.failure.is_some() || step.seq >= entry_seq {
            break;
        }
        if let Some(next) = transition_of(step, &period) {
            sw.decide_state(&mut cells, state);
            sw.run.step(step);
            state = next;
        } else {
            sw.run.step(step);
        }
    }
    let mut stuck: Option<String> = sw.run.failure.clone();
    while stuck.is_none() && !cells.is_empty() {
        sw.decide_state(&mut cells, state);
        let Some(front) = cells.front().map(|c| c.state) else {
            break;
        };
        if front < state {
            stuck = Some(format!(
                "a {} cell after the history left {}",
                front.as_str(),
                state.as_str()
            ));
            break;
        }
        let Some(next) = next_state(state) else {
            break;
        };
        let kind = match next {
            PeriodState::Open => "period_open",
            PeriodState::SoftClosed => "period_soft_close",
            PeriodState::Closed => "period_close",
            _ => "period_lock",
        };
        if next == PeriodState::Locked && approvers.is_none() {
            stuck = Some("needs:A7c (a period_lock step whose approvers the sweep reuses)".into());
            break;
        }
        let synthetic = StepDef {
            seq: entry_seq,
            kind: kind.into(),
            reference: period.clone(),
            known_at: None,
            branch_class: None,
            principal: closer.clone(),
            approvers: approvers.clone(),
            params: None,
            evidence: None,
            asserts: None,
            document: None,
            line: None,
        };
        let before = sw.run.steps.len();
        sw.run.step(&synthetic);
        if sw.run.steps[before..].iter().any(|r| r.exit != 0) {
            stuck = Some(format!(
                "expected the sweep's {kind} of {period} observed a refused transition"
            ));
            break;
        }
        state = next;
    }
    let mut out = std::mem::take(&mut sw.out);
    // Cells the sweep could not reach are UNRUN (a transition the history
    // gives no principal for) or FAIL (a refused transition), never dropped.
    for c in cells {
        let pairs: Vec<(String, String)> = c
            .attrs
            .iter()
            .zip(&c.key)
            .map(|(a, v)| (a.as_str().to_string(), v.clone()))
            .collect();
        let why = stuck.clone().unwrap_or_else(|| "the sweep ended".into());
        out.push(SweptCell {
            row: RowLine {
                verdict: if why.starts_with("needs:") {
                    RowVerdict::Unrun
                } else {
                    RowVerdict::Fail
                },
                id: c.expectation.clone(),
                kind: "P".into(),
                variant: group.variant.clone(),
                target: Some(c.target.clone()),
                cell: cell_label(&pairs),
                projection: vec![("state".into(), c.state.as_str().into())],
                reason: Some(why),
            },
            reproduce: None,
        });
    }
    Swept {
        cells: out,
        steps: std::mem::take(&mut run.steps),
        lines: std::mem::take(&mut run.lines),
    }
}

/// One D target's branch cells (§3.3): for a tier L or C reader, every cell
/// is a copy of the target posted beside it in one book (each the others'
/// filler); for any other tier, each cell gets a book of its own. The
/// history's own run of the procedure reads them, and each cell is compared
/// with its authored `[[branch_cell]]` row: FAIL on any disagreement, else
/// UNRUN filler_invariance (A11a), or needs:A5b with no authored row.
pub fn d_cells<'c>(
    case: &'c Case,
    e: &Expectation,
    t: &Target,
    texts: &'c [(&'c str, &'c str)],
) -> Swept {
    let variant = e.fields.str("book_variant").unwrap_or_default().to_string();
    let procedure = e.fields.str("procedure").unwrap_or_default().to_string();
    let version = e.fields.int("version");
    let fail = |why: String| Swept {
        cells: vec![SweptCell {
            row: RowLine {
                verdict: RowVerdict::Fail,
                id: e.id.clone(),
                kind: "D".into(),
                variant: variant.clone(),
                target: Some(t.fact.clone()),
                cell: "default".into(),
                projection: Vec::new(),
                reason: Some(why),
            },
            reproduce: None,
        }],
        steps: Vec::new(),
        lines: Vec::new(),
    };
    let table = match branch::enumerate(case, e, t) {
        Ok(table) => table,
        Err(err) => return fail(format!("expected a branch table observed {err}")),
    };
    let coresident = tiers()
        .ok()
        .and_then(|tiers| {
            tiers
                .get(&procedure)
                .map(|r| matches!(r.tier, Tier::L | Tier::C))
        })
        .unwrap_or(false);
    // One table per book: all cells together, or one cell each.
    let tables: Vec<Enumeration> = if coresident {
        vec![table.clone()]
    } else {
        table
            .cells
            .iter()
            .map(|c| Enumeration {
                cells: vec![c.clone()],
                ..table.clone()
            })
            .collect()
    };
    let authored = case
        .expectations
        .as_ref()
        .map(|s| s.branch_cells.as_slice())
        .unwrap_or_default();
    let mut out = Swept {
        cells: Vec::new(),
        steps: Vec::new(),
        lines: Vec::new(),
    };
    for one in &tables {
        let (book, copies) = match coresident_book(case, &variant, one) {
            Ok(x) => x,
            Err(err) => return fail(err.to_string()),
        };
        let mut run = BookRun::new(
            case,
            &book,
            tmp(&format!("{}-dcells-{}", case.header.id, t.fact)),
            texts,
        );
        run.build();
        run.replay();
        for copy in &copies {
            let pairs: Vec<(String, String)> = table
                .attrs
                .iter()
                .zip(&copy.cell.key)
                .map(|(a, v)| (a.as_str().to_string(), v.clone()))
                .collect();
            let mut row = RowLine {
                verdict: RowVerdict::Unrun,
                id: e.id.clone(),
                kind: "D".into(),
                variant: variant.clone(),
                target: Some(t.fact.clone()),
                cell: cell_label(&pairs),
                projection: vec![(
                    "procedure".into(),
                    format!("{procedure}@{}", version.unwrap_or_default()),
                )],
                reason: None,
            };
            let observed = observe_copy(&run, &procedure, &copy.intent, &table.target);
            row.projection.extend(observed.tokens());
            let mut fails = Vec::new();
            if let Some(why) = &run.failure {
                fails.push(format!("expected the cells' book to build observed {why}"));
            }
            let want = authored
                .iter()
                .find(|a| a.expectation == e.id && a.target == t.fact && a.cell == copy.cell.key);
            match want {
                None if fails.is_empty() => {
                    row.reason = Some("needs:A5b (the cell's authored outcome)".into());
                }
                None => {}
                Some(a) => fails.extend(observed.disagreements(a)),
            }
            if !copy.cell.record_consistent {
                row.projection
                    .push(("record_consistent".into(), "false".into()));
            }
            if fails.is_empty() {
                row.reason.get_or_insert_with(|| "filler_invariance".into());
            } else {
                row.verdict = RowVerdict::Fail;
                row.reason = Some(fails.join("; "));
            }
            out.cells.push(SweptCell {
                row,
                reproduce: None,
            });
        }
        out.steps.append(&mut run.steps);
        out.lines
            .extend(run.lines.drain(..).filter(|l| !l.starts_with("PERIODS ")));
    }
    out
}

/// What the procedure's run shows of one cell copy.
struct Observed {
    run: bool,
    finding: bool,
    severity: String,
    statistic: String,
    cites: Vec<String>,
}

impl Observed {
    fn tokens(&self) -> Vec<(String, String)> {
        if !self.run {
            return vec![("finding".into(), "unrun".into())];
        }
        let mut t = vec![(
            "finding".into(),
            if self.finding { "yes" } else { "no" }.into(),
        )];
        if self.finding {
            t.push(("cite".into(), self.cites.join(",")));
            t.push(("severity".into(), self.severity.clone()));
            t.push(("statistic".into(), self.statistic.clone()));
        }
        t
    }

    /// Disagreements with an authored cell (`expect`, `cite`, `severity`,
    /// `statistic_value`).
    fn disagreements(&self, a: &fa_oracles::cases::expect::BranchCell) -> Vec<String> {
        let mut out = Vec::new();
        if !self.run {
            out.push("expected a recorded run observed none".into());
            return out;
        }
        let expect = a.fields.str("expect").unwrap_or("finding");
        let observed = if self.finding {
            "finding"
        } else {
            "no_finding"
        };
        if expect != observed {
            out.push(format!("expected {expect} observed {observed}"));
            return out;
        }
        if !self.finding {
            return out;
        }
        if let Some(want) = a.fields.str("severity")
            && want != self.severity
        {
            out.push(format!(
                "expected severity={want} observed severity={}",
                self.severity
            ));
        }
        if let Some(want) = a.fields.str("statistic_value")
            && want != self.statistic
        {
            out.push(format!(
                "expected statistic={want} observed statistic={}",
                self.statistic
            ));
        }
        if let Some(want) = a.fields.strs("cite") {
            let mut want: Vec<String> = want.to_vec();
            want.sort();
            if want != self.cites {
                out.push(format!(
                    "expected cite={} observed cite={}",
                    want.join(","),
                    self.cites.join(",")
                ));
            }
        }
        out
    }
}

/// The findings of `procedure` that cite the copy's entry, its leg cites
/// projected back to the target (`<target>#<ordinal>`).
fn observe_copy(run: &BookRun<'_>, procedure: &str, copy: &str, target: &str) -> Observed {
    let Some(found) = run.runs.get(procedure) else {
        return Observed {
            run: false,
            finding: false,
            severity: String::new(),
            statistic: String::new(),
            cites: Vec::new(),
        };
    };
    let hit = found
        .findings
        .iter()
        .map(|f| (f, project(run, f)))
        .find(|(_, p)| p.entries.contains(copy));
    let Some((f, p)) = hit else {
        return Observed {
            run: true,
            finding: false,
            severity: String::new(),
            statistic: String::new(),
            cites: Vec::new(),
        };
    };
    let mut cites: Vec<String> = p
        .cites
        .iter()
        .map(|c| match c.strip_prefix(copy) {
            Some(rest) if rest.starts_with('#') => format!("{target}{rest}"),
            _ => c.clone(),
        })
        .collect();
    cites.sort();
    Observed {
        run: true,
        finding: true,
        severity: f
            .get("severity")
            .and_then(Json::as_str)
            .unwrap_or("-")
            .to_string(),
        statistic: f
            .get("statistic")
            .and_then(|s| s.get("value"))
            .and_then(Json::as_int)
            .map_or_else(|| "-".into(), |v| v.to_string()),
        cites,
    }
}
