//! Independent hand-transcribed Appendix C admissibility matrix for the
//! reference oracle (`fa-nfq`).
//!
//! Does NOT read `registries/admissibility.toml`. By encoding the matrix
//! literally in the oracle, any wrong or drifted row in `admissibility.toml`
//! is caught immediately by the four-way cell comparison (`plan == toml ==
//! oracle == kernel`) and by differential walks.

use fa_registry::{Decision, DispositionFamily};
use fa_time::{DateDay, PeriodKind, PeriodState, PeriodTransition};

fn with(op: &str, approvals: u8) -> Decision {
    Decision::With {
        op: op.to_string(),
        approvals,
    }
}

/// Hand-transcribed plan §7.3 / Appendix C `PeriodControl` state machine (`fa-vfu`).
///
/// Does NOT call `fa_time::period::transition`.
#[allow(clippy::result_unit_err)]
pub fn oracle_transition(from: PeriodState, t: PeriodTransition) -> Result<PeriodState, ()> {
    use PeriodState::{Closed, Future, Locked, Open, SoftClosed};
    match (from, t) {
        (Future, PeriodTransition::Open) => Ok(Open),
        (Open, PeriodTransition::SoftClose) => Ok(SoftClosed),
        (Open | SoftClosed, PeriodTransition::Close) => Ok(Closed),
        (Closed, PeriodTransition::Lock) => Ok(Locked),
        (SoftClosed, PeriodTransition::Reopen { to: Open }) => Ok(Open),
        (
            Closed | Locked,
            PeriodTransition::Reopen {
                to: to @ (Open | SoftClosed),
            },
        ) => Ok(to),
        _ => Err(()),
    }
}

/// Hand-transcribed Appendix C cell decision for `(class, state)` and disposition `release`
/// (`false` = Standard / `Posts`, `true` = `Voids`).
#[must_use]
pub fn decide_disposition(class: &str, state: PeriodState, release: bool) -> Option<Decision> {
    use PeriodState::{Closed, Future, Locked, Open, SoftClosed};
    Some(match class {
        "Original" | "Pending" => match state {
            Future | Closed | Locked => Decision::Refuse,
            Open => Decision::Admit,
            SoftClosed => with("post_softclosed", 0),
        },
        "Resolution" => match (state, release) {
            (Future, _) => Decision::Refuse,
            (Open | SoftClosed, _) => Decision::Admit,
            (Closed, false) => with("post_closed", 0),
            (Closed, true) => Decision::Admit,
            (Locked, false) => Decision::Refuse,
            (Locked, true) => Decision::Admit,
        },
        "Reversal" => match state {
            Future | Locked => Decision::Refuse,
            Open | SoftClosed => Decision::Admit,
            Closed => with("post_closed", 0),
        },
        "Replacement" | "Reclassification" | "Adjusting" | "Allocation" | "Revaluation"
        | "Elimination" => match state {
            Future | Locked => Decision::Refuse,
            Open | SoftClosed => Decision::Admit,
            Closed => with("post_closed", 1),
        },
        "Closing" => match state {
            Future => Decision::Refuse,
            Open | SoftClosed => with("close", 0),
            Closed => with("close", 1),
            Locked => with("restate", 2),
        },
        "Migration" => match state {
            Future | Open | SoftClosed | Closed => Decision::Refuse,
            Locked => with("migrate", 2),
        },
        "Revision" => match state {
            Future | Open | SoftClosed => Decision::Refuse,
            Closed => with("restate", 1),
            Locked => with("restate", 2),
        },
        "Restatement" => match state {
            Future | Open | SoftClosed => Decision::Refuse,
            Closed | Locked => with("restate", 2),
        },
        "PriorPeriodAdjustment" => match state {
            Future | Closed | Locked => Decision::Refuse,
            Open | SoftClosed => with("restate", 2),
        },
        _ => return None,
    })
}

/// Hand-transcribed Appendix C decision for `Resolution(Expires)` (the expiry sweep).
#[must_use]
pub fn decide_expires(state: PeriodState) -> Decision {
    match state {
        PeriodState::Future => Decision::Refuse,
        PeriodState::Open | PeriodState::SoftClosed | PeriodState::Closed | PeriodState::Locked => {
            Decision::Admit
        }
    }
}

/// Hand-transcribed Appendix C qualifier tag (`case`, `run`, `posts_only_with`, `voids_expires`) on `(class, state)`.
#[must_use]
pub fn qualifier_tag(class: &str, state: PeriodState) -> Option<&'static str> {
    use PeriodState::{Closed, Locked, Open, SoftClosed};
    match (class, state) {
        ("Resolution", Closed) => Some("posts_only_with"),
        ("Resolution", Locked) => Some("voids_expires"),
        ("Closing", Locked) => Some("case"),
        ("Migration", Locked) => Some("run"),
        ("Revision", Closed | Locked) => Some("case"),
        ("Restatement", Closed | Locked) => Some("case"),
        ("PriorPeriodAdjustment", Open | SoftClosed) => Some("case"),
        _ => None,
    }
}

/// Whether `kind` has a period-kind restriction (`Historical` only).
#[must_use]
pub fn kind_has_restriction(kind: PeriodKind) -> bool {
    matches!(kind, PeriodKind::Historical)
}

/// Whether `kind`'s period-kind rule admits `class`.
#[must_use]
pub fn kind_admits(kind: PeriodKind, class: &str) -> bool {
    match kind {
        PeriodKind::Historical => class == "Migration",
        PeriodKind::Normal | PeriodKind::Opening | PeriodKind::Adjustment | PeriodKind::Closing => {
            true
        }
    }
}

/// Whether the pre-opening special-period rule governs `(kind, end, opening_date)`.
#[must_use]
pub fn pre_opening_governs(kind: PeriodKind, end: DateDay, opening_date: Option<DateDay>) -> bool {
    matches!(
        kind,
        PeriodKind::Opening | PeriodKind::Adjustment | PeriodKind::Closing
    ) && opening_date.is_some_and(|day| end <= day)
}

/// Birth state of a pre-opening special period (`Locked`).
pub const PRE_OPENING_BORN: PeriodState = PeriodState::Locked;

/// Whether a pre-opening special period admits `class` (`Migration` only).
#[must_use]
pub fn pre_opening_admits(class: &str) -> bool {
    class == "Migration"
}

/// Whether a live special period (`Opening`, `Adjustment`, `Closing`) admits `class` (plan §7.3).
#[must_use]
pub fn special_period_admits(kind: PeriodKind, class: &str) -> bool {
    match kind {
        PeriodKind::Opening | PeriodKind::Adjustment | PeriodKind::Closing => matches!(
            class,
            "Adjusting" | "Closing" | "Elimination" | "Revision" | "Restatement" | "Migration"
        ),
        PeriodKind::Normal | PeriodKind::Historical => true,
    }
}

/// Evaluate the complete oracle admissibility cell `(class, state, family, kind, pre_opening)`.
#[must_use]
pub fn decide_cell(
    class: &str,
    state: PeriodState,
    family: DispositionFamily,
    kind: PeriodKind,
    pre_opening: bool,
) -> Option<Decision> {
    if !kind_admits(kind, class) {
        return Some(Decision::Refuse);
    }
    if pre_opening
        && matches!(
            kind,
            PeriodKind::Opening | PeriodKind::Adjustment | PeriodKind::Closing
        )
        && !pre_opening_admits(class)
    {
        return Some(Decision::Refuse);
    }
    if !special_period_admits(kind, class) {
        return Some(Decision::Refuse);
    }
    match family {
        DispositionFamily::Expires if class == "Resolution" => Some(decide_expires(state)),
        DispositionFamily::Expires | DispositionFamily::Voids => {
            decide_disposition(class, state, true)
        }
        DispositionFamily::Standard => decide_disposition(class, state, false),
    }
}

/// Hand-transcribed plan §7.1 / §8.1 control-payload scope & class matrix for
/// the independent reference oracle (`fa-0hs4.18` Slice 6).
///
/// Does NOT read `registries/entry_classes.toml`, so any drift between the
/// registry, the kernel, and the plan is caught by four-way cross-checks.
/// Returns `(scope, supported, allowed_classes)` for each registered wire tag
/// (`None` for reserved tag 12 or unknown tags).
#[must_use]
pub fn oracle_control_scope(
    tag: u8,
) -> Option<(fa_registry::ControlScope, bool, &'static [&'static str])> {
    use fa_registry::ControlScope::{Book, DispositionDependent, Period};
    Some(match tag {
        0 => (Period, true, &["PeriodControl"]),
        1 => (Book, true, &["SchemaControl", "PolicyControl"]),
        2 => (Book, true, &["PolicyControl"]),
        3 => (
            Book,
            true,
            &[
                "PolicyControl",
                "ScheduleControl",
                "DraftControl",
                "ScenarioControl",
                "ProductionControl",
                "IssuanceControl",
                "EngagementControl",
                "CaseControl",
                "CloseControl",
            ],
        ),
        4 => (Book, true, &["TimeControl"]),
        5 => (Book, true, &["SweepControl"]),
        6 => (Book, true, &["ScheduleControl"]),
        7 => (Book, true, &["PolicyControl"]),
        8 => (Book, true, &["HoldControl"]),
        9 => (Book, false, &["PolicyControl"]),
        10 => (Book, true, &["MigrationControl"]),
        11 => (DispositionDependent, true, &["Resolution"]),
        13 => (Book, true, &["ImportControl"]),
        _ => return None,
    })
}

/// Independent reference-oracle admission decision for a control publication
/// `(tag, class, has_posting_date, has_effective_period)` (`fa-0hs4.18`).
pub fn oracle_admit_control(
    tag: u8,
    class: &str,
    has_posting_date: bool,
    has_effective_period: bool,
) -> Result<fa_registry::ControlScope, &'static str> {
    let Some((scope, supported, allowed_classes)) = oracle_control_scope(tag) else {
        return Err("unregistered_or_reserved_control_tag");
    };
    if !supported {
        return Err("unsupported_control_payload");
    }
    if !allowed_classes.contains(&class) {
        return Err("class_not_allowed_for_control_payload");
    }
    match scope {
        fa_registry::ControlScope::Book => {
            if has_posting_date {
                return Err("book_control_forbids_posting_date");
            }
            if has_effective_period {
                return Err("book_control_forbids_effective_period");
            }
        }
        fa_registry::ControlScope::Period => {
            if !has_posting_date {
                return Err("period_control_requires_posting_date");
            }
            if tag == 0 && !has_effective_period {
                return Err("period_transition_requires_effective_period");
            }
        }
        fa_registry::ControlScope::DispositionDependent => {}
    }
    Ok(scope)
}

#[cfg(test)]
mod control_scope_tests {
    use super::*;

    #[test]
    fn control_scope_oracle_agrees_with_embedded_registry_on_every_discriminant() {
        let classes = fa_registry::EntryClasses::embedded().expect("entry_classes");
        let payloads = fa_registry::ControlPayloads::embedded(&classes).expect("control_payloads");

        for row in &payloads.rows {
            let (scope, supported, allowed) = oracle_control_scope(row.tag)
                .unwrap_or_else(|| panic!("oracle missing registered tag {}", row.tag));
            assert_eq!(scope, row.scope, "scope mismatch on tag {}", row.tag);
            assert_eq!(
                supported, row.supported,
                "supported mismatch on tag {}",
                row.tag
            );
            let reg_allowed: Vec<&str> = row.allowed_classes.iter().map(String::as_str).collect();
            assert_eq!(
                allowed,
                reg_allowed.as_slice(),
                "allowed_classes mismatch on tag {}",
                row.tag
            );

            // Verify positive & negative scope/date decisions per discriminant.
            let primary_class = allowed[0];
            if !supported {
                assert_eq!(
                    oracle_admit_control(row.tag, primary_class, false, false),
                    Err("unsupported_control_payload")
                );
                continue;
            }
            match scope {
                fa_registry::ControlScope::Book => {
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, false, false),
                        Ok(scope)
                    );
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, true, false),
                        Err("book_control_forbids_posting_date")
                    );
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, false, true),
                        Err("book_control_forbids_effective_period")
                    );
                }
                fa_registry::ControlScope::Period => {
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, true, true),
                        Ok(scope)
                    );
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, false, true),
                        Err("period_control_requires_posting_date")
                    );
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, true, false),
                        Err("period_transition_requires_effective_period")
                    );
                }
                fa_registry::ControlScope::DispositionDependent => {
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, true, false),
                        Ok(scope)
                    );
                    assert_eq!(
                        oracle_admit_control(row.tag, primary_class, false, false),
                        Ok(scope)
                    );
                }
            }
            assert_eq!(
                oracle_admit_control(row.tag, "Original", false, false),
                Err("class_not_allowed_for_control_payload")
            );
        }
        // Reserved tag 12 and out-of-range tags must refuse.
        for reserved in [12u8, 14, 255] {
            assert_eq!(oracle_control_scope(reserved), None);
            assert_eq!(
                oracle_admit_control(reserved, "SchemaControl", false, false),
                Err("unregistered_or_reserved_control_tag")
            );
        }
    }
}
