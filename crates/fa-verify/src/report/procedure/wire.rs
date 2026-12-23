//! Wire decoding and canonical output encoding for procedure certificates and findings.

use super::*;

pub(in crate::report) fn recognizes(bytes: &[u8]) -> bool {
    bytes.starts_with(&(FORMAT.len() as u32).to_le_bytes())
        && bytes
            .get(4..4 + FORMAT.len())
            .is_some_and(|format| format == FORMAT || format == EXTENDED_FORMAT)
}

pub(in crate::report) fn decode(bytes: &[u8]) -> Result<Certificate<'_>, ReportError> {
    if bytes.len() > MAX_REPORT_BUNDLE_BYTES {
        return Err(failed(
            "bounded_input",
            "procedure certificate exceeds 64 MiB",
        ));
    }
    let mut r = Reader::new(bytes);
    let format = r.bytes(64, "procedure.format")?;
    if format != FORMAT && format != EXTENDED_FORMAT {
        return Err(failed(
            "supported_report",
            "unsupported procedure certificate format",
        ));
    }
    let source = r.bytes(MAX_REPORT_BUNDLE_BYTES, "procedure.source")?;
    // Retained for native replay only: this witness never establishes approval
    // authority or contributes facts to the independent statistical fold.
    r.bytes(1024 * 1024, "procedure.approval_witness")?;
    let extended = format == EXTENDED_FORMAT;
    if extended {
        // These six native population witnesses remain opaque. The admitted
        // numeric/account-pair/investor profiles use authenticated journal/chart/units,
        // independently reconstructed from source; no REA or attestation fact
        // is taken from these native-only replay witnesses. Investor Party names
        // and identities come from authenticated historical schema records.
        if r.count(6, 4, "procedure.extended_inputs")? != 6 {
            return Err(failed(
                "procedure_profile",
                "extended procedures require six native witnesses",
            ));
        }
        for _ in 0..6 {
            r.bytes(1024 * 1024, "procedure.extended_input")?;
        }
    }
    let registry_digest = r.fixed("procedure.registry")?;
    r.u128("procedure.producer")?;
    r.fixed::<32>("procedure.capability_commitment")?;
    let output = r.bytes(MAX_OUTPUT, "procedure.output")?;
    let digest = r.fixed("procedure.digest")?;
    r.finish("procedure certificate")?;
    if framed_hash(DIGEST_DOMAIN, &bytes[..bytes.len() - 32]) != digest {
        return Err(failed(
            "certificate_digest",
            "procedure certificate commitment differs",
        ));
    }
    let mut question = Reader::new(output);
    let output_format = question.bytes(64, "procedure.output_format")?;
    if output_format != OUTPUT_FORMAT && output_format != OUTPUT_FORMAT_V2 {
        return Err(failed("procedure_profile", "unsupported procedure output"));
    }
    let id = text(&mut question, 128, "procedure.id")?;
    let (evidence, parameter) = match id {
        "jet.round_amounts" => ("FA-EVID-L01", Some(("round_power", 30))),
        "jet.period_end_timing" => ("FA-EVID-L02", Some(("window_days", u32::MAX))),
        "jet.post_closing" => ("FA-EVID-L03", None),
        "jet.weekend" => ("FA-EVID-L04", None),
        "jet.suspense_aging" => ("FA-EVID-L28", Some(("max_age_days", u32::MAX))),
        "expense.capitalization" => ("FA-EVID-L48", None),
        "recon.intercompany" => ("FA-EVID-L41", None),
        "aging.inventory" => ("FA-EVID-L49", Some(("stale_days", u32::MAX))),
        "solvency.balance_sheet_test" => ("FA-EVID-L52", Some(("fair_value_haircut_bps", 10_000))),
        "solvency.cash_flow_test" => ("FA-EVID-L53", Some(("horizon_days", i32::MAX as u32))),
        "ponzi.net_investment" => ("FA-EVID-L56", Some(("cohort_window_days", u32::MAX))),
        "cutoff.period_boundary" => ("FA-EVID-L11", None),
        "completeness.unrecorded_liabilities" => ("FA-EVID-L44", Some(("window_days", u32::MAX))),
        "jet.unusual_accounts" => ("FA-EVID-L24", None),
        "jet.unusual_preparers" => ("FA-EVID-L25", None),
        "jet.manual_vs_rule" => ("FA-EVID-L26", None),
        "jet.large_round_reversals" => ("FA-EVID-L27", None),
        "reversal.patterns" => ("FA-EVID-L50", None),
        "events.subsequent" => ("FA-EVID-L45", None),
        "duplicates.same_same_same" => ("FA-EVID-L07", None),
        "aging.open_items" => ("FA-EVID-L12", None),
        "duplicates.same_same_different" => ("FA-EVID-L08", Some(("window_days", u32::MAX))),
        "numbers.round_amount_density" => ("FA-EVID-L64", None),
        "numbers.relative_size_factor" => ("FA-EVID-L32", None),
        "numbers.threshold_splitting" => ("FA-EVID-L33", None),
        "graph.structuring" => ("FA-EVID-L14", None),
        "graph.round_trips" => ("FA-EVID-L13", None),
        "graph.circular_flows" => ("FA-EVID-L34", None),
        "graph.layering" => ("FA-EVID-L35", None),
        "graph.party_circular_flows" => ("FA-EVID-L67", None),
        "graph.party_layering" => ("FA-EVID-L66", None),
        "trace.libr" => ("FA-EVID-L15", None),
        "trace.fifo" => ("FA-EVID-L16", None),
        "trace.lifo" => ("FA-EVID-L17", None),
        "trace.pro_rata" => ("FA-EVID-L18", None),
        "benford.first_digit" => ("FA-EVID-L10", None),
        "benford.second_digit" => ("FA-EVID-L30", None),
        "benford.first_two_digits" => ("FA-EVID-L31", None),
        _ => {
            return Err(failed(
                "procedure_profile",
                "supported statistical profiles are JET round-amount/period-end v1/v2, post-closing, weekend and preparer/manual-origin/round-reversal v1, suspense aging v3, inventory aging and signed book-basis or account-valued balance-sheet solvency v3, expense capitalization v2, authenticated-period cutoff v1, unrecorded-liability and unusual-accounts v2, reversal patterns v2, subsequent events v3, open-item aging v1, exact duplicates and density/relative-size/threshold-splitting v1, graph structuring and two-through-eight-hop round trips v2, account and party circular flows v2 and layering v3, Benford digit profiles v2, posted-principal net investment v5, and one-account LIBR/FIFO/LIFO/pro-rata v2",
            ));
        }
    };
    if extended
        != matches!(
            id,
            "benford.second_digit"
                | "benford.first_two_digits"
                | "jet.unusual_accounts"
                | "jet.suspense_aging"
                | "expense.capitalization"
                | "aging.inventory"
                | "solvency.balance_sheet_test"
                | "solvency.cash_flow_test"
                | "recon.intercompany"
                | "jet.unusual_preparers"
                | "jet.manual_vs_rule"
                | "jet.large_round_reversals"
                | "reversal.patterns"
                | "events.subsequent"
                | "numbers.relative_size_factor"
                | "numbers.threshold_splitting"
                | "completeness.unrecorded_liabilities"
                | "graph.circular_flows"
                | "graph.layering"
                | "graph.party_circular_flows"
                | "graph.party_layering"
                | "ponzi.net_investment"
        )
    {
        return Err(failed(
            "procedure_profile",
            "procedure and native certificate format disagree",
        ));
    }
    let version = question.u16("procedure.version")?;
    if !(matches!(version, 1..=3)
        || (id == "ponzi.net_investment" && version == 5)
        || (id == "solvency.cash_flow_test" && matches!(version, 6 | 7)))
        || (id == "ponzi.net_investment" && version != 5)
        || (id == "solvency.cash_flow_test" && !matches!(version, 6 | 7))
        || (matches!(
            id,
            "events.subsequent"
                | "jet.suspense_aging"
                | "aging.inventory"
                | "solvency.balance_sheet_test"
                | "recon.intercompany"
                | "graph.layering"
                | "graph.party_layering"
        ) && version != 3)
        || (!matches!(
            id,
            "events.subsequent"
                | "jet.suspense_aging"
                | "aging.inventory"
                | "solvency.balance_sheet_test"
                | "recon.intercompany"
                | "graph.layering"
                | "graph.party_layering"
        ) && version == 3)
        || (matches!(
            id,
            "jet.post_closing"
                | "jet.weekend"
                | "jet.unusual_preparers"
                | "jet.manual_vs_rule"
                | "jet.large_round_reversals"
                | "cutoff.period_boundary"
                | "aging.open_items"
                | "duplicates.same_same_same"
                | "duplicates.same_same_different"
                | "numbers.round_amount_density"
                | "numbers.relative_size_factor"
                | "numbers.threshold_splitting"
        ) && version != 1)
        || (matches!(
            id,
            "jet.unusual_accounts"
                | "expense.capitalization"
                | "reversal.patterns"
                | "completeness.unrecorded_liabilities"
                | "graph.structuring"
                | "graph.round_trips"
                | "graph.circular_flows"
                | "graph.party_circular_flows"
                | "benford.first_digit"
                | "benford.second_digit"
                | "benford.first_two_digits"
                | "trace.libr"
                | "trace.fifo"
                | "trace.lifo"
                | "trace.pro_rata"
        ) && version != 2)
        || question.u8("procedure.claim")? != 0
        || text(&mut question, 128, "procedure.evidence")? != evidence
    {
        return Err(failed(
            "procedure_profile",
            "procedure version, statistical claim or evidence row differs",
        ));
    }
    let book = question.fixed("procedure.book")?;
    let known_at = question.u64("procedure.known_at")?;
    let effective_through = if question.present("procedure.effective_through")? {
        Some(question.i32("procedure.effective_through")?)
    } else {
        None
    };
    if (version == 1 && id != "aging.open_items"
        || matches!(
            id,
            "benford.first_digit"
                | "benford.second_digit"
                | "benford.first_two_digits"
                | "jet.unusual_accounts"
                | "expense.capitalization"
                | "reversal.patterns"
                | "events.subsequent"
                | "completeness.unrecorded_liabilities"
                | "graph.structuring"
                | "graph.round_trips"
                | "graph.circular_flows"
                | "graph.layering"
                | "graph.party_circular_flows"
                | "graph.party_layering"
        ))
        && effective_through.is_some()
    {
        return Err(failed(
            "procedure_profile",
            "this procedure version does not support an effective-date cutoff",
        ));
    }
    if matches!(
        id,
        "trace.libr" | "trace.fifo" | "trace.lifo" | "trace.pro_rata" | "aging.open_items"
    ) && effective_through.is_none()
    {
        return Err(failed(
            "procedure_profile",
            "tracing and open-item aging require an effective date",
        ));
    }
    let parameters = if id == "aging.open_items" {
        aging::decode(&mut question)?
    } else if id == "trace.libr" {
        libr::decode(&mut question)?
    } else if matches!(id, "trace.fifo" | "trace.lifo") {
        ordered::decode(&mut question, id == "trace.lifo")?
    } else if id == "trace.pro_rata" {
        pro_rata::decode(&mut question)?
    } else if id == "benford.first_digit" {
        benford::decode(&mut question)?
    } else if matches!(id, "benford.second_digit" | "benford.first_two_digits") {
        benford_digits::decode(&mut question, id == "benford.first_two_digits")?
    } else if id == "numbers.round_amount_density" {
        round_density::decode(&mut question)?
    } else if id == "graph.structuring" {
        structuring::decode(&mut question)?
    } else if id == "graph.round_trips" {
        round_trips::decode(&mut question)?
    } else if matches!(
        id,
        "graph.circular_flows"
            | "graph.layering"
            | "graph.party_circular_flows"
            | "graph.party_layering"
    ) {
        temporal_graph::decode(
            &mut question,
            matches!(id, "graph.circular_flows" | "graph.party_circular_flows"),
            matches!(id, "graph.party_circular_flows" | "graph.party_layering"),
        )?
    } else if id == "jet.unusual_accounts" {
        unusual_accounts::decode(&mut question)?
    } else if matches!(
        id,
        "jet.unusual_preparers" | "jet.manual_vs_rule" | "jet.large_round_reversals"
    ) {
        jet::decode(&mut question, id)?
    } else if matches!(id, "reversal.patterns" | "events.subsequent") {
        correction_history::decode(&mut question, id)?
    } else if matches!(
        id,
        "numbers.relative_size_factor" | "numbers.threshold_splitting"
    ) {
        number_analytics::decode(&mut question, id == "numbers.threshold_splitting")?
    } else if let Some((parameter, bound)) = parameter {
        let ordered = id == "solvency.cash_flow_test" && version == 7;
        let count = if ordered { 2 } else { 1 };
        if question.count(count, 20, "procedure.parameters")? != count
            || text(&mut question, 64, "procedure.parameter")? != parameter
        {
            return Err(failed(
                "procedure_profile",
                format!("expected {count} procedure parameters starting with {parameter}"),
            ));
        }
        let value = u32::try_from(question.i128("procedure.parameter_value")?)
            .ok()
            .filter(|value| *value <= bound)
            .ok_or_else(|| {
                failed(
                    "procedure_profile",
                    format!("{parameter} must be in 0..={bound}"),
                )
            })?;
        if id == "jet.round_amounts" {
            VerifiedProcedureParameters::RoundAmounts { round_power: value }
        } else if id == "duplicates.same_same_different" {
            VerifiedProcedureParameters::SameSameDifferent { window_days: value }
        } else if id == "jet.suspense_aging" {
            VerifiedProcedureParameters::SuspenseAging {
                max_age_days: value,
            }
        } else if id == "aging.inventory" {
            if value == 0 {
                return Err(failed(
                    "procedure_profile",
                    "inventory stale_days must be positive",
                ));
            }
            VerifiedProcedureParameters::InventoryAging { stale_days: value }
        } else if id == "solvency.balance_sheet_test" {
            VerifiedProcedureParameters::BalanceSheetSolvency {
                fair_value_haircut_bps: value,
            }
        } else if id == "solvency.cash_flow_test" {
            if value == 0 {
                return Err(failed("procedure_profile", "horizon_days must be positive"));
            }
            let same_day_order = if ordered {
                if text(&mut question, 64, "procedure.parameter")? != "same_day_order" {
                    return Err(failed(
                        "procedure_profile",
                        "expected same_day_order after horizon_days",
                    ));
                }
                Some(match question.i128("procedure.parameter_value")? {
                    1 => crate::solvency::SameDayOrder::ConservativeOutflowsFirst,
                    2 => crate::solvency::SameDayOrder::EndOfDayNet,
                    _ => return Err(failed("procedure_profile", "same_day_order must be 1 or 2")),
                })
            } else {
                None
            };
            VerifiedProcedureParameters::CashFlowSolvency {
                horizon_days: value,
                same_day_order,
            }
        } else if id == "completeness.unrecorded_liabilities" {
            if value == 0 {
                return Err(failed(
                    "procedure_profile",
                    "unrecorded-liability window_days must be positive",
                ));
            }
            VerifiedProcedureParameters::UnrecordedLiabilities { window_days: value }
        } else if id == "ponzi.net_investment" {
            if value == 0 {
                return Err(failed(
                    "procedure_profile",
                    "cohort_window_days must be positive",
                ));
            }
            VerifiedProcedureParameters::PonziNetInvestment {
                cohort_window_days: value,
            }
        } else {
            VerifiedProcedureParameters::PeriodEndTiming { window_days: value }
        }
    } else {
        if question.count(1, 20, "procedure.parameters")? != 0 {
            return Err(failed(
                "procedure_profile",
                "post-closing, weekend, expense capitalization, period-boundary cutoff and exact duplicates take no procedure parameters",
            ));
        }
        if id == "jet.post_closing" {
            VerifiedProcedureParameters::PostClosing
        } else if id == "jet.weekend" {
            VerifiedProcedureParameters::Weekend
        } else if id == "expense.capitalization" {
            VerifiedProcedureParameters::ExpenseCapitalization
        } else if id == "recon.intercompany" {
            VerifiedProcedureParameters::IntercompanyCoverage
        } else if id == "cutoff.period_boundary" {
            VerifiedProcedureParameters::PeriodBoundary
        } else {
            VerifiedProcedureParameters::SameSameSame
        }
    };
    if parameters.is_party_graph() {
        // The party graph profiles refuse every handle at profile admission.
        // Reading the count does not decode or allocate handle payloads.
        if question.u32("procedure.inputs")? != 0 {
            return Err(failed(
                "procedure_profile",
                "procedure input handles are unsupported",
            ));
        }
    } else if !parameters.is_trace() {
        question.count(0, 8, "procedure.inputs")?;
    }
    // All remaining output fields are reconstructed below and compared byte
    // for byte. In particular no claimed count controls an allocation here.
    Ok(Certificate {
        source,
        registry_digest,
        output,
        digest,
        parameters,
        version,
        book,
        known_at,
        effective_through,
    })
}

pub(super) fn parameters(w: &mut Writer, value: VerifiedProcedureParameters) {
    let parameters = value.parameters();
    w.count(parameters.len());
    for (name, amount) in parameters {
        w.bytes(name.as_bytes()).i128(amount);
    }
}

pub(super) fn input_handles(w: &mut Writer, value: VerifiedProcedureParameters) {
    let inputs = value.inputs();
    w.count(inputs.len());
    for (name, identity) in inputs {
        w.bytes(name.as_bytes()).bytes(identity.as_bytes());
    }
}

pub(super) fn cutoff(w: &mut Writer, effective_through: Option<i32>) {
    if let Some(day) = effective_through {
        w.u8(1).i32(day);
    } else {
        w.u8(0);
    }
}

pub(super) fn coordinate(
    w: &mut Writer,
    book: &[u8; 16],
    known_at: u64,
    effective_through: Option<i32>,
) {
    w.fixed(book).u64(known_at);
    cutoff(w, effective_through);
}

pub(super) fn finding(
    w: &mut Writer,
    value: &VerifiedProcedureFinding,
    profile: VerifiedProcedureParameters,
    version: u16,
) -> Result<(), ReportError> {
    w.bytes(profile.id().as_bytes())
        .u16(version)
        .u8(value.severity)
        .bytes(value.statistic.name().as_bytes())
        .i128(value.statistic.value())
        .u8(value.statistic.scale())
        .u64(value.population);
    match &value.statistic {
        VerifiedProcedureStatistic::IntercompanyUndeclared {
            account,
            ordinal,
            period,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "intercompany finding lacks its entry",
                )
            })?;
            w.count(3 + usize::from(period.is_some()))
                .u8(1)
                .u128(entry)
                .u8(2)
                .u128(entry)
                .u16(*ordinal)
                .u8(3)
                .u128(*account);
            if let Some(period) = period {
                w.u8(4).bytes(period.as_bytes());
            }
        }
        VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
            accounts,
            entries,
            documents,
            ..
        }
        | VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            accounts,
            entries,
            documents,
            ..
        } => {
            w.count(accounts.len() + entries.len() + documents.len());
            for account in accounts {
                w.u8(3).u128(*account);
            }
            for entry in entries {
                w.u8(1).u128(*entry);
            }
            for document in documents {
                w.u8(5).fixed(document);
            }
        }
        VerifiedProcedureStatistic::InvestorPrincipal {
            accounts, entries, ..
        }
        | VerifiedProcedureStatistic::InsolvencyDeficit {
            accounts, entries, ..
        }
        | VerifiedProcedureStatistic::CashFlowShortfall {
            accounts, entries, ..
        } => {
            w.count(accounts.len() + entries.len());
            for account in accounts {
                w.u8(3).u128(*account);
            }
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::UnresolvedInvestorCash {
            accounts, entries, ..
        } => {
            w.count(accounts.len() + entries.len());
            for entry in entries {
                w.u8(1).u128(*entry);
            }
            for account in accounts {
                w.u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::RoundLegs { ordinals } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "round-leg finding lacks its entry",
                )
            })?;
            w.count(ordinals.len() + 1).u8(1).u128(entry);
            for ordinal in ordinals {
                w.u8(2).u128(entry).u16(*ordinal);
            }
        }
        VerifiedProcedureStatistic::IsoWeekday { .. } => {
            let entry = value.entry.ok_or_else(|| {
                failed("procedure_recomputation", "weekday finding lacks its entry")
            })?;
            w.count(1).u8(1).u128(entry);
        }
        VerifiedProcedureStatistic::SuspenseAge {
            account, entries, ..
        } => {
            w.count(entries.len() + 1).u8(3).u128(*account);
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::CapitalizedExpense {
            capital_asset,
            cost_accounts,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "capitalization finding lacks its entry",
                )
            })?;
            w.count(cost_accounts.len() + 2)
                .u8(1)
                .u128(entry)
                .u8(3)
                .u128(*capital_asset);
            for account in cost_accounts {
                w.u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::AccountRoundLegs { account, legs, .. }
        | VerifiedProcedureStatistic::AgedOpenAmount { account, legs, .. }
        | VerifiedProcedureStatistic::StaleInventory { account, legs, .. } => {
            w.count(legs.len() + 1).u8(3).u128(*account);
            for &(entry, ordinal) in legs {
                w.u8(2).u128(entry).u16(ordinal);
            }
        }
        VerifiedProcedureStatistic::TracedAmount {
            account, entries, ..
        } => {
            w.count(entries.len() + 1).u8(3).u128(*account);
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::DaysToPeriodEnd { period, .. }
        | VerifiedProcedureStatistic::CommitsAfterClose { period, .. } => {
            let entry = value.entry.ok_or_else(|| {
                failed("procedure_recomputation", "period finding lacks its entry")
            })?;
            w.count(2).u8(1).u128(entry).u8(4).bytes(period.as_bytes());
        }
        VerifiedProcedureStatistic::DaysBetweenPeriods {
            effective_period,
            document_period,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed("procedure_recomputation", "cutoff finding lacks its entry")
            })?;
            w.count(3)
                .u8(1)
                .u128(entry)
                .u8(4)
                .bytes(effective_period.as_bytes())
                .u8(4)
                .bytes(document_period.as_bytes());
        }
        VerifiedProcedureStatistic::UnrecordedLiabilityAmount {
            account,
            effective_period,
            document_period,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "unrecorded-liability finding lacks its entry",
                )
            })?;
            w.count(4)
                .u8(1)
                .u128(entry)
                .u8(3)
                .u128(*account)
                .u8(4)
                .bytes(effective_period.as_bytes())
                .u8(4)
                .bytes(document_period.as_bytes());
        }
        VerifiedProcedureStatistic::AccountPairOccurrences {
            first_account,
            second_account,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "account-pair finding lacks its entry",
                )
            })?;
            w.count(if first_account == second_account {
                2
            } else {
                3
            })
            .u8(1)
            .u128(entry)
            .u8(3)
            .u128(*first_account);
            if first_account != second_account {
                w.u8(3).u128(*second_account);
            }
        }
        VerifiedProcedureStatistic::DuplicateEntries { entries, .. }
        | VerifiedProcedureStatistic::ReversalChainEntries { entries } => {
            w.count(entries.len());
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::DaysApart { earlier, later, .. } => {
            w.count(2).u8(1).u128(*earlier).u8(1).u128(*later);
        }
        VerifiedProcedureStatistic::PreparerAccountPostings { account, .. }
        | VerifiedProcedureStatistic::RuleShare { account, .. } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "JET account finding lacks its entry",
                )
            })?;
            w.count(2).u8(1).u128(entry).u8(3).u128(*account);
        }
        VerifiedProcedureStatistic::DaysToReversal {
            original, reversal, ..
        } => {
            w.count(2)
                .u8(1)
                .u128((*original).min(*reversal))
                .u8(1)
                .u128((*original).max(*reversal));
        }
        VerifiedProcedureStatistic::SubsequentEventAmount {
            period,
            prior_period,
            original,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "subsequent event lacks its entry",
                )
            })?;
            w.count(3 + usize::from(original.is_some()))
                .u8(1)
                .u128(entry)
                .u8(4)
                .bytes(period.as_bytes())
                .u8(4)
                .bytes(prior_period.as_bytes());
            if let Some(original) = original {
                w.u8(1).u128(*original);
            }
        }
        VerifiedProcedureStatistic::RelativeSizeFactor {
            largest_entry,
            second_entry,
            account,
            ..
        } => {
            w.count(
                1 + usize::from(largest_entry != second_entry) + usize::from(account.is_some()),
            )
            .u8(1)
            .u128(*largest_entry);
            if largest_entry != second_entry {
                w.u8(1).u128(*second_entry);
            }
            if let Some(account) = account {
                w.u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::SplitTotal { entries, .. } => {
            w.count(entries.len());
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::StructuredTransfers {
            from, to, entries, ..
        } => {
            w.count(entries.len() + 2).u8(3).u128(*to).u8(3).u128(*from);
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::RoundTrip {
            outbound,
            returned,
            from,
            to,
            ..
        } => {
            w.count(4)
                .u8(1)
                .u128(*outbound)
                .u8(1)
                .u128(*returned)
                .u8(3)
                .u128(*from)
                .u8(3)
                .u128(*to);
        }
        VerifiedProcedureStatistic::RoundTripCycle { hops, .. }
        | VerifiedProcedureStatistic::CircularFlow { hops, .. } => {
            w.count(hops.len() * 2);
            for (entry, account) in hops {
                w.u8(1).u128(*entry).u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::LayeredFlow {
            hops, destination, ..
        } => {
            w.count(hops.len() * 2 + 1);
            for (entry, account) in hops {
                w.u8(1).u128(*entry).u8(3).u128(*account);
            }
            w.u8(3).u128(*destination);
        }
        VerifiedProcedureStatistic::PartyCircularFlow {
            hops,
            account_citations,
            ..
        } => {
            let cites = party_citations(hops, account_citations, None);
            w.count(cites.len());
            for (tag, identity) in cites {
                w.u8(tag).u128(identity);
            }
        }
        VerifiedProcedureStatistic::PartyLayeredFlow {
            hops,
            account_citations,
            destination,
            ..
        } => {
            let cites = party_citations(hops, account_citations, Some(*destination));
            w.count(cites.len());
            for (tag, identity) in cites {
                w.u8(tag).u128(identity);
            }
        }
        VerifiedProcedureStatistic::FirstDigitPopulation { .. }
        | VerifiedProcedureStatistic::FirstDigitMad { .. }
        | VerifiedProcedureStatistic::DigitPopulation { .. }
        | VerifiedProcedureStatistic::DigitMad { .. } => {
            w.count(0);
        }
    }
    w.bytes(value.narrative.as_bytes());
    Ok(())
}

pub(super) fn candidate(w: &mut Writer, action: &[u8], parameter: i128, score: i128) {
    w.bytes(action).i128(parameter).i128(score);
}
