//! Independent request and policy transport for retained report replay.
//! A delivered artifact never supplies its own recipient expectations.

use super::*;
use fa::aging::portfolio::{AgingAccountScope, AgingPortfolioRequest};
use fa::cash_flow_policy::CashFlowPolicy;
use fa::cash_flow_split::{CashFlowSplitDefinition, SplitCashFlow};
use fa::{
    AdjustmentCategory, AdjustmentSign, AgingBuckets, AgingReconciliationRequest,
    CashFlowBasisDefinition, CashFlowDefinition, IndirectCashFlowRequest, RollForwardRequest,
};
use fa_model::account_vid;
use fa_time::DateDay;
use fgdb_types::CommitSeq;

const MAX_EXPECTATION_BYTES: usize = 1024 * 1024;

pub(crate) enum Expected {
    AsSupplied,
    Lots(fa::LotsRequest),
    CashFlow(RollForwardRequest, CashFlowDefinition),
    Indirect(IndirectCashFlowRequest),
    Equity(fa::EquityRollForwardRequest),
    EquityDiff(fa::EquityRollForwardDiffRequest),
    ExternalFeed(fa::ExternalFeedRequest),
    NativeSubledger(fa::NativeSubledgerRequest),
    Reconciliation(AgingReconciliationRequest),
    DueDateReconciliation(AgingReconciliationRequest),
    Portfolio(AgingPortfolioRequest),
    PolicyCashFlow(RollForwardRequest, CashFlowPolicy),
    SplitCashFlow(RollForwardRequest, CashFlowSplitDefinition),
    /// Optional for effective-date aging: replay then checks the recipient's
    /// own question (Book::replay_effective_date_aging_for), and the aging
    /// workpaper needs it.
    Aging(fa::AgingRequest),
    DueDateAging(fa::AgingRequest),
    /// Independent reach expectation for an account-subtree period-activity
    /// certificate (`kind: "scoped-period-activity"`, bead fa-0x0.1).
    ScopedPeriodActivity(fa::ScopedPeriodActivityExpectation),
}

impl Expected {
    pub(crate) fn borrowed(&self) -> fa::ReportArtifactExpectation<'_> {
        match self {
            Self::AsSupplied | Self::ScopedPeriodActivity(_) => {
                fa::ReportArtifactExpectation::AsSupplied
            }
            Self::Lots(request) => fa::ReportArtifactExpectation::Lots(request),
            Self::DueDateAging(request) => fa::ReportArtifactExpectation::DueDateAging(request),
            Self::CashFlow(request, definition) => fa::ReportArtifactExpectation::CashFlow {
                request,
                definition,
            },
            Self::Indirect(request) => fa::ReportArtifactExpectation::IndirectCashFlow(request),
            Self::Equity(request) => fa::ReportArtifactExpectation::EquityRollForward(request),
            Self::EquityDiff(request) => {
                fa::ReportArtifactExpectation::EquityRollForwardDiff(request)
            }
            Self::ExternalFeed(request) => fa::ReportArtifactExpectation::ExternalFeed(request),
            Self::NativeSubledger(request) => {
                fa::ReportArtifactExpectation::NativeSubledger(request)
            }
            Self::Reconciliation(request) => {
                fa::ReportArtifactExpectation::AgingReconciliation(request)
            }
            Self::DueDateReconciliation(request) => {
                fa::ReportArtifactExpectation::DueDateAgingReconciliation(request)
            }
            Self::Portfolio(request) => fa::ReportArtifactExpectation::AgingPortfolio(request),
            Self::PolicyCashFlow(request, policy) => {
                fa::ReportArtifactExpectation::PolicyCashFlow { request, policy }
            }
            Self::SplitCashFlow(request, definition) => {
                fa::ReportArtifactExpectation::SplitCashFlow {
                    request,
                    definition,
                }
            }
            // The generic verifier replays aging as supplied; replay_cmd then
            // binds the recipient's request with replay_effective_date_aging_for.
            Self::Aging(_) => fa::ReportArtifactExpectation::AsSupplied,
        }
    }
}

fn invalid(message: impl Into<String>) -> Fail {
    usage(
        message,
        "pass --expect '<JSON>' with an independently retained kind, fixed known_at, scope and policy; the report_certificate replay_command carries the producer's original request",
    )
}

fn check_size(text: &str) -> Result<(), Fail> {
    if text.len() > MAX_EXPECTATION_BYTES {
        return Err(invalid(
            "replay expectation exceeds the 1 MiB transport limit; select a smaller report scope",
        ));
    }
    Ok(())
}

fn field<'a>(doc: &'a Json, key: &str) -> Result<&'a Json, Fail> {
    doc.get(key)
        .ok_or_else(|| invalid(format!("replay expectation requires '{key}'")))
}

fn string<'a>(doc: &'a Json, key: &str) -> Result<&'a str, Fail> {
    match field(doc, key)? {
        Json::Str(text) if !text.is_empty() => Ok(text),
        _ => Err(invalid(format!(
            "replay expectation '{key}' must be a nonempty string"
        ))),
    }
}

fn array<'a>(doc: &'a Json, key: &str) -> Result<&'a [Json], Fail> {
    match field(doc, key)? {
        Json::Arr(items) => Ok(items),
        _ => Err(invalid(format!(
            "replay expectation '{key}' must be an array"
        ))),
    }
}

fn exact_fields(doc: &Json, allowed: &[&str]) -> Result<(), Fail> {
    let Json::Obj(fields) = doc else {
        return Err(invalid("replay expectation must be a JSON object"));
    };
    for (name, _) in fields {
        if !allowed.contains(&name.as_str()) {
            return Err(invalid(format!(
                "unknown replay expectation field '{name}'"
            )));
        }
    }
    Ok(())
}

fn account(text: &str, book: &Book) -> Result<VId, Fail> {
    if text.is_empty() {
        return Err(invalid(
            "expected account must be a nonempty code or 32-hex id",
        ));
    }
    if text.len() == 32 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        u128::from_str_radix(text, 16)
            .map(VId)
            .map_err(|_| invalid("invalid expected account id"))
    } else {
        Ok(account_vid(book.context().book_id, text))
    }
}

fn fixed_prefix(doc: &Json) -> Result<CommitSeq, Fail> {
    fixed_sequence(doc, "known_at")
}

fn fixed_sequence(doc: &Json, key: &str) -> Result<CommitSeq, Fail> {
    match field(doc, key)? {
        Json::Int(value) => u64::try_from(*value)
            .map(CommitSeq)
            .map_err(|_| invalid(format!("expected {key} must be a nonnegative u64 sequence"))),
        _ => Err(invalid(format!(
            "expected {key} must be a fixed integer sequence; HEAD is not a replay expectation"
        ))),
    }
}

fn day(doc: &Json, key: &str) -> Result<DateDay, Fail> {
    DateDay::parse(string(doc, key)?)
        .map_err(|error| invalid(format!("invalid expected {key} date: {error}")))
}

/// The expected units. A code selects what it selects for the report itself,
/// an integer that one registered unit.
fn units(
    doc: &Json,
    book: &Book,
    known_at: CommitSeq,
    last_day: DateDay,
) -> Result<Vec<u32>, Fail> {
    let unit_registry = crate::cli::units_at_known_at(book, known_at);
    let mut units = Vec::new();
    for item in array(doc, "units")? {
        match item {
            Json::Str(code) => {
                let named = crate::cli::units_named(book, &unit_registry, code, last_day);
                if named.is_empty() {
                    return Err(invalid(format!("unknown expected unit '{code}'")));
                }
                for unit in named {
                    if !units.contains(&unit.0) {
                        units.push(unit.0);
                    }
                }
            }
            Json::Int(value) => {
                let unit = u32::try_from(*value)
                    .map_err(|_| invalid("expected unit id must be a nonnegative u32"))?;
                if unit_registry.get(fa_money::UnitId(unit)).is_none() {
                    return Err(invalid(format!("unknown expected unit id {unit}")));
                }
                units.push(unit);
            }
            _ => {
                return Err(invalid(
                    "expected units must contain registered codes or integer ids",
                ));
            }
        }
    }
    Ok(units)
}

fn scope(doc: &Json, book: &Book) -> Result<RollForwardRequest, Fail> {
    let known_at = fixed_prefix(doc)?;
    let accounts = array(doc, "accounts")?
        .iter()
        .map(|item| match item {
            Json::Str(text) => account(text, book),
            _ => Err(invalid(
                "expected accounts must contain account codes or 32-hex ids",
            )),
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let effective_through = day(doc, "through")?;
    let units = units(doc, book, known_at, effective_through)?;
    if accounts.is_empty() || units.is_empty() {
        return Err(invalid("expected accounts and units must both be nonempty"));
    }
    Ok(RollForwardRequest {
        accounts,
        units,
        label: string(doc, "label")?.to_string(),
        effective_from: day(doc, "from")?,
        effective_through,
        known_at: Some(known_at),
    })
}

fn policy_shape(policy: &Json, indirect: bool) -> Result<(), Fail> {
    let classification = if indirect && policy.get("splits").is_some() {
        crate::cli::validate_cash_flow_split_policy_fields(policy, true)?;
        "splits"
    } else if indirect && policy.get("account_rules").is_some() {
        crate::cli::validate_cash_flow_rules_policy_fields(policy, true)?;
        "account_rules"
    } else {
        crate::cli::validate_cash_flow_policy_fields(policy, indirect)?;
        "assignments"
    };
    string(policy, "name")?;
    for item in array(policy, "cash_accounts")? {
        if !matches!(item, Json::Str(code) if !code.is_empty()) {
            return Err(invalid(
                "expected cash_accounts must contain nonempty account codes or ids",
            ));
        }
    }
    array(policy, classification)?;
    if indirect {
        string(policy, "cash_policy")?;
        array(policy, "adjustments")?;
    }
    Ok(())
}

/// A portable reconciliation keeps the recipient's original account, cutoff,
/// sequence and bands independent of the certificate being exported.
pub(crate) fn reconciliation_bundle_expectation(
    args: &Args,
    book: &Book,
) -> Result<AgingReconciliationRequest, Fail> {
    reconciliation_bundle_expectation_kind(args, book, "aging-reconciliation")
}

pub(crate) fn due_date_reconciliation_bundle_expectation(
    args: &Args,
    book: &Book,
) -> Result<AgingReconciliationRequest, Fail> {
    reconciliation_bundle_expectation_kind(args, book, "due-date-aging-reconciliation")
}

fn reconciliation_bundle_expectation_kind(
    args: &Args,
    book: &Book,
    kind: &str,
) -> Result<AgingReconciliationRequest, Fail> {
    if args.flag_all("--expect").len() != 1 {
        return Err(invalid(
            "aging reconciliation export requires exactly one --expect JSON request",
        ));
    }
    let text = args.flag("--expect").ok_or_else(|| {
        invalid("aging reconciliation export requires the recipient's --expect JSON")
    })?;
    check_size(text)?;
    let doc = crate::json::parse(text)
        .map_err(|error| invalid(format!("invalid replay expectation JSON: {error}")))?;
    if string(&doc, "kind")? != kind {
        return Err(invalid(format!(
            "this reconciliation export requires kind {kind}"
        )));
    }
    reconciliation_request(&doc, book)
}

/// Optional recipient question for plain aging exports, checked against the
/// artifact's basis before the producer replays the fixed scope and prefix.
pub(crate) fn aging_bundle_expectation(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
    family: ReportArtifactFamily,
) -> Result<Option<fa::AgingRequest>, Fail> {
    match (family, parse(args, book, principal, capability)?) {
        (_, Expected::AsSupplied) => Ok(None),
        (ReportArtifactFamily::EffectiveDateAging, Expected::Aging(request))
        | (ReportArtifactFamily::DueDateAging, Expected::DueDateAging(request)) => {
            Ok(Some(request))
        }
        _ => Err(invalid(format!(
            "{} export requires a matching aging basis in --expect",
            family.name()
        ))),
    }
}

/// Use the recipient's independently retained account scope, cutoff and age
/// bands. The certificate being exported never supplies its own expected inputs.
pub(crate) fn portfolio_bundle_expectation(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
) -> Result<AgingPortfolioRequest, Fail> {
    match parse(args, book, principal, capability)? {
        Expected::Portfolio(request) => Ok(request),
        _ => Err(invalid(
            "aging portfolio export requires --expect JSON with kind aging-portfolio, an independent account scope, fixed known_at, through and buckets",
        )),
    }
}

/// Reviewed external detail answers a fixed recipient question. Its exported
/// certificate never supplies its own expected feed, control or cutoff.
pub(crate) fn external_feed_bundle_expectation(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
) -> Result<fa::ExternalFeedRequest, Fail> {
    match parse(args, book, principal, capability)? {
        Expected::ExternalFeed(request) => Ok(request),
        _ => Err(invalid(
            "external-feed export requires --expect JSON with kind external-feed-reconciliation, feed, control_account, through and fixed known_at",
        )),
    }
}

/// Native party/control reconciliation answers a fixed recipient question.
/// Its exported certificate never supplies its own expected control or cutoff.
pub(crate) fn native_subledger_bundle_expectation(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
) -> Result<fa::NativeSubledgerRequest, Fail> {
    match parse(args, book, principal, capability)? {
        Expected::NativeSubledger(request) => Ok(request),
        _ => Err(invalid(
            "native subledger export requires --expect JSON with kind native-subledger-reconciliation, code, control_account, through and fixed known_at",
        )),
    }
}

/// Use the recipient's independently retained scope and original-leg decisions.
/// The certificate being exported never supplies its own expected inputs.
pub(crate) fn split_cash_flow_bundle_expectation(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
) -> Result<(RollForwardRequest, CashFlowSplitDefinition), Fail> {
    match parse(args, book, principal, capability)? {
        Expected::SplitCashFlow(request, definition) => Ok((request, definition)),
        _ => Err(invalid(
            "split cash-flow export requires --expect JSON with kind split-cash-flow, a fixed known_at and the complete expected policy",
        )),
    }
}

pub(crate) fn indirect_cash_flow_bundle_expectation(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
) -> Result<IndirectCashFlowRequest, Fail> {
    match parse(args, book, principal, capability)? {
        Expected::Indirect(request) => Ok(request),
        _ => Err(invalid(
            "indirect cash-flow export requires --expect JSON with kind indirect-cash-flow, fixed known_at, complete cash policy, income_periods and adjustments",
        )),
    }
}

/// The same independent fixed question binds generation, replay and portable
/// export. Neither original certificate supplies the caller's expected roles.
pub(crate) fn equity_diff_expectation(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
) -> Result<fa::EquityRollForwardDiffRequest, Fail> {
    match parse(args, book, principal, capability)? {
        Expected::EquityDiff(request) => Ok(request),
        _ => Err(invalid(
            "equity comparison requires --expect JSON with kind equity-roll-forward-diff, fixed known_at and after_known_at, units, dates, label and explicit issuance_accounts/distribution_accounts",
        )),
    }
}

fn equity_request(doc: &Json, book: &Book) -> Result<fa::EquityRollForwardRequest, Fail> {
    let roles = |key| -> Result<Vec<VId>, Fail> {
        array(doc, key)?
            .iter()
            .map(|item| match item {
                Json::Str(text) => account(text, book),
                _ => Err(invalid(
                    "expected equity roles must contain account codes or ids",
                )),
            })
            .collect()
    };
    let known_at = fixed_prefix(doc)?;
    let effective_through = day(doc, "through")?;
    Ok(fa::EquityRollForwardRequest {
        units: units(doc, book, known_at, effective_through)?,
        label: string(doc, "label")?.to_string(),
        effective_from: day(doc, "from")?,
        effective_through,
        known_at: Some(known_at),
        issuance_accounts: roles("issuance_accounts")?,
        distribution_accounts: roles("distribution_accounts")?,
    })
}

fn reconciliation_request(doc: &Json, book: &Book) -> Result<AgingReconciliationRequest, Fail> {
    exact_fields(doc, &["kind", "account", "through", "known_at", "buckets"])?;
    Ok(AgingReconciliationRequest {
        account: account(string(doc, "account")?, book)?,
        effective_through: day(doc, "through")?,
        known_at: Some(fixed_prefix(doc)?),
        buckets: aging_buckets(doc)?,
    })
}

pub(crate) fn parse(
    args: &Args,
    book: &Book,
    principal: VId,
    capability: &Capability,
) -> Result<Expected, Fail> {
    if args.flag_all("--expect").len() > 1 {
        return Err(invalid("--expect may be supplied only once"));
    }
    let Some(text) = args.flag("--expect") else {
        // The unified verifier refuses AsSupplied for request-bound families.
        return Ok(Expected::AsSupplied);
    };
    check_size(text)?;
    let doc = crate::json::parse(text)
        .map_err(|error| invalid(format!("invalid replay expectation JSON: {error}")))?;
    match string(&doc, "kind")? {
        kind @ ("cash-flow" | "indirect-cash-flow") => {
            let indirect = kind == "indirect-cash-flow";
            let mut allowed = vec![
                "kind", "accounts", "units", "label", "from", "through", "known_at", "policy",
            ];
            if indirect {
                allowed.push("income_periods");
            }
            exact_fields(&doc, &allowed)?;
            let mut request = scope(&doc, book)?;
            let policy = field(&doc, "policy")?;
            policy_shape(policy, indirect)?;
            if !indirect {
                let definition = crate::cli::parse_cash_flow_definition(
                    policy,
                    book.context().book_id,
                    &request.accounts,
                    "",
                )?;
                return Ok(Expected::CashFlow(request, definition));
            }
            let income_periods = array(&doc, "income_periods")?
                .iter()
                .map(|item| match item {
                    Json::Str(period) if !period.is_empty() => Ok(period.clone()),
                    _ => Err(invalid(
                        "expected income_periods must contain nonempty period codes",
                    )),
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            if income_periods.is_empty() {
                return Err(invalid("expected income_periods must be nonempty"));
            }
            let (cash_policy, indirect) =
                crate::cli::parse_indirect_cash_flow_definition(policy, "")?;
            let definition = crate::cli::parse_indirect_cash_flow_basis(
                policy,
                book,
                principal,
                capability,
                &mut request,
                &cash_policy,
                |refusal| certificate_invalid(refusal.message),
            )?;
            Ok(Expected::Indirect(IndirectCashFlowRequest {
                cash: request,
                cash_definition: definition,
                income_periods,
                definition: indirect,
            }))
        }
        "native-subledger-reconciliation" => {
            exact_fields(
                &doc,
                &["kind", "code", "control_account", "through", "known_at"],
            )?;
            Ok(Expected::NativeSubledger(fa::NativeSubledgerRequest {
                code: string(&doc, "code")?.to_string(),
                control_account: account(string(&doc, "control_account")?, book)?,
                effective_through: day(&doc, "through")?,
                known_at: Some(fixed_prefix(&doc)?),
            }))
        }
        "external-feed-reconciliation" => {
            exact_fields(
                &doc,
                &["kind", "feed", "control_account", "through", "known_at"],
            )?;
            Ok(Expected::ExternalFeed(fa::ExternalFeedRequest {
                feed: string(&doc, "feed")?.to_string(),
                control_account: account(string(&doc, "control_account")?, book)?,
                effective_through: day(&doc, "through")?,
                known_at: Some(fixed_prefix(&doc)?),
            }))
        }
        kind @ ("equity-roll-forward" | "equity-roll-forward-diff") => {
            let mut allowed = vec![
                "kind",
                "units",
                "label",
                "from",
                "through",
                "known_at",
                "issuance_accounts",
                "distribution_accounts",
            ];
            if kind == "equity-roll-forward-diff" {
                allowed.push("after_known_at");
            }
            exact_fields(&doc, &allowed)?;
            let request = equity_request(&doc, book)?;
            if kind == "equity-roll-forward-diff" {
                Ok(Expected::EquityDiff(fa::EquityRollForwardDiffRequest {
                    before: request,
                    after: fixed_sequence(&doc, "after_known_at")?,
                }))
            } else {
                Ok(Expected::Equity(request))
            }
        }
        "policy-cash-flow" => {
            exact_fields(
                &doc,
                &[
                    "kind", "accounts", "units", "label", "from", "through", "known_at", "policy",
                ],
            )?;
            let request = scope(&doc, book)?;
            let policy = field(&doc, "policy")?;
            crate::cli::validate_cash_flow_rules_policy_fields(policy, false)?;
            string(policy, "name")?;
            for item in array(policy, "cash_accounts")? {
                if !matches!(item, Json::Str(code) if !code.is_empty()) {
                    return Err(invalid(
                        "expected cash_accounts must contain nonempty account codes or ids",
                    ));
                }
            }
            array(policy, "account_rules")?;
            array(policy, "overrides")?;
            let policy = crate::cli::parse_cash_flow_rules_policy(
                policy,
                book.context().book_id,
                &request.accounts,
                "",
            )?;
            Ok(Expected::PolicyCashFlow(request, policy))
        }
        "split-cash-flow" => {
            exact_fields(
                &doc,
                &[
                    "kind", "accounts", "units", "label", "from", "through", "known_at", "policy",
                ],
            )?;
            let request = scope(&doc, book)?;
            let policy = field(&doc, "policy")?;
            crate::cli::validate_cash_flow_split_policy_fields(policy, false)?;
            string(policy, "name")?;
            for item in array(policy, "cash_accounts")? {
                if !matches!(item, Json::Str(code) if !code.is_empty()) {
                    return Err(invalid(
                        "expected cash_accounts must contain nonempty account codes or ids",
                    ));
                }
            }
            array(policy, "splits")?;
            let split_units = crate::cli::units_at_known_at(book, fixed_prefix(&doc)?);
            let parsed = crate::cli::parse_cash_flow_splits(
                policy,
                book.context().book_id,
                &request.accounts,
                "",
                &split_units,
            )?;
            // Read only under the recipient's admitted CURRENT authority and
            // independently fixed scope. Units in a delivered certificate are
            // not a substitute for the unit of the actual cited native leg.
            let source = book.general_ledger(principal, capability, &request)??;
            let definition = parsed
                .bind_to_source(&source)
                .map_err(|refusal| certificate_invalid(refusal.message))?;
            Ok(Expected::SplitCashFlow(request, definition))
        }
        "aging-reconciliation" => Ok(Expected::Reconciliation(reconciliation_request(
            &doc, book,
        )?)),
        "due-date-aging-reconciliation" => Ok(Expected::DueDateReconciliation(
            reconciliation_request(&doc, book)?,
        )),
        "lots" => {
            exact_fields(&doc, &["kind", "account", "through", "known_at"])?;
            let effective_through = match field(&doc, "through")? {
                Json::Null => None,
                _ => Some(day(&doc, "through")?),
            };
            Ok(Expected::Lots(fa::LotsRequest {
                account: account(string(&doc, "account")?, book)?,
                effective_through,
                known_at: Some(fixed_prefix(&doc)?),
            }))
        }
        kind @ ("aging" | "due-date-aging") => {
            exact_fields(&doc, &["kind", "account", "through", "known_at", "buckets"])?;
            // An omitted account is the whole-book aging the producer chose by
            // omitting --account; it is never filled in from the certificate.
            let selected = match doc.get("account") {
                None => None,
                Some(_) => Some(account(string(&doc, "account")?, book)?),
            };
            let request = fa::AgingRequest {
                account: selected,
                effective_through: day(&doc, "through")?,
                known_at: Some(fixed_prefix(&doc)?),
                buckets: aging_buckets(&doc)?,
            };
            Ok(if kind == "due-date-aging" {
                Expected::DueDateAging(request)
            } else {
                Expected::Aging(request)
            })
        }
        "aging-portfolio" => {
            let selected = match string(&doc, "scope")? {
                "all-posting" => false,
                "selected" => true,
                other => {
                    return Err(invalid(format!(
                        "expected portfolio scope must be all-posting or selected, not '{other}'"
                    )));
                }
            };
            let mut allowed = vec!["kind", "scope", "through", "known_at", "buckets"];
            if selected {
                allowed.push("accounts");
            }
            exact_fields(&doc, &allowed)?;
            let scope = if selected {
                AgingAccountScope::Selected(
                    array(&doc, "accounts")?
                        .iter()
                        .map(|item| match item {
                            Json::Str(text) => account(text, book),
                            _ => Err(invalid(
                                "expected portfolio accounts must be codes or 32-hex ids",
                            )),
                        })
                        .collect::<Result<_, Fail>>()?,
                )
            } else {
                AgingAccountScope::AllPosting
            };
            Ok(Expected::Portfolio(AgingPortfolioRequest {
                scope,
                effective_through: day(&doc, "through")?,
                known_at: Some(fixed_prefix(&doc)?),
                buckets: aging_buckets(&doc)?,
            }))
        }
        "scoped-period-activity" => {
            exact_fields(&doc, &["kind", "periods", "account_roots"])?;
            let periods = array(&doc, "periods")?
                .iter()
                .map(|item| match item {
                    Json::Str(code) if !code.is_empty() => Ok(code.clone()),
                    _ => Err(invalid(
                        "expected periods must contain nonempty period codes",
                    )),
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            let account_roots = array(&doc, "account_roots")?
                .iter()
                .map(|item| match item {
                    Json::Str(code) if !code.is_empty() => Ok(code.clone()),
                    _ => Err(invalid(
                        "expected account_roots must contain nonempty account codes",
                    )),
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            if periods.is_empty() || account_roots.is_empty() {
                return Err(invalid(
                    "expected periods and account_roots must both be nonempty",
                ));
            }
            Ok(Expected::ScopedPeriodActivity(
                fa::ScopedPeriodActivityExpectation {
                    periods,
                    account_roots,
                },
            ))
        }
        other => Err(invalid(format!(
            "unsupported replay expectation kind '{other}'"
        ))),
    }
}

fn scope_fields(request: &RollForwardRequest) -> Vec<(&'static str, Json)> {
    vec![
        (
            "accounts",
            Json::Arr(
                request
                    .accounts
                    .iter()
                    .map(|id| s(format!("{:032x}", id.0)))
                    .collect(),
            ),
        ),
        (
            "units",
            Json::Arr(
                request
                    .units
                    .iter()
                    .map(|unit| Json::Int(i128::from(*unit)))
                    .collect(),
            ),
        ),
        ("label", s(&request.label)),
        ("from", s(request.effective_from.render())),
        ("through", s(request.effective_through.render())),
        (
            "known_at",
            request
                .known_at
                .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
        ),
    ]
}

pub(crate) fn scoped_period_activity_expectation_json(
    periods: &[String],
    account_roots: &[String],
) -> Json {
    obj(vec![
        ("kind", s("scoped-period-activity")),
        ("periods", Json::Arr(periods.iter().map(s).collect())),
        (
            "account_roots",
            Json::Arr(account_roots.iter().map(s).collect()),
        ),
    ])
}

pub(crate) fn lots_expectation_json(request: &fa::LotsRequest) -> Json {
    obj(vec![
        ("kind", s("lots")),
        ("account", s(format!("{:032x}", request.account.0))),
        (
            "through",
            request
                .effective_through
                .map_or(Json::Null, |day| s(day.render())),
        ),
        ("known_at", known_at_json(request.known_at)),
    ])
}

pub(crate) fn native_subledger_expectation_json(request: &fa::NativeSubledgerRequest) -> Json {
    obj(vec![
        ("kind", s("native-subledger-reconciliation")),
        ("code", s(&request.code)),
        (
            "control_account",
            s(format!("{:032x}", request.control_account.0)),
        ),
        ("through", s(request.effective_through.render())),
        (
            "known_at",
            request
                .known_at
                .map_or(Json::Null, |at| Json::Int(i128::from(at.0))),
        ),
    ])
}

pub(crate) fn external_feed_expectation_json(request: &fa::ExternalFeedRequest) -> Json {
    obj(vec![
        ("kind", s("external-feed-reconciliation")),
        ("feed", s(&request.feed)),
        (
            "control_account",
            s(format!("{:032x}", request.control_account.0)),
        ),
        ("through", s(request.effective_through.render())),
        (
            "known_at",
            request
                .known_at
                .map_or(Json::Null, |at| Json::Int(i128::from(at.0))),
        ),
    ])
}

pub(crate) fn equity_expectation_json(request: &fa::EquityRollForwardRequest) -> Json {
    obj(equity_expectation_fields(request, "equity-roll-forward"))
}

pub(crate) fn equity_diff_expectation_json(request: &fa::EquityRollForwardDiffRequest) -> Json {
    let mut fields = equity_expectation_fields(&request.before, "equity-roll-forward-diff");
    fields.push(("after_known_at", Json::Int(i128::from(request.after.0))));
    obj(fields)
}

fn equity_expectation_fields(
    request: &fa::EquityRollForwardRequest,
    kind: &'static str,
) -> Vec<(&'static str, Json)> {
    let roles = |accounts: &[VId]| {
        Json::Arr(
            accounts
                .iter()
                .map(|id| s(format!("{:032x}", id.0)))
                .collect(),
        )
    };
    vec![
        ("kind", s(kind)),
        (
            "units",
            Json::Arr(
                request
                    .units
                    .iter()
                    .map(|unit| Json::Int(i128::from(*unit)))
                    .collect(),
            ),
        ),
        ("label", s(&request.label)),
        ("from", s(request.effective_from.render())),
        ("through", s(request.effective_through.render())),
        (
            "known_at",
            request
                .known_at
                .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
        ),
        ("issuance_accounts", roles(&request.issuance_accounts)),
        (
            "distribution_accounts",
            roles(&request.distribution_accounts),
        ),
    ]
}

fn policy_fields(definition: &CashFlowDefinition) -> Vec<(&'static str, Json)> {
    vec![
        ("name", s(&definition.name)),
        (
            "cash_accounts",
            Json::Arr(
                definition
                    .cash_accounts
                    .iter()
                    .map(|id| s(format!("{id:032x}")))
                    .collect(),
            ),
        ),
        (
            "assignments",
            Json::Arr(
                definition
                    .assignments
                    .iter()
                    .map(|assignment| {
                        obj(vec![
                            ("entry_digest", s(hex(&assignment.entry_digest))),
                            ("leg_index", Json::Int(i128::from(assignment.leg_index))),
                            (
                                "activity",
                                s(crate::cli::cash_flow_activity_name(assignment.activity)),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]
}

pub(crate) fn cash_flow_expectation_json(
    request: &RollForwardRequest,
    definition: &CashFlowDefinition,
) -> Json {
    let mut fields = scope_fields(request);
    fields.push(("kind", s("cash-flow")));
    fields.push(("policy", obj(policy_fields(definition))));
    obj(fields)
}

fn rules_policy_fields(policy: &CashFlowPolicy) -> Vec<(&'static str, Json)> {
    // Overrides render exactly as a direct policy's assignments do.
    let mut policy_json = policy_fields(&CashFlowDefinition {
        name: policy.name.clone(),
        cash_accounts: policy.cash_accounts.clone(),
        assignments: policy.overrides.clone(),
    });
    for (name, _) in &mut policy_json {
        if *name == "assignments" {
            *name = "overrides";
        }
    }
    policy_json.push((
        "account_rules",
        Json::Arr(
            policy
                .account_rules
                .iter()
                .map(|rule| {
                    obj(vec![
                        ("account", s(format!("{:032x}", rule.account_id))),
                        (
                            "activity",
                            s(crate::cli::cash_flow_activity_name(rule.activity)),
                        ),
                    ])
                })
                .collect(),
        ),
    ));
    policy_json
}

pub(crate) fn policy_cash_flow_expectation_json(
    request: &RollForwardRequest,
    policy: &CashFlowPolicy,
) -> Json {
    let mut fields = scope_fields(request);
    fields.push(("kind", s("policy-cash-flow")));
    fields.push(("policy", obj(rules_policy_fields(policy))));
    obj(fields)
}

/// Preserve the full selected policy, including the original units of splits.
/// Validate the complete generated transport before publishing a certificate.
pub(crate) fn indirect_expectation_json(
    request: &IndirectCashFlowRequest,
    basis: &fa::CashFlowBasis,
    units: &fa_money::UnitRegistry,
) -> Result<Json, Fail> {
    let policy = match (&request.cash_definition, basis) {
        (CashFlowBasisDefinition::Explicit(definition), fa::CashFlowBasis::Explicit(_)) => {
            policy_fields(definition)
        }
        (CashFlowBasisDefinition::Policy(policy), fa::CashFlowBasis::Policy(_)) => {
            rules_policy_fields(policy)
        }
        (CashFlowBasisDefinition::Split(_), fa::CashFlowBasis::Split(report)) => {
            split_policy_fields(report, units)?
        }
        _ => {
            return Err(invalid(
                "indirect replay expectation and report use different cash bases",
            ));
        }
    };
    let doc = indirect_expectation_doc(request, policy);
    check_size(&doc.render())?;
    Ok(doc)
}

fn indirect_expectation_doc(
    request: &IndirectCashFlowRequest,
    mut policy: Vec<(&'static str, Json)>,
) -> Json {
    let mut fields = scope_fields(&request.cash);
    fields.push(("kind", s("indirect-cash-flow")));
    fields.push((
        "income_periods",
        Json::Arr(request.income_periods.iter().map(s).collect()),
    ));
    for (name, value) in &mut policy {
        if *name == "name" {
            *value = s(&request.definition.name);
        }
    }
    policy.push(("cash_policy", s(request.cash_definition.name())));
    policy.push((
        "adjustments",
        Json::Arr(
            request
                .definition
                .adjustments
                .iter()
                .map(|adjustment| {
                    obj(vec![
                        ("entry_digest", s(hex(&adjustment.entry_digest))),
                        ("leg_index", Json::Int(i128::from(adjustment.leg_index))),
                        ("reason", s(&adjustment.reason)),
                        (
                            "category",
                            s(match adjustment.category {
                                AdjustmentCategory::NonCash => "non_cash",
                                AdjustmentCategory::WorkingCapital => "working_capital",
                                AdjustmentCategory::NonOperating => "non_operating",
                            }),
                        ),
                        (
                            "sign",
                            s(match adjustment.sign {
                                AdjustmentSign::DebitMinusCredit => "debit_minus_credit",
                                AdjustmentSign::CreditMinusDebit => "credit_minus_debit",
                            }),
                        ),
                    ])
                })
                .collect(),
        ),
    ));
    fields.push(("policy", obj(policy)));
    obj(fields)
}

/// Split amounts are rendered using their original native leg units. The
/// definition alone carries mantissas, so it cannot generate this transport.
/// Check the full generated request before its caller writes any artifact.
pub(crate) fn split_cash_flow_expectation_json(
    request: &RollForwardRequest,
    report: &SplitCashFlow,
    units: &fa_money::UnitRegistry,
) -> Result<Json, Fail> {
    let mut fields = scope_fields(request);
    fields.push(("kind", s("split-cash-flow")));
    fields.push(("policy", obj(split_policy_fields(report, units)?)));
    let doc = obj(fields);
    check_size(&doc.render())?;
    Ok(doc)
}

fn split_policy_fields(
    report: &SplitCashFlow,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<(&'static str, Json)>, Fail> {
    let definition = report.definition();
    Ok(vec![
        ("name", s(&definition.name)),
        (
            "cash_accounts",
            Json::Arr(
                definition
                    .cash_accounts
                    .iter()
                    .map(|id| s(format!("{id:032x}")))
                    .collect(),
            ),
        ),
        (
            "splits",
            Json::Arr(crate::cli::cash_flow_split_rows_json(report, units)?),
        ),
    ])
}

pub(crate) fn reconciliation_expectation_json(request: &AgingReconciliationRequest) -> Json {
    reconciliation_expectation_with_kind(request, "aging-reconciliation")
}

pub(crate) fn due_date_reconciliation_expectation_json(
    request: &AgingReconciliationRequest,
) -> Json {
    reconciliation_expectation_with_kind(request, "due-date-aging-reconciliation")
}

fn reconciliation_expectation_with_kind(request: &AgingReconciliationRequest, kind: &str) -> Json {
    obj(vec![
        ("kind", s(kind)),
        ("account", s(format!("{:032x}", request.account.0))),
        ("through", s(request.effective_through.render())),
        ("known_at", known_at_json(request.known_at)),
        ("buckets", buckets_json(&request.buckets)),
    ])
}

pub(crate) fn aging_expectation_json(request: &fa::AgingRequest) -> Json {
    aging_expectation_with_kind(request, "aging")
}

pub(crate) fn due_date_aging_expectation_json(request: &fa::AgingRequest) -> Json {
    aging_expectation_with_kind(request, "due-date-aging")
}

fn aging_expectation_with_kind(request: &fa::AgingRequest, kind: &str) -> Json {
    let mut fields = vec![("kind", s(kind))];
    if let Some(account) = request.account {
        fields.push(("account", s(format!("{:032x}", account.0))));
    }
    fields.push(("through", s(request.effective_through.render())));
    fields.push(("known_at", known_at_json(request.known_at)));
    fields.push(("buckets", buckets_json(&request.buckets)));
    obj(fields)
}

pub(crate) fn portfolio_expectation_json(request: &AgingPortfolioRequest) -> Json {
    let mut fields = vec![("kind", s("aging-portfolio"))];
    match &request.scope {
        AgingAccountScope::AllPosting => fields.push(("scope", s("all-posting"))),
        AgingAccountScope::Selected(ids) => {
            fields.push(("scope", s("selected")));
            fields.push((
                "accounts",
                Json::Arr(ids.iter().map(|id| s(format!("{:032x}", id.0))).collect()),
            ));
        }
    }
    fields.push(("through", s(request.effective_through.render())));
    fields.push(("known_at", known_at_json(request.known_at)));
    fields.push(("buckets", buckets_json(&request.buckets)));
    obj(fields)
}

fn known_at_json(known_at: Option<CommitSeq>) -> Json {
    known_at.map_or(Json::Null, |seq| Json::Int(i128::from(seq.0)))
}

fn buckets_json(buckets: &AgingBuckets) -> Json {
    Json::Arr(
        buckets
            .upper_bounds()
            .iter()
            .map(|bound| Json::Int(i128::from(*bound)))
            .collect(),
    )
}

fn aging_buckets(doc: &Json) -> Result<AgingBuckets, Fail> {
    let bounds = array(doc, "buckets")?
        .iter()
        .map(|item| match item {
            Json::Int(value) => u32::try_from(*value)
                .map_err(|_| invalid("expected aging bounds must be nonnegative u32 days")),
            _ => Err(invalid("expected aging bounds must be integer days")),
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    AgingBuckets::new(bounds)
        .map_err(|error| invalid(format!("invalid expected aging buckets: {error}")))
}

/// Apply the same transport bound before retaining a producer's certificate.
/// Otherwise certification could publish a replay command the CLI must reject.
pub(super) fn validate_generated(expected: fa::ReportArtifactExpectation<'_>) -> Result<(), Fail> {
    let doc = match expected {
        fa::ReportArtifactExpectation::Lots(request) => lots_expectation_json(request),
        fa::ReportArtifactExpectation::DueDateAging(request) => {
            due_date_aging_expectation_json(request)
        }
        fa::ReportArtifactExpectation::CashFlow {
            request,
            definition,
        } => cash_flow_expectation_json(request, definition),
        fa::ReportArtifactExpectation::ExternalFeed(request) => {
            external_feed_expectation_json(request)
        }
        fa::ReportArtifactExpectation::NativeSubledger(request) => {
            native_subledger_expectation_json(request)
        }
        fa::ReportArtifactExpectation::EquityRollForward(request) => {
            equity_expectation_json(request)
        }
        fa::ReportArtifactExpectation::EquityRollForwardDiff(request) => {
            equity_diff_expectation_json(request)
        }
        fa::ReportArtifactExpectation::IndirectCashFlow(request) => {
            let policy = match &request.cash_definition {
                CashFlowBasisDefinition::Explicit(definition) => policy_fields(definition),
                CashFlowBasisDefinition::Policy(policy) => rules_policy_fields(policy),
                // The producer checks source-bound split transport before
                // retention, in indirect_expectation_json, as for direct splits.
                CashFlowBasisDefinition::Split(_) => return Ok(()),
            };
            indirect_expectation_doc(request, policy)
        }
        fa::ReportArtifactExpectation::AgingReconciliation(request) => {
            reconciliation_expectation_json(request)
        }
        fa::ReportArtifactExpectation::DueDateAgingReconciliation(request) => {
            due_date_reconciliation_expectation_json(request)
        }
        fa::ReportArtifactExpectation::AgingPortfolio(request) => {
            portfolio_expectation_json(request)
        }
        fa::ReportArtifactExpectation::PolicyCashFlow { request, policy } => {
            policy_cash_flow_expectation_json(request, policy)
        }
        // Split transport also needs the source unit of every original leg.
        // Its producer checks the complete request in the source-bound
        // split_cash_flow_expectation_json constructor before calling retain.
        fa::ReportArtifactExpectation::SplitCashFlow { .. } => return Ok(()),
        _ => return Ok(()),
    };
    check_size(&doc.render())
}
