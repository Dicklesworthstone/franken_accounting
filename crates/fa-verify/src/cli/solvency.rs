//! Offline CLI verification of min-plus cash-flow solvency liquidity envelopes
//! (`fa-verify solvency`, bead `fa-r8zg.3`).

use std::collections::BTreeMap;

use super::{
    Args, Check, Json, Read, Usage, Verdict, amount, day, h, identity_hex, load, n, s, subject,
    usage,
};
use crate::solvency::{
    InstallmentExpectation, ReportMaturityPin, SameDayOrder, SolvencyEnvelopeExpectation,
    VerifiedLiquidityEnvelope, installment_oid, verify_cash_flow_liquidity_envelope,
};

const SCOPE_SOLVENCY: &str = "cash_flow_liquidity_envelope";

fn parse_pin_maturity(raw: &str) -> Result<([u8; 32], i32), Usage> {
    let Some((oid_s, day_s)) = raw.split_once(':') else {
        return Err(usage(
            format!("`--pin-maturity {raw}` must have format OID_HEX64:CIVIL_DAY_I32"),
            "pass e.g. --pin-maturity 1111...11:20579",
        ));
    };
    let oid = identity_hex::<32>(oid_s, "--pin-maturity oid")?;
    let due_day = day_s.parse::<i32>().map_err(|_| {
        usage(
            format!("`--pin-maturity` day `{day_s}` is not a signed i32 civil day"),
            "pass the signed i32 day offset since 1970-01-01",
        )
    })?;
    Ok((oid, due_day))
}

fn parse_pin_credit(raw: &str) -> Result<([u8; 32], i128), Usage> {
    let Some((oid_s, ceiling_s)) = raw.split_once(':') else {
        return Err(usage(
            format!("`--pin-credit {raw}` must have format FACILITY_OID_HEX64:CEILING_I128"),
            "pass e.g. --pin-credit 3333...33:400",
        ));
    };
    let oid = identity_hex::<32>(oid_s, "solvency --pin-credit oid")?;
    let ceiling = ceiling_s.parse::<i128>().map_err(|_| {
        usage(
            format!("`--pin-credit` ceiling `{ceiling_s}` is not an exact i128 mantissa"),
            "pass a nonnegative exact i128 mantissa",
        )
    })?;
    if ceiling < 0 {
        return Err(usage(
            format!("`--pin-credit` ceiling `{ceiling_s}` must be nonnegative"),
            "pass a nonnegative exact i128 mantissa",
        ));
    }
    Ok((oid, ceiling))
}

fn maturity_pins(args: &Args) -> Result<BTreeMap<[u8; 32], i32>, Usage> {
    let mut pinned_obligation_due_dates: BTreeMap<[u8; 32], i32> = BTreeMap::new();
    for raw in args.all("--pin-maturity") {
        let (oid, due_day) = parse_pin_maturity(raw)?;
        if pinned_obligation_due_dates.insert(oid, due_day).is_some() {
            return Err(usage(
                "duplicate obligation OID in `--pin-maturity`",
                "pin each obligation OID at most once",
            ));
        }
    }

    Ok(pinned_obligation_due_dates)
}

pub(super) fn report_pins(args: &Args) -> Result<BTreeMap<[u8; 32], ReportMaturityPin>, Usage> {
    let mut pins: BTreeMap<_, _> = maturity_pins(args)?
        .into_iter()
        .map(|(oid, day)| {
            (
                oid,
                ReportMaturityPin {
                    day,
                    installment: None,
                },
            )
        })
        .collect();
    for raw in args.all("--pin-installment") {
        let invalid = || {
            usage(
                "`--pin-installment` requires ENTRY:ORDINAL:DAY:UNIT:ENTITY:UNPAID",
                "use 32 hex digits for each ID, - for no entity, a u16 leg ordinal, a signed i32 civil day, a u32 unit and positive i128 minor units",
            )
        };
        let mut fields = raw.split(':');
        let mut next = || fields.next().ok_or_else(invalid);
        let entry = u128::from_be_bytes(identity_hex(next()?, "--pin-installment entry")?);
        let ordinal = next()?.parse::<u16>().map_err(|_| invalid())?;
        let day = next()?.parse::<i32>().map_err(|_| invalid())?;
        let unit = next()?.parse::<u32>().map_err(|_| invalid())?;
        let entity = match next()? {
            "-" => None,
            id => Some(u128::from_be_bytes(identity_hex(
                id,
                "--pin-installment entity",
            )?)),
        };
        let unpaid = next()?.parse::<i128>().map_err(|_| invalid())?;
        if fields.next().is_some() || unpaid <= 0 {
            return Err(invalid());
        }
        let oid = installment_oid(entry, ordinal, day);
        let pin = ReportMaturityPin {
            day,
            installment: Some(InstallmentExpectation {
                unit,
                entity,
                unpaid,
            }),
        };
        if pins.insert(oid, pin).is_some() {
            return Err(usage(
                "duplicate obligation in report pins",
                "pin each selected installment only once across --pin-maturity and --pin-installment",
            ));
        }
    }
    Ok(pins)
}

pub(super) fn report_maturities(
    report: &crate::report::VerifiedReport,
    pins: &BTreeMap<[u8; 32], ReportMaturityPin>,
) -> Check {
    let scopes = report
        .procedure
        .as_ref()
        .and_then(|p| p.liquidity_envelopes.as_ref());
    let name = "solvency_maturities";
    match crate::solvency::check_report_maturities(scopes, pins) {
        Ok(()) => Check::pass(
            name,
            SCOPE_SOLVENCY,
            vec![("matched", n(pins.len() as u64))],
        ),
        Err(error) => Check {
            name,
            scope: SCOPE_SOLVENCY,
            verdict: Verdict::Fail,
            detail: vec![("predicate", s(error.predicate))],
            reason: Some(error.to_string()),
        },
    }
}

pub(super) fn run(args: &Args, read: Read<'_>) -> Result<Vec<Check>, Usage> {
    // Validate every option before opening any input file.
    let path = subject(args, "a cash-flow solvency liquidity envelope artifact")?;
    let expected_certificate_digest = args
        .one("--expect")
        .map(|v| identity_hex::<32>(v, "solvency --expect"))
        .transpose()?;
    let pinned_obligation_due_dates = maturity_pins(args)?;
    let mut pinned_credit_ceilings: BTreeMap<[u8; 32], i128> = BTreeMap::new();
    for raw in args.all("--pin-credit") {
        let (oid, ceiling) = parse_pin_credit(raw)?;
        if pinned_credit_ceilings.insert(oid, ceiling).is_some() {
            return Err(usage(
                "duplicate facility OID in `--pin-credit`",
                "pin each credit facility OID at most once",
            ));
        }
    }

    let expectation = SolvencyEnvelopeExpectation {
        expected_certificate_digest,
        pinned_obligation_due_dates,
        pinned_credit_ceilings,
    };

    let bytes = load(read, path, args.hex)?;
    let check = match verify_cash_flow_liquidity_envelope(&bytes, &expectation) {
        Ok(verified) => checked(verified),
        Err(err) => Check {
            name: "solvency",
            scope: SCOPE_SOLVENCY,
            verdict: Verdict::Fail,
            detail: vec![("predicate", s(err.predicate))],
            reason: Some(err.to_string()),
        },
    };
    Ok(vec![check])
}

fn checked(v: VerifiedLiquidityEnvelope) -> Check {
    Check::pass("solvency", SCOPE_SOLVENCY, fields(&v))
}

pub(super) fn fields(v: &VerifiedLiquidityEnvelope) -> Vec<(&'static str, Json)> {
    let ordering = match v.ordering {
        SameDayOrder::ConservativeOutflowsFirst => "conservative_outflows_first",
        SameDayOrder::EndOfDayNet => "end_of_day_net",
    };
    vec![
        ("as_of_day", Json::Int(i64::from(v.as_of))),
        ("horizon_end_day", Json::Int(i64::from(v.horizon_end))),
        ("ordering", s(ordering)),
        ("initial_cash_mantissa", amount(v.initial_cash)),
        ("first_breach_day", day(v.first_breach_date)),
        ("min_headroom_mantissa", amount(v.min_headroom_mantissa)),
        ("peak_deficit_mantissa", amount(v.peak_deficit_mantissa)),
        (
            "triggering_obligation_oid",
            v.triggering_obligation_oid
                .map_or(Json::Null, |oid| h(&oid)),
        ),
        ("point_count", n(v.points.len() as u64)),
        ("certificate_digest", h(&v.certificate_digest)),
        ("legal_insolvency", s("not_judged")),
    ]
}
