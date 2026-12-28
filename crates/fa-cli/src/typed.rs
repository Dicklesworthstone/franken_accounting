//! Typed posting verbs over `fa post` (plan §15.3, Appendix B; bead
//! fa-i7e): `fa invoice` and `fa bill` build an ordinary Original entry
//! intent from their flags and post it through the same path, so
//! `--dry-run`, `--plan-out`, `--draft` and `--evidence` behave exactly as
//! they do for `fa post`.
//!
//! The invoice and bill forms use explicit accounting inputs: the caller
//! names the control account (receivable or payable) and each line's
//! account. A line may declare its exact tax amount and destination account;
//! no tax rate, jurisdiction or recoverability is inferred. Accrue and Defer
//! can instead invoke a selected Canon Adjusting
//! rule whose immutable program owns all effects and reversal timing.
//! A line's total is its quantity times its unit price, computed
//! exactly in the price's own decimal places; the kernel then checks that
//! amount against the unit's registered scale. The control leg names the
//! party, so the customer or vendor carries the subledger.
//!
//! `fa receipt` and `fa payment` settle them: cash against the receivable
//! (or payable) for the party, the control leg applying itself to the open
//! items `--applies` names (the kernel bounds each application by what is
//! open). The cash leg's memo is the number, which `fa bank match`
//! compares with a bank line's reference.
//!
//! A document's default key names whoever assigned its number: the book
//! numbers its invoices and payments, a vendor its bills and a customer its
//! payment references, so a bill's or receipt's key also names the party
//! (`bill:[<entity>:]<party>:<number>`), and every key names the legal
//! entity when one is given. Oversized keys encode a digest of these
//! fields. Keys are per principal (the kernel's idempotency law), so a
//! retry by the same principal is the recorded entry. The same scope makes
//! the document itself, which the kernel lets into the book once, whoever
//! enters it (bead fa-r8zg.38): `--in-addition-to` and `--after-reversal`
//! say when a second entry of it is meant.
//!
//! `--entity` and `--dimension <dimension>=<value>` tag every leg a command
//! builds, and a line's `dimensions` its own legs (bead fa-9dlv). An account
//! may require a fund or a cost center, and an open item is settled only
//! with the values it was opened with. No value is chosen for the caller.

use std::collections::BTreeMap;

use fa_journal::Refusal;
use fa_journal::refusal::{Locus, code};
use fa_model::DocumentKind;

use crate::args::Args;
use crate::cli::{Ctx, Fail, document_claim, post_document, usage};
use crate::json::{Json, obj, s};
use crate::verbs::Verb;

mod differences;
mod inventory;

pub(crate) use inventory::{scope_scenario_invoice, scope_scenario_invoice_key};

#[derive(Clone, Copy)]
enum Kind {
    Invoice,
    Bill,
}

impl Kind {
    const fn verb(self) -> &'static str {
        match self {
            Self::Invoice => "invoice",
            Self::Bill => "bill",
        }
    }

    /// The flag naming the control account the party's balance sits in.
    const fn control_flag(self) -> &'static str {
        match self {
            Self::Invoice => "--receivable",
            Self::Bill => "--payable",
        }
    }

    /// The flag naming the default account of every line.
    const fn line_flag(self) -> &'static str {
        match self {
            Self::Invoice => "--revenue",
            Self::Bill => "--expense",
        }
    }

    /// The control leg's side; every line takes the other side.
    const fn control_side(self) -> &'static str {
        match self {
            Self::Invoice => "debit",
            Self::Bill => "credit",
        }
    }

    const fn line_side(self) -> &'static str {
        match self {
            Self::Invoice => "credit",
            Self::Bill => "debit",
        }
    }

    const fn maturity_field(self) -> &'static str {
        match self {
            Self::Invoice => "receivable_maturity",
            Self::Bill => "obligation_maturity",
        }
    }

    fn example(self) -> String {
        format!(
            "fa {} --party <code> --number <document number> --date YYYY-MM-DD {} <code> {} <code> --line 'qty=10 unit_price=\"125.00 USD\" item=SKU-9' [--line ...] [--due-date YYYY-MM-DD] [--fx-rate D:<oid> [--fx-law SpotClose|PeriodAverage]] [--evidence <oid>] [--dry-run] --json",
            self.verb(),
            self.control_flag(),
            self.line_flag()
        )
    }
}

pub(crate) fn invoice_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    typed(ctx, args, Kind::Invoice)
}

pub(crate) fn bill_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    typed(ctx, args, Kind::Bill)
}

pub(crate) fn receipt_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    settle(ctx, args, Settle::Receipt)
}

pub(crate) fn payment_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    settle(ctx, args, Settle::Payment)
}

#[derive(Clone, Copy)]
enum Settle {
    Receipt,
    Payment,
}

impl Settle {
    const fn document(self) -> DocumentKind {
        match self {
            Self::Receipt => DocumentKind::Receipt,
            Self::Payment => DocumentKind::Payment,
        }
    }

    const fn verb(self) -> &'static str {
        match self {
            Self::Receipt => "receipt",
            Self::Payment => "payment",
        }
    }

    const fn control_flag(self) -> &'static str {
        match self {
            Self::Receipt => "--receivable",
            Self::Payment => "--payable",
        }
    }

    /// Cash comes in on a receipt (debit) and goes out on a payment.
    const fn cash_side(self) -> &'static str {
        match self {
            Self::Receipt => "debit",
            Self::Payment => "credit",
        }
    }

    const fn control_side(self) -> &'static str {
        match self {
            Self::Receipt => "credit",
            Self::Payment => "debit",
        }
    }

    fn example(self) -> String {
        format!(
            "fa {} --party <code> --number <reference> --date YYYY-MM-DD --cash <code> {} <code> --amount \"1290.00 USD\" [--applies <entry vid>[:<leg>][=<amount>]]... [--difference 'kind=Discount account=<code> amount=\"10.00 USD\"']... [--evidence <oid>] [--dry-run] --json",
            self.verb(),
            self.control_flag()
        )
    }
}

/// The party (required) and legal entity (optional) codes, each non-empty.
fn party_and_entity<'a>(args: &'a Args, example: &str) -> Result<(&'a str, Option<&'a str>), Fail> {
    let party = args.require("--party", "<party code> (fa party list)")?;
    if party.is_empty() {
        return Err(usage("--party needs a party code", example.to_string()));
    }
    Ok((party, named_entity(args)?))
}

fn named_entity(args: &Args) -> Result<Option<&str>, Fail> {
    let entity = args.flag("--entity");
    if entity.is_some_and(str::is_empty) {
        return Err(usage(
            "--entity needs a legal entity code",
            "fa entity list names them",
        ));
    }
    Ok(entity)
}

/// What every leg of a typed document names beside its account: the legal
/// entity, and one value of each dimension the caller gave.
#[derive(Clone)]
struct Tags<'a> {
    entity: Option<&'a str>,
    dimensions: BTreeMap<&'static str, String>,
}

impl<'a> Tags<'a> {
    fn of(args: &Args, entity: Option<&'a str>) -> Result<Self, Fail> {
        let mut dimensions = BTreeMap::new();
        for raw in args.flag_all("--dimension") {
            name_value(&mut dimensions, raw, "--dimension")?;
        }
        Ok(Self { entity, dimensions })
    }

    /// The tags of one line: the values it names itself, and the document's
    /// for every other dimension.
    fn with_line(&self, named: Option<&str>, what: &str) -> Result<Self, Fail> {
        let mut own = BTreeMap::new();
        for raw in named.into_iter().flat_map(|text| text.split(',')) {
            name_value(&mut own, raw.trim(), &format!("{what}: dimensions"))?;
        }
        let mut tags = self.clone();
        tags.dimensions.extend(own);
        Ok(tags)
    }
}

/// Add one `<dimension>=<value>`; a leg carries one value of a dimension.
fn name_value(
    named: &mut BTreeMap<&'static str, String>,
    raw: &str,
    what: &str,
) -> Result<(), Fail> {
    const EXAMPLE: &str = "--dimension fund=SCHOLARSHIPS, once for each dimension; on one line, dimensions=\"fund=SCHOLARSHIPS,project=P-7\"";
    let Some((dimension, value)) = raw
        .split_once('=')
        .filter(|(dimension, value)| !dimension.is_empty() && !value.is_empty())
    else {
        return Err(usage(
            format!("{what} `{raw}` names <dimension>=<value>"),
            EXAMPLE,
        ));
    };
    let Some(kind) = fa_model::dimension_kind(dimension) else {
        let fix = match dimension {
            fa_model::LEGAL_ENTITY_DIMENSION_CODE | "entity" => {
                "name the legal entity with --entity <code>".to_string()
            }
            fa_model::PARTY_DIMENSION_CODE => {
                "name the customer or vendor with --party <code>".to_string()
            }
            _ => format!(
                "the dimensions are {}",
                fa_journal::dimension::kinds_listing()
            ),
        };
        return Err(usage(
            format!("{what}: `{dimension}` is not a dimension to name here"),
            fix,
        ));
    };
    if named.insert(kind.code, value.to_string()).is_some() {
        return Err(usage(
            format!("{what} names `{dimension}` twice"),
            "a leg carries one value of each dimension",
        ));
    }
    Ok(())
}

/// Tell the caller of a typed command which flag names the value that a leg
/// lacks. The kernel can only name the field of an entry file.
pub(crate) fn name_the_flag(verb: &Verb, args: &Args, mut refusal: Refusal) -> Refusal {
    if refusal.code != code::DIMENSION_MISSING
        || !verb.flags.iter().any(|flag| flag == "--dimension")
        || args.flag("--intent").is_some()
    {
        return refusal;
    }
    let missing = refusal
        .location()
        .iter()
        .find_map(|(key, value)| match value {
            Locus::Text(code) if *key == "dimension" => Some(code.clone()),
            _ => None,
        });
    refusal.fix = match missing.as_deref() {
        None => return refusal,
        Some(fa_model::LEGAL_ENTITY_DIMENSION_CODE) => {
            "add --entity <code>; `fa entity list` shows the book's legal entities".to_string()
        }
        Some(fa_model::PARTY_DIMENSION_CODE) => {
            "this command cannot name a party on that leg; `fa post --intent <entry.json>` can name one on every leg".to_string()
        }
        Some(dimension) => format!(
            "add --dimension {dimension}=<code>; `fa dimension list {dimension}` shows the values and when each is effective"
        ),
    };
    refusal
}

/// One leg of a typed document's intent.
fn leg_json(
    side: &str,
    account: &str,
    amount: &str,
    memo: Option<String>,
    tags: &Tags<'_>,
    party: Option<&str>,
    settles: Option<Json>,
) -> Json {
    let mut fields = vec![
        ("side", s(side)),
        ("account", s(account)),
        ("amount", s(amount)),
    ];
    if let Some(memo) = memo {
        fields.push(("memo", s(memo)));
    }
    if let Some(entity) = tags.entity {
        fields.push(("entity", s(entity)));
    }
    if !tags.dimensions.is_empty() {
        let named = tags
            .dimensions
            .iter()
            .map(|(code, value)| (*code, s(value)));
        fields.push(("dimensions", obj(named.collect())));
    }
    if let Some(party) = party {
        fields.push(("party", s(party)));
    }
    if let Some(settles) = settles {
        fields.push(("settles", settles));
    }
    obj(fields)
}

/// `<entry vid>[:<leg ordinal>][=<amount>]`: one open item this
/// document settles. The amount defaults to the whole document when it
/// applies to exactly one item. A targeted credit must allocate its entire
/// gross amount; a cash settlement may retain unapplied cash.
fn applications(args: &Args, flag: &str, total: &str, example: &str) -> Result<Option<Json>, Fail> {
    let raw = args.flag_all(flag);
    if raw.is_empty() {
        return Ok(None);
    }
    let mut items = Vec::with_capacity(raw.len());
    let mut credit_amounts = Vec::new();
    for one in &raw {
        let (target, amount) = match one.split_once('=') {
            Some((target, amount)) => (target, amount.to_string()),
            None if raw.len() == 1 => (*one, total.to_string()),
            None => {
                return Err(usage(
                    format!("{flag} {one}: name the amount when several items are applied"),
                    example.to_string(),
                ));
            }
        };
        let amount = sum(std::slice::from_ref(&amount))
            .map_err(|e| usage(format!("{flag} {one}: {e}"), example.to_string()))?;
        if is_zero(&amount) {
            return Err(usage(
                format!("{flag} {one}: a zero application settles nothing"),
                example.to_string(),
            ));
        }
        let (entry, ordinal) = match target.split_once(':') {
            Some((entry, ordinal)) => (
                entry,
                ordinal.parse::<u16>().map_err(|_| {
                    usage(
                        format!("{flag} {one}: the leg ordinal is a small whole number"),
                        example.to_string(),
                    )
                })?,
            ),
            None => (target, 0),
        };
        items.push(obj(vec![
            ("entry", s(entry)),
            ("ordinal", Json::Int(i128::from(ordinal))),
            ("amount", s(&amount)),
        ]));
        if flag == "--credit-against" {
            credit_amounts.push(amount);
        }
    }
    if !credit_amounts.is_empty() {
        let allocated = sum(&credit_amounts).map_err(|e| usage(e, example.to_string()))?;
        if allocated != total {
            return Err(usage(
                format!(
                    "the credit allocates {allocated} but its gross lines and tax total {total}"
                ),
                "allocate the exact gross credit across the named open items",
            ));
        }
    }
    Ok(Some(Json::Arr(items)))
}

fn settle(ctx: &mut Ctx<'_>, args: &Args, kind: Settle) -> Result<(), Fail> {
    let example = kind.example();
    if args.positional.len() != 1 {
        return Err(usage(
            format!("{} takes no positional argument", kind.verb()),
            example,
        ));
    }
    for flag in [
        "--party",
        "--number",
        "--no-number",
        "--date",
        "--key",
        "--description",
        "--entity",
        "--cash",
        "--amount",
        "--fx-rate",
        "--fx-law",
        "--conversion",
        "--realized-fx",
        kind.control_flag(),
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{} takes only one {flag}", kind.verb()),
                example,
            ));
        }
    }
    let (party, entity) = party_and_entity(args, &example)?;
    let tags = Tags::of(args, entity)?;
    let date = args.require("--date", "YYYY-MM-DD")?;
    fa_time::DateDay::parse(date)
        .map_err(|e| usage(format!("--date: {e}"), "--date YYYY-MM-DD"))?;
    let cash = args.require("--cash", "<cash account code>")?;
    let control = args.require(kind.control_flag(), "<account code>")?;
    let amount = args.require("--amount", "\"<amount> <UNIT>\"")?;
    let amount =
        sum(&[amount.to_string()]).map_err(|e| usage(format!("--amount: {e}"), example.clone()))?;
    if is_zero(&amount) {
        return Err(usage(
            "--amount must be positive: a zero receipt or payment moves nothing",
            example,
        ));
    }
    let number = args.flag("--number");
    if number.is_none() && args.flag("--key").is_none() {
        return Err(usage(
            format!(
                "{} needs its reference (--number) or an idempotency key (--key): a retry must find the recorded entry",
                kind.verb()
            ),
            example,
        ));
    }
    let (key, document) = named_document(args, kind.document(), kind.verb(), party, entity)?;
    let fx_route = ["--fx-rate", "--conversion", "--realized-fx"];
    let uses_fx =
        fx_route.iter().any(|flag| args.flag(flag).is_some()) || args.flag("--fx-law").is_some();
    let fx_law = args.flag("--fx-law").unwrap_or("SettlementCarryingBasis");
    if !matches!(
        fx_law,
        "SettlementCarryingBasis" | "SettlementAllocatedCarrying"
    ) {
        return Err(usage(
            "--fx-law must name SettlementCarryingBasis or SettlementAllocatedCarrying",
            "use SettlementAllocatedCarrying after an explicit --allocate-open-items revaluation",
        ));
    }
    if uses_fx {
        for flag in fx_route {
            args.require(
                flag,
                "FX settlement requires --fx-rate, --conversion and --realized-fx together",
            )?;
        }
        let applied = args.flag_all("--applies");
        if applied.len() != 1 || !applied[0].contains('=') {
            return Err(usage(
                "FX settlement requires exactly one --applies with its explicit foreign amount",
                "--amount \"1100.00 USD\" --applies <invoice vid>:0=\"1000.00 EUR\" --fx-rate D:<oid> --conversion <code> --realized-fx <code>",
            ));
        }
    }
    let differences = differences::prepare(args, kind, &amount, cash, control, &tags, uses_fx)?;
    let settles = applications(args, "--applies", &amount, &example)?;
    let control_amount = if uses_fx {
        settles
            .as_ref()
            .and_then(Json::as_arr)
            .and_then(|items| items.first())
            .and_then(|item| item.get("amount"))
            .and_then(Json::as_str)
            .ok_or_else(|| {
                usage(
                    "FX settlement is missing its foreign application amount",
                    &example,
                )
            })?
            .to_string()
    } else if let Some(differences) = &differences {
        differences.control_amount.clone()
    } else {
        amount.clone()
    };
    let mut legs = vec![
        leg_json(
            kind.cash_side(),
            cash,
            &amount,
            number.map(str::to_string),
            &tags,
            (uses_fx && differences.is_some()).then_some(party),
            None,
        ),
        leg_json(
            kind.control_side(),
            control,
            &control_amount,
            None,
            &tags,
            Some(party),
            settles,
        ),
    ];
    if let Some(differences) = &differences {
        legs.extend(differences.legs.iter().cloned());
    }
    let description = args.flag("--description").map_or_else(
        || match number {
            Some(number) => format!("{} {number}, {party}", capitalized(kind.verb())),
            None => format!("{} {party}", capitalized(kind.verb())),
        },
        str::to_string,
    );
    let mut fields = vec![
        ("effective_date", s(date)),
        ("description", s(description)),
        ("idempotency_key", s(key)),
        ("legs", Json::Arr(legs)),
    ];
    if let Some(document) = document {
        fields.push(("document", document));
    }
    if !uses_fx && let Some(differences) = &differences {
        fields.push(("application", differences.declaration.clone()));
    }
    if uses_fx {
        let mut fx_fields = vec![
            ("law", s(fx_law)),
            (
                "rates",
                Json::Arr(vec![s(args.require("--fx-rate", "D:<oid>")?)]),
            ),
            (
                "conversion_account",
                s(args.require("--conversion", "<account code>")?),
            ),
            (
                "realized_fx_account",
                s(args.require("--realized-fx", "<account code>")?),
            ),
        ];
        if let Some(differences) = differences {
            fx_fields.push(("differences", differences.declaration));
        }
        fields.push(("fx", obj(fx_fields)));
    }
    let doc = obj(fields);
    post_document(ctx, args, None, doc)
}

/// One `--line`: `key=value` words, a value double-quoted when it has
/// spaces.
fn line_words(raw: &str) -> Result<Vec<(String, String)>, String> {
    let mut words = Vec::new();
    let mut rest = raw.trim_start();
    while !rest.is_empty() {
        let (key, after) = rest
            .split_once('=')
            .ok_or_else(|| format!("`{rest}` is not key=value"))?;
        if key.is_empty() || key.contains(char::is_whitespace) {
            return Err(format!("`{key}` is not a field name"));
        }
        let (value, tail) = match after.strip_prefix('"') {
            Some(quoted) => {
                let end = quoted
                    .find('"')
                    .ok_or_else(|| format!("the value of {key} has no closing quote"))?;
                (&quoted[..end], &quoted[end + 1..])
            }
            None => after.split_at(after.find(char::is_whitespace).unwrap_or(after.len())),
        };
        if value.is_empty() {
            return Err(format!("the value of {key} is empty"));
        }
        if words.iter().any(|(k, _)| k == key) {
            return Err(format!("{key} is given twice"));
        }
        words.push((key.to_string(), value.to_string()));
        rest = tail.trim_start();
    }
    Ok(words)
}

/// An exact decimal amount as its text names it, `"<digits>[.<decimals>]
/// <UNIT>"`: no sign, exponent or float.
struct Exact<'a> {
    digits: i128,
    scale: usize,
    unit: &'a str,
}

fn exact<'a>(text: &'a str, what: &str) -> Result<Exact<'a>, String> {
    let (number, unit) = text
        .split_once(' ')
        .filter(|(_, unit)| !unit.is_empty() && !unit.contains(char::is_whitespace))
        .ok_or_else(|| format!("{what} `{text}` is not \"<amount> <UNIT>\""))?;
    let (whole, frac) = number.split_once('.').unwrap_or((number, ""));
    if (whole.is_empty() && frac.is_empty())
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!(
            "{what} `{number}` is not an exact non-negative decimal (no sign, exponent or float)"
        ));
    }
    let digits = format!("{whole}{frac}")
        .parse::<i128>()
        .map_err(|_| format!("{what} `{number}` is out of range"))?;
    Ok(Exact {
        digits,
        scale: frac.len(),
        unit,
    })
}

/// `digits` at `scale` decimal places, without trailing fractional zeros:
/// the kernel pads an amount to its unit's scale and refuses any digit
/// beyond it, so `8 × "0.125 USD"` is exactly `"1 USD"`, never a refusal.
fn render(digits: i128, scale: usize, unit: &str) -> String {
    let text = digits.to_string();
    if scale == 0 {
        return format!("{text} {unit}");
    }
    let padded = format!("{text:0>width$}", width = scale + 1);
    let (int, dec) = padded.split_at(padded.len() - scale);
    match dec.trim_end_matches('0') {
        "" => format!("{int} {unit}"),
        dec => format!("{int}.{dec} {unit}"),
    }
}

/// `quantity × "<decimal> <UNIT>"` exactly.
fn extend(qty: &str, price: &str) -> Result<String, String> {
    let qty: i128 = qty
        .parse()
        .ok()
        .filter(|q| *q > 0)
        .ok_or_else(|| format!("qty `{qty}` is not a positive whole number"))?;
    let price = exact(price, "unit_price")?;
    let total = price
        .digits
        .checked_mul(qty)
        .ok_or_else(|| format!("qty {qty} × the unit price is out of range"))?;
    Ok(render(total, price.scale, price.unit))
}

/// Sum `"<decimal> <UNIT>"` amounts of one unit exactly, as text. Amounts
/// may name different numbers of decimal places; they are aligned exactly.
fn sum(amounts: &[String]) -> Result<String, String> {
    let parsed = amounts
        .iter()
        .map(|a| exact(a, "amount"))
        .collect::<Result<Vec<_>, _>>()?;
    let Some(first) = parsed.first() else {
        return Err("no lines".into());
    };
    if let Some(other) = parsed.iter().find(|e| e.unit != first.unit) {
        return Err(format!(
            "lines are in {} and {}: one document is in one unit",
            first.unit, other.unit
        ));
    }
    let scale = parsed.iter().map(|e| e.scale).max().unwrap_or(0);
    let mut total: i128 = 0;
    for e in &parsed {
        let aligned = u32::try_from(scale - e.scale)
            .ok()
            .and_then(|places| 10_i128.checked_pow(places))
            .and_then(|factor| e.digits.checked_mul(factor))
            .ok_or_else(|| "the document total is out of range".to_string())?;
        total = total
            .checked_add(aligned)
            .ok_or_else(|| "the document total is out of range".to_string())?;
    }
    Ok(render(total, scale, first.unit))
}

/// Whether a normalized amount is zero: a zero leg posts nothing, and the
/// kernel refuses one (plan §4.4), so it is refused where it was typed.
fn is_zero(amount: &str) -> bool {
    exact(amount, "amount").is_ok_and(|e| e.digits == 0)
}

/// The default idempotency key of a typed document: its kind, the legal
/// entity when given, the party when the number is the party's own (a
/// vendor's bill number, a customer's payment reference, unique only to
/// that party), and the number. Keep fitting keys stable for historical
/// retries. Oversized keys use a digest of the same scoped identity.
fn default_key(verb: &str, entity: Option<&str>, party: Option<&str>, number: &str) -> String {
    let mut key = verb.to_string();
    for part in [entity, party, Some(number)].into_iter().flatten() {
        key.push(':');
        key.push_str(part);
    }
    if key.len() <= fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
        return key;
    }
    let present = [u8::from(entity.is_some()), u8::from(party.is_some())];
    let digest = fa_model::domain_digest(
        b"fa:typed-posting-key:v1",
        &[
            verb.as_bytes(),
            &present,
            entity.unwrap_or_default().as_bytes(),
            party.unwrap_or_default().as_bytes(),
            number.as_bytes(),
        ],
    );
    crate::cli::hex(&digest)
}

/// The document a typed command enters, and the key that finds its entry
/// again: the caller's `--key`, or one made from the number. When a flag
/// names a place, the open book makes that place part of the key
/// (`document_claim::request_key`). The caller has a number or a key.
fn named_document(
    args: &Args,
    kind: DocumentKind,
    key_verb: &str,
    party: &str,
    entity: Option<&str>,
) -> Result<(String, Option<Json>), Fail> {
    let document = document_claim::object(args, kind, party, entity)?;
    if let Some(key) = args.flag("--key") {
        return Ok((key.to_string(), document));
    }
    let party = kind.party_counts().then_some(party);
    let number = args.flag("--number").unwrap_or_default();
    Ok((default_key(key_verb, entity, party, number), document))
}

fn typed(ctx: &mut Ctx<'_>, args: &Args, kind: Kind) -> Result<(), Fail> {
    let example = kind.example();
    if args.positional.len() != 1 {
        return Err(usage(
            format!("{} takes no positional argument", kind.verb()),
            example,
        ));
    }
    for flag in [
        "--party",
        "--number",
        "--no-number",
        "--date",
        "--due-date",
        "--fx-rate",
        "--fx-law",
        "--key",
        "--description",
        "--entity",
        kind.control_flag(),
        kind.line_flag(),
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("{} takes only one {flag}", kind.verb()),
                example,
            ));
        }
    }
    let (party, entity) = party_and_entity(args, &example)?;
    let tags = Tags::of(args, entity)?;
    let date = args.require("--date", "YYYY-MM-DD")?;
    fa_time::DateDay::parse(date)
        .map_err(|e| usage(format!("--date: {e}"), "--date YYYY-MM-DD"))?;
    let due_date = args.flag("--due-date");
    let is_credit = args.flag("--credit-against").is_some();
    if is_credit
        && (due_date.is_some()
            || args.flag("--fx-rate").is_some()
            || args.flag("--fx-law").is_some())
    {
        return Err(usage(
            "a targeted credit reduces an existing open item; it cannot add a new maturity or apply a purchase or sale valuation rate",
            "name native open items in the book currency with --credit-against",
        ));
    }
    if let Some(due_date) = due_date {
        fa_time::DateDay::parse(due_date)
            .map_err(|e| usage(format!("--due-date: {e}"), "--due-date YYYY-MM-DD"))?;
    }
    let fx_rate = args.flag("--fx-rate");
    if args.flag("--fx-law").is_some() && fx_rate.is_none() {
        return Err(usage(
            "invoice and bill valuation requires a retained --fx-rate document",
            "--fx-rate D:<Rate oid> [--fx-law SpotClose|PeriodAverage]",
        ));
    }
    let fx_law = args.flag("--fx-law").unwrap_or("SpotClose");
    if fx_rate.is_some()
        && (fx_rate.is_some_and(str::is_empty) || !matches!(fx_law, "SpotClose" | "PeriodAverage"))
    {
        return Err(usage(
            "invoice and bill valuation uses a nonempty Rate document and SpotClose or PeriodAverage",
            "--fx-rate D:<Rate oid> [--fx-law SpotClose|PeriodAverage]; carrying settlement laws belong to receipt and payment",
        ));
    }
    let control = args.require(kind.control_flag(), "<account code>")?;
    let default_account = args.flag(kind.line_flag());
    let (document_kind, claimed_kind, control_side, line_side) = if is_credit {
        let (document_kind, claimed_kind) = match kind {
            Kind::Invoice => ("customer-credit", DocumentKind::CustomerCredit),
            Kind::Bill => ("vendor-credit", DocumentKind::VendorCredit),
        };
        (
            document_kind,
            claimed_kind,
            kind.line_side(),
            kind.control_side(),
        )
    } else {
        let claimed_kind = match kind {
            Kind::Invoice => DocumentKind::Invoice,
            Kind::Bill => DocumentKind::Bill,
        };
        (
            kind.verb(),
            claimed_kind,
            kind.control_side(),
            kind.line_side(),
        )
    };
    let number = args.flag("--number");
    if number.is_none() && args.flag("--no-number").is_none() {
        return Err(usage(
            format!(
                "{} needs its document number (--number): the number is what keeps one document from being entered twice, and a key does not replace it",
                kind.verb()
            ),
            format!(
                "{example}; for a document that has no number: --no-number <reason> --key <your own key>"
            ),
        ));
    }
    if number.is_none() && args.flag("--key").is_none() {
        return Err(usage(
            "--no-number needs --key: without a number only the key can find the recorded entry again",
            "add --key <your own key>",
        ));
    }
    let (key, document) = named_document(args, claimed_kind, document_kind, party, entity)?;
    let raw_lines = args.flag_all("--line");
    if raw_lines.is_empty() {
        return Err(usage(
            format!("{} needs at least one --line", kind.verb()),
            example,
        ));
    }
    let mut line_legs = Vec::with_capacity(raw_lines.len());
    // Retain the ordinary line ordinals: inventory relief selects line i at
    // leg i + 1. Tax legs follow all net lines, and the party control remains
    // leg zero so applications and contractual maturities cover gross amounts.
    let mut tax_legs = Vec::new();
    let mut amounts = Vec::with_capacity(raw_lines.len());
    let mut relief = Vec::new();
    for (i, raw) in raw_lines.iter().enumerate() {
        let what = format!("--line {}", i + 1);
        let words = line_words(raw).map_err(|e| usage(format!("{what}: {e}"), example.clone()))?;
        let field = |name: &str| {
            words
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        const FIELDS: [&str; 10] = [
            "qty",
            "unit_price",
            "amount",
            "account",
            "item",
            "product",
            "description",
            "dimensions",
            "tax_amount",
            "tax_account",
        ];
        if field("tax").is_some() {
            return Err(usage(
                format!("{what}: tax is not computed without a tax law (bead fa-c34)"),
                "declare the source document's exact tax_amount=\"<amount> <UNIT>\" together with tax_account=<code>; omit tax when no tax is declared",
            ));
        }
        if let Some((name, _)) = words.iter().find(|(k, _)| {
            !FIELDS.contains(&k.as_str()) && !inventory::LINE_FIELDS.contains(&k.as_str())
        }) {
            return Err(usage(
                format!("{what}: unknown field `{name}`"),
                format!("fields: {}", FIELDS.join(", ")),
            ));
        }
        if let Some(line) = inventory::parse_line(&words, i, matches!(kind, Kind::Invoice))? {
            if is_credit {
                return Err(usage(
                    "a credit memo cannot dispose of inventory or derive a return's cost from a sale price",
                    "supply the credited amount and its account; account separately for any physical inventory return",
                ));
            }
            relief.push(line);
        }
        let amount = match (field("amount"), field("qty"), field("unit_price")) {
            (Some(amount), None, None) => sum(&[amount.to_string()])
                .map_err(|e| usage(format!("{what}: {e}"), example.clone()))?,
            (None, Some(qty), Some(price)) => {
                extend(qty, price).map_err(|e| usage(format!("{what}: {e}"), example.clone()))?
            }
            _ => {
                return Err(usage(
                    format!("{what}: give amount, or qty with unit_price"),
                    "--line 'qty=10 unit_price=\"125.00 USD\"' or --line 'amount=\"1250.00 USD\"'",
                ));
            }
        };
        if is_zero(&amount) {
            return Err(usage(
                format!("{what}: a zero line posts nothing (every leg moves a positive amount)"),
                "drop the line, or describe it in another line's memo (description=...)",
            ));
        }
        let account = field("account").or(default_account).ok_or_else(|| {
            usage(
                format!(
                    "{what}: no account: name it on the line (account=<code>) or with {}",
                    kind.line_flag()
                ),
                example.clone(),
            )
        })?;
        let mut memo: Vec<&str> = ["item", "product", "description"]
            .into_iter()
            .filter_map(field)
            .collect();
        let pricing;
        if let (Some(qty), Some(price)) = (field("qty"), field("unit_price")) {
            pricing = format!("{qty} x {price}");
            memo.push(&pricing);
        }
        let memo = (!memo.is_empty()).then(|| memo.join(" "));
        let tags = tags.with_line(field("dimensions"), &what)?;
        line_legs.push(leg_json(
            line_side, account, &amount, memo, &tags, None, None,
        ));
        amounts.push(amount);
        match (field("tax_amount"), field("tax_account")) {
            (None, None) => {}
            (Some(raw_tax), Some(tax_account)) => {
                if tax_account == control {
                    return Err(usage(
                        format!("{what}: tax_account must differ from the party control account"),
                        "name the declared tax's separate account; the receivable or payable must retain the complete gross document amount",
                    ));
                }
                let tax = sum(&[raw_tax.to_string()])
                    .map_err(|e| usage(format!("{what}: tax_amount: {e}"), example.clone()))?;
                if is_zero(&tax) {
                    return Err(usage(
                        format!("{what}: tax_amount must be positive"),
                        "omit both tax_amount and tax_account when no tax is declared; every posted leg moves a positive amount",
                    ));
                }
                tax_legs.push(leg_json(
                    line_side,
                    tax_account,
                    &tax,
                    Some(format!("Declared tax for line {}", i + 1)),
                    &tags,
                    None,
                    None,
                ));
                amounts.push(tax);
            }
            _ => {
                return Err(usage(
                    format!("{what}: tax_amount and tax_account must be supplied together"),
                    "--line 'amount=\"100.00 USD\" tax_amount=\"8.25 USD\" tax_account=<code>'; amounts are exclusive of the separately declared tax",
                ));
            }
        }
    }
    let total = sum(&amounts).map_err(|e| usage(e, example.clone()))?;
    let mut legs = vec![leg_json(
        control_side,
        control,
        &total,
        None,
        &tags,
        Some(party),
        applications(args, "--credit-against", &total, &example)?,
    )];
    legs.extend(line_legs);
    legs.extend(tax_legs);
    let description = args.flag("--description").map_or_else(
        || match number {
            Some(number) => format!("{} {number}, {party}", capitalized(document_kind)),
            None => format!("{} {party}", capitalized(document_kind)),
        },
        str::to_string,
    );
    let mut fields = vec![
        ("effective_date", s(date)),
        ("description", s(description)),
        ("idempotency_key", s(key)),
        ("legs", Json::Arr(legs)),
    ];
    if let Some(document) = document {
        fields.push(("document", document));
    }
    if let Some(rate) = fx_rate {
        fields.push((
            "fx",
            obj(vec![
                ("law", s(fx_law)),
                ("rates", Json::Arr(vec![s(rate)])),
            ]),
        ));
    }
    if let Some(due_date) = due_date {
        fields.push((
            kind.maturity_field(),
            Json::Arr(vec![obj(vec![
                ("ordinal", Json::Int(0)),
                ("status", s("contractual")),
                (
                    "installments",
                    Json::Arr(vec![obj(vec![
                        ("due_date", s(due_date)),
                        ("amount", s(total)),
                    ])]),
                ),
            ])]),
        ));
    }
    let doc = obj(fields);
    if relief.is_empty() {
        post_document(ctx, args, None, doc)
    } else {
        post_inventory_invoice(ctx, args, &doc, &relief)
    }
}

/// Invoice revenue and its law-derived inventory effects share the existing
/// atomic batch protocol. No source is reserved by preparation, and no new
/// accounting store or cost-flow implementation is introduced here.
fn post_inventory_invoice(
    ctx: &mut Ctx<'_>,
    args: &Args,
    doc: &Json,
    relief: &[inventory::LineRelief],
) -> Result<(), Fail> {
    let draft = args.flag("--draft");
    let scenario = args.flag("--scenario");
    if args.flag_all("--draft").len() > 1 || draft.is_some_and(str::is_empty) {
        return Err(usage("--draft needs one nonempty name", "--draft <name>"));
    }
    if args.flag_all("--scenario").len() > 1 || scenario.is_some_and(str::is_empty) {
        return Err(usage(
            "--scenario needs one nonempty name",
            "--scenario <name>",
        ));
    }
    if draft.is_some() && scenario.is_some() {
        return Err(usage(
            "an inventory invoice selects one draft or one scenario",
            "use --draft <name> or --scenario <name>",
        ));
    }
    crate::cli::check_post_planning_options(args)?;
    if (draft.is_some() || scenario.is_some())
        && (args.switch("--dry-run") || args.flag("--plan-out").is_some())
    {
        return Err(usage(
            "select a native dry-run plan, a retained draft or a scenario",
            "use --dry-run [--plan-out <new-file>], --draft <name> or --scenario <name>",
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let mut book = ctx.books.open_admitted(args, |book| match draft {
        // Admit the ordinary invoice first. Retained draft entries can be
        // retried after closure; only fresh source derivation needs an open
        // draft, which the native disposal factory independently checks.
        Some(name) => crate::fx::admit_draft_intent_sources(book, &capability, doc, name),
        None => {
            if scenario.is_some() {
                book.admit_scenario_plan(&capability)??;
            }
            crate::cli::admit_whole_book_read(
                book,
                &capability,
                &[fa_policy::Op::Post],
                "deriving an invoice's inventory quantity and cost relief",
            )
        }
    })?;
    let invoice = match scenario {
        Some(name) => crate::cli::build_scenario_invoice_intent(
            &ctx.out,
            &mut book,
            args,
            doc,
            principal,
            &capability,
            name,
        )?,
        None => crate::cli::build_original_post_intent(
            &ctx.out,
            &mut book,
            args,
            doc,
            principal,
            capability.clone(),
        )?,
    };
    if let Some(name) = scenario {
        let batch = inventory::prepare_in_scenario(&mut book, &capability, name, &invoice, relief)?;
        let run = book.run_batch_in_scenario(capability, name, batch.clone())??;
        return crate::cli::emit_scenario_batch(&ctx.out, &book, name, &batch, &run);
    }
    // The cost entries follow from the invoice; only it can be a document
    // entered twice.
    let reason = crate::cli::duplicate_reason(args, doc)?;
    let staged = match draft {
        Some(name) => crate::cli::staged_entries(&mut book, &capability, name)?,
        None => Vec::new(),
    };
    let staged: Vec<_> = staged
        .iter()
        .map(|(vid, entry)| (*vid, &entry.proposal))
        .collect();
    crate::cli::check_similar_entries(
        &ctx.out,
        &book,
        reason.as_deref(),
        invoice.proposal(),
        &capability,
        &staged,
        args.switch("--dry-run"),
    )?;
    let batch = inventory::prepare(&mut book, &capability, draft, &invoice, relief)?;
    let classes = vec!["Original".to_string(); batch.members().len()];
    crate::cli::submit_post_batch(
        &ctx.out, &mut book, &ctx.files, args, batch, capability, &classes, draft,
    )
}

fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// `fa accrue` and `fa defer` (plan §15.3, Appendix B `Accrue`/`Defer`:
/// effective_date, legs, auto_reverse_on?): an Adjusting entry, with its
/// scheduled reversal when `--reverse-on` (or `reverse_on` in the intent)
/// names one. Both are the same entry under the plan's two names; the verb
/// is the operator's account of why it is posted.
pub(crate) fn accrue_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    adjusting(ctx, args, "accrue")
}

pub(crate) fn defer_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    adjusting(ctx, args, "defer")
}

/// An Adjusting operation can invoke a selected Canon rule with --rule,
/// --event and declared --input values, retaining its own date, evidence and
/// optional reversal. Explicit --intent and two-leg flag forms still use the
/// native PostEntry path. Every form supports native dry-run plans.
fn adjusting(ctx: &mut Ctx<'_>, args: &Args, verb: &str) -> Result<(), Fail> {
    let example = format!(
        "fa {verb} --date 2026-03-31 --debit 6100 --credit 2100 --amount \"1500.00 USD\" [--reverse-on 2026-04-01] [--description <text>] [--key K] --evidence <oid> [--dry-run] --json, or fa {verb} --intent <entry.json|-> [--reverse-on YYYY-MM-DD]"
    );
    if args.positional.len() != 1 {
        return Err(usage(
            format!("{verb} takes no positional argument"),
            example,
        ));
    }
    if args.flag("--rule").is_some() {
        let kind = match verb {
            "accrue" => fa::rule::RuleIntentKind::Accrue,
            "defer" => fa::rule::RuleIntentKind::Defer,
            _ => return Err(Fail::Internal("unknown Adjusting business intent".into())),
        };
        return crate::rule::derive_business_intent(ctx, args, kind);
    }
    if !args.flag_all("--input").is_empty() {
        return Err(usage(
            "--input requires --rule and --event for a rule-backed Adjusting intent",
            format!("fa {verb} --rule <ir_digest> --event <code|vid> --input <name>=<value>"),
        ));
    }
    if document_claim::place_flag(args)?.is_some() {
        return Err(usage(
            "--in-addition-to and --after-reversal name the place of a rule's entry for an event",
            format!(
                "fa {verb} --rule <ir_digest> --event <code|vid> --after-reversal <reversal vid>"
            ),
        ));
    }
    const LEG_FLAGS: [&str; 8] = [
        "--date",
        "--debit",
        "--credit",
        "--amount",
        "--entity",
        "--dimension",
        "--description",
        "--key",
    ];
    for flag in LEG_FLAGS
        .iter()
        .copied()
        .chain(["--intent", "--reverse-on"])
    {
        if flag != "--dimension" && args.flag_all(flag).len() > 1 {
            return Err(usage(format!("{verb} takes only one {flag}"), example));
        }
    }
    let class = fa_model::EntryClass::ADJUSTING;
    if let Some(path) = args.flag("--intent") {
        if let Some(flag) = LEG_FLAGS.iter().find(|flag| args.flag(flag).is_some()) {
            return Err(usage(
                format!(
                    "{verb} --intent carries its own legs and date; {flag} applies only without --intent"
                ),
                example,
            ));
        }
        let text = ctx.files.read_text(path)?;
        let doc = crate::cli::parse_json(path, &text)?;
        if doc.get("intents").is_some() {
            return Err(usage(
                format!("{verb} posts one Adjusting entry, not a batch"),
                "post a batch with fa batch --intent <batch.json>",
            ));
        }
        return post_document(ctx, args, Some(class), doc);
    }
    let need = |flag: &str, what: &str| {
        args.flag(flag)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| usage(format!("{verb} needs {flag} {what}"), example.clone()))
    };
    let date = need("--date", "YYYY-MM-DD")?;
    fa_time::DateDay::parse(date)
        .map_err(|e| usage(format!("--date: {e}"), "--date YYYY-MM-DD"))?;
    let debit = need("--debit", "<account code>")?;
    let credit = need("--credit", "<account code>")?;
    let amount = need("--amount", "\"<amount> <UNIT>\"")?;
    if debit == credit {
        return Err(usage(
            format!(
                "{verb} --debit and --credit name the same account {debit}: the entry would move nothing"
            ),
            example,
        ));
    }
    let tags = Tags::of(args, named_entity(args)?)?;
    let key = args.flag("--key").map_or_else(
        || {
            // The same amount for two funds on one day is two accruals.
            let mut key = format!("{verb}:{date}:{debit}:{credit}:{amount}");
            for named in tags.entity.map(str::to_string).into_iter().chain(
                tags.dimensions
                    .iter()
                    .map(|(dimension, value)| format!("{dimension}={value}")),
            ) {
                key.push(':');
                key.push_str(&named);
            }
            key
        },
        str::to_string,
    );
    let mut fields = vec![
        ("effective_date", s(date)),
        ("idempotency_key", s(key)),
        (
            "legs",
            Json::Arr(vec![
                leg_json("debit", debit, amount, None, &tags, None, None),
                leg_json("credit", credit, amount, None, &tags, None, None),
            ]),
        ),
    ];
    if let Some(description) = args.flag("--description") {
        fields.push(("description", s(description)));
    }
    post_document(ctx, args, Some(class), obj(fields))
}

/// `fa batch --intent <batch.json|->` (plan §15.3, §5.8): a PostBatch,
/// `{"idempotency_key": K, "intents": [<entry intent>, ...]}`, committed
/// atomically and in order through `fa post`'s batch path. A single entry
/// intent is refused rather than posted alone.
pub(crate) fn batch_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa batch --intent <batch.json|-> [--dry-run] --json, where the batch is {\"idempotency_key\": \"...\", \"intents\": [<entry intent>, ...]}";
    if args.positional.len() != 1 {
        return Err(usage("batch takes no positional argument", EXAMPLE));
    }
    let path = args.require("--intent", "<batch.json|->")?;
    let text = ctx.files.read_text(path)?;
    let doc = crate::cli::parse_json(path, &text)?;
    if doc.get("intents").is_none() {
        return Err(usage(
            "fa batch posts a PostBatch with an intents array; this is a single entry intent",
            "post one entry with fa post --intent, or wrap it: {\"idempotency_key\": \"...\", \"intents\": [<entry intent>]}",
        ));
    }
    post_document(ctx, args, None, doc)
}

/// Resolve a hold by a scalar two-leg amount or a registered exact proportion.
/// The proportional form derives each original leg's posted amount under the
/// named law; the posting kernel independently checks that derivation.
pub(crate) fn post_reserve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    resolve_reserve(ctx, args, true)
}

/// `fa void-reserve <hold vid> --date YYYY-MM-DD --yes` (Appendix B
/// `VoidReserve`): a Resolution releasing the whole hold; it posts nothing
/// and is dangerous like `fa resolve` with disposition `voids`.
pub(crate) fn void_reserve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    resolve_reserve(ctx, args, false)
}

fn resolve_reserve(ctx: &mut Ctx<'_>, args: &Args, posts: bool) -> Result<(), Fail> {
    let verb = if posts {
        "post-reserve"
    } else {
        "void-reserve"
    };
    let example = if posts {
        "fa post-reserve <hold vid> --date YYYY-MM-DD (--amount \"60.00 USD\" | --proportion \"0.37\" --law BalancedLargestRemainder) [--description <text>] [--key K] [--evidence <oid>]... [--dry-run] --json"
    } else {
        "fa void-reserve <hold vid> --date YYYY-MM-DD [--description <text>] [--key K] --yes --json"
    };
    if args.positional.len() != 2 {
        return Err(usage(format!("{verb} needs exactly one hold vid"), example));
    }
    for flag in [
        "--date",
        "--amount",
        "--proportion",
        "--law",
        "--description",
        "--key",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("{verb} takes only one {flag}"), example));
        }
    }
    let amount = args.flag("--amount");
    let proportion = args.flag("--proportion");
    let law = args.flag("--law");
    if !posts && (amount.is_some() || proportion.is_some() || law.is_some()) {
        return Err(usage(
            "a void releases the whole hold and takes no amount, proportion or law",
            "post part of the hold with fa post-reserve <hold vid> --proportion 0.37 --law BalancedLargestRemainder",
        ));
    }
    let hold = args.positional[1]
        .strip_prefix("E:")
        .unwrap_or(&args.positional[1])
        .to_string();
    let date = args
        .flag("--date")
        .filter(|date| !date.is_empty())
        .ok_or_else(|| usage(format!("{verb} needs --date YYYY-MM-DD"), example))?;
    fa_time::DateDay::parse(date)
        .map_err(|e| usage(format!("--date: {e}"), "--date YYYY-MM-DD"))?;
    let mut fields = vec![("effective_date", s(date)), ("resolves", s(hold.as_str()))];
    let key = if posts {
        fields.push(("disposition", s("posts")));
        match (amount, proportion, law) {
            (Some(amount), None, None) if !amount.is_empty() => {
                fields.push(("amount", s(amount)));
                let key = format!("post-reserve:{hold}:{amount}");
                if key.len() <= fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
                    key
                } else {
                    // Keep existing readable keys. A hold has one resolution,
                    // and the canonical proposal binds the exact posted amount.
                    let vid = crate::cli::parse_vid(&hold, "resolves")?;
                    format!("post-reserve:{:032x}:amount", vid.0)
                }
            }
            (None, Some(rate), Some(law)) if !rate.is_empty() && !law.is_empty() => {
                fields.push(("proportion", obj(vec![("law", s(law)), ("rate", s(rate))])));
                // One hold has one proportional resolution identity. The
                // canonical proposal binds the law and exact rate, so
                // equivalent decimal/ratio spellings retry the same entry.
                format!("post-reserve:{hold}:proportion")
            }
            (None, Some(_), None) => {
                return Err(usage(
                    "a proportional post names its registered --law explicitly",
                    "--proportion \"0.37\" --law BalancedLargestRemainder",
                ));
            }
            _ => {
                return Err(usage(
                    "post-reserve requires either --amount or --proportion with --law",
                    example,
                ));
            }
        }
    } else {
        fields.push(("disposition", s("voids")));
        format!("void-reserve:{hold}")
    };
    fields.push((
        "idempotency_key",
        s(args.flag("--key").map_or(key, str::to_string)),
    ));
    if let Some(description) = args.flag("--description") {
        fields.push(("description", s(description)));
    }
    post_document(
        ctx,
        args,
        Some(fa_model::EntryClass::RESOLUTION),
        obj(fields),
    )
}

/// `fa replace <vid> --reason <name> --intent <corrected entry>` (plan
/// §15.3, Appendix B Replace): typed sugar over `fa reverse --replace-with`,
/// the target's exact Reversal and its corrected Replacement committed as one
/// pair, both or neither. It always names the corrected entry, so it is never
/// a bare reversal; `fa reverse` is that.
pub(crate) fn replace_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa replace <vid> --reason WrongAmount --intent corrected.json --json";
    if args.flag("--review").is_some() {
        // The retained artifact already names its target, dates, keys and both
        // sealed proposals. The shared handler refuses any attempted overrides.
        return crate::cli::reverse_cmd(ctx, args);
    }
    if args.flag_all("--intent").len() != 1 {
        return Err(usage(
            "fa replace posts the corrected entry with the reversal: name it once with --intent <file|->",
            format!(
                "{EXAMPLE}; to reverse without a replacement, fa reverse <vid> --reason <name>"
            ),
        ));
    }
    let mut pair = args.clone();
    if let Some(verb) = pair.positional.first_mut() {
        "reverse".clone_into(verb);
    }
    if let Some(intent) = pair.flags.remove("--intent") {
        pair.flags.insert("--replace-with".to_string(), intent);
    }
    crate::cli::reverse_cmd(ctx, &pair)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_extend_and_sum_exactly_or_refuse() {
        // Exact, with trailing fractional zeros dropped: the kernel pads an
        // amount to its unit's scale and refuses any digit beyond it.
        assert_eq!(extend("10", "125.00 USD").unwrap(), "1250 USD");
        assert_eq!(extend("3", "0.05 USD").unwrap(), "0.15 USD");
        assert_eq!(extend("7", "100 JPY").unwrap(), "700 JPY");
        assert_eq!(extend("2", "0.125 KWD").unwrap(), "0.25 KWD");
        assert_eq!(
            extend("8", "0.125 USD").unwrap(),
            "1 USD",
            "an exact product within the unit's scale is never refused"
        );
        assert_eq!(extend("3", "0.125 USD").unwrap(), "0.375 USD");
        for (qty, price) in [
            ("0", "1.00 USD"),
            ("-1", "1.00 USD"),
            ("1.5", "1.00 USD"),
            ("2", "1.5e2 USD"),
            ("2", "-1.00 USD"),
            ("2", "1.00"),
            ("2", "1.00 "),
            ("2", ". USD"),
        ] {
            assert!(extend(qty, price).is_err(), "{qty} x {price}");
        }
        assert_eq!(
            sum(&["1250.00 USD".into(), "0.15 USD".into()]).unwrap(),
            "1250.15 USD"
        );
        assert_eq!(
            sum(&["31.5 USD".into(), "2.25 USD".into()]).unwrap(),
            "33.75 USD",
            "lines with different decimal places are aligned exactly"
        );
        assert_eq!(
            sum(&["1.00 USD".into(), "1.0 USD".into()]).unwrap(),
            "2 USD"
        );
        assert!(sum(&["1.00 USD".into(), "1.00 EUR".into()]).is_err());
        assert!(sum(&[]).is_err());
        assert!(sum(&[format!("{} USD", i128::MAX), "1 USD".into()]).is_err());
        assert!(is_zero("0 USD") && is_zero("0.00 USD") && !is_zero("0.01 USD"));
        assert_eq!(
            line_words(r#"qty=10 unit_price="125.00 USD" item=SKU-9 product=Widgets"#).unwrap(),
            vec![
                ("qty".to_string(), "10".to_string()),
                ("unit_price".to_string(), "125.00 USD".to_string()),
                ("item".to_string(), "SKU-9".to_string()),
                ("product".to_string(), "Widgets".to_string()),
            ]
        );
        assert!(line_words("qty=1 qty=2").is_err());
        assert!(line_words(r#"unit_price="1.00 USD"#).is_err());
        assert!(line_words("lonely").is_err());
        assert!(line_words("account= amount=1").is_err(), "an empty value");
        assert!(line_words(r#"item="""#).is_err(), "an empty quoted value");
    }

    #[test]
    fn default_keys_scope_a_number_to_whoever_assigned_it() {
        // The book numbers its invoices and payments; a vendor numbers its
        // bills and a customer its payment references.
        assert_eq!(default_key("invoice", None, None, "10442"), "invoice:10442");
        assert_eq!(
            default_key("bill", None, Some("V-17"), "B-77"),
            "bill:V-17:B-77"
        );
        assert_ne!(
            default_key("bill", None, Some("V-17"), "B-77"),
            default_key("bill", None, Some("V-18"), "B-77"),
            "two vendors' bill B-77 are two documents"
        );
        assert_eq!(
            default_key("receipt", Some("ACME-DE"), Some("C-17"), "W-1"),
            "receipt:ACME-DE:C-17:W-1"
        );
        assert_ne!(
            default_key("invoice", Some("ACME-US"), None, "1"),
            default_key("invoice", Some("ACME-DE"), None, "1"),
            "each legal entity numbers its own invoices"
        );
        assert_ne!(
            default_key("invoice", None, None, "1"),
            default_key("payment", None, None, "1")
        );
    }

    #[test]
    fn long_default_keys_preserve_scope_and_field_boundaries() {
        let number = "BANK:".to_owned() + &"X".repeat(72);
        let key = default_key("receipt", Some("EU"), Some("C-17"), &number);
        assert_eq!(key.len(), fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES);
        assert_eq!(
            key,
            default_key("receipt", Some("EU"), Some("C-17"), &number)
        );
        for (verb, entity, party, number) in [
            ("bill", Some("EU"), Some("C-17"), number.as_str()),
            ("receipt", Some("US"), Some("C-17"), number.as_str()),
            ("receipt", Some("EU"), Some("C-18"), number.as_str()),
            ("receipt", None, Some("C-17"), number.as_str()),
        ] {
            assert_ne!(key, default_key(verb, entity, party, number));
        }
        assert_ne!(
            default_key("receipt", Some("EU:WEST"), Some("C-17"), &number),
            default_key("receipt", Some("EU"), Some("WEST:C-17"), &number),
            "the scope fields have independent boundaries"
        );
        assert_ne!(
            key,
            default_key("receipt", Some("EU"), Some("C-17"), &format!("{number}0"))
        );
    }
}
