//! CLI handlers for `fa checkpoint policy-set` and `fa checkpoint policy-show`
//! (plan §13.5, `FA-INV-14.witnessed`, `FA-THR-05`, bead `fa-qtfd`).

use fa::{ActiveWitnessPolicy, WitnessAnchor, WitnessPolicyRecord};
use fa_journal::witness_policy::{ConnectorKeyScope, KeyPurpose};
use fa_model::{ApprovalRef, Entry, EntryClass, EntryPayload, Oid, Reader, Writer};
use fa_policy::{Capability, Intent, Observes, Op, Reach};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, date_flag, hex, read_plan_bytes, usage, write_new_output_file, write_post_plan,
};
use crate::document::hex32;
use crate::json::{Json, obj, s};

const PLAN_DOMAIN: &[u8; 25] = b"fa:witness-policy-plan:v1";
const PLAN_VERSION: u16 = 1;

const SET_EXAMPLE: &str = "fa checkpoint policy-set --witness <64-hex-pubkey>:<label>[|purposes=<checkpoint_witness,document_signer,connector>[|kinds=<Kind,...>][|party=<party>]...[|connector=<name>|accounts=<code,...>]]... --quorum <N> --reason <text> [--overlap-through <seq>] [--date YYYY-MM-DD] [--key K] [--description <text>] --dry-run [--plan-out <new-file>] --grant rule_change --grant read --book <dir> --json | fa checkpoint policy-set --plan <file|-> --approval <vid> --approval <vid> --grant rule_change --book <dir> --json";
const SHOW_EXAMPLE: &str =
    "fa checkpoint policy-show [--as-known-at HEAD|<seq>] [--out <new-file>] --book <dir> --json";

pub(super) fn reject_policy_flags(args: &Args, example: &str) -> Result<(), Fail> {
    reject_flags(
        args,
        &[
            "--witness",
            "--quorum",
            "--reason",
            "--overlap-through",
            "--date",
            "--description",
            "--plan",
            "--plan-out",
            "--approval",
            "--as-known-at",
            "--dry-run",
        ],
        example,
    )
}

fn reject_flags(args: &Args, forbidden: &[&str], example: &str) -> Result<(), Fail> {
    for flag in forbidden {
        if args.flag(flag).is_some() || args.switch(flag) {
            return Err(usage(
                format!("{flag} does not apply to this checkpoint subcommand"),
                example,
            ));
        }
    }
    Ok(())
}

fn parse_vid_arg(text: &str, what: &str) -> Result<VId, Fail> {
    let trimmed = text
        .strip_prefix("E:")
        .or_else(|| text.strip_prefix("A:"))
        .unwrap_or(text);
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage(
            format!("{what} `{text}` is not a 32-hex VId"),
            SET_EXAMPLE,
        ));
    }
    u128::from_str_radix(trimmed, 16).map(VId).map_err(|_| {
        usage(
            format!("{what} `{text}` is not a valid 32-hex VId"),
            SET_EXAMPLE,
        )
    })
}

/// One `--witness` value. `kinds=` and `party=` scope a `document_signer` or
/// `connector` key; `connector=` and `accounts=` complete a connector key's
/// scope, which may name several parties.
fn parse_witness_spec(spec: &str) -> Result<WitnessAnchor, Fail> {
    let Some((pk_hex, rest)) = spec.split_once(':') else {
        return Err(usage(
            format!(
                "--witness `{spec}` must use `<64-hex-public-key>:<label>[|purposes=<p,...>[|kinds=<Kind,...>][|party=<party>]...[|connector=<name>|accounts=<code,...>]]`"
            ),
            SET_EXAMPLE,
        ));
    };
    let public_key = hex32(pk_hex, "--witness")?;
    let mut parts = rest.split('|');
    let label = parts.next().unwrap_or("");
    if label.is_empty() || label.trim() != label {
        return Err(usage(
            format!("--witness `{spec}` requires a non-empty trimmed label after `:`"),
            SET_EXAMPLE,
        ));
    }
    let attrs: Vec<&str> = parts.collect();
    if attrs.is_empty() {
        return Ok(WitnessAnchor::new(public_key, label));
    }
    let evidence_policy = EvidencePolicy::embedded()
        .map_err(|e| Fail::Internal(format!("embedded evidence policy: {e}")))?;
    let mut purposes: Option<u8> = None;
    let mut document_kinds: Vec<u8> = Vec::new();
    let mut parties: Vec<String> = Vec::new();
    let mut connector: Option<String> = None;
    let mut accounts: Vec<String> = Vec::new();
    for attr in attrs {
        let Some((k, v)) = attr.split_once('=') else {
            return Err(usage(
                format!("--witness `{spec}` attribute `{attr}` must be `key=value`"),
                SET_EXAMPLE,
            ));
        };
        match k {
            "purposes" => {
                if purposes.is_some() {
                    return Err(usage(
                        format!("--witness `{spec}` repeats `purposes=`"),
                        SET_EXAMPLE,
                    ));
                }
                let mut bits = 0u8;
                for raw in v.split(',') {
                    let Some(p) = KeyPurpose::parse(raw) else {
                        return Err(usage(
                            format!(
                                "--witness `{spec}` has unknown purpose `{raw}`; expected checkpoint_witness, document_signer, or connector"
                            ),
                            SET_EXAMPLE,
                        ));
                    };
                    if (bits & p.bit()) != 0 {
                        return Err(usage(
                            format!("--witness `{spec}` duplicates purpose `{raw}`"),
                            SET_EXAMPLE,
                        ));
                    }
                    bits |= p.bit();
                }
                if bits == 0 {
                    return Err(usage(
                        format!("--witness `{spec}` requires at least one purpose"),
                        SET_EXAMPLE,
                    ));
                }
                purposes = Some(bits);
            }
            "kinds" => {
                if !document_kinds.is_empty() {
                    return Err(usage(
                        format!("--witness `{spec}` repeats `kinds=`"),
                        SET_EXAMPLE,
                    ));
                }
                for raw in v.split(',') {
                    let Some(kind) = evidence_policy.kind_by_name(raw) else {
                        return Err(usage(
                            format!(
                                "--witness `{spec}` names unknown document kind `{raw}` in `kinds=`"
                            ),
                            SET_EXAMPLE,
                        ));
                    };
                    document_kinds.push(kind.tag);
                }
            }
            "party" => {
                if parties.iter().any(|party| party == v) {
                    return Err(usage(
                        format!("--witness `{spec}` repeats `party={v}`"),
                        SET_EXAMPLE,
                    ));
                }
                if v.is_empty() || v.trim() != v {
                    return Err(usage(
                        format!("--witness `{spec}` requires a trimmed non-empty `party=` value"),
                        SET_EXAMPLE,
                    ));
                }
                parties.push(v.to_string());
            }
            "connector" => {
                if connector.is_some() {
                    return Err(usage(
                        format!("--witness `{spec}` repeats `connector=`"),
                        SET_EXAMPLE,
                    ));
                }
                connector = Some(v.to_string());
            }
            "accounts" => {
                if !accounts.is_empty() {
                    return Err(usage(
                        format!("--witness `{spec}` repeats `accounts=`"),
                        SET_EXAMPLE,
                    ));
                }
                accounts = v.split(',').map(str::to_string).collect();
            }
            other => {
                return Err(usage(
                    format!(
                        "--witness `{spec}` has unknown attribute `{other}`; expected purposes, kinds, party, connector, or accounts"
                    ),
                    SET_EXAMPLE,
                ));
            }
        }
    }
    let Some(bits) = purposes else {
        return Err(usage(
            format!("--witness `{spec}` specifies attributes without `purposes=...`"),
            SET_EXAMPLE,
        ));
    };
    let signs_documents = (bits & KeyPurpose::DocumentSigner.bit()) != 0;
    if (bits & KeyPurpose::Connector.bit()) == 0 {
        if connector.is_some() || !accounts.is_empty() {
            return Err(usage(
                format!(
                    "--witness `{spec}` gives `connector=` or `accounts=` to a key without the connector purpose"
                ),
                SET_EXAMPLE,
            ));
        }
    } else if connector.is_none()
        || document_kinds.is_empty()
        || parties.is_empty()
        || accounts.is_empty()
    {
        // The policy law would record such a key, and every transcript it
        // signs would then be refused.
        return Err(usage(
            format!(
                "--witness `{spec}` needs connector=, kinds=, party= and accounts= to scope its connector key"
            ),
            SET_EXAMPLE,
        ));
    }
    if signs_documents && parties.len() > 1 {
        return Err(usage(
            format!("--witness `{spec}`: a document_signer key speaks for one party"),
            SET_EXAMPLE,
        ));
    }
    let connector_scope = connector.map(|name| {
        ConnectorKeyScope::new(name, document_kinds.clone(), parties.clone(), accounts)
    });
    let (signer_kinds, signer_party) = if connector_scope.is_some() && !signs_documents {
        (Vec::new(), None)
    } else {
        (document_kinds, parties.into_iter().next())
    };
    let mut anchor =
        WitnessAnchor::with_purposes(public_key, label, bits, signer_kinds, signer_party);
    anchor.connector_scope = connector_scope;
    Ok(anchor)
}

/// Document kinds by registered name, for the people who approve a policy.
fn kind_names(tags: &[u8]) -> Vec<String> {
    let policy = EvidencePolicy::embedded().ok();
    tags.iter()
        .map(|&tag| {
            policy
                .as_ref()
                .and_then(|p| p.kind_by_tag(tag))
                .map_or_else(|| tag.to_string(), |k| k.name.clone())
        })
        .collect()
}

fn format_anchors_human(record: &WitnessPolicyRecord) -> String {
    record
        .anchors
        .iter()
        .map(|a| {
            let key_short = &hex(&a.key_id())[..16];
            let purposes = KeyPurpose::names_from_bits(a.purposes).join(",");
            let mut extra = String::new();
            if !a.document_kinds.is_empty() {
                extra.push_str(&format!(
                    " kinds=[{}]",
                    kind_names(&a.document_kinds).join(",")
                ));
            }
            if let Some(party) = &a.signer_party {
                extra.push_str(&format!(" party={party}"));
            }
            if let Some(scope) = &a.connector_scope {
                extra.push_str(&format!(
                    " connector={} (kinds=[{}] parties=[{}] accounts=[{}])",
                    scope.connector_name,
                    kind_names(&scope.document_kinds).join(","),
                    scope.parties.join(","),
                    scope.account_codes.join(",")
                ));
            }
            format!(
                "\n  - {} ({key_short}…): purposes=[{purposes}]{extra}",
                a.label
            )
        })
        .collect()
}

fn encode_plan(record: &WitnessPolicyRecord, proposal: &EntryPayload) -> Result<Vec<u8>, Fail> {
    let policy_bytes = record
        .canonical_bytes()
        .map_err(|e| Fail::Internal(format!("witness policy encode: {e}")))?;
    let entry_bytes = proposal
        .clone()
        .seal(Vec::new(), None)
        .and_then(|e| e.encode())
        .map_err(|e| Fail::Internal(format!("witness policy proposal encode: {e}")))?;
    let mut w = Writer::new();
    w.fixed(PLAN_DOMAIN)
        .u16(PLAN_VERSION)
        .bytes(&policy_bytes)
        .bytes(&entry_bytes);
    w.finish()
        .map_err(|e| Fail::Internal(format!("witness policy plan encode: {e}")))
}

fn decode_plan(bytes: &[u8]) -> Result<(WitnessPolicyRecord, EntryPayload), Fail> {
    let mut r = Reader::new(bytes);
    let decoded = (|| -> Result<(WitnessPolicyRecord, EntryPayload), fa_model::DecodeError> {
        let domain: [u8; 25] = r.fixed("witness_policy_plan.domain")?;
        if domain != *PLAN_DOMAIN {
            return Err(r.invalid("witness_policy_plan.domain"));
        }
        if r.u16("witness_policy_plan.version")? != PLAN_VERSION {
            return Err(r.invalid("witness_policy_plan.version"));
        }
        let policy_bytes = r
            .bytes(fa::MAX_PLAN_BYTES, "witness_policy_plan.policy")?
            .to_vec();
        let entry_bytes = r
            .bytes(fa::MAX_PLAN_BYTES, "witness_policy_plan.proposal")?
            .to_vec();
        let record = WitnessPolicyRecord::decode(&policy_bytes)?;
        let entry =
            Entry::decode(&entry_bytes).map_err(|_| r.invalid("witness_policy_plan.proposal"))?;
        if !entry.approvals.is_empty() || entry.plan_certificate.is_some() {
            return Err(r.invalid("witness_policy_plan.proposal"));
        }
        Ok((record, entry.proposal))
    })()
    .and_then(|pair| {
        r.finish()?;
        Ok(pair)
    });
    decoded.map_err(|e| {
        usage(
            format!("--plan is not a canonical witness-policy plan ({e})"),
            SET_EXAMPLE,
        )
    })
}

fn policy_date(
    args: &Args,
    book: &fa::Book,
    capability: &fa_policy::Capability,
) -> Result<DateDay, Fail> {
    if args.flag("--date").is_some() {
        return date_flag(args, DateDay(0));
    }
    let default_date = book
        .opening_date()
        .or_else(|| {
            book.periods(capability)
                .ok()
                .and_then(Result::ok)
                .and_then(|p| p.first().map(|p| p.start))
        })
        .unwrap_or(DateDay(0));
    date_flag(args, default_date)
}

fn anchors_json(record: &WitnessPolicyRecord) -> Json {
    let strings = |items: &[String]| Json::Arr(items.iter().map(s).collect());
    Json::Arr(
        record
            .anchors
            .iter()
            .map(|a| {
                obj(vec![
                    ("public_key", s(hex(&a.public_key))),
                    ("key_id", s(hex(&a.key_id()))),
                    ("label", s(&a.label)),
                    (
                        "purposes",
                        Json::Arr(
                            KeyPurpose::names_from_bits(a.purposes)
                                .into_iter()
                                .map(s)
                                .collect(),
                        ),
                    ),
                    ("kinds", strings(&kind_names(&a.document_kinds))),
                    ("party", a.signer_party.as_ref().map_or(Json::Null, s)),
                    (
                        "connector_scope",
                        a.connector_scope.as_ref().map_or(Json::Null, |scope| {
                            obj(vec![
                                ("connector", s(&scope.connector_name)),
                                ("kinds", strings(&kind_names(&scope.document_kinds))),
                                ("parties", strings(&scope.parties)),
                                ("accounts", strings(&scope.account_codes)),
                            ])
                        }),
                    ),
                ])
            })
            .collect(),
    )
}

fn admit_policy_read(
    book: &fa::Book,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<(), Fail> {
    let mut reach = Reach::whole_book(true);
    if let Some(seq) = known_at {
        reach.observes = Observes::At(seq);
    }
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| fa_policy::reach(capability, &reach, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

/// `fa checkpoint policy-set`: plan (`--dry-run [--plan-out <file>]`) or
/// activate (`--plan <file|-> --approval <vid> --approval <vid>`) a journaled
/// `WitnessPolicy` under dual Human control (`Op::RuleChange`, `policy-activate`).
pub(super) fn checkpoint_policy_set(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "checkpoint policy-set takes no positional arguments beyond `policy-set`",
            SET_EXAMPLE,
        ));
    }
    reject_flags(
        args,
        &["--state", "--previous", "--onto", "--out", "--as-known-at"],
        SET_EXAMPLE,
    )?;
    for flag in [
        "--quorum",
        "--reason",
        "--overlap-through",
        "--date",
        "--key",
        "--description",
        "--plan",
        "--plan-out",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("only one {flag}"), SET_EXAMPLE));
        }
    }
    let approval_flags = args.flag_all("--approval");
    let is_dry = args.switch("--dry-run") || args.flag("--plan-out").is_some();
    if is_dry && (args.flag("--plan").is_some() || !approval_flags.is_empty()) {
        return Err(usage(
            "--dry-run / --plan-out prepares a witness-policy activation plan and commits nothing",
            "commit with `fa checkpoint policy-set --plan <file> --approval <vid> --approval <vid> --grant rule_change`",
        ));
    }
    let from_plan = args.flag("--plan").is_some();
    if from_plan
        && (!args.flag_all("--witness").is_empty()
            || args.flag("--quorum").is_some()
            || args.flag("--reason").is_some()
            || args.flag("--overlap-through").is_some()
            || args.flag("--date").is_some()
            || args.flag("--key").is_some()
            || args.flag("--description").is_some())
    {
        return Err(usage(
            "--plan supplies the sealed witness policy and proposal; do not combine it with --witness, --quorum, --reason, --overlap-through, --date, --key, or --description",
            SET_EXAMPLE,
        ));
    }
    if let Some(plan_out) = args.flag("--plan-out")
        && (plan_out.is_empty() || plan_out == "-")
    {
        return Err(usage(
            "--plan-out names a new file; - is not an output file",
            SET_EXAMPLE,
        ));
    }

    // Never auto-grant `rule_change`: callers must hold it explicitly via
    // `--grant rule_change` or an issued Human token.
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let mut parsed: Option<(WitnessPolicyRecord, EntryPayload)> = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        if !is_dry {
            fa_policy::admit_direct_write(&capability)
                .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        }
        fa_policy::admit_class(
            &capability,
            &Intent {
                principal: who,
                trunk: true,
                op: Op::RuleChange,
                book: book.context().book_id,
                legs: &[],
            },
            EntryClass::POLICY_CONTROL,
        )
        .map_err(|d| Fail::Refusal(fa_journal::policy::refusal(&d)))?;
        if !from_plan {
            admit_policy_read(book, &capability, None)?;
        } else {
            book.admit_current(&capability)??;
        }
        if let Some(plan_out) = args.flag("--plan-out")
            && std::fs::symlink_metadata(ctx.files.resolve(plan_out)).is_ok()
        {
            return Err(usage(
                format!("plan file {plan_out} already exists; an existing path is never overwritten"),
                "choose a new --plan-out path",
            ));
        }

        let (record, proposal) = if let Some(plan_path) = args.flag("--plan") {
            let bytes = read_plan_bytes(
                &ctx.files,
                plan_path,
                PLAN_DOMAIN,
                "witness policy activation",
            )?;
            decode_plan(&bytes)?
        } else {
            let witness_specs = args.flag_all("--witness");
            if witness_specs.is_empty() {
                return Err(usage(
                    "checkpoint policy-set requires at least one --witness <64-hex-pubkey>:<label>",
                    SET_EXAMPLE,
                ));
            }
            let mut anchors = Vec::with_capacity(witness_specs.len());
            for spec in witness_specs {
                anchors.push(parse_witness_spec(spec)?);
            }
            let quorum_raw = args.require(
                "--quorum",
                "required distinct checkpoint_witness count (0 when no checkpoint_witness anchors, else 1..=63)",
            )?;
            let quorum = quorum_raw.parse::<u16>().map_err(|_| {
                usage(
                    format!("--quorum `{quorum_raw}` is not an unsigned integer"),
                    SET_EXAMPLE,
                )
            })?;
            let reason = args.require("--reason", "trimmed justification for this witness policy")?;
            let overlap_through_seq = match args.flag("--overlap-through") {
                None => None,
                Some(raw) => {
                    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(usage(
                            "--overlap-through requires a canonical unsigned commit sequence",
                            SET_EXAMPLE,
                        ));
                    }
                    let seq = raw.parse::<u64>().map_err(|_| {
                        usage(
                            "--overlap-through requires a valid 64-bit commit sequence",
                            SET_EXAMPLE,
                        )
                    })?;
                    Some(CommitSeq(seq))
                }
            };
            let current: Option<ActiveWitnessPolicy> = book.current_witness_policy(&capability)??;
            let (generation, previous_policy_oid) = match &current {
                None => (0u32, None),
                Some(active) => (
                    active
                        .record
                        .generation
                        .checked_add(1)
                        .ok_or_else(|| usage("witness policy generation overflow", SET_EXAMPLE))?,
                    Some(Oid(active.policy_digest)),
                ),
            };
            let record = WitnessPolicyRecord::new(
                book.context().book_id,
                generation,
                previous_policy_oid,
                quorum,
                anchors,
                overlap_through_seq,
                reason,
            );
            if let Err(why) = record.validate() {
                return Err(usage(format!("witness policy is invalid: {why}"), SET_EXAMPLE));
            }
            if let Err(why) = record.check(generation, current.as_ref()) {
                return Err(usage(
                    format!("witness policy transition is invalid: {why}"),
                    SET_EXAMPLE,
                ));
            }
            let publisher_key_id = fa::signer_key_id(&book.checkpoint_public_key());
            for anchor in &record.anchors {
                if let Err(why) = fa::check_ed25519_public_key(&anchor.public_key) {
                    return Err(usage(
                        format!(
                            "witness anchor `{}` has an untrustable Ed25519 public key: {why}",
                            anchor.label
                        ),
                        SET_EXAMPLE,
                    ));
                }
                if anchor.key_id() == publisher_key_id {
                    return Err(usage(
                        format!(
                            "witness anchor `{}` cannot reuse the book's own checkpoint publisher key",
                            anchor.label
                        ),
                        SET_EXAMPLE,
                    ));
                }
            }
            let policy_digest = record
                .policy_digest()
                .map_err(|e| Fail::Internal(format!("witness policy digest: {e}")))?;
            let date = policy_date(args, book, &capability)?;
            let default_key = format!("witness-policy:gen:{generation}:{}", &hex(&policy_digest)[..16]);
            let key = args
                .flag("--key")
                .map_or_else(|| default_key.into_bytes(), |k| k.as_bytes().to_vec());
            let default_desc = format!(
                "activate witness policy generation {generation} (quorum {}-of-{} checkpoint witnesses; {} total anchors){}",
                record.quorum,
                record.checkpoint_witness_count(),
                record.anchors.len(),
                format_anchors_human(&record).replace('\n', "; ")
            );
            let desc_text = args.flag("--description").unwrap_or(&default_desc);
            let description = book.seal_text(desc_text)?;
            let proposal = book
                .prepare_witness_policy(&capability, who, &record, date, &key, description)??;
            (record, proposal)
        };
        parsed = Some((record, proposal));
        Ok(())
    })?;

    let (record, proposal) = parsed.ok_or_else(|| {
        Fail::Internal("witness policy activation plan missing after admission".into())
    })?;
    let policy_digest = record
        .policy_digest()
        .map_err(|e| Fail::Internal(format!("witness policy digest: {e}")))?;
    let digest = proposal
        .proposal_digest()
        .map_err(|e| Fail::Internal(format!("witness policy proposal digest: {e}")))?;

    if is_dry {
        let plan_bytes = encode_plan(&record, &proposal)?;
        let plan_out = args.flag("--plan-out");
        if let Some(path) = plan_out {
            write_post_plan(&ctx.files, path, &plan_bytes)?;
        }
        ctx.out.at_book(&book)?;
        let policy_hex = hex(&policy_digest);
        let digest_hex = hex(&digest);
        ctx.out.event(
            "witness_policy_planned",
            vec![
                ("generation", Json::Int(i128::from(record.generation))),
                ("quorum", Json::Int(i128::from(record.quorum))),
                ("anchor_count", Json::Int(record.anchors.len() as i128)),
                ("policy_digest", s(&policy_hex)),
                (
                    "previous_policy_oid",
                    record
                        .previous_policy_oid
                        .map_or(Json::Null, |oid| s(hex(&oid.0))),
                ),
                (
                    "overlap_through_seq",
                    record
                        .overlap_through_seq
                        .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
                ),
                ("proposal_digest", s(&digest_hex)),
                ("anchors", anchors_json(&record)),
                ("bytes", s(hex(&plan_bytes))),
                ("plan", plan_out.map_or(Json::Null, s)),
            ],
            &format!(
                "Planned witness policy generation {} (v{}, quorum {}-of-{} checkpoint witnesses, {} total anchor(s), policy {}); two independent Human approvers bind proposal {digest_hex}.{}",
                record.generation,
                record.wire_version(),
                record.quorum,
                record.checkpoint_witness_count(),
                record.anchors.len(),
                policy_hex,
                format_anchors_human(&record),
            ),
        );
        return Ok(());
    }

    let approvals = approval_flags
        .iter()
        .map(|v| {
            Ok(ApprovalRef {
                approval_vid: parse_vid_arg(v, "--approval")?,
                approved_digest: digest,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let activated =
        book.activate_witness_policy(capability, record.clone(), proposal, approvals)??;
    ctx.out.at_book(&book)?;
    let policy_hex = hex(&activated.policy_digest);
    let entry_hex = format!("{:032x}", activated.control_entry.0);
    ctx.out.event(
        "witness_policy_activated",
        vec![
            ("generation", Json::Int(i128::from(activated.generation))),
            ("quorum", Json::Int(i128::from(activated.quorum))),
            ("anchor_count", Json::Int(activated.anchor_count as i128)),
            ("policy_digest", s(&policy_hex)),
            (
                "previous_policy_oid",
                record
                    .previous_policy_oid
                    .map_or(Json::Null, |oid| s(hex(&oid.0))),
            ),
            (
                "overlap_through_seq",
                record
                    .overlap_through_seq
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            ("anchors", anchors_json(&record)),
            ("canonical_bytes", s(hex(&activated.canonical_bytes))),
            ("control_entry", s(&entry_hex)),
            (
                "recorded_at",
                Json::Int(i128::from(activated.recorded_at.0)),
            ),
            (
                "security_policy_epoch",
                Json::Int(i128::from(activated.security_policy_epoch)),
            ),
            ("already_recorded", Json::Bool(activated.already_recorded)),
        ],
        &format!(
            "Witness policy generation {} (v{}, quorum {}-of-{} checkpoint witnesses, {} total anchor(s), policy {policy_hex}) {} at sequence {} (entry {entry_hex}).{}",
            activated.generation,
            record.wire_version(),
            activated.quorum,
            record.checkpoint_witness_count(),
            activated.anchor_count,
            if activated.already_recorded {
                "already recorded"
            } else {
                "activated"
            },
            activated.recorded_at.0,
            format_anchors_human(&record),
        ),
    );
    Ok(())
}

/// `fa checkpoint policy-show [--as-known-at HEAD|<seq>] [--out <new-file>]`:
/// Doctrine-8 capability-admitted read of the active journaled `WitnessPolicy`.
pub(super) fn checkpoint_policy_show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "checkpoint policy-show takes no positional arguments beyond `policy-show`",
            SHOW_EXAMPLE,
        ));
    }
    reject_flags(
        args,
        &[
            "--key",
            "--state",
            "--previous",
            "--onto",
            "--witness",
            "--quorum",
            "--reason",
            "--overlap-through",
            "--date",
            "--description",
            "--plan",
            "--plan-out",
            "--approval",
            "--dry-run",
        ],
        SHOW_EXAMPLE,
    )?;
    for flag in ["--as-known-at", "--out"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("only one {flag}"), SHOW_EXAMPLE));
        }
    }
    let out_path = args.flag("--out");
    if let Some(out) = out_path
        && (out.is_empty() || out == "-")
    {
        return Err(usage(
            "--out names a new file; - is not an output file",
            SHOW_EXAMPLE,
        ));
    }
    let known_at = match args.flag("--as-known-at") {
        None | Some("HEAD") => None,
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(usage(
                    "--as-known-at requires HEAD or a recorded commit sequence",
                    SHOW_EXAMPLE,
                ));
            }
            let seq = raw.parse::<u64>().map_err(|_| {
                usage(
                    "--as-known-at requires HEAD or a recorded commit sequence",
                    SHOW_EXAMPLE,
                )
            })?;
            Some(CommitSeq(seq))
        }
    };
    let capability = ctx.capability(args, &["read"])?;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_policy_read(book, &capability, known_at)?;
        if let Some(out) = out_path
            && std::fs::symlink_metadata(ctx.files.resolve(out)).is_ok()
        {
            return Err(usage(
                format!(
                    "witness policy file {out} already exists; an existing path is never overwritten"
                ),
                "choose a new --out path",
            ));
        }
        Ok(())
    })?;
    let active = match known_at {
        Some(seq) => book.witness_policy_at(&capability, seq)??,
        None => book.current_witness_policy(&capability)??,
    };
    if let Some(out) = out_path {
        let Some(ref policy) = active else {
            return Err(usage(
                "no active witness policy at the selected coordinate to write to --out",
                "activate a witness policy with `fa checkpoint policy-set` first",
            ));
        };
        write_new_output_file(
            &ctx.files,
            out,
            &policy.canonical_bytes,
            "witness policy",
            "--out",
        )?;
    }
    match known_at {
        Some(seq) => ctx.out.at_prefix(&book, seq),
        None => ctx.out.at_book(&book)?,
    }
    match active {
        None => {
            ctx.out.event(
                "witness_policy_detail",
                vec![
                    ("found", Json::Bool(false)),
                    ("generation", Json::Null),
                    ("quorum", Json::Null),
                    ("anchor_count", Json::Null),
                    ("policy_digest", Json::Null),
                    ("previous_policy_oid", Json::Null),
                    ("overlap_through_seq", Json::Null),
                    ("justification", Json::Null),
                    ("anchors", Json::Arr(Vec::new())),
                    ("canonical_bytes", Json::Null),
                    ("control_entry", Json::Null),
                    ("recorded_at", Json::Null),
                    ("out", Json::Null),
                ],
                "No witness policy is active at this coordinate.",
            );
        }
        Some(policy) => {
            let policy_hex = hex(&policy.policy_digest);
            let entry_hex = format!("{:032x}", policy.control_entry.0);
            ctx.out.event(
                "witness_policy_detail",
                vec![
                    ("found", Json::Bool(true)),
                    ("generation", Json::Int(i128::from(policy.record.generation))),
                    ("quorum", Json::Int(i128::from(policy.record.quorum))),
                    (
                        "anchor_count",
                        Json::Int(policy.record.anchors.len() as i128),
                    ),
                    ("policy_digest", s(&policy_hex)),
                    (
                        "previous_policy_oid",
                        policy
                            .record
                            .previous_policy_oid
                            .map_or(Json::Null, |oid| s(hex(&oid.0))),
                    ),
                    (
                        "overlap_through_seq",
                        policy
                            .record
                            .overlap_through_seq
                            .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
                    ),
                    ("justification", s(&policy.record.justification)),
                    ("anchors", anchors_json(&policy.record)),
                    ("canonical_bytes", s(hex(&policy.canonical_bytes))),
                    ("control_entry", s(&entry_hex)),
                    ("recorded_at", Json::Int(i128::from(policy.recorded_at.0))),
                    ("out", out_path.map_or(Json::Null, s)),
                ],
                &format!(
                    "Witness policy generation {} (v{}, quorum {}-of-{} checkpoint witnesses, {} total anchor(s), policy {policy_hex}, recorded at {}){}.{}",
                    policy.record.generation,
                    policy.record.wire_version(),
                    policy.record.quorum,
                    policy.record.checkpoint_witness_count(),
                    policy.record.anchors.len(),
                    policy.recorded_at.0,
                    out_path.map_or_else(String::new, |p| format!(" written to {p}")),
                    format_anchors_human(&policy.record),
                ),
            );
        }
    }
    Ok(())
}
