//! A purchase allocation comes only from an independently reviewed group
//! Workpaper. Its supporting document, upload and review must already exist
//! at the requested group prefix, even when replayed after custody transfers.

use std::collections::BTreeSet;

use asupersync::fs::Vfs;
use fa_journal::attestation::{Subject, review_vid};
use fa_journal::custody::{custody_chain_at, custody_vid};
use fa_journal::evidence::{document_vid, verify_row};
use fa_journal::{
    AttestationClaim, CustodyBody, Document, DocumentRead, KernelError, Refusal,
    UnitEvolutionState, read_unit_evolution_at,
};
use fa_model::json::{self, Json};
use fa_model::{Id128, IntakeSource, Oid};
use fa_money::Amount;
use fa_policy::{Capability, Observes, Profile, Reach};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::statement_definition::original;
use crate::{AsyncBook, Outcome};

const MAX_BYTES: u64 = 1 << 20;
const MAX_COMPONENTS: usize = 1024;

/// The reviewed purchase allocation and its provenance in the reporting book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeAcquisition {
    pub document: Oid,
    pub evidence: Oid,
    pub reviewer: VId,
    pub reviewed_at: CommitSeq,
    pub uploaded_at: CommitSeq,
    pub parent: String,
    pub subsidiary: String,
    pub parent_book_id: Id128,
    pub subsidiary_book_id: Id128,
    pub acquired_on: DateDay,
    pub investment_account: String,
    pub consideration: Amount,
    pub historical_capital: Amount,
    pub components: Vec<NativeAcquisitionComponent>,
}

/// A signed fair value adjustment in the account's natural direction, or goodwill.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeAcquisitionComponent {
    pub kind: String,
    pub account: String,
    pub amount: Amount,
}

fn invalid(detail: &str) -> Refusal {
    super::super::refusal(
        detail,
        "upload the supporting document and fa:acquisition:v1 Workpaper in the group book, then have an independent Human run fa document attest review <workpaper> --against <evidence> before the selected group prefix",
    )
}

fn text<'a>(obj: &'a Json, key: &str) -> Result<&'a str, Refusal> {
    obj.get(key)
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty() && s.trim() == *s && !s.contains(char::is_control))
        .ok_or_else(|| invalid(&format!("invalid or missing acquisition {key}")))
}

// Apply the LegalEntity and Account declaration limits before retaining any
// names across a batch of Workpapers.
fn code<'a>(obj: &'a Json, key: &str, max_bytes: usize) -> Result<&'a str, Refusal> {
    let value = text(obj, key)?;
    if value.len() > max_bytes {
        return Err(invalid(&format!(
            "acquisition {key} exceeds its code limit"
        )));
    }
    Ok(value)
}

fn hex<const N: usize>(value: &str) -> Result<[u8; N], Refusal> {
    let bad = || invalid("expected a fixed-width lowercase hexadecimal acquisition identifier");
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(bad());
    }
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(bytes)
}

struct Provenance {
    document: Oid,
    evidence: Oid,
    reviewer: VId,
    reviewed_at: CommitSeq,
    uploaded_at: CommitSeq,
}

fn parse(
    bytes: &[u8],
    group: Id128,
    evolution: &UnitEvolutionState,
    provenance: Provenance,
) -> Result<NativeAcquisition, Refusal> {
    let root = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| json::parse(s).ok())
        .ok_or_else(|| invalid("invalid acquisition Workpaper JSON"))?;
    // Every mandatory key is read below. The JSON reader rejects duplicate
    // decoded names, so an exact field count also excludes unknown fields.
    if !matches!(&root, Json::Obj(fields) if fields.len() == 13)
        || text(&root, "format")? != "fa:acquisition:v1"
        || root.get("ownership_bps") != Some(&Json::Int(10_000))
    {
        return Err(invalid(
            "expected a wholly owned fa:acquisition:v1 Workpaper with exactly the declared fields",
        ));
    }
    let parent = code(&root, "parent", 32)?;
    let subsidiary = code(&root, "subsidiary", 32)?;
    let parent_book_id = Id128(hex(text(&root, "parent_book_id")?)?);
    let subsidiary_book_id = Id128(hex(text(&root, "subsidiary_book_id")?)?);
    if group != Id128(hex(text(&root, "group_book_id")?)?)
        || parent == subsidiary
        || parent_book_id == subsidiary_book_id
        || group == parent_book_id
        || group == subsidiary_book_id
    {
        return Err(invalid(
            "acquisition requires this group and two distinct member books",
        ));
    }
    if Oid(hex(text(&root, "evidence")?)?) != provenance.evidence
        || provenance.evidence == provenance.document
    {
        return Err(invalid(
            "the acquisition review must cite the exact, distinct supporting document named by the Workpaper",
        ));
    }
    let acquired_on = DateDay::parse(text(&root, "acquired_on")?)
        .map_err(|_| invalid("invalid acquisition date"))?;
    let investment_account = code(&root, "investment_account", 64)?;
    let money = |obj: &Json, key: &str| {
        evolution
            .parse_amount_on(text(obj, key)?, acquired_on)
            .map_err(|_| invalid(&format!("invalid acquisition {key} amount")))
    };
    let consideration = money(&root, "consideration")?;
    let historical_capital = money(&root, "historical_capital")?;
    if consideration.mantissa <= 0 || historical_capital.unit != consideration.unit {
        return Err(invalid(
            "acquisition requires positive consideration and a single currency",
        ));
    }
    let rows = root
        .get("components")
        .and_then(Json::as_arr)
        .filter(|rows| rows.len() <= MAX_COMPONENTS)
        .ok_or_else(|| invalid("acquisition requires a bounded components array"))?;
    let mut components = Vec::with_capacity(rows.len());
    let mut accounts = BTreeSet::new();
    let mut goodwill = false;
    for row in rows {
        let kind = text(row, "kind")?;
        let account = code(row, "account", 64)?;
        let amount = money(row, "amount")?;
        if !matches!(row, Json::Obj(fields) if fields.len() == 3)
            || !matches!(kind, "asset" | "liability" | "goodwill")
            || amount.unit != consideration.unit
            || amount.mantissa == 0
            || (kind == "goodwill" && (goodwill || amount.mantissa < 0))
            || !accounts.insert(account)
        {
            return Err(invalid(
                "expected distinct, nonzero acquisition adjustments in one currency and at most one positive goodwill amount",
            ));
        }
        goodwill |= kind == "goodwill";
        components.push(NativeAcquisitionComponent {
            kind: kind.into(),
            account: account.into(),
            amount,
        });
    }
    Ok(NativeAcquisition {
        document: provenance.document,
        evidence: provenance.evidence,
        reviewer: provenance.reviewer,
        reviewed_at: provenance.reviewed_at,
        uploaded_at: provenance.uploaded_at,
        parent: parent.into(),
        subsidiary: subsidiary.into(),
        parent_book_id,
        subsidiary_book_id,
        acquired_on,
        investment_account: investment_account.into(),
        consideration,
        historical_capital,
        components,
    })
}

// A transfer advances the Document row's creation sequence. Anchor intake to
// the first custody event and compare immutable metadata at all three points.
fn receipt_at<V: Vfs + Clone>(
    db: &Database<V>,
    group: Id128,
    at: CommitSeq,
    oid: Oid,
    retained: &Document,
) -> Outcome<CommitSeq> {
    let Some(receipt) = db
        .vertex_at(custody_vid(group, &oid, 0), at)
        .map_err(KernelError::from)?
    else {
        return Ok(Err(invalid(
            "acquisition document lacks a custody receipt at the selected group prefix",
        )));
    };
    let intake = receipt.created_at;
    let vid = document_vid(&oid);
    let (Some(birth), Some(pinned)) = (
        db.vertex_at(vid, intake).map_err(KernelError::from)?,
        db.vertex_at(vid, at).map_err(KernelError::from)?,
    ) else {
        return Ok(Err(invalid("acquisition document history is incomplete")));
    };
    if birth.created_at != intake || !original(db, &receipt)? || !original(db, &birth)? {
        return Ok(Err(invalid(
            "acquisition document requires an immutable original intake",
        )));
    }
    let policy = EvidencePolicy::embedded()?;
    let original = verify_row(&birth, &policy).map_err(KernelError::Corrupt)?;
    if original.book_id != group
        || original.oid() != oid
        || original != verify_row(&pinned, &policy).map_err(KernelError::Corrupt)?
        || fa_journal::document_record(db, &oid)?.as_ref() != Some(&original)
        || retained.book_id != group
        || retained.oid() != oid
        || retained.retrieved_by != original.retrieved_by
        || retained.grade != original.grade
        || retained.mime != original.mime
    {
        return Ok(Err(invalid(
            "acquisition document differs from its original intake",
        )));
    }
    let chain = custody_chain_at(db, &oid, intake)?;
    let [(event, recorded)] = chain.as_slice() else {
        return Ok(Err(invalid(
            "acquisition document requires a unique initial receipt",
        )));
    };
    let uploader = original.retrieved_by;
    let expected = CustodyBody::Receipt {
        source: IntakeSource::Upload {
            principal: uploader,
        },
        received_by: uploader,
        digest_at_receipt: original.doc_commit,
        run_ref: None,
    };
    if *recorded != intake
        || event.book_id != group
        || event.document_oid != oid
        || event.index != 0
        || event.body != expected
    {
        return Ok(Err(invalid(
            "acquisition document does not match its original upload receipt",
        )));
    }
    Ok(Ok(intake))
}

fn review_at<V: Vfs + Clone>(
    db: &Database<V>,
    group: Id128,
    at: CommitSeq,
    document: Oid,
    uploader: VId,
    uploaded_at: CommitSeq,
) -> Outcome<Provenance> {
    let vid = review_vid(group, &document);
    let Some(row) = db.vertex_at(vid, at).map_err(KernelError::from)? else {
        return Ok(Err(invalid(
            "acquisition Workpaper has no independent review at the selected group prefix",
        )));
    };
    // read_attestation verifies the full envelope at head. Require the exact
    // original row at the requested prefix before relying on that verification.
    if !original(db, &row)? || db.vertex(vid).map_err(KernelError::from)?.as_ref() != Some(&row) {
        return Ok(Err(invalid(
            "acquisition Workpaper review changed after publication",
        )));
    }
    let Some((stored, reviewed_at)) = fa_journal::read_attestation(db, vid)? else {
        return Ok(Err(invalid("acquisition Workpaper review is missing")));
    };
    let review = stored.attestation;
    let AttestationClaim::Reviewed { against } = review.claim else {
        return Ok(Err(invalid("acquisition requires a Reviewed attestation")));
    };
    let [evidence] = against.as_slice() else {
        return Ok(Err(invalid(
            "acquisition review must be against exactly one supporting document",
        )));
    };
    if reviewed_at <= uploaded_at
        || reviewed_at > at
        || review.book_id != group
        || review.subject != Subject::Document(document)
        || stored.binding.profile != Profile::Human
        || review.principal == uploader
    {
        return Ok(Err(invalid(
            "acquisition Workpaper requires a subsequent independent Human review at the selected group prefix",
        )));
    }
    Ok(Ok(Provenance {
        document,
        evidence: *evidence,
        reviewer: review.principal,
        reviewed_at,
        uploaded_at,
    }))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    async fn acquisition_document(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        at: CommitSeq,
        oid: Oid,
        workpaper: bool,
    ) -> Outcome<(Document, CommitSeq)> {
        let exists = self.query(cx, |db, _| {
            Ok(db
                .vertex_at(document_vid(&oid), at)
                .map_err(KernelError::from)?
                .is_some())
        })?;
        if !exists {
            return Ok(Err(invalid(
                "acquisition document is absent at the selected group prefix",
            )));
        }
        let policy = EvidencePolicy::embedded()?;
        let reach = Reach {
            observes: Observes::At(at),
            ..Reach::whole_book(true)
        };
        let query = cx.query();
        let read = query
            .with_restriction_async(fa_journal::redaction::read_document_for_with(
                &mut self.db,
                cx,
                &self.context,
                capability,
                &reach,
                &self.blobs,
                oid,
                |record| {
                    if !workpaper
                        && !policy
                            .kind_by_name("Contract")
                            .is_some_and(|k| k.tag == record.kind)
                    {
                        return Err(invalid(
                            "acquisition evidence must be the retained purchase Contract",
                        ));
                    }
                    if workpaper
                        && (!policy
                            .kind_by_name("Workpaper")
                            .is_some_and(|k| k.tag == record.kind)
                            || !matches!(
                                record.mime.as_str(),
                                "application/json"
                                    | "application/vnd.frankenaccounting.acquisition.v1+json"
                            )
                            || record.size > MAX_BYTES)
                    {
                        return Err(invalid(
                            "acquisition requires a JSON Workpaper of at most 1 MiB",
                        ));
                    }
                    Ok(())
                },
            ))
            .await?;
        if let Err(refusal) =
            self.admit_functional_report(cx, capability.holder(), capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        let retained = match read {
            Ok(DocumentRead::Full(doc)) => doc,
            Ok(DocumentRead::Redacted(_)) => {
                return Ok(Err(invalid(
                    "acquisition requires complete, unredacted evidence",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.query(cx, |db, book| {
            Ok(receipt_at(db, book.book_id, at, oid, &retained)?.map(|seq| (retained, seq)))
        })
    }

    /// The caller prepares report history and fixes the group prefix first.
    pub(super) async fn read_acquisition(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        at: CommitSeq,
        document: Oid,
    ) -> Outcome<NativeAcquisition> {
        let (paper, uploaded_at) = match self
            .acquisition_document(cx, capability, at, document, true)
            .await?
        {
            Ok(pair) => pair,
            Err(r) => return Ok(Err(r)),
        };
        let (provenance, evolution) = match self.query(cx, |db, book| {
            let provenance = match review_at(
                db,
                book.book_id,
                at,
                document,
                paper.retrieved_by,
                uploaded_at,
            )? {
                Ok(provenance) => provenance,
                Err(r) => return Ok(Err(r)),
            };
            let evolution = read_unit_evolution_at(db, book.book_id, &book.units, at)?;
            Ok(Ok((provenance, evolution)))
        })? {
            Ok(pair) => pair,
            Err(r) => return Ok(Err(r)),
        };
        let acquisition = match parse(&paper.bytes, paper.book_id, &evolution, provenance) {
            Ok(acquisition) => acquisition,
            Err(r) => return Ok(Err(r)),
        };
        drop(paper);
        // Follow a citation only after both the review and the Workpaper
        // independently identify it. The evidence had to predate the upload.
        match self
            .acquisition_document(cx, capability, at, acquisition.evidence, false)
            .await?
        {
            Ok((_, received)) if received < uploaded_at => Ok(Ok(acquisition)),
            Ok(_) => Ok(Err(invalid(
                "acquisition evidence must predate the Workpaper upload",
            ))),
            Err(r) => Ok(Err(r)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use fa_journal::UnitVersionCutoverRecord;
    use fa_model::ScaleConversionLaw;
    use fa_money::{Unit, UnitRegistry};

    use super::*;

    const PAPER: &str = r#"{
        "format":"fa:acquisition:v1", "group_book_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "parent":"P", "parent_book_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "subsidiary":"S", "subsidiary_book_id":"cccccccccccccccccccccccccccccccc",
        "ownership_bps":10000, "acquired_on":"2026-03-15", "investment_account":"1500",
        "evidence":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "consideration":"125.00 USD", "historical_capital":"100.00 USD",
        "components":[
            {"kind":"asset","account":"1800","amount":"16.00 USD"},
            {"kind":"liability","account":"2100","amount":"-7.00 USD"},
            {"kind":"goodwill","account":"1900","amount":"2.00 USD"}
        ]
    }"#;

    fn genesis_evolution() -> UnitEvolutionState {
        UnitEvolutionState {
            units: UnitRegistry::embedded().unwrap(),
            cutovers: BTreeMap::new(),
            predecessor_of: BTreeMap::new(),
            added_by: BTreeMap::new(),
        }
    }

    fn decode(input: &str) -> Result<NativeAcquisition, Refusal> {
        decode_with(input, &genesis_evolution())
    }

    fn decode_with(
        input: &str,
        evolution: &UnitEvolutionState,
    ) -> Result<NativeAcquisition, Refusal> {
        parse(
            input.as_bytes(),
            Id128([0xaa; 16]),
            evolution,
            Provenance {
                document: Oid([0xee; 32]),
                evidence: Oid([0xdd; 32]),
                reviewer: VId(7),
                reviewed_at: CommitSeq(21),
                uploaded_at: CommitSeq(20),
            },
        )
    }

    #[test]
    fn exact_money_and_signed_adjustments_come_from_the_reviewed_document() {
        let acquisition = decode(PAPER).unwrap();
        assert_eq!(acquisition.consideration.mantissa, 12_500);
        assert_eq!(acquisition.historical_capital.mantissa, 10_000);
        assert_eq!(acquisition.components[1].amount.mantissa, -700);
        assert_eq!(acquisition.components[2].amount.mantissa, 200);
        assert_eq!(acquisition.evidence, Oid([0xdd; 32]));
    }

    #[test]
    fn acquisition_amounts_resolve_against_unit_evolution_on_acquired_on() {
        let mut units = UnitRegistry::embedded().unwrap();
        let eur_v0 = units.lookup("EUR").unwrap();
        let base = units.get(eur_v0).unwrap().clone();
        let eur_v1 = units
            .register(Unit {
                code: base.code.clone(),
                scale: 4,
                version: 1,
                kind: base.kind,
                rounding_default: base.rounding_default,
            })
            .unwrap();
        let cutover = UnitVersionCutoverRecord {
            previous_unit_id: eur_v0,
            previous_code: base.code,
            previous_version: base.version,
            previous_scale: base.scale,
            successor_unit_id: eur_v1,
            successor_version: 1,
            successor_scale: 4,
            effective_from: DateDay::from_ymd(2026, 4, 1).unwrap(),
            law: ScaleConversionLaw::ExactPowerOfTen,
            control_entry: VId(9),
            recorded_at: CommitSeq(12),
        };
        let evolution = UnitEvolutionState {
            units,
            cutovers: BTreeMap::from([(eur_v0, cutover)]),
            predecessor_of: BTreeMap::from([(eur_v1, eur_v0)]),
            added_by: BTreeMap::from([(eur_v1, (VId(9), CommitSeq(12)))]),
        };

        let pre_cutover = PAPER.replace(" USD", " EUR");
        let parsed_pre = decode_with(&pre_cutover, &evolution).unwrap();
        assert_eq!(parsed_pre.consideration, Amount::new(eur_v0, 12_500));
        assert_eq!(parsed_pre.components[1].amount, Amount::new(eur_v0, -700));
        assert!(
            decode_with(
                &pre_cutover.replace("125.00 EUR", "125.1234 EUR"),
                &evolution,
            )
            .is_err(),
            "4-decimal amount must fail before 2026-04-01 cutover"
        );

        let post_cutover = r#"{
            "format":"fa:acquisition:v1", "group_book_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "parent":"P", "parent_book_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "subsidiary":"S", "subsidiary_book_id":"cccccccccccccccccccccccccccccccc",
            "ownership_bps":10000, "acquired_on":"2026-04-10", "investment_account":"1500",
            "evidence":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "consideration":"125.1234 EUR", "historical_capital":"100.0000 EUR",
            "components":[
                {"kind":"asset","account":"1800","amount":"16.1234 EUR"},
                {"kind":"liability","account":"2100","amount":"-7.0005 EUR"},
                {"kind":"goodwill","account":"1900","amount":"1.9995 EUR"}
            ]
        }"#;
        let parsed_post = decode_with(post_cutover, &evolution).unwrap();
        assert_eq!(parsed_post.consideration, Amount::new(eur_v1, 1_251_234));
        assert_eq!(
            parsed_post.historical_capital,
            Amount::new(eur_v1, 1_000_000)
        );
        assert_eq!(
            parsed_post.components[1].amount,
            Amount::new(eur_v1, -70_005)
        );
    }

    #[test]
    fn mismatched_identity_or_ambiguous_or_unsupported_allocations_are_refused() {
        for (original, changed) in [
            ("aaaaaaaa", "aaaaaaaa1"),
            ("aaaaaaaa", "eeeeeeee"),
            ("bbbbbbbb", "cccccccc"),
            ("dddddddd", "eeeeeeee"),
            ("10000", "9000"),
            ("2026-03-15", "2026-02-29"),
            ("125.00 USD", "125.001 USD"),
            ("-7.00 USD", "7.00 EUR"),
            ("2.00 USD", "-2.00 USD"),
            ("1900", "1800"),
            ("liability", "gain"),
            ("asset", "goodwill"),
            (r#""P""#, r#""P","parent":"S""#),
            (r#""1800""#, r#""1800","ignored":1"#),
            (r#""1500""#, r#""1500","ignored":1"#),
        ] {
            assert!(
                decode(&PAPER.replace(original, changed)).is_err(),
                "{original} => {changed}"
            );
        }
    }
}
