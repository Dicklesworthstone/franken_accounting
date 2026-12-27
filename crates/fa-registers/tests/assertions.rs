//! Balance assertions recorded as attestations (fa-g21 part 2; plan §9.4),
//! against the real in-memory substrate.
//!
//! A `RegisterEquals` claim is recorded only when it is exactly what the
//! book evaluates for its cell at its own sequence; it stays true forever
//! (a later entry is drift at head, not falsity); every recording refusal
//! is planted; a claim written outside the recorder is caught where it is
//! relied on. The seeded test compares every recorded claim's value with a
//! literal model: the running debit-minus-credit sum of the legs the test
//! itself committed to the cell, snapshotted at each commit sequence. Each
//! step logs what the kernel decided (`cargo test -- --nocapture`).
//!
//! No-claim boundary: a recorded assertion proves the book's fold at that
//! sequence equals the stated value; it says nothing about whether the bank
//! statement it cites is genuine.

use std::collections::BTreeMap;

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::attestation::{
    Attestation, AttestationClaim, CapabilityBinding, ClosingBalanceClaim, RegisterEqualsClaim,
    Subject, read_attestation,
};
use fa_journal::evidence::{Document, add_document};
use fa_journal::genesis::LegalEntitySpec;
use fa_journal::*;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128, LegPayload, Oid, Pending,
    PeriodRef, ScaleConversionLaw, SealKey, SymbolTable,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_registers::RegisterError;
use fa_registers::assertion::{
    assertion_holds, claim_of, record_closing_balance, record_register_equals,
};
use fa_registers::entity::{EntityCellKey, RegisterEquals, closing_balance, register_equals};
use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodTransition};
use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

#[allow(clippy::duplicate_mod)]
#[path = "../../fa-journal/tests/support/foreign_money.rs"]
mod foreign_money;

const PREPARER: VId = VId(7);
const CONTROLLER: VId = VId(8);
const SECOND_CONTROLLER: VId = VId(9);

struct Book {
    runtime: Runtime,
    root: Cx,
    db: Database<MemVfs>,
    book: BookContext,
    /// The unit of the book's two accounts: USD, the base, unless the book
    /// was made with [`book_in`].
    unit: UnitId,
    cash: VId,
    revenue: VId,
    march: String,
    statement: EvidenceRef,
}

impl Book {
    fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    fn head(&self) -> CommitSeq {
        self.db.frontier().expect("frontier")
    }

    /// Post `cents` debit to cash, credit to revenue, citing the statement.
    fn post(&mut self, key: &[u8], cents: i128) -> Posted {
        self.post_on(DateDay::from_ymd(2026, 3, 15).unwrap(), key, cents)
    }

    /// [`Self::post`] on `day`; negative `cents` credit cash instead.
    fn post_on(&mut self, day: DateDay, key: &[u8], cents: i128) -> Posted {
        self.post_as(day, key, cents, EntryClass::ORIGINAL, None)
    }

    /// [`Self::post_on`] as `class`, in the period named `special` when given.
    fn post_as(
        &mut self,
        day: DateDay,
        key: &[u8],
        cents: i128,
        class: EntryClass,
        special: Option<&str>,
    ) -> Posted {
        let (cash, revenue) = if cents < 0 {
            (Side::Credit, Side::Debit)
        } else {
            (Side::Debit, Side::Credit)
        };
        let amount = Amount::new(self.unit, cents.abs());
        let legs = vec![
            LegPayload::simple(cash, self.cash, amount),
            LegPayload::simple(revenue, self.revenue, amount),
        ];
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: day,
            document_date: None,
            description: Erasable::seal(
                &"receipt".to_string(),
                None,
                &self.book.seal_key,
                [3; 32],
                [3; 24],
            ),
            effective_period: special.map(|code| PeriodRef {
                calendar: self.book.calendar.id.clone(),
                code: code.into(),
            }),
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: PREPARER,
            session_ref: None,
            evidence: vec![self.statement],
            supersession: Vec::new(),
            pending: (class == EntryClass::PENDING).then_some(Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let ctx = self.ctx();
        let (db, book) = (&mut self.db, &self.book);
        self.runtime
            .block_on(async move {
                let req = PostRequest {
                    proposal: foreign_money::at_par(db, &ctx, book, proposal).await,
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: Capability::embedded(PREPARER, &["post"]).expect("post"),
                };
                post(db, &ctx, book, req).await
            })
            .expect("kernel")
            .expect("a balanced Original in an Open period posts")
    }

    fn open(&mut self, period: &str) {
        let ctx = self.ctx();
        let (db, book) = (&mut self.db, &self.book);
        self.runtime
            .block_on(async {
                transition_period(
                    db,
                    &ctx,
                    book,
                    period,
                    PeriodTransition::Open,
                    PREPARER,
                    1,
                    period.as_bytes(),
                    Erasable::seal(&"open".to_string(), None, &book.seal_key, [3; 32], [4; 24]),
                    &Capability::embedded(PREPARER, &["close"]).expect("close"),
                    &[],
                )
                .await
            })
            .expect("kernel")
            .expect("opens");
    }

    fn cash_on(&self, day: DateDay, known_at: Option<CommitSeq>) -> ClosingBalanceClaim {
        closing_balance(
            &self.db, &self.book, self.cash, self.unit, None, day, known_at,
        )
        .expect("evaluates")
    }

    fn record_closing(&mut self, claim: &ClosingBalanceClaim) -> Result<Attested, Refusal> {
        let ctx = self.ctx();
        let evidence = vec![self.statement.document_oid];
        let (db, book) = (&mut self.db, &self.book);
        self.runtime
            .block_on(async move {
                let cap = controller(CONTROLLER);
                record_closing_balance(db, &ctx, book, &cap, None, claim, evidence).await
            })
            .expect("no foundation failure")
    }

    fn cash_cell(&self) -> EntityCellKey {
        EntityCellKey {
            account: self.cash,
            unit_id: self.unit.0,
            period: self.march.clone(),
            entity: None,
        }
    }

    fn evaluate(&self, known_at: Option<CommitSeq>) -> RegisterEquals {
        register_equals(&self.db, &self.book, &self.cash_cell(), known_at).expect("evaluates")
    }

    fn record(
        &mut self,
        cap: &Capability,
        claim: &RegisterEquals,
        evidence: Vec<Oid>,
    ) -> Result<Attested, Refusal> {
        let ctx = self.ctx();
        let (db, book) = (&mut self.db, &self.book);
        self.runtime
            .block_on(async move {
                record_register_equals(db, &ctx, book, cap, None, claim, evidence).await
            })
            .expect("no foundation failure")
    }

    fn holds(&self, vid: VId) -> Option<bool> {
        assertion_holds(&self.db, &self.book, vid)
            .expect("evaluates")
            .map(|checked| checked.holds)
    }
}

fn controller(holder: VId) -> Capability {
    Capability::embedded(holder, &["reconcile"]).expect("reconcile")
}

fn book() -> Book {
    book_declaring(&[])
}

fn book_declaring(entities: &[&str]) -> Book {
    book_in(entities, "USD")
}

/// A book whose base currency is USD and whose accounts are in `code`.
fn book_in(entities: &[&str], code: &str) -> Book {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x6a; 32],
        DatabaseSecurityNamespaceId([0x6b; 32]),
        [0x6c; 32],
    );
    let mut db = runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
        .expect("open");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let unit = units.lookup(code).unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([0x6e; 16]);
    let spec = BookSpec {
        book_id,
        name: "Assertion Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: entities
            .iter()
            .map(|code| LegalEntitySpec {
                code: (*code).into(),
                name: (*code).into(),
                functional_unit: usd,
            })
            .collect(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x11; 32]),
        symbols,
    };
    let leaf = |code: &str, account_type: u8, normal_balance: u8| AccountSpec {
        code: code.into(),
        name: code.into(),
        account_type,
        normal_balance,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(unit),
        parent_code: None,
        limit: None,
    };
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    runtime
        .block_on(async {
            install_chart(
                &mut db,
                &ctx,
                &book,
                &[leaf("1000", 1, 0), leaf("4000", 4, 1)],
                PREPARER,
                day,
                b"chart",
                Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]),
                &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("kernel")
        .expect("installs");
    let (_, periods) = runtime
        .block_on(async {
            create_periods(
                &mut db,
                &ctx,
                &book,
                2026,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| {
            p.contains(DateDay::from_ymd(2026, 3, 15).unwrap()) && p.kind == PeriodKind::Normal
        })
        .unwrap()
        .code
        .clone();
    runtime
        .block_on(async {
            transition_period(
                &mut db,
                &ctx,
                &book,
                &march,
                PeriodTransition::Open,
                PREPARER,
                1,
                b"open",
                Erasable::seal(&"open".to_string(), None, &book.seal_key, [3; 32], [4; 24]),
                &Capability::embedded(PREPARER, &["close"]).expect("close"),
                &[],
            )
            .await
        })
        .expect("kernel")
        .expect("opens");
    let statement = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: CONTROLLER,
        bytes: b"BANK STATEMENT March 2026 (assertion fixture)".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &statement).await })
        .expect("kernel")
        .expect("admitted");
    Book {
        runtime,
        root,
        db,
        cash: fa_model::account_vid(book_id, "1000"),
        revenue: fa_model::account_vid(book_id, "4000"),
        book,
        unit,
        march,
        statement: statement.evidence_ref(1),
    }
}

#[test]
fn a_true_claim_is_recorded_once_per_attester_and_stays_true_after_a_later_entry() {
    let mut b = book();
    b.post(b"r-1", 120_000);
    b.post(b"r-2", 30_000);
    let claim = b.evaluate(None);
    eprintln!(
        "g21p2: cash cell at {} folds to {} (digest {})",
        claim.evaluated_known_at.0,
        claim.amount.mantissa,
        fa_journal::evidence::hex(&claim.fold_digest)
    );
    assert_eq!(claim.amount.mantissa, 150_000);
    let statement = vec![b.statement.document_oid];

    let recorded = b
        .record(&controller(CONTROLLER), &claim, statement.clone())
        .expect("recorded");
    eprintln!(
        "g21p2: recorded {:032x} at {:?}",
        recorded.vid.0, recorded.recorded_at
    );
    assert!(!recorded.already_recorded);
    let (stored, _) = read_attestation(&b.db, recorded.vid)
        .unwrap()
        .expect("readable");
    assert_eq!(
        stored.attestation.claim,
        AttestationClaim::RegisterEquals(claim_of(&claim))
    );
    assert_eq!(stored.attestation.evidence_refs, statement);
    assert_eq!(stored.attestation.principal, CONTROLLER);
    assert_eq!(b.holds(recorded.vid), Some(true));

    // The same claim again is its recorded outcome; a second controller's is
    // its own attestation.
    let again = b
        .record(&controller(CONTROLLER), &claim, statement.clone())
        .expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(again.vid, recorded.vid);
    let second = b
        .record(&controller(SECOND_CONTROLLER), &claim, statement.clone())
        .expect("recorded");
    assert_ne!(second.vid, recorded.vid);

    // A later entry into the attested period: the claim names its sequence
    // and stays true; the cell at head has drifted.
    b.post(b"r-3", 5_000);
    assert_eq!(b.holds(recorded.vid), Some(true));
    let head = b.evaluate(None);
    eprintln!(
        "g21p2: after a later entry the claim still holds; head folds to {} (drift {})",
        head.amount.mantissa,
        head.amount.mantissa - claim.amount.mantissa
    );
    assert_eq!(head.amount.mantissa, 155_000);
    // The claim at the earlier sequence is still recordable, and true.
    let earlier = b.evaluate(Some(claim.evaluated_known_at));
    assert_eq!(earlier, claim);
}

#[test]
fn every_recording_law_refuses_its_planted_negative() {
    let mut b = book();
    b.post(b"n-1", 70_000);
    let claim = b.evaluate(None);
    let statement = vec![b.statement.document_oid];
    let cap = controller(CONTROLLER);
    let mut wrong_amount = claim.clone();
    wrong_amount.amount.mantissa += 1;
    let mut wrong_digest = claim.clone();
    wrong_digest.fold_digest[0] ^= 1;
    let mut wrong_day = claim.clone();
    wrong_day.as_of_effective.0 -= 1;
    let mut wrong_unit = claim.clone();
    wrong_unit.amount.unit = UnitId(claim.amount.unit.0 + 1);
    let mut future = claim.clone();
    future.evaluated_known_at = CommitSeq(b.head().0 + 1_000);
    let ghost = Document {
        book_id: b.book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: CONTROLLER,
        bytes: b"a statement never recorded".to_vec(),
    }
    .oid();
    let mut unsorted = vec![statement[0], ghost];
    unsorted.sort();
    unsorted.reverse();
    let agent = fa_journal::Capability::new(
        CONTROLLER,
        fa_journal::Profile::Agent,
        &[fa_journal::Op::Post],
        CONTROLLER,
    )
    .unwrap();
    let cases: Vec<(&str, Capability, RegisterEquals, Vec<Oid>, &str)> = vec![
        (
            "a wrong amount",
            cap.clone(),
            wrong_amount,
            statement.clone(),
            "FA-REF-140",
        ),
        (
            "a wrong fold digest",
            cap.clone(),
            wrong_digest,
            statement.clone(),
            "FA-REF-140",
        ),
        (
            "a wrong as-of day",
            cap.clone(),
            wrong_day,
            statement.clone(),
            "FA-REF-140",
        ),
        (
            "a wrong unit",
            cap.clone(),
            wrong_unit,
            statement.clone(),
            "FA-REF-140",
        ),
        (
            "a sequence after head",
            cap.clone(),
            future,
            statement.clone(),
            "FA-REF-140",
        ),
        (
            "an unheld statement",
            cap.clone(),
            claim.clone(),
            vec![ghost],
            "FA-REF-110",
        ),
        (
            "unsorted evidence",
            cap.clone(),
            claim.clone(),
            unsorted,
            "FA-REF-100",
        ),
        (
            "no reconcile op",
            Capability::embedded(CONTROLLER, &["post"]).unwrap(),
            claim.clone(),
            statement.clone(),
            "FA-REF-011",
        ),
        (
            "an agent",
            agent,
            claim.clone(),
            statement.clone(),
            "FA-REF-013",
        ),
    ];
    let before = b.head();
    for (what, cap, c, evidence, code) in cases {
        let r = b.record(&cap, &c, evidence).unwrap_err();
        eprintln!("g21p2: {what} -> {} {}", r.code, r.message);
        assert_eq!(r.code, code, "{what}: {r}");
        assert_eq!(b.head(), before, "{what}: nothing written");
    }
    // The true claim is still recordable after all of them.
    assert!(b.record(&cap, &claim, statement).is_ok());
}

#[test]
fn a_false_claim_written_outside_the_recorder_does_not_hold() {
    let mut b = book();
    b.post(b"f-1", 40_000);
    let claim = b.evaluate(None);
    let mut forged = claim_of(&claim);
    forged.mantissa += 1_000;
    let vid = write_unchecked(&mut b, CONTROLLER, forged);
    eprintln!("g21p2: a forged claim (+1000) holds? {:?}", b.holds(vid));
    assert_eq!(b.holds(vid), Some(false));
    // A vertex that is no RegisterEquals is not an assertion.
    assert_eq!(b.holds(VId(12_345)), None);
}

/// fa-wuvw: `None` names no cell of a book that declares entities, and an
/// unknown account or entity names none of any book. Such a key nets to zero,
/// so a claim of zero used to be recorded and to hold.
#[test]
fn a_cell_no_leg_can_have_is_refused_and_an_old_claim_on_it_does_not_hold() {
    let cap = controller(CONTROLLER);
    let refused = |b: &Book, key: &EntityCellKey| match register_equals(&b.db, &b.book, key, None) {
        Err(RegisterError::Missing(refusal)) => refusal.code,
        other => panic!("{key:?} evaluates: {other:?}"),
    };

    for (entities, unnamed) in [
        (&[][..], Ok(None)),
        (&["HOLD"][..], Ok(Some("HOLD"))),
        (&["HOLD", "SUBCO"][..], Err("FA-REF-005")),
    ] {
        let b = book_declaring(entities);
        let cell = b.cash_cell();
        match unnamed {
            Ok(entity) => assert_eq!(
                b.evaluate(None).cell_key.entity.as_deref(),
                entity,
                "{entities:?}"
            ),
            Err(code) => assert_eq!(refused(&b, &cell), code, "{entities:?}"),
        }
        let mut stranger = cell.clone();
        stranger.entity = Some("NOPE".into());
        assert_eq!(refused(&b, &stranger), "FA-REF-104", "{entities:?}");
        let mut foreign = cell.clone();
        foreign.unit_id = b.book.units.lookup("EUR").unwrap().0;
        assert_eq!(refused(&b, &foreign), "FA-REF-003", "{entities:?}");
        let mut ghost = cell;
        ghost.account = VId(0xdead);
        assert_eq!(refused(&b, &ghost), "FA-REF-004", "{entities:?}");
    }

    let mut b = book_declaring(&["HOLD"]);
    b.post(b"w-1", 40_000);
    let claim = b.evaluate(None);
    assert_eq!(claim.amount.mantissa, 40_000, "the only entity is meant");
    let statement = vec![b.statement.document_oid];
    assert!(b.record(&cap, &claim, statement.clone()).is_ok());

    // What the old rule recorded and the drift monitors would read as the
    // empty cell: no entity, with zero or with the true amount.
    for (mantissa, attester) in [(0, CONTROLLER), (40_000, SECOND_CONTROLLER)] {
        let mut old = claim.clone();
        old.cell_key.entity = None;
        old.amount.mantissa = mantissa;
        let refusal = b.record(&cap, &old, statement.clone()).unwrap_err();
        assert_eq!(refusal.code, "FA-REF-140", "{refusal}");
        assert!(
            refusal.message.contains("every posting belongs to HOLD"),
            "{refusal}"
        );
        let vid = write_unchecked(&mut b, attester, claim_of(&old));
        assert_eq!(b.holds(vid), Some(false), "a claim of {mantissa} holds");
    }
}

/// fa-doxv: the balance at a day counts every period through it, where a
/// `RegisterEquals` states one period's movement and keeps doing so.
#[test]
fn a_closing_claim_counts_every_earlier_period_and_an_old_claim_still_replays() {
    let day = |m, d| DateDay::from_ymd(2026, m, d).unwrap();
    let mut b = book();
    let april = "FY2026-P04";
    b.open(april);
    b.post(b"receipt", 100_000);
    let payment = b.post_on(day(4, 20), b"payment", -10_000);

    // The literal running sum on each day, and the trial balance's own net.
    for (on, net) in [
        (day(3, 14), 0),
        (day(3, 15), 100_000),
        (day(3, 31), 100_000),
        (day(4, 19), 100_000),
        (day(4, 20), 90_000),
        (day(4, 30), 90_000),
    ] {
        assert_eq!(b.cash_on(on, None).balance.mantissa, net, "{on}");
        let shown: i128 = fa_registers::balance_as_of(&b.db, &b.book, on, None)
            .unwrap()
            .rows
            .iter()
            .filter(|row| row.account == b.cash)
            .map(|row| row.debits - row.credits)
            .sum();
        assert_eq!(shown, net, "{on}: the trial balance");
    }

    let april_cell = EntityCellKey {
        period: april.into(),
        ..b.cash_cell()
    };
    let movement = register_equals(&b.db, &b.book, &april_cell, None).unwrap();
    assert_eq!(movement.amount.mantissa, -10_000);
    let statement = vec![b.statement.document_oid];
    let old = b
        .record(&controller(CONTROLLER), &movement, statement)
        .expect("April moved cash by exactly that");

    // The movement, and zero, are not the balance.
    let truth = b.cash_on(day(4, 30), None);
    for (mantissa, words) in [
        (
            -10_000,
            "is 900.00 USD, not -100.00 USD (off by -1000.00 USD)",
        ),
        (0, "is 900.00 USD, not 0.00 USD (off by -900.00 USD)"),
    ] {
        let mut wrong = truth.clone();
        wrong.balance.mantissa = mantissa;
        let refusal = b.record_closing(&wrong).unwrap_err();
        assert_eq!(refusal.code, "FA-REF-140", "{refusal}");
        assert!(refusal.message.contains(words), "{refusal}");
    }
    let mut foreign_fold = truth.clone();
    foreign_fold.fold_digest[0] ^= 1;
    let refusal = b.record_closing(&foreign_fold).unwrap_err();
    assert!(refusal.message.contains("fold digest"), "{refusal}");
    let recorded = b.record_closing(&truth).expect("the closing balance");
    assert!(!recorded.already_recorded);
    assert!(b.record_closing(&truth).unwrap().already_recorded);

    // Both are what the book reads back, and an entry backdated into March
    // moves the April balance without making either claim false.
    let before = b.head();
    b.post_on(day(3, 20), b"late receipt", 5_000);
    assert_eq!(b.cash_on(day(4, 30), None).balance.mantissa, 95_000);
    assert_eq!(b.cash_on(day(4, 30), Some(before)).balance, truth.balance);
    assert_eq!(
        b.cash_on(day(4, 30), Some(payment.recorded_at()))
            .balance
            .mantissa,
        90_000
    );
    for (vid, claim) in [
        (recorded.vid, AttestationClaim::ClosingBalance(truth)),
        (
            old.vid,
            AttestationClaim::RegisterEquals(claim_of(&movement)),
        ),
    ] {
        let checked = assertion_holds(&b.db, &b.book, vid).unwrap().unwrap();
        assert_eq!(checked.claim, claim);
        assert!(checked.holds, "{claim:?}");
    }
}

/// One cell holds one precision version of a unit. After a cutover "EUR"
/// means `EUR@v1`, so a month posted in `EUR@v0` read as an empty cell, and
/// "0.00 EUR" was recorded as what the account moved that month. The accounts
/// are in EUR because a book's base currency cannot be versioned (fa-r8zg.18).
#[test]
fn a_movement_is_claimed_only_in_the_one_unit_version_it_was_posted_in() {
    let day = |d| DateDay::from_ymd(2026, 3, d).unwrap();
    let cap = controller(CONTROLLER);
    let mut b = book_in(&[], "EUR");
    let old = b.unit;
    b.post(b"before", 40_000);
    let request = VersionUnitRequest {
        code: "EUR".into(),
        new_scale: 4,
        effective_from: day(20),
        rounding_default: None,
        law: ScaleConversionLaw::ExactPowerOfTen,
    };
    let ctx = b.ctx();
    let (db, book) = (&mut b.db, &b.book);
    let new = b
        .runtime
        .block_on(async {
            version_unit(
                db,
                &ctx,
                book,
                &request,
                PREPARER,
                b"eur-v1",
                Erasable::seal(&"v1".to_string(), None, &book.seal_key, [7; 32], [8; 24]),
                &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("kernel")
        .expect("a finer scale")
        .spec
        .definition
        .id;
    b.book.units = read_unit_evolution(&b.db, b.book.book_id, &b.book.units)
        .unwrap()
        .units;
    let moved = |b: &Book, unit: UnitId| {
        let cell = EntityCellKey {
            unit_id: unit.0,
            ..b.cash_cell()
        };
        register_equals(&b.db, &b.book, &cell, None).unwrap()
    };
    let statement = vec![b.statement.document_oid];

    let nothing = moved(&b, new);
    assert_eq!(nothing.amount.mantissa, 0, "that cell is empty");
    let refusal = b
        .record(&cap, &nothing, statement.clone())
        .expect_err("the account moved 400.00 that month");
    assert_eq!(refusal.code, "FA-REF-214", "{refusal}");
    assert!(
        refusal.message.contains("in EUR@v0, not in EUR@v1") && refusal.fix.contains("EUR@v0"),
        "{refusal}"
    );
    let movement = moved(&b, old);
    assert_eq!(movement.amount.mantissa, 40_000);
    let recorded = b.record(&cap, &movement, statement.clone()).unwrap();

    // Both versions in one month: no single cell states the movement.
    b.unit = new;
    b.post_on(day(25), b"after", 10_000);
    for unit in [old, new] {
        let part = moved(&b, unit);
        let refusal = b.record(&cap, &part, statement.clone()).unwrap_err();
        assert_eq!(refusal.code, "FA-REF-214", "{refusal}");
        assert!(refusal.message.contains("in both"), "{refusal}");
    }
    // 400.00 at two decimals and 1.0000 at four.
    let whole = b.cash_on(day(31), None);
    assert_eq!(whole.balance, Amount::new(new, 4_010_000));
    b.record_closing(&whole).expect("every version counts");

    // A claim already on record stays a statement about its one cell.
    assert_eq!(b.holds(recorded.vid), Some(true));
    let old_zero = write_unchecked(&mut b, SECOND_CONTROLLER, claim_of(&nothing));
    assert_eq!(b.holds(old_zero), Some(true));
}

/// A leaf promoted to a summary keeps its postings, and the trial balance
/// keeps showing them, so what it holds and moved can still be claimed.
#[test]
fn a_leaf_promoted_to_a_summary_can_still_be_claimed_for_what_it_holds() {
    let day = |m, d| DateDay::from_ymd(2026, m, d).unwrap();
    let mut b = book();
    b.open("FY2026-P04");
    b.post(b"receipt", 40_000);
    let statement = vec![b.statement.document_oid];
    let movement = b.evaluate(None);
    let before = b
        .record(&controller(CONTROLLER), &movement, statement.clone())
        .unwrap();
    let ctx = b.ctx();
    let (db, book) = (&mut b.db, &b.book);
    b.runtime
        .block_on(async {
            promote_to_summary(
                db,
                &ctx,
                book,
                "1000",
                day(3, 31),
                PREPARER,
                day(3, 31),
                b"promote-cash",
                Erasable::seal(&"up".to_string(), None, &book.seal_key, [7; 32], [8; 24]),
                &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("kernel")
        .expect("nothing is posted after that day");

    let shown: i128 = fa_registers::balance_as_of(&b.db, &b.book, day(4, 30), None)
        .unwrap()
        .rows
        .iter()
        .filter(|row| row.account == b.cash)
        .map(|row| row.debits - row.credits)
        .sum();
    let closing = b.cash_on(day(4, 30), None);
    assert_eq!((shown, closing.balance.mantissa), (40_000, 40_000));
    b.record_closing(&closing).expect("the balance shown");
    let again = b.evaluate(None);
    assert_eq!(again.amount.mantissa, 40_000);
    b.record(&controller(SECOND_CONTROLLER), &again, statement)
        .expect("what March moved");
    assert_eq!(b.holds(before.vid), Some(true));
}

/// December, the adjustment periods and the closing period end on one day.
/// Each one's trial balance runs through that day, and so does the claim; a
/// pending hold is in neither.
#[test]
fn a_closing_claim_at_year_end_counts_adjustments_and_no_pending_hold() {
    let day = |m, d| DateDay::from_ymd(2026, m, d).unwrap();
    let mut b = book();
    for period in ["FY2026-P12", "FY2026-A1"] {
        b.open(period);
    }
    b.post(b"march", 40_000);
    b.post_on(day(12, 31), b"december", 3_000);
    b.post_as(
        day(12, 31),
        b"adjustment",
        -500,
        EntryClass::ADJUSTING,
        Some("FY2026-A1"),
    );
    b.post_as(day(12, 31), b"hold", 70_000, EntryClass::PENDING, None);
    let at = b.head();
    for period in ["FY2026-P12", "FY2026-A1", "FY2026-CLOSE"] {
        let shown: i128 = fa_registers::trial_balance(&b.db, &b.book, &[period.to_string()])
            .unwrap()
            .rows
            .iter()
            .filter(|row| row.account == b.cash)
            .map(|row| row.debits - row.credits)
            .sum();
        assert_eq!(shown, 42_500, "{period}: the trial balance");
        let last = fa_registers::period_last_day(&b.db, &b.book, period, at).unwrap();
        assert_eq!(last, day(12, 31), "{period}");
    }
    let claim = b.cash_on(day(12, 31), None);
    assert_eq!(claim.balance.mantissa, 42_500);
    b.record_closing(&claim).expect("the balance shown");
}

/// Store `claim` as `attester`'s attestation without asking the recorder.
fn write_unchecked(b: &mut Book, attester: VId, claim: RegisterEqualsClaim) -> VId {
    let a = Attestation {
        book_id: b.book.book_id,
        subject: Subject::Cell(claim.cell_digest()),
        claim: AttestationClaim::RegisterEquals(claim),
        principal: attester,
        evidence_refs: Vec::new(),
    };
    let vid = a.vid().expect("an identity");
    let binding = CapabilityBinding {
        profile: fa_journal::Profile::Human,
        capability_commitment: [0xf0; 32],
    };
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(a.canonical_bytes(&binding).unwrap()).unwrap(),
        ),
        (
            property::FA_DIGEST,
            CanonicalScalar::bytes(a.signed_digest().unwrap().to_vec()).unwrap(),
        ),
        (
            property::BOOK_ID,
            CanonicalScalar::bytes(a.book_id.0.to_vec()).unwrap(),
        ),
        (
            property::CODE,
            CanonicalScalar::ucs_basic_text(a.claim.name()).unwrap(),
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut batch = WriteBatch::new(relation::ATTESTS);
    batch.create_vertex(vid, vec![label::ATTESTATION], props);
    let ctx = b.ctx();
    let db = &mut b.db;
    b.runtime
        .block_on(async move { db.write(&ctx.commit(), batch).await })
        .expect("raw write");
    vid
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn recorded_claims_agree_with_a_literal_running_sum_at_every_sequence() {
    let mut totals: BTreeMap<&'static str, usize> = BTreeMap::new();
    for seed in [0x51ed_2701_8b3c_4d19_u64, 0x9e37_79b9_7f4a_7c15] {
        let mut rng = Rng(seed);
        let mut b = book();
        let statement = vec![b.statement.document_oid];
        // The literal model: the cash cell's net after each post, keyed by
        // the commit sequence that recorded it.
        let mut net: i128 = 0;
        let mut model: Vec<(CommitSeq, i128)> = Vec::new();
        let mut seen: BTreeMap<&'static str, usize> = BTreeMap::new();
        for step in 0..60u64 {
            if rng.below(3) != 0 || model.is_empty() {
                let cents = i128::from(1 + rng.below(50_000));
                let posted = b.post(format!("s-{seed:x}-{step}").as_bytes(), cents);
                net += cents;
                model.push((posted.recorded_at(), net));
                *seen.entry("posted").or_default() += 1;
                continue;
            }
            // A claim at a random committed sequence, true or tampered.
            let i = usize::try_from(rng.below(u64::try_from(model.len()).unwrap())).unwrap();
            let (seq, expected) = model[i];
            let mut claim = b.evaluate(Some(seq));
            assert_eq!(
                claim.amount.mantissa, expected,
                "seed {seed:x} step {step}: the fold at {} is not the literal sum",
                seq.0
            );
            let tampered = rng.below(2) == 0;
            if tampered {
                claim.amount.mantissa += i128::from(1 + rng.below(9));
            }
            let holder = if rng.below(2) == 0 {
                CONTROLLER
            } else {
                SECOND_CONTROLLER
            };
            let got = b.record(&controller(holder), &claim, statement.clone());
            assert_eq!(
                got.is_err(),
                tampered,
                "seed {seed:x} step {step}: tampered={tampered}, recorder returned {got:?}"
            );
            match got {
                Ok(a) => {
                    assert_eq!(b.holds(a.vid), Some(true));
                    *seen
                        .entry(if a.already_recorded {
                            "re-recorded"
                        } else {
                            "recorded"
                        })
                        .or_default() += 1;
                }
                Err(r) => {
                    assert_eq!(r.code, "FA-REF-140", "seed {seed:x} step {step}: {r}");
                    *seen.entry("FA-REF-140").or_default() += 1;
                }
            }
        }
        eprintln!("g21p2 seed {seed:x}: {seen:?}");
        for key in ["posted", "recorded", "FA-REF-140"] {
            assert!(
                seen.get(key).copied().unwrap_or(0) >= 3,
                "seed {seed:x}: {key} reached {:?}: {seen:?}",
                seen.get(key)
            );
            *totals.entry(key).or_default() += seen[key];
        }
    }
    eprintln!("g21p2 totals: {totals:?}");
}
