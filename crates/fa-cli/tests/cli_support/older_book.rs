//! An entry in foreign money without its value, which an older book may hold.
//! `fa` records none any more (FA-REF-222, fa-r8zg.32), so this writes it
//! beneath the program, through the posting kernel. The accounts it posts to
//! name the currency or admit any unit.
//!
//! Include it by `#[path]` in a target that needs such a book.

use std::path::Path;

use asupersync::Budget;
use asupersync::runtime::RuntimeBuilder;
use fa::{Book, BookKeys, Entropy};
use fa_journal::evidence::document_record;
use fa_journal::{Capability, PostRequest};
use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, Id128, LEGAL_ENTITY_DIMENSION, LegPayload, Oid,
    account_vid, entity_value_vid,
};
use fa_money::{Amount, Side};
use fa_time::DateDay;
use fgdb::{Database, DatabaseKeys};
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;

#[path = "../../../fa-journal/tests/support/foreign_money.rs"]
mod foreign_money;

const PREPARER: VId = VId(1);

fn bytes32(hex: &str) -> [u8; 32] {
    std::array::from_fn(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).expect("hex digits"))
}

/// Record the entry `key` of `date` in `book`, which no process holds open.
/// A leg is its side, account and amount as an intent writes them; `company`
/// is the one every leg names. The answer is the entry's id as `fa` prints it.
pub fn post_unvalued(
    book: &Path,
    (key, date): (&str, &str),
    evidence: &str,
    company: Option<&str>,
    legs: &[(&str, &str, &str)],
) -> String {
    let key_file = book.join("book.keys");
    let handle = Book::open_dir(
        book,
        BookKeys::load(&key_file).expect("the book's keys"),
        Entropy::production(),
    )
    .expect("the book opens");
    let context = handle.context().clone();
    let description = handle
        .seal_text("Foreign money without its value")
        .expect("the text is sealed");
    drop(handle);

    let runtime = RuntimeBuilder::new().build().expect("a runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let lines = std::fs::read_to_string(&key_file).expect("the key file");
    let mut keys = lines.lines().map(bytes32);
    let mut next = || keys.next().expect("three keys");
    let (object, namespace, data) = (next(), next(), next());
    let mut db = runtime
        .block_on(Database::open(
            &cx.commit(),
            &book.join("store"),
            DatabaseKeys::new(object, DatabaseSecurityNamespaceId(namespace), data),
        ))
        .expect("the store opens");

    let legs: Vec<_> = legs
        .iter()
        .map(|(side, account, amount)| {
            let side = match *side {
                "debit" => Side::Debit,
                "credit" => Side::Credit,
                other => panic!("{other} is no side"),
            };
            let mut leg = LegPayload::simple(
                side,
                account_vid(context.book_id, account),
                Amount::parse(amount, &context.units).expect("an exact amount"),
            );
            leg.dimension_set = company
                .map(|code| {
                    (
                        LEGAL_ENTITY_DIMENSION,
                        entity_value_vid(context.book_id, code),
                    )
                })
                .into_iter()
                .collect();
            leg
        })
        .collect();
    let cited = document_record(&db, &Oid(bytes32(evidence)))
        .expect("the book answers")
        .expect("a retained document")
        .evidence_ref(1);
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: context.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::parse(date).expect("a date"),
        document_date: None,
        description,
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).expect("balanced legs"),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: key.as_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([31; 32]),
            intent_kind: 1,
        },
        principal_ref: PREPARER,
        session_ref: None,
        evidence: vec![cited],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let request = PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(PREPARER, &["post"]).expect("a registered op"),
    };
    let posted = runtime.block_on(foreign_money::post_unvalued(
        &mut db, &cx, &context, request,
    ));
    format!("{:032x}", posted.entry_ref().vid.0)
}
