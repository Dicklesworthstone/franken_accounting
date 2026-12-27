//! Foreign money in the entries of tests that hold a facade book, valued at
//! par. Included by path; the kernel's fixture says when and why.

// Each including target uses the entry points its book handle needs.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use asupersync::cx::cap;
use asupersync::fs::Vfs;
use asupersync::runtime::RuntimeBuilder;
use asupersync::{Budget, Cx};
use fa::{AsyncBook, Book, BookKeys, Entropy, FxLawId};
use fa_journal::{Capability, PostRequest};
use fa_model::{EntryPayload, EntryRef};
use fa_money::{ArithmeticBudget, BudgetLimits};
use fgdb::{Database, DatabaseKeys};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;

#[path = "../../../fa-journal/tests/support/foreign_money.rs"]
pub(crate) mod kernel;
use kernel::par_quotes;

/// The author of `proposal`, who also retains its quotes.
fn author(proposal: &EntryPayload) -> Capability {
    Capability::embedded(proposal.principal_ref, &["read", "post"]).expect("registered ops")
}

/// `proposal` with its foreign legs valued at par through the facade, the
/// quotes retained as its evidence. Every other proposal comes back unchanged
/// and nothing is written.
pub(crate) trait ValuedAtPar {
    fn at_par(&mut self, proposal: EntryPayload) -> EntryPayload;
}

impl ValuedAtPar for Book {
    fn at_par(&mut self, proposal: EntryPayload) -> EntryPayload {
        let author = author(&proposal);
        let base_unit = self
            .spec(&author)
            .expect("the book answers")
            .expect("the author reads the book")
            .base_unit;
        let quotes = par_quotes(&proposal, base_unit, &self.context().units);
        if quotes.is_empty() {
            return proposal;
        }
        let mut retained = Vec::new();
        for quote in &quotes {
            let added = self
                .upload_fx_rate(&author, quote)
                .expect("the book answers")
                .expect("the quote is retained");
            retained.push(added.oid);
        }
        self.value_fx_proposal(&author, proposal, FxLawId::SpotClose, &retained)
            .expect("the book answers")
            .expect("a proposal at par is valued")
    }
}

/// A directory no other test uses, for a book that [`post_unvalued`] reopens.
pub(crate) fn directory(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "fa-older-book-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Record foreign money without its value in the book at `dir`, whose keys are
/// `BookKeys::for_development(seed)`: an older book may hold it, and the
/// facade records none (FA-REF-222). `book` is closed for it and reopened. The
/// accounts name the currency or admit any unit, as the kernel's helper asks.
pub(crate) fn post_unvalued(
    book: Book,
    (dir, seed): (&Path, u8),
    request: PostRequest,
) -> (Book, EntryRef) {
    let context = book.context().clone();
    drop(book);
    let runtime = RuntimeBuilder::new().build().expect("a runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = runtime
        .block_on(Database::open(
            &cx.commit(),
            &dir.join("store"),
            DatabaseKeys::new(
                [seed; 32],
                DatabaseSecurityNamespaceId([seed.wrapping_add(1); 32]),
                [seed.wrapping_add(2); 32],
            ),
        ))
        .expect("the store opens");
    let posted = runtime.block_on(kernel::post_unvalued(&mut db, &cx, &context, request));
    drop(db);
    let book = Book::open_dir(
        dir,
        BookKeys::for_development(seed),
        // Another stream than the one the book was made with.
        Entropy::deterministic(u64::from(seed) + 1_000),
    )
    .expect("the book reopens");
    (book, posted.entry_ref())
}

/// [`ValuedAtPar`] for a caller-driven book.
pub(crate) trait ValuedAtParAsync {
    async fn at_par(&mut self, cx: &PurposeContexts, proposal: EntryPayload) -> EntryPayload;
}

impl<V: Vfs + Clone, B: Vfs + Clone> ValuedAtParAsync for AsyncBook<V, B> {
    async fn at_par(&mut self, cx: &PurposeContexts, proposal: EntryPayload) -> EntryPayload {
        let author = author(&proposal);
        let base_unit = self.spec(cx).expect("the book answers").base_unit;
        let quotes = par_quotes(&proposal, base_unit, &self.context().units);
        if quotes.is_empty() {
            return proposal;
        }
        let mut retained = Vec::new();
        for quote in &quotes {
            let added = self
                .upload_fx_rate(cx, &author, quote)
                .await
                .expect("the book answers")
                .expect("the quote is retained");
            retained.push(added.oid);
        }
        let arithmetic = cx.query().with_restriction(|| {
            Cx::current()
                .expect("the query context is installed")
                .restrict::<cap::None>()
        });
        let mut budget =
            ArithmeticBudget::new(&arithmetic, BudgetLimits::uniform(1_000_000, 0), 4096);
        self.value_fx_proposal(
            cx,
            &author,
            proposal,
            FxLawId::SpotClose,
            &retained,
            &mut budget,
        )
        .await
        .expect("the book answers")
        .expect("a proposal at par is valued")
    }
}
