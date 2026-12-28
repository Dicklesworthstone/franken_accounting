//! Key custody, checkpoint/witness authority, register maintenance, scoped reads, bundles, and proofs.

use super::*;

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    let cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&cap).unwrap().unwrap()
}

/// Body for pinned `book::tests::directory_book_accepts_a_relative_host_path_without_changing_cwd`.
pub(super) fn run_directory_book_accepts_a_relative_host_path_without_changing_cwd() {
    // UnixVfs refuses `..` at rename. Run the relative-path operation
    // beneath a child-specific cwd. Only that child changes cwd after
    // create and again after reopen; external bytes must remain bound
    // to the original book. Absolute reads in the parent also prevent
    // a child invocation matching zero tests from satisfying the oracle.
    const CHILD: &str = "FA_RELATIVE_BOOK_ROOT_CHILD";
    let keys = BookKeys::for_development(0x64);
    let reader = Capability::embedded(VId(3), &["read", "privileged"]).unwrap();
    let document = |byte| fa_journal::Document {
        book_id: Id128([0x64; 16]),
        kind: 1,
        mime: "application/octet-stream".into(),
        grade: 3,
        retrieved_by: VId(3),
        bytes: vec![byte; 16 * 1024 * 1024 + 1],
    };
    if std::env::var_os(CHILD).is_some() {
        let original = std::env::current_dir().unwrap();
        let relative = Path::new("nested/book");
        let (spec, _) = spec(Id128([0x64; 16]));
        let mut book =
            Book::create_dir(relative, keys.clone(), spec, Entropy::deterministic(31)).unwrap();
        let moved = original.join("after-create");
        std::fs::create_dir(&moved).unwrap();
        std::env::set_current_dir(&moved).unwrap();
        let first = document(b'c');
        let added = book.add_document(&first).unwrap().unwrap();
        assert!(matches!(
            storage_record(&book, &added.oid).storage,
            fa_journal::Storage::External { .. }
        ));
        assert_eq!(
            book.read_document_for(&reader, &added.oid)
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(first)
        );
        let head = book_head(&book);
        drop(book);
        std::env::set_current_dir(&original).unwrap();
        let mut book = Book::open_dir(relative, keys, Entropy::deterministic(31)).unwrap();
        assert_eq!(book_head(&book), head);
        let moved = original.join("after-open");
        std::fs::create_dir(&moved).unwrap();
        std::env::set_current_dir(&moved).unwrap();
        let second = document(b'o');
        let added = book.add_document(&second).unwrap().unwrap();
        assert!(matches!(
            storage_record(&book, &added.oid).storage,
            fa_journal::Storage::External { .. }
        ));
        assert_eq!(
            book.read_document_for(&reader, &added.oid)
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(second)
        );
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fa-relative-{}-{suffix}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "book::tests::directory_book_accepts_a_relative_host_path_without_changing_cwd",
            "--exact",
        ])
        .env(CHILD, "1")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "the relative-book child failed:\n{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    let mut reopened = Book::open_dir(&dir.join("nested/book"), keys, Entropy::deterministic(31))
        .expect("the child created a reopenable book under its relative path");
    assert_eq!(reopened.context().book_id, Id128([0x64; 16]));
    assert!(book_head(&reopened).0 > 0);
    for byte in *b"co" {
        let source = document(byte);
        assert_eq!(
            reopened
                .read_document_for(&reader, &source.oid())
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(source),
            "an absolute reopen reads bytes attached after a cwd change"
        );
    }
    for alternate in ["after-create", "after-open"] {
        assert!(dir.join(alternate).is_dir(), "the child reached this phase");
        assert!(
            !dir.join(alternate).join("nested").exists(),
            "no book files were written beneath the later cwd"
        );
    }
    assert_eq!(std::env::current_dir().unwrap(), cwd);
}

#[test]
fn keys_outside_the_book_directory_survive_loss_of_unsynced_names() {
    under_lab(37, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let keys = BookKeys::for_development(0x65);
        for fence_directories in [false, true] {
            let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
            let vfs = FaultVfs::new(
                backing,
                FaultPlan {
                    dirent_loss: Trigger::Always,
                    ..FaultPlan::faultless()
                },
            );
            let path = Path::new("./separate-key-custody/nested/book.keys");
            cx.commit()
                .with_restriction_async(vfs.create_dir_all(path.parent().unwrap()))
                .await
                .unwrap();
            if fence_directories {
                keys.save_with_vfs(&cx.commit(), &vfs, path).await.unwrap();
                assert_eq!(vfs.pending_dirent_ops(), 0);
                assert!(matches!(
                    BookKeys::for_development(0x66)
                        .save_with_vfs(&cx.commit(), &vfs, path)
                        .await,
                    Err(BookError::KeyFile(_))
                ));
            } else {
                // Reproduce the old save sequence, including a real
                // file sync. No book constructor touches this directory.
                cx.commit()
                    .with_restriction_async(async {
                        let mut file = vfs
                            .open(path, &OpenOptions::new().write(true).create_new(true))
                            .await
                            .unwrap();
                        let text = format!(
                            "{}\n{}\n{}\n",
                            hex(keys.inner.k_oid()),
                            hex(&keys.namespace()),
                            hex(keys.inner.dek())
                        );
                        file.write_all(text.as_bytes()).await.unwrap();
                        sync_file(&mut file).await.unwrap();
                    })
                    .await;
                assert!(vfs.pending_dirent_ops() > 0);
            }
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let loaded = BookKeys::load_with_vfs(&cx.query(), &vfs, path).await;
            if fence_directories {
                let loaded = loaded.unwrap();
                assert_eq!(loaded.inner.k_oid(), keys.inner.k_oid());
                assert_eq!(loaded.namespace(), keys.namespace());
                assert_eq!(loaded.inner.dek(), keys.inner.dek());
                assert!(
                    !vfs.events()
                        .iter()
                        .any(|event| { matches!(event.kind, FaultKind::DirentLoss { .. }) })
                );
            } else {
                assert!(matches!(loaded, Err(BookError::Io(_, _))));
                assert!(
                    vfs.events()
                        .iter()
                        .any(|event| { matches!(event.kind, FaultKind::DirentLoss { .. }) })
                );
            }
        }
    });
}

#[test]
fn key_save_refuses_directory_spellings_without_creating_a_key_file() {
    under_lab(43, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let keys = BookKeys::for_development(0x69);
        for path in [
            "./new.keys/",
            "./new.keys/.",
            "./new.keys//./",
            ".",
            "..",
            "",
        ] {
            assert!(matches!(
                keys.save_with_vfs(&cx.commit(), &vfs, Path::new(path)).await,
                Err(BookError::Io(_, error))
                    if error.kind() == std::io::ErrorKind::InvalidInput
            ));
            assert_eq!(
                cx.query()
                    .with_restriction_async(vfs.metadata(Path::new("./new.keys")))
                    .await
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
        }
        let path = Path::new("./new.keys");
        keys.save_with_vfs(&cx.commit(), &vfs, path).await.unwrap();
        let loaded = BookKeys::load_with_vfs(&cx.query(), &vfs, path)
            .await
            .unwrap();
        assert_eq!(loaded.inner.k_oid(), keys.inner.k_oid());
        assert_eq!(loaded.namespace(), keys.namespace());
        assert_eq!(loaded.inner.dek(), keys.inner.dek());
    });
}

#[cfg(unix)]
#[test]
fn key_save_fences_a_symlinked_directorys_canonical_ancestors() {
    let (runtime, root) = Book::runtime_and_root().unwrap();
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let keys = BookKeys::for_development(0x68);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root_dir =
        std::env::temp_dir().join(format!("fa-key-symlink-{}-{suffix}", std::process::id()));
    std::fs::create_dir_all(&root_dir).unwrap();
    let root_dir = std::fs::canonicalize(&root_dir).unwrap();
    let target = root_dir.join("real/deep");
    let alias = root_dir.join("alias");
    let path = alias.join("book.keys");
    let vfs = FaultVfs::new(
        UnixVfs::new(),
        FaultPlan {
            dirent_loss: Trigger::Always,
            ..FaultPlan::faultless()
        },
    );
    runtime.block_on(async {
        cx.commit()
            .with_restriction_async(vfs.create_dir_all(&target))
            .await
            .unwrap();
        assert_eq!(vfs.pending_dirent_ops(), 2);
        cx.commit()
            .with_restriction(|| std::os::unix::fs::symlink(&target, &alias))
            .unwrap();
        keys.save_with_vfs(&cx.commit(), &vfs, &path).await.unwrap();
        // Fencing only alias and its lexical ancestors misses real's
        // entry for deep. A key save must bind that target parent too.
        assert_eq!(vfs.pending_dirent_ops(), 0);
        cx.commit()
            .with_restriction_async(vfs.crash())
            .await
            .unwrap();
        let loaded = BookKeys::load_with_vfs(&cx.query(), &vfs, &path)
            .await
            .expect("the exact keys survive a directory-loss crash");
        assert_eq!(loaded.inner.k_oid(), keys.inner.k_oid());
        assert_eq!(loaded.namespace(), keys.namespace());
        assert_eq!(loaded.inner.dek(), keys.inner.dek());
    });
}

#[test]
fn key_file_io_honors_caller_cancellation_before_observation() {
    under_cancelled_lab(41, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        root.cancel_with(CancelKind::User, Some("key custody cancelled"));
        // The paths deliberately do not exist: an I/O attempt would
        // produce a filesystem error, not the caller's cancellation.
        assert!(matches!(
            BookKeys::for_development(0x67)
                .save_with_vfs(&cx.commit(), &vfs, Path::new("missing/book.keys"))
                .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            BookKeys::load_with_vfs(&cx.query(), &vfs, Path::new("missing/book.keys")).await,
            Err(BookError::Context(_))
        ));
    });
}

#[test]
fn keys_never_print_and_round_trip_through_the_key_file() {
    assert_eq!(
        format!("{:?}", BookKeys::for_development(1)),
        "BookKeys(<redacted>)"
    );
    assert_eq!(
        format!("{:?}", Entropy::deterministic(1)),
        "Entropy::Deterministic"
    );
    let dir = std::env::temp_dir().join(format!("fa-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("book.keys");
    let keys = BookKeys::generate(&Entropy::deterministic(3)).unwrap();
    keys.save(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(keys.save(&path).is_err(), "never overwritten");
    let back = BookKeys::load(&path).unwrap();
    assert_eq!(back.inner.k_oid(), keys.inner.k_oid());
    assert_eq!(back.inner.dek(), keys.inner.dek());
    assert_eq!(back.namespace(), keys.namespace());
    assert_eq!(unhex(&hex(&[0xab; 32])), Some([0xab; 32]));
    assert_eq!(unhex("zz"), None);
}

#[test]
fn checkpoint_requires_its_holder_witness_authority_and_current_capability() {
    use fa_policy::{Capability as PolicyCapability, Op, Profile};

    let (spec, _) = spec(Id128([0x45; 16]));
    let mut book = Book::create_memory(
        BookKeys::for_development(45),
        spec,
        Entropy::deterministic(45),
    )
    .unwrap();
    let before = book_head(&book);
    let principal = VId(45);
    let witness = PolicyCapability::embedded(principal, &["witness"]).unwrap();
    let reader = PolicyCapability::embedded(principal, &["read"]).unwrap();
    assert!(PolicyCapability::new(principal, Profile::Agent, &[Op::Witness], VId(1)).is_err());
    let agent = PolicyCapability::new(principal, Profile::Agent, &[Op::Read], VId(1)).unwrap();
    for (actor, cap, code) in [
        (principal, reader, "FA-REF-011"),
        (VId(46), witness.clone(), "FA-REF-011"),
        (principal, agent, "FA-REF-013"),
        (principal, witness.clone().expiring_at(before), "FA-REF-014"),
    ] {
        let refusal = book.checkpoint(actor, &cap).unwrap().unwrap_err();
        assert_eq!((refusal.code, refusal.exit), (code, 7));
        assert_eq!(book_head(&book), before);
    }
    let acc_reader = PolicyCapability::embedded(principal, &["read"]).unwrap();
    assert!(
        book.verify_accumulator(&acc_reader)
            .unwrap()
            .unwrap()
            .states
            .is_empty()
    );
    let published = book.checkpoint(principal, &witness).unwrap().unwrap();
    assert!(published.stored.recorded_at > before);
    let checked = book.verify_accumulator(&acc_reader).unwrap().unwrap();
    assert!(checked.is_green());
    assert_eq!(checked.states.len(), 1);
    assert_eq!(checked.states[0].oid, published.stored.oid);

    // Revoked (fa-bcd): refused before the journal is read, nothing
    // written; another capability of the same principal still publishes.
    let req = fa_journal::RevocationRequest {
        capability: PolicyCapability::embedded(VId(47), &["issue_capability"]).unwrap(),
        revoked: witness.commitment().unwrap(),
        effective_date: fa_time::DateDay::from_ymd(2026, 1, 1).unwrap(),
        idempotency_key: b"revoke-witness".to_vec(),
        description: fa_model::Erasable::seal(
            &"revoke".to_string(),
            None,
            &book.context().seal_key,
            [0x47; 32],
            [0x47; 24],
        ),
    };
    let purposes = book.purposes();
    let ctx = book.context().clone();
    with_store!(&mut book.store, core => book.runtime.block_on(async {
        fa_journal::revoke_capability(&mut core.db, &purposes, &ctx, req).await
    }))
    .unwrap()
    .expect("revoked");
    let revoked_at = book_head(&book);
    let refusal = book.checkpoint(principal, &witness).unwrap().unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
    assert_eq!(book_head(&book), revoked_at);
    let renewed = PolicyCapability::embedded(principal, &["witness", "read"]).unwrap();
    book.checkpoint(principal, &renewed).unwrap().unwrap();
    assert_eq!(
        book.verify_accumulator(&acc_reader)
            .unwrap()
            .unwrap()
            .states
            .len(),
        2
    );
}

#[test]
fn register_maintenance_with_caller_context_preserves_cancellation_and_exact_folds() {
    let (mut book, usd, day, _) = certified_fixture();
    let principal = VId(1);
    let capability = maintenance_capability(principal);
    let period = "FY2026-P03";
    let (runtime, root) = Book::runtime_and_root().unwrap();
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let expected = book.fold_period(&reader, period).unwrap().unwrap();
    assert_eq!(expected.entries, 1);
    assert_eq!(expected.cells.len(), 2);
    let first = runtime
        .block_on(book.advance_registers_with(&root, principal, &capability, period))
        .unwrap()
        .unwrap();
    assert!(first.wrote);
    assert_eq!(first.fold, expected);
    assert!(
        book.verify_registers(&reader, period)
            .unwrap()
            .unwrap()
            .is_green()
    );

    post_rent(
        &mut book,
        usd,
        principal,
        day,
        b"after-maintenance",
        150_000,
    )
    .unwrap()
    .unwrap();
    let expected = book.fold_period(&reader, period).unwrap().unwrap();
    assert_eq!(expected.entries, 2);
    let before = book_head(&book);
    let lagged = book.verify_registers(&reader, period).unwrap().unwrap();
    assert!(lagged.stale);
    assert!(lagged.lag_entries > 0);

    let cancelled = runtime.request_cx_with_budget(Budget::INFINITE);
    cancelled.cancel_with(CancelKind::User, Some("stop serving register maintenance"));
    assert!(matches!(
        runtime.block_on(book.advance_registers_with(&cancelled, principal, &capability, period)),
        Err(BookError::Context(_))
    ));
    assert_eq!(book_head(&book), before);
    assert_eq!(
        book.verify_registers(&reader, period).unwrap().unwrap(),
        lagged
    );
    assert_eq!(
        book.fold_period(&reader, period).unwrap().unwrap(),
        expected
    );

    let resumed = runtime
        .block_on(book.advance_registers_with(&root, principal, &capability, period))
        .unwrap()
        .unwrap();
    assert!(resumed.wrote);
    assert_eq!(resumed.fold, expected);
    let verified = book.verify_registers(&reader, period).unwrap().unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.verified_through, Some(resumed.through));
    let published_at = book_head(&book);
    let repeated = runtime
        .block_on(book.advance_registers_with(&root, principal, &capability, period))
        .unwrap()
        .unwrap();
    assert!(!repeated.wrote);
    assert_eq!(repeated.fold, expected);
    assert_eq!(book_head(&book), published_at);
    assert!(book.latest_tick(&capability).unwrap().unwrap().is_none());
}

#[test]
fn register_maintenance_requires_explicit_current_whole_book_authority() {
    use fa_policy::{Op, Profile, possession_digest};

    type Write = fn(&mut Book, VId, &Capability, &str) -> Outcome<Fold>;
    let writers: [(&str, Write); 3] = [
        ("advance", |book, principal, capability, period| {
            book.advance_registers(principal, capability, period)
                .map(|result| result.map(|advance| advance.fold))
        }),
        ("materialize", |book, principal, capability, period| {
            book.materialize_registers(principal, capability, period)
                .map(|result| result.map(|(fold, _)| fold))
        }),
        ("rebuild", |book, principal, capability, period| {
            book.rebuild_registers(principal, capability, period)
                .map(|result| result.map(|advance| advance.fold))
        }),
    ];

    for (name, write) in writers {
        let (mut book, usd, day, _) = certified_fixture();
        let principal = VId(1);
        let period = "FY2026-P03";
        let book_id = book.context().book_id;
        let embedded = maintenance_capability(principal);
        let issuer =
            Capability::embedded(VId(47), &["issue_capability", "read", "verify", "maintain"])
                .unwrap();
        let issued = Capability::new(
            principal,
            Profile::Human,
            &[Op::Read, Op::Verify, Op::Maintain],
            issuer.holder(),
        )
        .unwrap()
        .for_books(&[book_id])
        .unwrap()
        .holder_bound(possession_digest(&[0x71; 32]));
        book.issue_capability(
            issuer.clone(),
            issued.clone(),
            day,
            b"issue-maintainer",
            "Maintain derived registers",
        )
        .unwrap()
        .unwrap();
        let before = book_head(&book);
        let reader = Capability::embedded(principal, &["read", "verify"]).unwrap();
        let expected = book.fold_period(&reader, period).unwrap().unwrap();
        assert_eq!(expected.entries, 1, "{name}");
        assert_eq!(expected.cells.len(), 2, "{name}");
        assert!(expected.cells.iter().all(|cell| cell.key.unit_id == usd.0));

        for (case, actor, capability, code) in [
            (
                "missing maintain",
                principal,
                Capability::embedded(principal, &["read", "verify"]).unwrap(),
                "FA-REF-011",
            ),
            (
                "missing read",
                principal,
                Capability::embedded(principal, &["verify", "maintain"]).unwrap(),
                "FA-REF-011",
            ),
            (
                "missing verify",
                principal,
                Capability::embedded(principal, &["read", "maintain"]).unwrap(),
                "FA-REF-011",
            ),
            ("wrong holder", VId(2), embedded.clone(), "FA-REF-011"),
            (
                "wrong book",
                principal,
                embedded.clone().for_books(&[Id128([0x72; 16])]).unwrap(),
                "FA-REF-011",
            ),
            (
                "account scope",
                principal,
                embedded.clone().for_accounts(&["6000"]).unwrap(),
                "FA-REF-011",
            ),
            (
                "period scope",
                principal,
                embedded.clone().for_periods(&[period]).unwrap(),
                "FA-REF-011",
            ),
            (
                "expired",
                principal,
                embedded.clone().expiring_at(before),
                "FA-REF-014",
            ),
            (
                "Agent profile has no maintenance authority",
                principal,
                Capability::new(
                    principal,
                    Profile::Agent,
                    &[Op::Read, Op::Verify],
                    principal,
                )
                .unwrap(),
                "FA-REF-011",
            ),
        ] {
            let result = write(&mut book, actor, &capability, period).unwrap();
            assert_eq!(book_head(&book), before, "{name}: {case}");
            assert_eq!(
                book.fold_period(&reader, period).unwrap().unwrap(),
                expected,
                "{name}: {case}"
            );
            let refusal = result.unwrap_err();
            assert_eq!((refusal.code, refusal.exit), (code, 7), "{name}: {case}");
            if case == "missing maintain" {
                assert!(refusal.message.contains("maintain"), "{refusal}");
            }
        }

        let maintained = write(&mut book, principal, &issued, period)
            .unwrap()
            .unwrap();
        assert_eq!(maintained, expected, "{name}");
        let published_at = book_head(&book);
        assert!(published_at > before, "{name}: real publication");
        assert!(
            book.verify_registers(&reader, period)
                .unwrap()
                .unwrap()
                .is_green(),
            "{name}"
        );
        let balance = {
            let read_scope = book.read_scope(principal, &reader).unwrap().unwrap();
            read_scope
                .trial_balance_at(&[period.to_string()], None)
                .unwrap()
                .unwrap()
        };
        assert_eq!(balance.unit_totals[&usd.0], (150_000, 150_000), "{name}");
        assert_eq!(
            book_head(&book),
            published_at,
            "{name}: verify is read-only"
        );
        let repeated = book
            .advance_registers(principal, &issued, period)
            .unwrap()
            .unwrap();
        assert!(!repeated.wrote, "{name}: already-current advance");
        assert_eq!(repeated.fold, expected, "{name}");
        assert_eq!(book_head(&book), published_at, "{name}: no-op retry");

        let revocation = fa_journal::RevocationRequest {
            capability: issuer,
            revoked: issued.commitment().unwrap(),
            effective_date: day,
            idempotency_key: b"revoke-maintainer".to_vec(),
            description: book.seal_text("Revoke register maintenance").unwrap(),
        };
        let purposes = book.purposes();
        let context = book.context().clone();
        with_store!(&mut book.store, core => book.runtime.block_on(async {
            fa_journal::revoke_capability(&mut core.db, &purposes, &context, revocation).await
        }))
        .unwrap()
        .unwrap();
        let revoked_at = book_head(&book);
        let result = write(&mut book, principal, &issued, period).unwrap();
        assert_eq!(book_head(&book), revoked_at, "{name}: revoked");
        let refusal = result.unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7), "{name}");
        assert!(
            book.verify_registers(&reader, period)
                .unwrap()
                .unwrap()
                .is_green(),
            "{name}"
        );
        assert_eq!(book_head(&book), revoked_at, "{name}: verify is read-only");
    }
}

/// The authorized facade reaches the existing maintained HEAD path while
/// fixed prefixes, scope caveats and damaged-cache fallback remain exact.
#[test]
fn authorized_head_reads_use_maintained_cells_and_preserve_history_and_scope() {
    use fa_model::symbols::{property, relation};
    use fa_registers::Served;

    let book_id = Id128([0xb3; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0xb3),
        spec,
        Entropy::deterministic(0xb3),
    )
    .unwrap();
    let principal = VId(0xb3);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    book.create_periods(
        2026,
        principal,
        &Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let march = "FY2026-P03".to_string();
    let periods = [march.clone()];
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let first = post_rent(&mut book, usd, principal, day, b"first", 150_000)
        .unwrap()
        .unwrap();
    let first_at = first.recorded_at();
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let snapshot = |book: &Book| {
        let query = book.purposes().query();
        query.with_restriction(|| with_store!(&book.store, core => core.db.vertices()).unwrap())
    };

    // With no cache, the new API reports its literal fallback honestly.
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for (report, served) in [
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        scope.period_activity_served(&periods).unwrap().unwrap(),
    ] {
        assert!(matches!(served, Served::Literal(_)), "{served:?}");
        assert_eq!(report.unit_totals[&usd.0], (150_000, 150_000));
    }
    assert_eq!(snapshot(&book), before);

    let advance = book
        .advance_registers(principal, &maintenance_capability(principal), &march)
        .unwrap()
        .unwrap();
    assert!(advance.wrote);
    post_rent(&mut book, usd, principal, day, b"tail", 150_000)
        .unwrap()
        .unwrap();
    // The resident delta window also contains another period's entries.
    // A March-only reader may read its report, not that global tail metadata.
    book.transition_period(
        "FY2026-P04",
        PeriodTransition::Open,
        principal,
        1,
        b"open-april",
        &Capability::embedded(principal, &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    post_rent(
        &mut book,
        usd,
        principal,
        DateDay::from_ymd(2026, 4, 15).unwrap(),
        b"outside-period",
        150_000,
    )
    .unwrap()
    .unwrap();
    let head = book_head(&book);
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let literal_stock = book
        .trial_balance_at(&read_cap, &periods, Some(head))
        .unwrap()
        .unwrap();
    let literal_activity = book
        .period_activity(&read_cap, &periods, Some(head))
        .unwrap()
        .unwrap();
    let historical = book
        .trial_balance_at(&read_cap, &periods, Some(first_at))
        .unwrap()
        .unwrap();
    assert_eq!(literal_stock.unit_totals[&usd.0], (300_000, 300_000));
    assert_eq!(literal_activity.unit_totals[&usd.0], (300_000, 300_000));
    assert_eq!(historical.unit_totals[&usd.0], (150_000, 150_000));
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for (actual, served, expected) in [
        {
            let (report, served) = scope.trial_balance_served(&periods).unwrap().unwrap();
            (report, served, &literal_stock)
        },
        {
            let (report, served) = scope.period_activity_served(&periods).unwrap().unwrap();
            (report, served, &literal_activity)
        },
    ] {
        assert_eq!(
            actual.canonical_bytes().unwrap(),
            expected.canonical_bytes().unwrap()
        );
        let Served::Maintained(cursors) = served else {
            panic!("expected maintained cells plus the committed tail: {served:?}");
        };
        assert_eq!(cursors.len(), 1);
        assert_eq!((&cursors[0].0, cursors[0].1), (&march, advance.through));
        assert!(cursors[0].2 > 0, "the later posting must be decoded");
    }
    assert_eq!(
        scope.trial_balance_at(&periods, None).unwrap().unwrap(),
        literal_stock
    );
    assert_eq!(
        scope.period_activity(&periods, None).unwrap().unwrap(),
        literal_activity
    );
    assert_eq!(
        scope
            .trial_balance_at(&periods, Some(first_at))
            .unwrap()
            .unwrap(),
        historical
    );

    let limited = reader.clone().for_periods(&[&march]).unwrap();
    let scope = book.read_scope(principal, &limited).unwrap().unwrap();
    let (activity, served) = scope.period_activity_served(&periods).unwrap().unwrap();
    assert_eq!(activity, literal_activity);
    assert!(
        matches!(&served, Served::Literal(reason) if reason.contains("`periods` caveat")),
        "a scoped report must not expose the whole-book tail: {served:?}"
    );
    let through_march = reader
        .clone()
        .effective_through(DateDay::from_ymd(2026, 3, 31).unwrap());
    let effective_scope = book.read_scope(principal, &through_march).unwrap().unwrap();
    let (stock, served) = effective_scope
        .trial_balance_served(&periods)
        .unwrap()
        .unwrap();
    assert_eq!(stock, literal_stock);
    assert!(
        matches!(&served, Served::Literal(reason) if reason.contains("`effective` caveat")),
        "a date-bound report must not expose the whole-book tail: {served:?}"
    );
    let assert_caveat = |refusal: Refusal, name: &str| {
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(
            refusal.message.contains(&format!("`{name}` caveat")),
            "{refusal:?}"
        );
    };
    assert_caveat(
        scope.trial_balance_served(&periods).unwrap().unwrap_err(),
        "periods",
    );
    assert_caveat(
        scope
            .period_activity_served(&["FY2026-P04".into()])
            .unwrap()
            .unwrap_err(),
        "periods",
    );
    let pinned = reader.clone().known_at_most(first_at);
    let scope = book.read_scope(principal, &pinned).unwrap().unwrap();
    assert_caveat(
        scope.trial_balance_served(&periods).unwrap().unwrap_err(),
        "known_at",
    );
    assert_caveat(
        scope.period_activity_served(&periods).unwrap().unwrap_err(),
        "known_at",
    );
    assert_eq!(
        scope
            .trial_balance_at(&periods, Some(first_at))
            .unwrap()
            .unwrap(),
        historical
    );
    assert_eq!(book_head(&book), head);
    assert_eq!(snapshot(&book), before);

    // Reject a damaged cell, then recover from the independently validated
    // immutable checkpoint and its exact tail without repairing either cache.
    let cell = fa_registers::register_vid(
        book_id,
        &fa_registers::CellKey {
            account: account_vid(book_id, "6000"),
            unit_id: usd.0,
            period: march.clone(),
        },
    );
    let contexts = book.purposes();
    let mut change = fgdb::WriteBatch::new(relation::IN_PERIOD);
    change.set_vertex_property(
        cell,
        property::DEBITS_POSTED,
        Some(fa_journal::rows::mantissa_scalar("damaged register", 999_999).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change)))
        .unwrap();
    let damaged_at = book_head(&book);
    let context = book.context().clone();
    let query = contexts.query();
    query.checkpoint().unwrap();
    let (_, mutable_cells) = query
        .with_restriction(|| {
            with_store!(&book.store, core => fa_registers::period_activity_served_at(
                &core.db, &context, &periods, Some(damaged_at),
            ))
        })
        .unwrap();
    assert!(matches!(mutable_cells, Served::Literal(_)));
    assert!(
        !book
            .verify_registers(&reader, &march)
            .unwrap()
            .unwrap()
            .is_green()
    );
    let literal_stock = book
        .trial_balance_at(&reader, &periods, Some(damaged_at))
        .unwrap()
        .unwrap();
    let literal_activity = book
        .period_activity(&reader, &periods, Some(damaged_at))
        .unwrap()
        .unwrap();
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for ((report, served), literal) in [
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        scope.period_activity_served(&periods).unwrap().unwrap(),
    ]
    .into_iter()
    .zip([literal_stock, literal_activity])
    {
        let Served::Maintained(cursors) = served else {
            panic!("the intact checkpoint must recover the damaged cells: {served:?}");
        };
        assert_eq!(cursors.len(), 1);
        assert_eq!((&cursors[0].0, cursors[0].1), (&march, advance.through));
        assert!(cursors[0].2 > 0);
        assert_eq!(report.known_at, damaged_at);
        assert_eq!(report.unit_totals[&usd.0], (300_000, 300_000));
        assert_eq!(
            report.canonical_bytes().unwrap(),
            literal.canonical_bytes().unwrap()
        );
    }
    assert_eq!(book_head(&book), damaged_at);
    assert_eq!(snapshot(&book), before);

    // When the disposable checkpoint pointer is also unusable, both report
    // families must fold the journal literally. Immutable checkpoint bodies
    // and entries remain untouched, and a read still repairs nothing.
    let mut change = fgdb::WriteBatch::new(relation::IN_PERIOD);
    change.set_vertex_property(
        fa_registers::checkpoint::head_vid(book_id, &march),
        property::TARGET_REF,
        None,
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change)))
        .unwrap();
    let damaged_at = book_head(&book);
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for (report, served) in [
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        scope.period_activity_served(&periods).unwrap().unwrap(),
    ] {
        assert!(matches!(served, Served::Literal(_)), "{served:?}");
        assert_eq!(report.known_at, damaged_at);
        assert_eq!(report.unit_totals[&usd.0], (300_000, 300_000));
    }
    assert_eq!(book_head(&book), damaged_at);
    assert_eq!(snapshot(&book), before);
}

/// A selected historical prefix can use its own maintained state under a
/// known-at ceiling, even after later postings and cache damage at HEAD.
#[test]
fn authorized_historical_reports_pin_cache_tail_and_authority_to_the_selected_prefix() {
    use fa_model::symbols::{property, relation};
    use fa_registers::Served;

    let (mut book, usd, day, _) = certified_fixture();
    let principal = VId(1);
    let periods = ["FY2026-P03".to_string()];
    let source = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"INVOICE (facade fixture source document)".to_vec(),
    };
    let before_cache = book_head(&book);
    // A posting in another month: March stays as it was, and the first
    // checkpoint covers a later prefix than `before_cache`.
    post_rent_citing(
        &mut book,
        usd,
        principal,
        DateDay::from_ymd(2026, 4, 15).unwrap(),
        b"next-month",
        (500, 500),
        &source,
    )
    .unwrap()
    .unwrap();
    let advance = book
        .advance_registers(principal, &maintenance_capability(principal), &periods[0])
        .unwrap()
        .unwrap();
    assert!(advance.wrote);
    assert!(advance.through > before_cache);
    let selected = post_rent_citing(
        &mut book,
        usd,
        principal,
        day,
        b"historical-tail",
        (12_345, 12_345),
        &source,
    )
    .unwrap()
    .unwrap()
    .recorded_at();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let literal_stock = book
        .trial_balance_at(&read_cap, &periods, Some(selected))
        .unwrap()
        .unwrap();
    let literal_activity = book
        .period_activity(&read_cap, &periods, Some(selected))
        .unwrap()
        .unwrap();
    assert_eq!(literal_stock.unit_totals[&usd.0], (162_345, 162_345));
    let reader = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(selected);
    let assert_reports = |book: &Book| {
        let scope = book.read_scope(principal, &reader).unwrap().unwrap();
        let reports = [
            scope
                .trial_balance_served_at(&periods, Some(selected))
                .unwrap()
                .unwrap(),
            scope
                .period_activity_served_at(&periods, Some(selected))
                .unwrap()
                .unwrap(),
        ];
        for ((report, served), expected) in reports.iter().zip([&literal_stock, &literal_activity])
        {
            assert_eq!(report.known_at, selected);
            assert_eq!(
                report.canonical_bytes().unwrap(),
                expected.canonical_bytes().unwrap()
            );
            let Served::Maintained(cursors) = served else {
                panic!("historical resident state must serve the admitted prefix: {served:?}");
            };
            assert_eq!(cursors.len(), 1);
            assert_eq!(
                (&cursors[0].0, cursors[0].1),
                (&periods[0], advance.through)
            );
            assert!(
                cursors[0].2 > 0,
                "the selected prefix includes a tail posting"
            );
        }
        assert_eq!(
            scope
                .trial_balance_at(&periods, Some(selected))
                .unwrap()
                .unwrap(),
            literal_stock
        );
        assert_eq!(
            scope
                .period_activity(&periods, Some(selected))
                .unwrap()
                .unwrap(),
            literal_activity
        );
        reports
    };
    let historical_reports = assert_reports(&book);

    // A backdated future publication and a newer cache must not enter either
    // the historical answer or its disclosed serving cursor/tail count.
    post_rent_citing(
        &mut book,
        usd,
        principal,
        day,
        b"later-backdated",
        (700_000, 700_000),
        &source,
    )
    .unwrap()
    .unwrap();
    book.advance_registers(principal, &maintenance_capability(principal), &periods[0])
        .unwrap()
        .unwrap();
    assert_eq!(assert_reports(&book), historical_reports);
    assert_eq!(
        book.trial_balance(&read_cap, &periods)
            .unwrap()
            .unwrap()
            .unit_totals[&usd.0],
        (862_345, 862_345)
    );

    // Damage only the current cache. The historical read must not inspect
    // or repair it, nor silently widen a known-at ceiling to the head.
    let contexts = book.purposes();
    let cell = fa_registers::register_vid(
        book.context().book_id,
        &fa_registers::CellKey {
            account: account_vid(book.context().book_id, "6000"),
            unit_id: usd.0,
            period: periods[0].clone(),
        },
    );
    let mut damage = fgdb::WriteBatch::new(relation::IN_PERIOD);
    damage.set_vertex_property(
        cell,
        property::DEBITS_POSTED,
        Some(fa_journal::rows::mantissa_scalar("damaged current cache", 1).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), damage)))
        .unwrap();
    let head = book_head(&book);
    let snapshot = || {
        contexts
            .query()
            .with_restriction(|| with_store!(&book.store, core => core.db.vertices()).unwrap())
    };
    let before = snapshot();
    assert_eq!(assert_reports(&book), historical_reports);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for refusal in [
        scope.trial_balance_served(&periods).unwrap().unwrap_err(),
        scope.period_activity_served(&periods).unwrap().unwrap_err(),
    ] {
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(refusal.message.contains("`known_at` caveat"));
    }
    // A prefix preceding all caches uses the complete literal report. The
    // prefix the first checkpoint covers is answered by that checkpoint, which
    // was stored one commit later and holds nothing from after it (plan §5.3).
    for at in [before_cache, advance.through] {
        for (report, served) in [
            scope
                .trial_balance_served_at(&periods, Some(at))
                .unwrap()
                .unwrap(),
            scope
                .period_activity_served_at(&periods, Some(at))
                .unwrap()
                .unwrap(),
        ] {
            if at == before_cache {
                assert!(matches!(served, Served::Literal(_)), "{served:?}");
            } else {
                assert_eq!(
                    served,
                    Served::Maintained(vec![(periods[0].clone(), at, 0)])
                );
            }
            assert_eq!(report.known_at, at);
            assert_eq!(report.unit_totals[&usd.0], (150_000, 150_000));
        }
    }
    // A period caveat still disallows inspecting the global delta window,
    // even when that window contains an otherwise admissible historical tail.
    let restricted = reader.clone().for_periods(&[&periods[0]]).unwrap();
    let scope = book.read_scope(principal, &restricted).unwrap().unwrap();
    let (activity, served) = scope
        .period_activity_served_at(&periods, Some(selected))
        .unwrap()
        .unwrap();
    assert_eq!(activity, literal_activity);
    assert!(
        matches!(served, Served::Literal(ref reason) if reason.contains("`periods` caveat")),
        "{served:?}"
    );
    assert_eq!(book_head(&book), head);
    assert_eq!(snapshot(), before, "historical reads must write no repair");
}

/// Reads under a capability (fa-llx; fa-t6m "historical read using a
/// revoked token"): admitted once against current policy, then every
/// read judged by the scope caveats before its query is constructed —
/// refused, never filtered.
#[test]
fn scoped_reads_refuse_before_construction_and_a_revoked_token_never_reads_history() {
    let book_id = Id128([0x48; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x48),
        spec,
        Entropy::deterministic(0x48),
    )
    .unwrap();
    let principal = VId(48);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let posted = post_rent(&mut book, usd, principal, day, b"rent", 150_000)
        .unwrap()
        .unwrap();
    let vid = posted.entry_ref().vid;
    let recorded = posted.recorded_at();
    let before = CommitSeq(recorded.0 - 1);
    let rent = account_vid(book_id, "6000");
    let months = [march.clone()];
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let caveat = |r: Refusal, caveat: &str| {
        assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{}", r.message);
        assert!(
            r.message.contains(&format!("`{caveat}` caveat")),
            "{}",
            r.message
        );
    };

    // Admission: the holder, `read`, and (until whole-entry visibility)
    // no `accounts` caveat.
    for (actor, cap) in [
        (VId(49), reader.clone()),
        (
            principal,
            Capability::embedded(principal, &["post"]).unwrap(),
        ),
        (principal, reader.clone().for_accounts(&["6000"]).unwrap()),
    ] {
        let r = book.read_scope(actor, &cap).unwrap().unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{}", r.message);
    }

    // Unscoped: the facade's reads; a frontier before the entry selects
    // nothing.
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    let (entry, seq) = scope.read_entry(vid, None).unwrap().unwrap().unwrap();
    assert_eq!(
        (entry.entry_digest, seq),
        (posted.entry_ref().entry_digest, recorded)
    );
    assert_eq!(scope.read_entry(vid, Some(before)).unwrap().unwrap(), None);
    assert_eq!(
        scope.trial_balance_at(&months, None).unwrap().unwrap(),
        book.trial_balance(&reader, &months).unwrap().unwrap()
    );

    // known_at ≤ pin: the head and any later frontier refuse; the pin admits.
    let pinned = reader.clone().known_at_most(before);
    let scope = book.read_scope(principal, &pinned).unwrap().unwrap();
    for known_at in [None, Some(recorded)] {
        caveat(
            scope
                .trial_balance_at(&months, known_at)
                .unwrap()
                .unwrap_err(),
            "known_at",
        );
    }
    caveat(
        scope.read_entry(vid, None).unwrap().unwrap_err(),
        "known_at",
    );
    assert_eq!(
        scope
            .trial_balance_at(&months, Some(before))
            .unwrap()
            .unwrap(),
        book.trial_balance_at(&reader, &months, Some(before))
            .unwrap()
            .unwrap()
    );

    // periods ⊆ {March}: March's activity and explanation admit; the
    // trial balance (stock from inception), the as-of, another period
    // and an entry read (its period is unknown before the read) refuse.
    let march_only = reader.clone().for_periods(&[march.as_str()]).unwrap();
    let scope = book.read_scope(principal, &march_only).unwrap().unwrap();
    scope.period_activity(&months, None).unwrap().unwrap();
    let explained = scope.explain_balance(rent, &march, None).unwrap().unwrap();
    assert_eq!(explained.contributions.len(), 1);
    caveat(
        scope.trial_balance_at(&months, None).unwrap().unwrap_err(),
        "periods",
    );
    caveat(
        scope.balance_as_of(day, None).unwrap().unwrap_err(),
        "periods",
    );
    caveat(
        scope
            .period_activity(&["FY2026-P04".to_string()], None)
            .unwrap()
            .unwrap_err(),
        "periods",
    );
    caveat(scope.read_entry(vid, None).unwrap().unwrap_err(), "periods");

    // effective ≤ March 31: through March admits; April refuses.
    let through_march = reader
        .clone()
        .effective_through(DateDay::from_ymd(2026, 3, 31).unwrap());
    let scope = book.read_scope(principal, &through_march).unwrap().unwrap();
    scope.trial_balance_at(&months, None).unwrap().unwrap();
    scope.balance_as_of(day, None).unwrap().unwrap();
    caveat(
        scope
            .balance_as_of(DateDay::from_ymd(2026, 4, 1).unwrap(), None)
            .unwrap()
            .unwrap_err(),
        "effective",
    );

    // branch = <draft>: no trunk read.
    let drafted = reader.clone().on_branch(Id128([0xd7; 16])).unwrap();
    let scope = book.read_scope(principal, &drafted).unwrap().unwrap();
    caveat(
        scope.trial_balance_at(&months, None).unwrap().unwrap_err(),
        "branch",
    );

    // Historical selectors never resurrect authority: expired or revoked
    // now, the token reads nothing, not even the frontier before its end.
    let head = book_head(&book);
    let expired = reader.clone().expiring_at(head);
    let r = book.read_scope(principal, &expired).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-014", 7));
    let req = fa_journal::RevocationRequest {
        capability: Capability::embedded(VId(47), &["issue_capability"]).unwrap(),
        revoked: reader.commitment().unwrap(),
        effective_date: day,
        idempotency_key: b"revoke-reader".to_vec(),
        description: book.seal_text("revoke").unwrap(),
    };
    let purposes = book.purposes();
    let ctx = book.context().clone();
    with_store!(&mut book.store, core => book.runtime.block_on(async {
        fa_journal::revoke_capability(&mut core.db, &purposes, &ctx, req).await
    }))
    .unwrap()
    .expect("revoked");
    let r = book.read_scope(principal, &reader).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-023", 7));
    book.read_scope(principal, &pinned)
        .unwrap()
        .expect("another capability of the same reader still reads");
}

/// `produce` authorizes a production and is checked before any read;
/// the body names no producer (an Agent's production is the same bytes)
/// while the receipt does; an outsider verifies both with the book's
/// public key; with no published state there is nothing to produce.
#[test]
fn bundles_require_produce_and_verify_with_the_book_key() {
    use fa_policy::{Capability as PolicyCapability, Op, Profile};

    let (spec, _) = spec(Id128([0x47; 16]));
    let mut book = Book::create_memory(
        BookKeys::for_development(47),
        spec,
        Entropy::deterministic(47),
    )
    .unwrap();
    let principal = VId(47);
    let request = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: true,
    };
    let producer = PolicyCapability::embedded(principal, &["produce", "read"]).unwrap();
    assert_eq!(
        book.produce_bundle(principal, &producer, None, &request)
            .unwrap()
            .unwrap(),
        None,
        "no published state"
    );
    let witness = PolicyCapability::embedded(principal, &["witness"]).unwrap();
    let published = book.checkpoint(principal, &witness).unwrap().unwrap();
    let at = book_head(&book);
    for (actor, cap, code) in [
        (principal, witness, "FA-REF-011"),
        (VId(48), producer.clone(), "FA-REF-011"),
        (principal, producer.clone().expiring_at(at), "FA-REF-014"),
    ] {
        let refusal = book
            .produce_bundle(actor, &cap, None, &request)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), (code, 7));
    }
    // `produce` alone never discloses the journal: a Prefix bundle lists
    // every leaf, so production also needs whole-book read (fa-ku9).
    let produce_only = PolicyCapability::embedded(principal, &["produce"]).unwrap();
    let refusal = book
        .produce_bundle(principal, &produce_only, None, &request)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
    let agent =
        PolicyCapability::new(principal, Profile::Agent, &[Op::Produce, Op::Read], VId(1)).unwrap();
    let by_agent = book
        .produce_bundle(principal, &agent, None, &request)
        .unwrap()
        .unwrap()
        .expect("the latest state");
    let produced = book
        .produce_bundle(principal, &producer, Some(published.stored.oid), &request)
        .unwrap()
        .unwrap()
        .expect("the named state");
    assert_eq!(
        produced.bundle, by_agent.bundle,
        "the body names no producer"
    );
    assert_ne!(produced.receipt, by_agent.receipt, "the receipt does");
    let report = fa_verify::verify_bundle(
        &produced.bundle.bytes,
        &[book.checkpoint_public_key()],
        Some(&produced.receipt),
    )
    .unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
    let facts = report.receipt.expect("the receipt verified");
    assert_eq!(
        (facts.producer_principal, facts.produced_at_seq),
        (principal.0, at.0)
    );
    assert_eq!(facts.capability_commitment, producer.commitment().unwrap());
    assert_eq!(
        book.produce_bundle(principal, &producer, Some(fa_model::Oid([9; 32])), &request)
            .unwrap()
            .unwrap(),
        None,
        "a state not on the chain"
    );
}

/// Bundle admission covers every integrity and document read, not just the
/// selected output. Even an old state or one account's interval verifies
/// complete retained journal records against HEAD (fa-0x0, fa-2q91).
#[test]
fn bundles_judge_current_integrity_reach_before_selecting_historical_states() {
    let (mut book, usd, day, entry) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["produce", "read"]).unwrap();
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let first = book.checkpoint(principal, &witness).unwrap().unwrap();
    let prefix = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: false,
    };
    let original = book
        .produce_bundle(principal, &producer, Some(first.stored.oid), &prefix)
        .unwrap()
        .unwrap()
        .unwrap();
    post_rent(
        &mut book,
        usd,
        principal,
        DateDay(day.0 + 20),
        b"later-rent",
        150_000,
    )
    .unwrap()
    .unwrap();
    let second = book.checkpoint(principal, &witness).unwrap().unwrap();
    let head = book_head(&book);
    let cash = account_vid(book.context().book_id, "1000");
    let interval = |to: i32, balance: Option<Option<i32>>| fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Index(fa_notary::ScopeRequest::Account {
            account: cash,
            from: day.0 - 14,
            to,
        }),
        balances: balance
            .map(|effective_through| fa_notary::BalanceRequest {
                account: cash,
                unit: usd.0,
                effective_through,
            })
            .into_iter()
            .collect(),
        inline_documents: false,
    };
    let state_of =
        |produced: &crate::book::ProducedBundle| produced.checkpoint.checkpoint.body.state_oid;
    let refused = |book: &mut Book, cap: &Capability, state, request, caveat: &str| {
        let refusal = book
            .produce_bundle(principal, cap, state, request)
            .unwrap()
            .expect_err("out of scope");
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(
            refusal.message.contains(&format!("`{caveat}`")),
            "{}",
            refusal.message
        );
        refusal
    };

    let latest = book
        .produce_bundle(principal, &producer, None, &prefix)
        .unwrap()
        .unwrap()
        .expect("the latest state");
    assert_eq!(state_of(&latest), second.stored.oid);

    // A narrow output does not bound the integrity read. All six caveats
    // refuse before selection, including an interval within its effective
    // bound and a named entry wholly contained in the earlier checkpoint.
    let within = interval(day.0, Some(Some(day.0)));
    let past = interval(day.0 + 20, None);
    let every_day = interval(day.0, Some(None));
    let named_entry = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Entries(vec![entry]),
        balances: Vec::new(),
        inline_documents: false,
    };
    for (caveat, scoped) in proof_scope_denials(&producer, day, first.stored.recorded_at) {
        let expected = refused(&mut book, &scoped, None, &prefix, caveat);
        for request in [&prefix, &within, &past, &every_day, &named_entry] {
            for state in [
                None,
                Some(first.stored.oid),
                Some(second.stored.oid),
                Some(Oid([0xff; 32])),
            ] {
                assert_eq!(
                    refused(&mut book, &scoped, state, request, caveat),
                    expected,
                    "scope refusal reveals neither state existence nor selected contents"
                );
            }
        }
    }
    for pin in [CommitSeq(first.stored.recorded_at.0 - 1), head] {
        refused(
            &mut book,
            &producer.clone().known_at_most(pin),
            Some(first.stored.oid),
            &prefix,
            "known_at",
        );
    }

    // Current whole-book authority can still select the exact historical
    // checkpoint after later posts. Its body remains identical and verifies
    // independently; its new receipt records the present production time.
    let historical = book
        .produce_bundle(principal, &producer, Some(first.stored.oid), &prefix)
        .unwrap()
        .unwrap()
        .expect("the historical state remains available to admitted authority");
    assert_eq!(state_of(&historical), first.stored.oid);
    assert_eq!(historical.bundle, original.bundle);
    let report = fa_verify::verify_bundle(
        &historical.bundle.bytes,
        &[book.checkpoint_public_key()],
        Some(&historical.receipt),
    )
    .unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(
        report.manifest.through_seq, first.stored.state.through_seq.0,
        "the bundle proves the requested state's prefix"
    );
    for request in [&within, &named_entry] {
        let selected = book
            .produce_bundle(principal, &producer, Some(first.stored.oid), request)
            .unwrap()
            .unwrap()
            .unwrap();
        let verified = fa_verify::verify_bundle(
            &selected.bundle.bytes,
            &[book.checkpoint_public_key()],
            Some(&selected.receipt),
        )
        .unwrap();
        assert!(verified.verified(), "{:#?}", verified.checks);
    }
    assert_eq!(
        book_head(&book),
        head,
        "exports and refusals publish nothing"
    );
}

#[test]
fn retiring_an_embedded_signing_key_refuses_prepared_and_new_signatures() {
    let (mut book, _, day, _) = certified_fixture();
    let holder = VId(1);
    let capability = Capability::embedded(holder, &["approve"]).unwrap();
    let key = fa_notary::SigningKey::from_seed(&[234; 32]);
    let wrong_key = fa_notary::SigningKey::from_seed(&[235; 32]);
    book.register_principal_key(
        capability.clone(),
        &key,
        None,
        day,
        b"embedded-principal-key",
        "Register the embedded approver's key",
    )
    .unwrap()
    .unwrap();
    let proposal = [79; 32];
    let prepared = book
        .prepare_approval_signature(&capability, proposal)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.public_key, key.public_key());
    let digest = prepared.approval.digest().unwrap();
    let signature = fa_policy::PrincipalSignature {
        scheme: fa_policy::principal_key::SCHEME_ED25519,
        generation: prepared.generation,
        key_id: prepared.key_id,
        bytes: key.sign(&fa_policy::principal_key::approval_message(&digest)),
    };

    let before = book_head(&book);
    let retire = |book: &mut Book, signer: &fa_notary::SigningKey| {
        book.retire_principal_key(
            capability.clone(),
            signer,
            day,
            b"retire-embedded-principal-key",
            "Retire the embedded approver's key",
        )
        .unwrap()
    };
    let refusal = retire(&mut book, &wrong_key).unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PRINCIPAL_KEY);
    assert_eq!(book_head(&book), before);

    let retired = retire(&mut book, &key).unwrap();
    assert!(!retired.already_recorded);
    assert_eq!(retired.key_id, prepared.key_id);
    let replayed = retire(&mut book, &key).unwrap();
    assert!(replayed.already_recorded);
    assert_eq!(replayed.control_entry, retired.control_entry);
    assert_eq!(replayed.recorded_at, retired.recorded_at);

    let prepare_refusal = book
        .prepare_approval_signature(&capability, proposal)
        .unwrap()
        .unwrap_err();
    let detached_refusal = book
        .approve_detached(capability.clone(), proposal, signature)
        .unwrap()
        .unwrap_err();
    let direct_refusal = book
        .approve_signed(capability.clone(), proposal, &key)
        .unwrap()
        .unwrap_err();
    let unsigned_refusal = book.approve(capability, proposal).unwrap().unwrap_err();
    for refusal in [
        prepare_refusal,
        detached_refusal,
        direct_refusal,
        unsigned_refusal,
    ] {
        assert_eq!(refusal.code, fa_journal::refusal::code::APPROVAL_SIGNATURE);
        assert!(refusal.message.contains("retired"));
    }
    assert_eq!(book_head(&book), retired.recorded_at);
}

#[test]
fn principal_key_history_applies_the_same_admission_to_async_and_sync_reads() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let approver = Capability::embedded(principal, &["approve"]).unwrap();
    let other_approver = Capability::embedded(VId(2), &["approve"]).unwrap();
    let reader = Capability::embedded(VId(2), &["read"]).unwrap();
    let unrelated = Capability::embedded(principal, &["post"]).unwrap();
    let signer = fa_notary::SigningKey::from_seed(&[232; 32]);
    let registered = book
        .register_principal_key(
            approver.clone(),
            &signer,
            None,
            day,
            b"principal-key-history-admission",
            "Register the principal's signing key",
        )
        .unwrap()
        .unwrap();
    let pinned_reader = reader.clone().known_at_most(registered.recorded_at);
    let pinned_approver = approver.clone().known_at_most(registered.recorded_at);
    let purposes = book.purposes();

    for allowed in [&approver, &reader] {
        let synchronous = book.principal_keys(allowed, principal).unwrap().unwrap();
        let asynchronous =
            with_store!(&book.store, core => core.principal_keys(&purposes, allowed, principal))
                .unwrap()
                .unwrap();
        assert_eq!(synchronous, asynchronous);
        assert_eq!(asynchronous.len(), 1);
        assert_eq!(asynchronous[0].control_entry, registered.control_entry);
        assert_eq!(asynchronous[0].key.public_key, signer.public_key());
    }

    for denied in [
        &other_approver,
        &unrelated,
        &pinned_reader,
        &pinned_approver,
    ] {
        let synchronous = book.principal_keys(denied, principal).unwrap().unwrap_err();
        let asynchronous =
            with_store!(&book.store, core => core.principal_keys(&purposes, denied, principal))
                .unwrap()
                .unwrap_err();
        assert_eq!(synchronous.code, asynchronous.code);
        assert_eq!(asynchronous.exit, fa_journal::exit::SAFETY);
    }
    assert_eq!(book_head(&book), registered.recorded_at);
}

#[test]
fn portable_trial_balance_replays_across_principal_key_retirement() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let approver = Capability::embedded(principal, &["approve"]).unwrap();
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let signer = fa_notary::SigningKey::from_seed(&[234; 32]);
    book.register_principal_key(
        approver.clone(),
        &signer,
        None,
        day,
        b"report-key-registration",
        "Register the report fixture's approval key",
    )
    .unwrap()
    .unwrap();

    let selection = crate::TrialBalanceSelection::AsOf(day);
    let before = book
        .certify_trial_balance(&producer, selection.clone(), None)
        .unwrap()
        .unwrap();
    let retired = book
        .retire_principal_key(
            approver,
            &signer,
            day,
            b"report-key-retirement",
            "Retire the report fixture's approval key",
        )
        .unwrap()
        .unwrap();
    let after = book
        .certify_trial_balance(&producer, selection, None)
        .unwrap()
        .unwrap();
    assert_eq!(after.certificate.known_at, retired.recorded_at);
    assert!(after.certificate.known_at > before.certificate.known_at);
    assert_eq!(
        after.certificate.journal_leaves,
        before.certificate.journal_leaves + 1
    );
    assert_eq!(after.report.rows, before.report.rows);

    let checkpoint = book.checkpoint(principal, &witness).unwrap().unwrap();
    let trusted_keys = [book.checkpoint_public_key()];
    let produced = book
        .produce_report_bundle(
            principal,
            &producer,
            Some(checkpoint.stored.oid),
            &after.certificate,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let verified = fa_verify::report::verify_report(
        &produced.bundle.bytes,
        &trusted_keys,
        None,
        Some(&produced.receipt),
    )
    .unwrap();
    assert_eq!(verified.known_at, retired.recorded_at.0);
    assert_eq!(verified.certificate_digest, after.certificate.digest);
    assert_eq!(verified.output_digest, after.certificate.output_digest);

    let parent = crate::consolidation::ReplayedParentTrialBalance::verify_portable_parent(
        &crate::consolidation::PortableParentBundle {
            bundle: &produced.bundle.bytes,
            trusted_keys: &trusted_keys,
            expected_checkpoint: None,
            receipt: Some(&produced.receipt),
            expected_certificate: Some(&after.certificate.digest),
        },
    )
    .unwrap();
    assert_eq!(parent.trial_balance(), &after.report);
}

#[test]
fn production_format_refusals_assign_no_bates_and_preserve_the_journal() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let key = fa_notary::SigningKey::from_seed(&[233; 32]);
    book.register_principal_key(
        Capability::embedded(principal, &["approve"]).unwrap(),
        &key,
        None,
        day,
        b"production-format-key",
        "Register the production formatter test's attesting principal",
    )
    .unwrap()
    .unwrap();
    book.sign_with_principal_key(key);
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let document = book.documents(&read_cap, None).unwrap().unwrap()[0].oid;
    let documents = vec![fa_journal::ProducedDocument {
        document,
        pages: None,
        designation: None,
    }];
    let claims = crate::PrivilegeClaims::default();
    for (index, (matter, prefix, label, message)) in [
        (
            "matter,with-comma",
            "CASE",
            None,
            "cannot be represented exactly",
        ),
        (
            "comma-prefix",
            "CASE,",
            None,
            "cannot be represented exactly",
        ),
        (
            "matterþwith-thorn",
            "CASE",
            None,
            "cannot be represented exactly",
        ),
        (
            "ambiguous-exhibit",
            "CASE",
            Some("A;B"),
            "cannot be represented exactly",
        ),
        (
            "forward-path-prefix",
            "../../escape",
            None,
            "path separator",
        ),
        ("backward-path-prefix", "..\\escape", None, "path separator"),
    ]
    .into_iter()
    .enumerate()
    {
        // These are admitted journal objects. Format-specific refusals belong
        // to production preflight, before its irreversible Bates assignment.
        book.open_production(
            producer.clone(),
            fa_journal::ProductionProfile {
                book_id: book.context().book_id,
                matter: matter.into(),
                bates_prefix: prefix.into(),
                first_bates: 41,
                load_file_format: 1,
                protective_order: None,
            },
            day,
            format!("format-profile-{index}").as_bytes(),
        )
        .unwrap()
        .unwrap();
        if let Some(label) = label {
            book.mark_exhibit(producer.clone(), matter, document, label)
                .unwrap()
                .unwrap();
        }
        let before = book_head(&book);
        let profile = book
            .production(&producer, matter)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(profile.next_bates, 41);
        assert!(profile.ranges.is_empty());
        let refusal = book
            .produce_volume(
                &producer,
                matter,
                documents.clone(),
                &claims,
                "VOL001",
                day,
                format!("format-refusal-{index}").as_bytes(),
            )
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-100", 2));
        assert!(refusal.message.contains(message), "{matter}: {refusal:?}");
        assert_eq!(book_head(&book), before, "{matter}");
        assert_eq!(
            book.production(&producer, matter)
                .unwrap()
                .unwrap()
                .unwrap(),
            profile,
            "{matter}"
        );
        let reader = Capability::embedded(producer.holder(), &["read"]).unwrap();
        assert!(
            book.document_bates_ranges(&reader, &document)
                .unwrap()
                .unwrap()
                .is_empty()
        );
    }

    // Direct journal production is independent of delivery. Rendering its
    // already assigned ranges must also refuse an escaping native filename.
    for matter in ["forward-path-prefix", "backward-path-prefix"] {
        let produced = book
            .produce(
                producer.clone(),
                matter,
                documents.clone(),
                day,
                format!("direct-{matter}").as_bytes(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(produced.ranges[0].range.start, 41);
        let before = book_head(&book);
        let refusal = book
            .production_volume(&producer, &produced, &claims, "VOL001")
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-100", 2));
        assert!(refusal.message.contains("path separator"));
        assert_eq!(book_head(&book), before);
    }

    book.open_production(
        producer.clone(),
        fa_journal::ProductionProfile {
            book_id: book.context().book_id,
            matter: "representable-matter".into(),
            bates_prefix: "CASE".into(),
            first_bates: 41,
            load_file_format: 1,
            protective_order: None,
        },
        day,
        b"format-positive-profile",
    )
    .unwrap()
    .unwrap();
    book.mark_exhibit(producer.clone(), "representable-matter", document, "Px-12")
        .unwrap()
        .unwrap();
    let before = book_head(&book);
    let (produced, rendered) = book
        .produce_volume(
            &producer,
            "representable-matter",
            documents,
            &claims,
            "VOL001",
            day,
            b"format-positive-volume",
        )
        .unwrap()
        .unwrap();
    assert!(book_head(&book) > before);
    assert_eq!(rendered.records[0].bates.start_number, 41);
    assert!(produced.next_bates > 41);
    assert!(!rendered.natives.is_empty());
    assert_eq!(
        fa_formats::load_file::parse_concordance_dat(rendered.dat.as_ref().unwrap()).unwrap(),
        rendered.records
    );
    let before = book_head(&book);
    assert_eq!(
        book.production_volume(&producer, &produced, &claims, "VOL001")
            .unwrap()
            .unwrap(),
        rendered
    );
    assert_eq!(book_head(&book), before);
}

#[test]
fn production_volumes_judge_scope_and_current_authority_before_matter_reads() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    book.open_production(
        producer.clone(),
        fa_journal::ProductionProfile {
            book_id: book.context().book_id,
            matter: "known-matter".into(),
            bates_prefix: "CASE".into(),
            first_bates: 1,
            load_file_format: 1,
            protective_order: None,
        },
        day,
        b"open-scope-matter",
    )
    .unwrap()
    .unwrap();
    let document = book.documents(&producer, None).unwrap().unwrap()[0].oid;
    let documents = vec![fa_journal::ProducedDocument {
        document,
        pages: None,
        designation: None,
    }];
    let produced = book
        .produce(
            producer.clone(),
            "known-matter",
            documents.clone(),
            day,
            b"scope-volume-source",
        )
        .unwrap()
        .unwrap();
    let claims = crate::PrivilegeClaims::default();
    let rendered = book
        .production_volume(&producer, &produced, &claims, "VOL001")
        .unwrap()
        .unwrap();
    assert!(!rendered.natives.is_empty());
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    assert_eq!(
        book.production_volume(&reader, &produced, &claims, "VOL001")
            .unwrap()
            .unwrap(),
        rendered,
        "rendering existing ranges remains a read, without new production authority"
    );
    let prefix = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: false,
    };
    let before = book_head(&book);
    let mut denied: Vec<_> = proof_scope_denials(&producer, day, before)
        .into_iter()
        .map(|(caveat, capability)| (Some(caveat), capability, "FA-REF-011"))
        .collect();
    denied.push((None, producer.clone().expiring_at(before), "FA-REF-014"));
    denied.push((
        None,
        Capability::embedded(principal, &["produce"]).unwrap(),
        "FA-REF-011",
    ));
    for (caveat, capability, code) in denied {
        let mut expected = None;
        for matter in ["known-matter", "unknown-matter"] {
            for volume in ["VOL001", "not/a/volume"] {
                for refusal in [
                    book.produce_bundle_volume(
                        principal,
                        &capability,
                        matter,
                        Some(Oid([0xff; 32])),
                        &prefix,
                        &claims,
                        volume,
                        false,
                        None,
                        day,
                        Some(b"denied-bundle-volume"),
                    )
                    .unwrap()
                    .unwrap_err(),
                    book.produce_volume(
                        &capability,
                        matter,
                        documents.clone(),
                        &claims,
                        volume,
                        day,
                        b"denied-document-volume",
                    )
                    .unwrap()
                    .unwrap_err(),
                    book.production_volume(&capability, &produced, &claims, volume)
                        .unwrap()
                        .unwrap_err(),
                ] {
                    assert_eq!((refusal.code, refusal.exit), (code, 7));
                    if let Some(caveat) = caveat {
                        assert!(refusal.message.contains(&format!("`{caveat}`")));
                    }
                    if let Some(expected) = &expected {
                        assert_eq!(
                            &refusal, expected,
                            "no matter or volume detail before authority"
                        );
                    } else {
                        expected = Some(refusal);
                    }
                }
            }
        }
    }
    assert_eq!(book_head(&book), before, "refusal assigns no Bates numbers");
}

fn proof_scope_denials(
    capability: &Capability,
    day: DateDay,
    pin: CommitSeq,
) -> [(&'static str, Capability); 6] {
    [
        (
            "accounts",
            capability.clone().for_accounts(&["1000"]).unwrap(),
        ),
        (
            "periods",
            capability.clone().for_periods(&["FY2026-P03"]).unwrap(),
        ),
        ("effective", capability.clone().effective_through(day)),
        ("known_at", capability.clone().known_at_most(pin)),
        (
            "branch",
            capability.clone().on_branch(Id128([0xd1; 16])).unwrap(),
        ),
        (
            "books",
            capability.clone().for_books(&[Id128([0xf1; 16])]).unwrap(),
        ),
    ]
}

/// Proofs recompute the whole chain at HEAD even when the output names
/// one entry, account or historical checkpoint. The embedded facade must
/// enforce that actual reach as the CLI does (fa-0x0); in particular, a
/// balance proof's complete payload closure cannot leak the other account.
#[test]
fn proof_exports_require_whole_book_scope_before_checkpoint_selection() {
    use crate::{ProofKind, ProofRequest, SuffixRequest};
    use fa_policy::{Op, Profile};

    let (mut book, usd, day, entry) = certified_fixture();
    let principal = VId(1);
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let first = book.checkpoint(principal, &witness).unwrap().unwrap();
    post_rent(
        &mut book,
        usd,
        principal,
        day,
        b"proof-suffix-rent",
        150_000,
    )
    .unwrap()
    .unwrap();
    let second = book.checkpoint(principal, &witness).unwrap().unwrap();
    let before = book_head(&book);
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let book_scoped = producer
        .clone()
        .for_books(&[book.context().book_id])
        .unwrap();
    let agent =
        Capability::new(principal, Profile::Agent, &[Op::Read, Op::Produce], VId(1)).unwrap();
    let old =
        fa_verify::Checkpoint::decode(&crate::proof::checkpoint_bytes(&first.stored).unwrap())
            .unwrap();
    let new =
        fa_verify::Checkpoint::decode(&crate::proof::checkpoint_bytes(&second.stored).unwrap())
            .unwrap();

    for kind in [
        ProofKind::State,
        ProofKind::Checkpoint,
        ProofKind::SignedCheckpoint,
        ProofKind::Inclusion {
            entry,
            with_record: false,
        },
        ProofKind::Inclusion {
            entry,
            with_record: true,
        },
        ProofKind::Consistency {
            next_state: second.stored.oid,
        },
        ProofKind::Prefix,
        ProofKind::PrefixWithRecords,
        ProofKind::Balance {
            account: account_vid(book.context().book_id, "1000"),
            unit: usd,
            effective_through: Some(day),
        },
    ] {
        let request = ProofRequest {
            state: Some(first.stored.oid),
            kind,
        };
        let produced = book
            .export_proof(principal, &book_scoped, request)
            .unwrap()
            .unwrap();
        let by_agent = book
            .export_proof(principal, &agent, request)
            .unwrap()
            .unwrap();
        assert_eq!(
            produced, by_agent,
            "read-only proofs remain lawful for an Agent"
        );
        assert_eq!(produced.checkpoint.oid, first.stored.oid);
        assert!(!produced.bytes.is_empty());
        if kind == ProofKind::State {
            let state = fa_verify::verify_state(&produced.bytes).unwrap();
            assert_eq!(state.oid, first.stored.oid.0);
            assert_eq!(state.checkpoint, old);
        }
        if kind == ProofKind::PrefixWithRecords {
            fa_verify::proof::production::derivation::verify_prefix_with_records(
                &produced.bytes,
                &old,
            )
            .expect("complete authorized payload prefix verifies offline");
        }
        for (caveat, scoped) in proof_scope_denials(&producer, day, first.stored.recorded_at) {
            let refusal = book
                .export_proof(principal, &scoped, request)
                .unwrap()
                .expect_err("a requested proof never widens read scope");
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7), "{kind:?}");
            assert!(
                refusal.message.contains(&format!("`{caveat}`")),
                "{refusal:?}"
            );
            let absent = book
                .export_proof(
                    principal,
                    &scoped,
                    ProofRequest {
                        state: Some(Oid([0xff; 32])),
                        ..request
                    },
                )
                .unwrap()
                .unwrap_err();
            assert_eq!(
                refusal, absent,
                "scope refusal does not reveal checkpoint existence"
            );
        }
    }

    let request = SuffixRequest {
        state: first.stored.oid,
        next_state: Some(second.stored.oid),
    };
    let suffix = book
        .export_suffix(principal, &producer, request)
        .unwrap()
        .unwrap();
    fa_verify::verify_consistency(&suffix.consistency, &old, &new).unwrap();
    assert_eq!(suffix.records.len() as u64, new.leaf_count - old.leaf_count);
    assert!(!suffix.records.is_empty());
    for record in &suffix.records {
        assert_eq!(
            fa_verify::verify_inclusion(record, &new).unwrap().record,
            fa_verify::RecordCheck::Recomputed,
        );
    }
    for (caveat, scoped) in proof_scope_denials(&producer, day, first.stored.recorded_at) {
        let refusal = book
            .export_suffix(principal, &scoped, request)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(
            refusal.message.contains(&format!("`{caveat}`")),
            "{refusal:?}"
        );
        let absent = book
            .export_suffix(
                principal,
                &scoped,
                SuffixRequest {
                    state: Oid([0xff; 32]),
                    next_state: None,
                },
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal, absent);
    }
    assert_eq!(
        book_head(&book),
        before,
        "export and refusal publish nothing"
    );
}

/// The same whole-chain verification powers witness cosigning. Scope
/// admission precedes checkpoint selection and even decoding caller-supplied
/// prior/onto bytes; those inputs cannot turn a scoped reader into a witness
/// of out-of-scope history (fa-0x0).
#[test]
fn checkpoint_witnesses_judge_scope_before_inputs_or_signatures() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let witness = Capability::embedded(principal, &["read", "witness"]).unwrap();
    let book_scoped = witness
        .clone()
        .for_books(&[book.context().book_id])
        .unwrap();
    let published = book.checkpoint(principal, &witness).unwrap().unwrap();
    let before = book_head(&book);
    let key = fa_notary::SigningKey::from_seed(&[0x76; 32]);
    let request = crate::WitnessRequest {
        state: Some(published.stored.oid),
        ..crate::WitnessRequest::default()
    };
    let cosigned = book
        .witness_checkpoint(principal, &book_scoped, &key, request)
        .unwrap()
        .unwrap();
    let verified = fa_verify::verify_checkpoint(
        &cosigned.cosigned,
        &[book.checkpoint_public_key(), key.public_key()],
    )
    .expect("both authorized signatures verify independently");
    assert_eq!(verified.signed_by.len(), 2);
    assert_eq!(cosigned.checkpoint.oid, published.stored.oid);
    for (caveat, scoped) in proof_scope_denials(&witness, day, published.stored.recorded_at) {
        for requested in [
            request,
            crate::WitnessRequest::default(),
            crate::WitnessRequest {
                state: Some(Oid([0xff; 32])),
                ..request
            },
            crate::WitnessRequest {
                previous: Some(b"not a checkpoint"),
                ..request
            },
            crate::WitnessRequest {
                onto: Some(b"not a checkpoint"),
                ..request
            },
        ] {
            let refusal = book
                .witness_checkpoint(principal, &scoped, &key, requested)
                .unwrap()
                .expect_err("a scoped witness cannot observe or cosign the whole chain");
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
            assert!(
                refusal.message.contains(&format!("`{caveat}`")),
                "{refusal:?}"
            );
        }
    }
    assert_eq!(
        book_head(&book),
        before,
        "cosigning and refusal publish nothing"
    );
}
