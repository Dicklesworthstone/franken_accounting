//! Binary-level integration tests for party-scoped legal holds, retention
//! enforcement across overlapping holds, and replayable investigator workpapers
//! (plan §8.5, §9.7, §14.6; bead fa-newk).

use std::collections::BTreeSet;
use std::path::Path;

use fa_cli::json::{self, Json};

use super::{fa, tmp};

#[path = "../cli_support/signing_key.rs"]
mod signing_key;
use signing_key::signing_key;

fn parse(stdout: &str) -> Json {
    let line = stdout.lines().next().expect("robot JSON line");
    json::parse(line).unwrap_or_else(|e| panic!("invalid JSON ({e}): {line}"))
}

fn data(v: &Json) -> &Json {
    v.get("data").expect("envelope.data")
}

fn text<'a>(v: &'a Json, key: &str) -> &'a str {
    v.get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("missing string `{key}` in {v:?}"))
}

fn int(v: &Json, key: &str) -> i128 {
    match v.get(key) {
        Some(Json::Int(n)) => *n,
        other => panic!("missing int `{key}` (got {other:?}) in {v:?}"),
    }
}

fn arr<'a>(v: &'a Json, key: &str) -> &'a [Json] {
    v.get(key)
        .and_then(Json::as_arr)
        .unwrap_or_else(|| panic!("missing array `{key}` in {v:?}"))
}

fn bool_field(v: &Json, key: &str) -> bool {
    match v.get(key) {
        Some(Json::Bool(b)) => *b,
        other => panic!("missing bool `{key}` (got {other:?}) in {v:?}"),
    }
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let mut full = args.to_vec();
    full.push("--json");
    let (code, out, err) = fa(book, &full);
    assert_eq!(
        code, 0,
        "command failed (exit {code}): args={args:?}\nstdout={out}\nstderr={err}"
    );
    parse(&out)
}

fn write_file(dir: &Path, name: &str, body: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, body).expect("write fixture file");
    p.display().to_string()
}

fn add_doc(book: &Path, dir: &Path, name: &str, kind: &str, body: &str) -> (String, String) {
    let path = write_file(dir, name, body);
    let out = ok(
        book,
        &[
            "document",
            "add",
            &path,
            "--kind",
            kind,
            "--grade",
            "HumanUpload",
        ],
    );
    let d = data(&out);
    let oid = text(d, "oid").to_string();
    let doc_vid = format!(
        "{:032x}",
        fa_journal::evidence::document_vid(&fa_model::Oid(hex32(&oid))).0
    );
    (oid, doc_vid)
}

fn hex32(h: &str) -> [u8; 32] {
    assert_eq!(h.len(), 64, "expected 64-hex oid, got `{h}`");
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).expect("hex byte");
    }
    out
}

fn init_party_book(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = tmp(name).expect("temp dir");
    let book = dir.join("book");
    ok(&book, &["book", "create", "--name", name]);
    let chart = write_file(
        &dir,
        "chart.json",
        r#"{
  "accounts": [
    {"code": "1000", "name": "Cash", "type": "Asset", "unit": "USD"},
    {"code": "1200", "name": "Accounts Receivable", "type": "Asset", "unit": "USD"},
    {"code": "4000", "name": "Revenue", "type": "Revenue", "unit": "USD"},
    {"code": "5000", "name": "Operating Expense", "type": "Expense", "unit": "USD"}
  ]
}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", "FY2026-P03"]);
    (dir, book)
}

fn head_seq(book: &Path) -> i128 {
    let info = ok(book, &["book", "info"]);
    int(
        info.get("coordinate").expect("book info coordinate"),
        "known_at",
    )
}

fn add_party(book: &Path, dir: &Path, code: &str, name: &str, ext_ids: &[(&str, &str)]) -> String {
    let ext_json: Vec<String> = ext_ids
        .iter()
        .map(|(sys, id)| format!(r#"{{"system":"{sys}","id":"{id}"}}"#))
        .collect();
    let body = format!(
        r#"{{"code":"{code}","kind":"Vendor","name":"{name}","external_ids":[{}]}}"#,
        ext_json.join(",")
    );
    let file = write_file(dir, &format!("party_{code}.json"), &body);
    let out = ok(book, &["party", "add", &file]);
    text(data(&out), "target").to_string()
}

fn post_entry(book: &Path, dir: &Path, name: &str, intent_json: &str) -> String {
    let file = write_file(dir, name, intent_json);
    let out = ok(book, &["post", "--intent", &file]);
    text(data(&out), "vid").to_string()
}

fn subject_set(v: &Json) -> BTreeSet<String> {
    arr(v, "subjects")
        .iter()
        .map(|s| s.as_str().expect("subject hex").to_string())
        .collect()
}

#[test]
fn shared_subjects_cycles_and_duplicates_have_one_stable_closure() {
    let (dir, book) = init_party_book("party-hold-closure");

    let p412_vid = add_party(
        &book,
        &dir,
        "P-412",
        "Target Vendor LLC",
        &[("CRM", "SHARED-ALIAS"), ("CRM", "EXT-412")],
    );
    let p999_vid = add_party(
        &book,
        &dir,
        "P-999",
        "Unrelated Party Corp",
        &[("ERP", "SHARED-ALIAS")],
    );

    let (auth_oid, _auth_vid) = add_doc(&book, &dir, "order1.txt", "Memo", "Preservation order #1");
    let (auth2_oid, _) = add_doc(&book, &dir, "order2.txt", "Memo", "Preservation order #2");
    let (shared_oid, shared_vid) = add_doc(
        &book,
        &dir,
        "shared.txt",
        "Invoice",
        "Shared contract invoice",
    );
    let (p412_doc_oid, p412_doc_vid) =
        add_doc(&book, &dir, "p412_only.txt", "Invoice", "Target invoice");
    let (sup_oid, sup_vid) = add_doc(
        &book,
        &dir,
        "supplement.txt",
        "Receipt",
        "Post-commit supplement",
    );
    let (other_oid, other_vid) = add_doc(
        &book,
        &dir,
        "other_only.txt",
        "Invoice",
        "Unrelated invoice",
    );

    // E1 (P-412) cites both D_shared and D_p412_only.
    let e1 = post_entry(
        &book,
        &dir,
        "e1.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"p412-e1","description":"Target bill 1","evidence":["{shared_oid}","{p412_doc_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"100.00 USD","party":"P-412"}},{{"side":"credit","account":"1000","amount":"100.00 USD"}}]}}"#
        ),
    );
    // E2 (P-412) also cites D_p412_only (duplicate/diamond path to D_p412_only).
    let e2 = post_entry(
        &book,
        &dir,
        "e2.json",
        &format!(
            r#"{{"effective_date":"2026-03-06","idempotency_key":"p412-e2","description":"Target bill 2","evidence":["{p412_doc_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"50.00 USD","party":"P-412"}},{{"side":"credit","account":"1000","amount":"50.00 USD"}}]}}"#
        ),
    );
    // Supersession chain over E1: E_rev reverses E1, then E_rerev reverses E_rev.
    let e_rev_out = ok(
        &book,
        &[
            "reverse",
            &e1,
            "--effective",
            "2026-03-07",
            "--reason",
            "DataEntryError",
            "--key",
            "rev-e1",
        ],
    );
    let e_rev = text(data(&e_rev_out), "vid").to_string();
    let e_rerev_out = ok(
        &book,
        &[
            "reverse",
            &e_rev,
            "--effective",
            "2026-03-08",
            "--reason",
            "DataEntryError",
            "--key",
            "rerev-e1",
        ],
    );
    let e_rerev = text(data(&e_rerev_out), "vid").to_string();

    // Supplemental evidence attached after commit onto E1.
    ok(&book, &["document", "attach", &e1, "--evidence", &sup_oid]);

    // Joint entry referencing BOTH P-412 and P-999 on distinct legs.
    let e_joint = post_entry(
        &book,
        &dir,
        "e_joint.json",
        &format!(
            r#"{{"effective_date":"2026-03-09","idempotency_key":"joint-1","description":"Joint allocation","evidence":["{shared_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"30.00 USD","party":"P-412"}},{{"side":"debit","account":"5000","amount":"70.00 USD","party":"P-999"}},{{"side":"credit","account":"1000","amount":"100.00 USD"}}]}}"#
        ),
    );

    // Completely unrelated P-999 entry citing D_shared and D_other_only.
    let e_other = post_entry(
        &book,
        &dir,
        "e_other.json",
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"p999-e1","description":"Unrelated expense","evidence":["{shared_oid}","{other_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"200.00 USD","party":"P-999"}},{{"side":"credit","account":"1000","amount":"200.00 USD"}}]}}"#
        ),
    );

    // Negative controls: ambiguous alias, non-canonical alias, unsupported scope, unsupported branch.
    let (rc_ambig, out_ambig, err_ambig) = fa(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "party:SHARED-ALIAS",
            "--purpose",
            "Ambiguous alias probe",
            "--json",
        ],
    );
    assert_eq!(
        rc_ambig, 3,
        "ambiguous alias must refuse: {out_ambig} {err_ambig}"
    );
    assert_eq!(text(data(&parse(&out_ambig)), "refusal_id"), "FA-REF-141");
    assert!(
        !out_ambig.contains("P-412")
            && !out_ambig.contains("P-999")
            && !out_ambig.contains(&p412_vid)
            && !out_ambig.contains(&p999_vid),
        "ambiguous alias refusal must not leak party identities: {out_ambig}"
    );

    let (rc_ext, out_ext, _) = fa(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "party:EXT-412",
            "--purpose",
            "Non-canonical alias probe",
            "--json",
        ],
    );
    assert_eq!(
        rc_ext, 3,
        "non-canonical external id must refuse: {out_ext}"
    );
    assert_eq!(text(data(&parse(&out_ext)), "refusal_id"), "FA-REF-141");

    let (rc_bad_scope, out_bad_scope, _) = fa(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "account:1000",
            "--purpose",
            "Unsupported reach probe",
            "--json",
        ],
    );
    assert_eq!(
        rc_bad_scope, 2,
        "unsupported scope must be exit 2: {out_bad_scope}"
    );

    let (rc_branch, out_branch, _) = fa(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "party:P-412",
            "--branch",
            "scenario:what-if",
            "--purpose",
            "Non-trunk probe",
            "--json",
        ],
    );
    assert_eq!(
        rc_branch, 2,
        "non-trunk --branch flag on document hold must be rejected exit 2: {out_branch}"
    );

    // Place snapshot hold by code, then another by exact 32-hex Party VId at the same coordinate.
    let head_before = head_seq(&book).to_string();
    let h_code = ok(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "party:P-412",
            "--coverage",
            "snapshot",
            "--purpose",
            "Matter 2026-A",
            "--as-known-at",
            &head_before,
            "--key",
            "party-snap-code",
        ],
    );
    let h_code_data = data(&h_code);
    let h_code_vid = text(h_code_data, "hold_vid").to_string();
    let subjects_by_code = subject_set(h_code_data);
    let digest_by_code = text(
        h_code_data.get("party").expect("party meta"),
        "closure_digest",
    )
    .to_string();

    let h_vid = ok(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            &format!("party:{p412_vid}"),
            "--coverage",
            "snapshot",
            "--purpose",
            "Matter 2026-A",
            "--as-known-at",
            &head_before,
            "--key",
            "party-snap-vid",
        ],
    );
    let h_vid_data = data(&h_vid);
    let subjects_by_vid = subject_set(h_vid_data);
    let digest_by_vid = text(
        h_vid_data.get("party").expect("party meta"),
        "closure_digest",
    )
    .to_string();

    assert_eq!(
        subjects_by_code, subjects_by_vid,
        "code and VId selectors must produce identical subject closures"
    );
    assert_eq!(
        digest_by_code, digest_by_vid,
        "code and VId selectors must produce identical closure digests"
    );

    let expected: BTreeSet<String> = [
        p412_vid.clone(),
        e1.clone(),
        e2.clone(),
        e_rev.clone(),
        e_rerev.clone(),
        e_joint.clone(),
        shared_vid.clone(),
        p412_doc_vid.clone(),
        sup_vid.clone(),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        subjects_by_code, expected,
        "closure mismatch: observed={subjects_by_code:?} expected={expected:?}"
    );
    assert!(
        !subjects_by_code.contains(&p999_vid),
        "unrelated party leaked"
    );
    assert!(
        !subjects_by_code.contains(&e_other),
        "unrelated entry leaked"
    );
    assert!(
        !subjects_by_code.contains(&other_vid),
        "unrelated doc leaked"
    );

    // Exact retry with same key is idempotent; altered authority under same key is conflict (exit 6).
    let retry = ok(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "party:P-412",
            "--coverage",
            "snapshot",
            "--purpose",
            "Matter 2026-A",
            "--as-known-at",
            &head_before,
            "--key",
            "party-snap-code",
        ],
    );
    assert!(bool_field(data(&retry), "already_recorded"));
    assert_eq!(text(data(&retry), "hold_vid"), h_code_vid);

    let (rc_conflict, out_conflict, _) = fa(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth2_oid,
            "--scope",
            "party:P-412",
            "--coverage",
            "snapshot",
            "--purpose",
            "Matter 2026-A",
            "--as-known-at",
            &head_before,
            "--key",
            "party-snap-code",
            "--json",
        ],
    );
    assert_eq!(
        rc_conflict, 6,
        "altered authority under same key must conflict: {out_conflict}"
    );

    // Continuing hold vs Snapshot hold on later arrivals.
    let h_cont = ok(
        &book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &auth2_oid,
            "--scope",
            "party:P-412",
            "--coverage",
            "continuing",
            "--purpose",
            "Ongoing monitoring",
            "--key",
            "party-cont-p412",
        ],
    );
    let h_cont_vid = text(data(&h_cont), "hold_vid").to_string();

    let (late_oid, late_vid) = add_doc(
        &book,
        &dir,
        "late_doc.txt",
        "Invoice",
        "Later arrival invoice",
    );
    let _e_late = post_entry(
        &book,
        &dir,
        "e_late.json",
        &format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"p412-late","description":"Late posting","evidence":["{late_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"40.00 USD","party":"P-412"}},{{"side":"credit","account":"1000","amount":"40.00 USD"}}]}}"#
        ),
    );

    let late_holds = ok(&book, &["document", "hold", "list", "--subject", &late_vid]);
    let late_hold_ids: Vec<&str> = arr(data(&late_holds), "holds")
        .iter()
        .map(|h| h.as_str().expect("hold hex"))
        .collect();
    assert!(
        late_hold_ids.contains(&h_cont_vid.as_str()),
        "continuing hold must cover later arrival D_late: {late_hold_ids:?}"
    );
    assert!(
        !late_hold_ids.contains(&h_code_vid.as_str()),
        "snapshot hold must NOT widen to later arrival D_late: {late_hold_ids:?}"
    );

    let (rc_erase_late, out_erase_late, _) = fa(
        &book,
        &["document", "erase", &late_oid, "--grant", "erase", "--json"],
    );
    assert_eq!(
        rc_erase_late, 7,
        "continuing hold must block erasure of later arrival: {out_erase_late}"
    );
    assert_eq!(
        text(data(&parse(&out_erase_late)), "refusal_id"),
        "FA-REF-117"
    );
}

#[test]
fn concurrent_release_cannot_erase_a_still_held_document() {
    let (dir, book) = init_party_book("party-hold-overlap");

    let _p412 = add_party(&book, &dir, "P-412", "Party Alpha", &[]);
    let _p999 = add_party(&book, &dir, "P-999", "Party Beta", &[]);

    let (auth1_oid, _) = add_doc(&book, &dir, "auth1.txt", "Memo", "Order Alpha");
    let (auth2_oid, _) = add_doc(&book, &dir, "auth2.txt", "Memo", "Order Beta");
    let (shared_oid, shared_vid) = add_doc(&book, &dir, "shared.txt", "Invoice", "Shared contract");
    let (only1_oid, _only1_vid) =
        add_doc(&book, &dir, "only1.txt", "Invoice", "Alpha-only invoice");
    let (only2_oid, _only2_vid) = add_doc(&book, &dir, "only2.txt", "Invoice", "Beta-only invoice");

    post_entry(
        &book,
        &dir,
        "e_alpha.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"alpha-1","description":"Alpha entry","evidence":["{shared_oid}","{only1_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"120.00 USD","party":"P-412"}},{{"side":"credit","account":"1000","amount":"120.00 USD"}}]}}"#
        ),
    );
    post_entry(
        &book,
        &dir,
        "e_beta.json",
        &format!(
            r#"{{"effective_date":"2026-03-06","idempotency_key":"beta-1","description":"Beta entry","evidence":["{shared_oid}","{only2_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"80.00 USD","party":"P-999"}},{{"side":"credit","account":"1000","amount":"80.00 USD"}}]}}"#
        ),
    );

    let tb_before = ok(&book, &["tb", "--period", "FY2026-P03"]);

    // Place two overlapping continuing holds covering D_shared.
    let h1 = text(
        data(&ok(
            &book,
            &[
                "document",
                "hold",
                "place",
                "--authority",
                &auth1_oid,
                "--scope",
                "party:P-412",
                "--coverage",
                "continuing",
                "--purpose",
                "Alpha investigation",
                "--key",
                "overlap-h1",
            ],
        )),
        "hold_vid",
    )
    .to_string();
    let h2 = text(
        data(&ok(
            &book,
            &[
                "document",
                "hold",
                "place",
                "--authority",
                &auth2_oid,
                "--scope",
                "party:P-999",
                "--coverage",
                "continuing",
                "--purpose",
                "Beta investigation",
                "--key",
                "overlap-h2",
            ],
        )),
        "hold_vid",
    )
    .to_string();

    // Both holds must be active on D_shared.
    let both = ok(
        &book,
        &["document", "hold", "list", "--subject", &shared_vid],
    );
    let both_ids: BTreeSet<String> = arr(data(&both), "holds")
        .iter()
        .map(|h| h.as_str().expect("hold").to_string())
        .collect();
    assert_eq!(both_ids, [h1.clone(), h2.clone()].into_iter().collect());

    // Plan release of H1; verify plan bound to H1 cannot release H2.
    let rel_plan = dir.join("rel_h1.plan").display().to_string();
    let planned = ok(
        &book,
        &[
            "document",
            "hold",
            "release",
            &h1,
            "--effective",
            "2026-03-20",
            "--plan-out",
            &rel_plan,
        ],
    );
    let proposal_digest = text(data(&planned), "proposal_digest").to_string();

    // Independent Human approval of H1's release.
    let approval = text(
        data(&ok(
            &book,
            &[
                "approve",
                "--proposal",
                &proposal_digest,
                "--as",
                "general_counsel",
                "--sign-key",
                &signing_key(&book, "general_counsel"),
            ],
        )),
        "approval_vid",
    )
    .to_string();

    // Using H1's release plan against H2 must refuse (exit 2).
    let (rc_wrong_hold, out_wrong_hold, _) = fa(
        &book,
        &[
            "document",
            "hold",
            "release",
            &h2,
            "--plan",
            &rel_plan,
            "--approval",
            &approval,
            "--json",
        ],
    );
    assert_eq!(
        rc_wrong_hold, 2,
        "plan for H1 cannot target H2: {out_wrong_hold}"
    );

    // Commit release of H1.
    let released = ok(
        &book,
        &[
            "document",
            "hold",
            "release",
            &h1,
            "--plan",
            &rel_plan,
            "--approval",
            &approval,
        ],
    );
    assert_eq!(text(data(&released), "hold_vid"), h1);

    // Reopen persisted book (fresh process invocations): verify H1 lifted, H2 still stands.
    let h1_show = ok(&book, &["document", "hold", "show", &h1]);
    assert!(!bool_field(data(&h1_show), "active"), "H1 must be released");
    let h2_show = ok(&book, &["document", "hold", "show", &h2]);
    assert!(
        bool_field(data(&h2_show), "active"),
        "H2 must remain active"
    );

    let remaining = ok(
        &book,
        &["document", "hold", "list", "--subject", &shared_vid],
    );
    let rem_ids: Vec<&str> = arr(data(&remaining), "holds")
        .iter()
        .map(|h| h.as_str().expect("hold"))
        .collect();
    assert_eq!(
        rem_ids,
        vec![h2.as_str()],
        "D_shared must remain pinned by H2"
    );

    // Competing retention cut AND erasure attempt on D_shared MUST refuse FA-REF-117 naming H2.
    let head = head_seq(&book).to_string();
    let (rc_ret, out_ret, _) = fa(
        &book,
        &[
            "document",
            "retention",
            "cut",
            &shared_oid,
            "--seq",
            &head,
            "--day",
            "2030-01-01",
            "--grant",
            "erase",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(
        rc_ret, 7,
        "retention cut on still-held D_shared must refuse exit 7: {out_ret}"
    );
    assert_eq!(text(data(&parse(&out_ret)), "refusal_id"), "FA-REF-117");
    assert!(
        out_ret.contains(&h2),
        "retention refusal must name surviving hold H2 ({h2}): {out_ret}"
    );

    let (rc_erase, out_erase, _) = fa(
        &book,
        &[
            "document",
            "erase",
            &shared_oid,
            "--grant",
            "erase",
            "--json",
        ],
    );
    assert_eq!(
        rc_erase, 7,
        "erasure on still-held D_shared must refuse exit 7: {out_erase}"
    );
    assert_eq!(text(data(&parse(&out_erase)), "refusal_id"), "FA-REF-117");
    assert!(
        out_erase.contains(&h2),
        "erasure refusal must name surviving hold H2 ({h2}): {out_erase}"
    );

    // Alpha-only document (no longer held after H1 release) must NOT refuse FA-REF-117;
    // it reaches the registered R-ERASE absence (FA-REF-088, exit 3).
    let (rc_only1, out_only1, _) = fa(
        &book,
        &[
            "document", "erase", &only1_oid, "--grant", "erase", "--json",
        ],
    );
    assert_eq!(
        rc_only1, 3,
        "unheld Alpha-only doc should reach FA-REF-088: {out_only1}"
    );
    assert_eq!(text(data(&parse(&out_only1)), "refusal_id"), "FA-REF-088");

    // Competing second release attempt on already-released H1 must refuse FA-REF-118 while H2 persists.
    let (rc_dup_rel, out_dup_rel, _) = fa(
        &book,
        &[
            "document",
            "hold",
            "release",
            &h1,
            "--key",
            "second-release-race",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(
        rc_dup_rel, 3,
        "second release of H1 must refuse FA-REF-118: {out_dup_rel}"
    );
    assert_eq!(text(data(&parse(&out_dup_rel)), "refusal_id"), "FA-REF-118");

    // Committed amounts and balances must be completely preserved.
    let tb_after = ok(&book, &["tb", "--period", "FY2026-P03"]);
    assert_eq!(
        data(&tb_before).get("rows"),
        data(&tb_after).get("rows"),
        "hold placement, release, and refused retention/erasure must not alter committed balances"
    );
}

#[test]
fn workpaper_cites_only_authorized_replayable_paths() {
    let (dir, book) = init_party_book("party-hold-workpaper");

    let s_other_memo = "UNRELATED-P999-CONFIDENTIAL-MEMO-SENTINEL";
    let s_other_doc = "UNRELATED-P999-CONFIDENTIAL-DOC-SENTINEL";

    let p412_vid = add_party(&book, &dir, "P-412", "Investigated Counterparty", &[]);
    let p999_vid = add_party(&book, &dir, "P-999", "Unrelated Third Party", &[]);

    let (auth_oid, _) = add_doc(
        &book,
        &dir,
        "subpoena.txt",
        "Memo",
        "Subpoena authority order",
    );
    let (inv_oid, inv_vid) = add_doc(
        &book,
        &dir,
        "p412_inv.txt",
        "Invoice",
        "Target invoice for P-412",
    );
    let (other_oid, other_vid) = add_doc(&book, &dir, "p999_doc.txt", "Invoice", s_other_doc);

    // P-412 cash receipt entry (Leg 0 = Cash 1000 debit, Leg 1 = AR 1200 credit tagged P-412).
    let e_p412 = post_entry(
        &book,
        &dir,
        "e_p412.json",
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"p412-cash-1","description":"Receipt from target","evidence":["{inv_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"250.00 USD","memo":"WIRE-412"}},{{"side":"credit","account":"1200","amount":"250.00 USD","party":"P-412"}}]}}"#
        ),
    );
    // Unrelated P-999 entry (MUST NEVER appear in P-412's workpaper).
    let e_p999 = post_entry(
        &book,
        &dir,
        "e_p999.json",
        &format!(
            r#"{{"effective_date":"2026-03-11","idempotency_key":"p999-cash-1","description":"{s_other_memo}","evidence":["{other_oid}"],"legs":[{{"side":"debit","account":"5000","amount":"999.00 USD","party":"P-999"}},{{"side":"credit","account":"1000","amount":"999.00 USD"}}]}}"#
        ),
    );

    // Real CSV bank statement import, match, and confirmation linking line 0 to E_p412's cash leg.
    let csv_path = write_file(
        &dir,
        "march_bank.csv",
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n\
         1,BANK-OPS,USD,2026-03-15,0.00,250.00,2026-03-10,2026-03-10,CRDT,250.00,Target,WIRE-412\n",
    );
    let imported = ok(
        &book,
        &[
            "bank",
            "import",
            &csv_path,
            "--bank-format",
            "csv",
            "--account",
            "1000",
        ],
    );
    let manifest_oid = text(data(&imported), "manifest_oid").to_string();
    let statement_oid = text(data(&imported), "statement_oid").to_string();
    let statement_vid = format!(
        "{:032x}",
        fa_journal::evidence::document_vid(&fa_model::Oid(hex32(&statement_oid))).0
    );
    let matched = ok(
        &book,
        &[
            "bank",
            "match",
            "--import",
            &manifest_oid,
            "--as",
            "bank-preparer",
            "--grant",
            "read",
            "--grant",
            "reconcile",
            "--grant",
            "privileged",
        ],
    );
    let match_data = data(&matched);
    let proposal = &arr(match_data, "proposals")[0];
    let source_at = int(match_data, "known_at").to_string();
    let line_ord = int(proposal, "line_ordinal").to_string();
    let prop_digest = text(proposal, "proposal_digest").to_string();
    let proposer = text(proposal, "proposer").to_string();
    let _confirmed = ok(
        &book,
        &[
            "bank",
            "confirm",
            "--import",
            &manifest_oid,
            "--line-ordinal",
            &line_ord,
            "--proposal-digest",
            &prop_digest,
            "--source-known-at",
            &source_at,
            "--proposer",
            &proposer,
            "--as",
            "bank-reviewer",
            "--grant",
            "read",
            "--grant",
            "reconcile",
            "--grant",
            "privileged",
        ],
    );

    // Issue 3 real capability tokens:
    // 1. Narrowed token (scoped to account 1000 only — cannot resolve party closure safely).
    let narrow_tok = dir.join("narrow.tok").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "narrow_actor",
            "--profile",
            "human",
            "--op",
            "hold",
            "--op",
            "read",
            "--account",
            "1000",
            "--grant",
            "issue_capability",
            "--grant",
            "hold",
            "--grant",
            "read",
            "--out",
            &narrow_tok,
        ],
    );
    // 2. Preserve-only token (whole-book `hold`, NO `read` — can preserve without disclosing IDs).
    let preserve_tok = dir.join("preserve.tok").display().to_string();
    ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "preservation_clerk",
            "--profile",
            "human",
            "--op",
            "hold",
            "--grant",
            "issue_capability",
            "--grant",
            "hold",
            "--out",
            &preserve_tok,
        ],
    );
    // 3. Investigator token (external-profile whole-book `read` — records durable AccessEvent before disclosure).
    let inv_tok = dir.join("investigator.tok").display().to_string();
    let issued_inv = ok(
        &book,
        &[
            "capability",
            "issue",
            "--holder",
            "investigator",
            "--profile",
            "investigator",
            "--expires-at",
            "99999",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--out",
            &inv_tok,
        ],
    );
    let inv_commitment = text(data(&issued_inv), "commitment").to_string();

    // Narrowed token MUST refuse placement BEFORE observing whether P-412 exists.
    let (rc_narrow, out_narrow, err_narrow) = fa(
        &book,
        &[
            "--token",
            &narrow_tok,
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "party:P-412",
            "--coverage",
            "continuing",
            "--purpose",
            "Unauthorized narrow attempt",
            "--json",
        ],
    );
    assert_eq!(
        rc_narrow, 7,
        "narrowed token must be refused exit 7: {out_narrow} {err_narrow}"
    );
    assert!(
        !out_narrow.contains(&p412_vid)
            && !out_narrow.contains(&e_p412)
            && !out_narrow.contains(&inv_vid),
        "narrow refusal must not leak any subject ID: {out_narrow}"
    );

    // Preserve-only token SUCCEEDS in placing the hold WITHOUT disclosing subject IDs.
    let placed_preserve = ok(
        &book,
        &[
            "--token",
            &preserve_tok,
            "document",
            "hold",
            "place",
            "--authority",
            &auth_oid,
            "--scope",
            "party:P-412",
            "--coverage",
            "continuing",
            "--purpose",
            "Regulatory preservation",
            "--key",
            "preserve-only-p412",
        ],
    );
    let placed_data = data(&placed_preserve);
    let hold_vid = text(placed_data, "hold_vid").to_string();
    assert!(
        !bool_field(placed_data, "disclosed"),
        "preserve-only placement must set disclosed=false"
    );
    assert!(
        arr(placed_data, "subjects").is_empty(),
        "preserve-only placement must not disclose subject IDs: {placed_data:?}"
    );
    let placed_closure_digest = text(
        placed_data.get("party").expect("party meta"),
        "closure_digest",
    )
    .to_string();
    assert_eq!(placed_closure_digest.len(), 64);

    // Preserve-only token MUST be refused when attempting to read the workpaper.
    let (rc_pres_wp, out_pres_wp, _) = fa(
        &book,
        &[
            "--token",
            &preserve_tok,
            "document",
            "hold",
            "workpaper",
            &hold_vid,
            "--json",
        ],
    );
    assert_eq!(
        rc_pres_wp, 7,
        "preserve-only token cannot read workpaper: {out_pres_wp}"
    );

    // Authorized investigator reads the workpaper; durable AccessEvent recorded BEFORE observation.
    let wp_env = ok(
        &book,
        &[
            "--token",
            &inv_tok,
            "document",
            "hold",
            "workpaper",
            &hold_vid,
            "--interpretation",
            "Confirmed counterparty wire flow under inquiry",
        ],
    );
    assert_eq!(text(&wp_env, "event"), "party_hold_workpaper");
    let wp = data(&wp_env);
    let wp_digest = text(wp, "workpaper_digest").to_string();

    // Section 1: reach_rule
    let reach_rule = wp.get("reach_rule").expect("reach_rule section");
    assert_eq!(text(reach_rule, "rule_name"), "party-evidence-closure:v1");
    assert_eq!(text(reach_rule, "authority"), auth_oid);
    assert_eq!(
        text(reach_rule, "authorized_purpose"),
        "Regulatory preservation"
    );
    assert_eq!(text(reach_rule, "party_vid"), p412_vid);
    assert_eq!(text(reach_rule, "party_code"), "P-412");
    assert_eq!(text(reach_rule, "coverage"), "continuing");
    assert!(bool_field(reach_rule, "active"));
    let eval_at = int(reach_rule, "evaluated_at").to_string();

    // Section 2: observed_facts (opaque subjects, legs, bank_lines, durable AccessEvent trail)
    let facts = wp.get("observed_facts").expect("observed_facts section");
    let fact_vids: BTreeSet<String> = arr(facts, "subjects")
        .iter()
        .map(|s| text(s, "vid").to_string())
        .collect();
    assert!(fact_vids.contains(&p412_vid), "workpaper missing P-412");
    assert!(fact_vids.contains(&e_p412), "workpaper missing E_p412");
    assert!(
        fact_vids.contains(&inv_vid),
        "workpaper missing invoice doc"
    );
    assert!(
        fact_vids.contains(&statement_vid),
        "workpaper missing matched bank statement doc: {fact_vids:?}"
    );
    assert!(!fact_vids.contains(&p999_vid), "workpaper leaked P-999");
    assert!(!fact_vids.contains(&e_p999), "workpaper leaked E_p999");
    assert!(
        !fact_vids.contains(&other_vid),
        "workpaper leaked unrelated doc"
    );

    let bank_lines = arr(facts, "bank_lines");
    assert_eq!(
        bank_lines.len(),
        1,
        "expected 1 confirmed bank line citation: {bank_lines:?}"
    );
    assert_eq!(text(&bank_lines[0], "statement_oid"), statement_oid);
    assert_eq!(text(&bank_lines[0], "entry_vid"), e_p412);
    assert_eq!(int(&bank_lines[0], "line_ordinal"), 1);

    let trail = arr(facts, "access_trail");
    assert!(
        trail
            .iter()
            .any(|ev| text(ev, "principal_name") == "investigator"
                && text(ev, "command") == "document hold"),
        "workpaper access_trail must include the investigator's durable AccessEvent: {trail:?}"
    );

    // Section 3: interpretation explicitly separated from reach_rule & observed_facts.
    let interp = wp.get("interpretation").expect("interpretation section");
    assert_eq!(
        text(interp, "investigator_note"),
        "Confirmed counterparty wire flow under inquiry"
    );
    assert_eq!(text(interp, "claim"), "party_hold_closure_workpaper");
    let not_judged: Vec<&str> = arr(interp, "not_judged")
        .iter()
        .map(|s| s.as_str().expect("not_judged str"))
        .collect();
    assert!(not_judged.contains(&"legal_privilege_determination"));

    // Zero leakage of unrelated sentinels in the serialized workpaper output.
    let wp_rendered = format!("{wp_env:?}");
    assert!(
        !wp_rendered.contains(s_other_memo),
        "leaked P-999 memo sentinel"
    );
    assert!(
        !wp_rendered.contains(s_other_doc),
        "leaked P-999 doc sentinel"
    );
    assert!(
        !wp_rendered.contains("P-999"),
        "leaked unrelated party code"
    );

    // Deterministic replay at the exact historical coordinate reproduces the exact digest.
    let replay_env = ok(
        &book,
        &[
            "--token",
            &inv_tok,
            "document",
            "hold",
            "workpaper",
            &hold_vid,
            "--as-known-at",
            &eval_at,
            "--interpretation",
            "Confirmed counterparty wire flow under inquiry",
        ],
    );
    assert_eq!(
        text(data(&replay_env), "workpaper_digest"),
        wp_digest,
        "historical replay at evaluated_at must reproduce the exact workpaper_digest"
    );

    // Revoking investigator token stops later workpaper reads without changing committed amounts.
    let tb_before = ok(&book, &["tb", "--period", "FY2026-P03"]);
    ok(
        &book,
        &[
            "capability",
            "revoke",
            "--commitment",
            &inv_commitment,
            "--grant",
            "issue_capability",
            "--yes",
        ],
    );
    let (rc_revoked, out_revoked, _) = fa(
        &book,
        &[
            "--token",
            &inv_tok,
            "document",
            "hold",
            "workpaper",
            &hold_vid,
            "--json",
        ],
    );
    assert_eq!(
        rc_revoked, 7,
        "revoked investigator token must refuse exit 7: {out_revoked}"
    );
    let tb_after = ok(&book, &["tb", "--period", "FY2026-P03"]);
    assert_eq!(
        data(&tb_before).get("rows"),
        data(&tb_after).get("rows"),
        "capability revocation must not change committed amounts"
    );
}
