"""Offline case navigation and measurement tests. Only verify executes a signed review."""

import hashlib
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import forensic_case_run as case


class CaseRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, _ = case.square.source.load_fixture()
        cls.folded = case.source_fold(cls.rows)

    def error_event(self, *argv, code=2):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(case.main(list(argv)), code)
        self.assertEqual(err.getvalue(), "")
        try:
            event = json.loads(out.getvalue())
        except ValueError as error:
            self.fail(f"expected one JSON error, got {out.getvalue()!r}: {error}")
        self.assertEqual((event["v"], event["event"], event["exit"]), (1, "error", code))
        self.assertTrue(event["fix"])
        return event

    def invoke_error(self, *argv, code=2):
        return self.error_event(*argv, code=code)["message"]

    def scan_event(self, module, *selectors):
        argv = ["scan", "--exhibit-csv", str(module.FIXTURE_DIR / "rows.csv"),
                "--csv-sha256", module.ROWS_SHA256, *selectors]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(case.main(argv), 0)
        self.assertEqual(err.getvalue(), "")
        event = json.loads(out.getvalue())
        self.assertEqual((event["v"], event["event"]), (1, "exhibit_csv_scanned"))
        self.assertEqual(event["csv_sha256"], module.ROWS_SHA256)
        self.assertEqual(event["metadata_sha256"], module.METADATA_SHA256)
        self.assertIn("No original PDF, book or ADS verification", event["scope"])
        return event

    def test_missing_file_is_an_environment_failure(self):
        missing = str(Path(__file__) / "missing.pdf")
        self.assertIn("existing regular file", self.invoke_error("scan", "--pdf", missing, code=4))

    def test_pdf_failures_separate_usage_from_local_path_repair(self):
        for args in (["scan"], ["scan", "--pdf"], ["scan", "--pdf", "--json"], ["scan", "--pdf="]):
            required = self.error_event(*args)
            self.assertEqual(required["code"], "pdf_required")
            self.assertIn("--pdf", required["fix"])
        missing = self.error_event("scan", "--pdf", str(Path(__file__) / "missing.pdf"), code=4)
        self.assertEqual(missing["code"], "pdf_unavailable")
        self.assertIn("missing.pdf", missing["message"])
        self.assertIn("absolute path", missing["fix"])
        self.assertNotIn("Poppler", missing["fix"])
        self.assertEqual(missing["help_argv"][-2:], ["scan", "--help"])

    def test_typo_routes_to_help_without_running_or_echoing_other_arguments(self):
        for argv, target, action in [
            (["--json", "verfy"], "verify", "verify"),
            (["scan", "--pfd", "unused.pdf"], "--pdf", "scan"),
            (["scan", "--pdf", "unused.pdf", "--acount", "missing"], "--account", "scan"),
            (["verify", "--pdf", "unused.pdf", "--package", "unused", "--kee", "do-not-log",
              "--expect-checkpoint", "a" * 64], "--key", "verify"),
        ]:
            with self.subTest(target=target):
                event = self.error_event(*argv)
                self.assertEqual(event["suggestion"], target)
                self.assertIn(target, event["fix"])
                self.assertEqual(event["help_argv"][-2:], [action, "--help"])
                self.assertNotIn("do-not-log", json.dumps(event))
        unknown = self.error_event("scan", "--pdf", "unused.pdf", "--unknown=do-not-log")
        self.assertNotIn("do-not-log", json.dumps(unknown))
        self.assertNotIn("suggestion", unknown)
        for arg in ("--offset", "--json=do-not-log"):
            event = self.error_event("scan", "--pdf", "unused.pdf", arg, "do-not-log")
            self.assertNotIn("do-not-log", json.dumps(event))

    def test_misplaced_flags_preserve_the_action_and_skip_values(self):
        for args in (["--pdf", "missing.pdf", "verify"], ["--json", "--pdf=missing.pdf", "verify"],
                     ["--pdf", "scan", "--key", "do-not-log", "verify"]):
            event = self.error_event(*args)
            self.assertEqual(event["code"], "action_required_first")
            self.assertEqual(event["help_argv"][-2:], ["verify", "--help"])
            self.assertIn("Put verify before", event["fix"])
            self.assertNotIn("do-not-log", json.dumps(event))
        self.assertNotIn("suggestion", self.error_event("--pdf", "run"))

    def test_wrong_action_never_substitutes_an_unrelated_local_flag(self):
        options = {
            "--pdf": ["scan", "verify", "run"],
            "--exhibit-csv": ["scan"], "--csv-sha256": ["scan"], "--pdf-sha256": ["scan"],
            "--account": ["scan", "verify"], "--row": ["scan", "verify"], "--offset": ["scan", "verify"],
            "--compact": ["scan", "verify"], "--limit": ["scan", "verify"],
            "--fa": ["run"], "--fa-verify": ["verify", "run"], "--out": ["metrics", "run"],
            "--package": ["verify"], "--key": ["verify"], "--expect-checkpoint": ["verify"],
        }
        for option, owners in options.items():
            for action in ("run", "metrics", "scan", "verify"):
                if action in owners:
                    continue
                with self.subTest(action=action, option=option):
                    event = self.error_event(action, option + "=do-not-log")
                    self.assertEqual(event["code"], "option_for_other_action")
                    self.assertEqual(event["valid_actions"], owners)
                    self.assertEqual(event["help_argv"][-2:], [owners[0], "--help"])
                    self.assertIn(option, event["fix"])
                    self.assertNotIn("suggestion", event)
                    self.assertNotIn("do-not-log", json.dumps(event))
        for action, typo, option in [("run", "--acount", "--account"), ("run", "--ac", "--account"),
                                     ("scan", "--ouut", "--out"),
                                     ("metrics", "--kee", "--key")]:
            with self.subTest(action=action, typo=typo):
                event = self.error_event("--json", action, typo, "do-not-log")
                self.assertEqual(event["suggestion"], option)
                self.assertEqual(event["valid_actions"], options[option])
                self.assertEqual(event["help_argv"][-2:], [options[option][0], "--help"])
                self.assertNotIn("do-not-log", json.dumps(event))
        for option in ("--o", "--f", "--zz"):
            self.assertNotIn("suggestion", self.error_event("run", option))

    def test_csv_scan_refuses_changed_selection_or_unpinned_rows(self):
        path = str(case.square.source.FIXTURE_DIR / "rows.csv")
        for argv, code in [
            (["--exhibit-csv", path, "--csv-sha256", case.magnify.source.ROWS_SHA256], 8),
            (["--exhibit-csv", __file__], 8),
            (["--exhibit-csv", path, "--csv-sha256", "bad"], 2),
            (["--exhibit-csv", path, "--pdf", "absent"], 2),
            (["--pdf", "absent", "--csv-sha256", case.square.source.ROWS_SHA256], 2),
            (["--exhibit-csv", "missing.csv"], 4),
        ]:
            event = self.error_event("scan", *argv, code=code)
            if code != 2:
                self.assertIn("scan_argv", event["fix"])

    def test_pdf_selection_precedes_recognition_and_does_not_confer_trust(self):
        module = case.replay.source
        csv = str(module.FIXTURE_DIR / "rows.csv")
        for args in (["--pdf", "absent", "--pdf-sha256", "invalid"],
                     ["--exhibit-csv", csv, "--pdf-sha256", module.SOURCE_SHA256]):
            error = self.error_event("scan", *args)
            self.assertIn("scan_argv", error["fix"])
        wrong = self.error_event("scan", "--pdf", csv, "--pdf-sha256", module.SOURCE_SHA256, code=8)
        self.assertIn("PDF changed since intake", wrong["message"])
        untrusted = self.error_event("scan", "--pdf", csv, "--pdf-sha256", module.ROWS_SHA256, code=8)
        self.assertIn("does not match a pinned", untrusted["message"])

    def test_unknown_row_recovery_includes_a_real_citation_even_when_no_gap_changes(self):
        module = case.replay.source
        csv = str(module.FIXTURE_DIR / "rows.csv")
        error = self.error_event("scan", "--exhibit-csv", csv, "--row", "absent")
        self.assertEqual(error["code"], "unknown_row")
        self.assertIn("changed observations only", error["fix"])
        rows, _ = module.load_fixture()
        first = rows[0]["row_id"]
        self.assertIn("--row " + first, error["fix"])
        self.assertEqual(self.scan_event(module, "--row", first)["row"]["difference_cents"], 0)

    def test_compact_matches_all_retained_account_pages_and_supporting_rows(self):
        for module, accounts, changed, count in [(case.replay.source, 1, 0, 0), (case.square.source, 1, 1, 75),
                                                  (case.magnify.source, 6, 3, 335)]:
            with self.subTest(source=module.SOURCE_ID):
                rows, _ = module.load_fixture()
                summary = self.scan_event(module)
                self.assertNotIn("changes", summary)
                if count:
                    self.assertEqual(summary["selector_argv"]["compact"], ["--compact", "--limit", "512"])
                event = self.scan_event(module, "--compact", "--limit", "512")
                for field in ("accounts", "account_scope", "case", "source_observations", "monetary_rows"):
                    self.assertEqual(event[field], summary[field])
                self.assertEqual(len(event["accounts"]), accounts)
                self.assertEqual(event["changed_account_count"], changed)
                self.assertEqual((event["change_count"], len(event["changes"])), (count, count))
                self.assertEqual(event["unit"], "USD cents")
                self.assertIsNone(event["next_offset"])
                self.assertNotIn("next_page", event["selector_argv"])
                self.assertEqual("row" in event["selector_argv"], bool(count))
                expected = []
                for account, coverage in sorted(event["accounts"].items()):
                    previous = 0
                    suffix = ["--account", account]
                    while suffix:
                        full = case.scan_findings(rows, case.parse_args(["scan", "--pdf", "unused", *suffix]))
                        for change in full["detail"]["difference_changes"]:
                            expected.append({"account": account, "previous_difference_cents": previous, **change})
                            previous = change["difference_cents"]
                        suffix = full["selector_argv"].get("next_page")
                    self.assertEqual(previous, coverage["closing_gap_cents"])
                    if first := coverage["first_change"]:
                        row = self.scan_event(module, "--row", first)["row"]
                        original = next(r for r in rows if r["row_id"] == first)
                        self.assertEqual(row["raw_line_sha256"], original["raw_line_sha256"])
                        self.assertEqual(row["account"], account)
                        self.assertNotIn("journal", row)
                actual = [dict(zip(event["columns"], row, strict=True)) for row in event["changes"]]
                self.assertEqual(actual, expected)
                self.assertEqual(len({item["row_id"] for item in actual}), count)

    def test_row_distinguishes_an_inherited_gap_from_its_start_and_clearance(self):
        module = case.square.source
        start = "SRC-BLM-005:1FR048:p60:l17"
        carried = "SRC-BLM-005:1FR048:p60:l18"
        cleared = "SRC-BLM-005:1FR048:p60:l19"
        middle = self.scan_event(module, "--row", carried)
        links = middle["selector_argv"]
        self.assertEqual(links["previous_row"], ["--row", start])
        self.assertEqual(links["previous_change"], ["--row", start])
        self.assertEqual(links["next_change"], ["--row", cleared])
        first = self.scan_event(module, *links["previous_change"])
        last = self.scan_event(module, *links["next_change"])
        self.assertNotIn("previous_change", first["selector_argv"])
        self.assertEqual(last["selector_argv"]["previous_row"], ["--row", carried])
        self.assertEqual(last["selector_argv"]["previous_change"], ["--row", start])
        self.assertEqual(middle["row"]["previous_printed_balance_cents"], 199995300)
        for result, expected in [(first, (0, -100, -100)), (middle, (-100, -100, 0)), (last, (-100, 0, 100))]:
            row = result["row"]
            self.assertEqual((row["previous_difference_cents"], row["difference_cents"],
                              row["difference_change_cents"]), expected)
            self.assertEqual(row["previous_printed_balance_cents"] + row["principal_movement_cents"]
                             - row["printed_balance_cents"], expected[-1])
            self.assertNotIn("journal", row)

    def test_zero_movement_can_change_a_printed_difference_without_a_journal_entry(self):
        rows, _ = case.magnify.source.load_fixture()
        row_id = "SRC-BLM-006:1FN037:p143:l29"
        identifiers = [{"line_no": "1", "entry_id": str(n), "recorded_seq": str(n)}
                       for n, r in enumerate(rows, 1) if r["principal_movement_cents"]]
        result = case.explain_row(rows, row_id, identifiers)
        row = result["row"]
        self.assertIsNone(row["journal"])
        self.assertEqual(row["principal_movement_cents"], 0)
        self.assertEqual((row["previous_difference_cents"], row["difference_cents"],
                          row["difference_change_cents"]), (1500, 1600, 100))
        self.assertEqual(result["selector_argv"]["previous_row"], ["--row", "SRC-BLM-006:1FN037:p143:l28"])
        self.assertEqual(self.scan_event(case.magnify.source, "--row", row_id)["selector_argv"],
                         result["selector_argv"])

    def test_compact_pages_cross_account_boundaries_and_respect_narrow_selections(self):
        module = case.magnify.source
        whole = self.scan_event(module, "--compact", "--limit=512")
        for account, count in [(None, 335), ("1FN037", 278)]:
            suffix = ["--compact"] + (["--account", account] if account else [])
            observed = []
            while suffix:
                page = self.scan_event(module, *suffix)
                self.assertEqual(page["offset"], len(observed))
                self.assertEqual(page["limit"], 64)
                self.assertEqual(page["change_count"], count)
                self.assertEqual(page["account_scope"], whole["account_scope"])
                self.assertEqual(page.get("account"), account)
                self.assertEqual(list(page["accounts"]), [account] if account else whole["account_scope"])
                self.assertEqual(len(page["changes"]), min(64, count - len(observed)))
                observed.extend(page["changes"])
                selectors = page["selector_argv"]
                self.assertEqual(selectors["row"], ["--row", page["changes"][0][1]])
                suffix = selectors.get("next_page")
                self.assertEqual(page["next_offset"], len(observed) if suffix else None)
            self.assertEqual(observed, [item for item in whole["changes"] if not account or item[0] == account])

    def test_compact_verify_selectors_keep_independent_trust_and_recording_identity(self):
        # Exercise the projection with artificial sequence numbers, never a signed proof.
        movements = {row["row_id"]: (case.replay.source.CASH_ACCOUNT if row["cash_movement_cents"]
                                   else case.replay.source.TRANSFER_ACCOUNT, row["principal_movement_cents"], index)
                     for index, row in enumerate(self.rows, 1) if row["principal_movement_cents"]}
        folded = case.replay.reconcile_exhibit_principal(self.rows, movements)
        for change in folded["1FR048"]["difference_changes"]:
            seq = change["recorded_seq"]
            change["entry"] = f"E:{seq:032x}" if seq is not None else None
        base = ["verify", "--pdf", "original.pdf", "--package", "ads", "--key", "a" * 64,
                "--expect-checkpoint", "b" * 64, "--fa-verify", "/trusted/verifier"]
        suffix = ["--compact", "--limit", "17"]
        observed = []
        while suffix:
            args = case.parse_args(base + suffix)
            self.assertEqual((args.key, args.expect_checkpoint), ("a" * 64, "b" * 64))
            self.assertEqual((args.pdf, args.package, args.fa_verify),
                             (Path("original.pdf"), Path("ads"), Path("/trusted/verifier")))
            page = case.findings(folded, args.account, args.offset, compact=args.compact, limit=args.limit, verified=True)
            self.assertEqual(page["limit"], 17)
            self.assertNotIn("--key", json.dumps(page))
            for record in page["changes"]:
                item = dict(zip(page["columns"], record, strict=True))
                self.assertEqual(item.pop("account"), "1FR048")
                item.pop("previous_difference_cents")
                self.assertEqual(item["recorded_seq"], movements.get(item["row_id"], (None, None, None))[2])
                seq = item["recorded_seq"]
                self.assertEqual(item["entry"], f"E:{seq:032x}" if seq is not None else None)
                observed.append(item)
            selected = case.parse_args(base + page["selector_argv"]["row"])
            self.assertFalse(selected.compact)
            self.assertEqual((selected.row, selected.key, selected.expect_checkpoint),
                             (page["changes"][0][1], "a" * 64, "b" * 64))
            suffix = page["selector_argv"].get("next_page")
        self.assertEqual(observed, folded["1FR048"]["difference_changes"])
        self.assertEqual(len(observed), 75)

    def test_compact_rejects_bad_controls_before_projecting_any_data(self):
        path = str(case.square.source.FIXTURE_DIR / "rows.csv")
        base = ["scan", "--exhibit-csv", path, "--compact"]
        for suffix, code in [(["--limit"], "invalid_limit"), (["--limit", "0"], "invalid_limit"),
                             (["--limit", "513"], "invalid_limit"),
                             (["--limit=do-not-log"], "invalid_limit"), (["--offset", "-1"], "invalid_offset"),
                             (["--offset", "75"], "invalid_offset"), (["--row", "do-not-log"], "invalid_selector"),
                             (["--account", "do-not-log"], "unknown_account")]:
            event = self.error_event(*base, *suffix)
            self.assertEqual(event["code"], code)
            self.assertIn("--", event["fix"])
            self.assertNotIn("do-not-log", json.dumps(event))
        self.assertIn("--compact", self.error_event(*base[:-1], "--limit", "1")["fix"])
        for flags in (["--account", "1FR048"], ["--limit", "1"], ["--offset", "0"]):
            conflict = self.error_event(*base[:-1], "--row", "do-not-log", *flags)
            self.assertEqual(conflict["code"], "invalid_selector")
            self.assertIn(flags[0], conflict["fix"])
            self.assertNotIn("do-not-log", json.dumps(conflict))
        self.assertEqual(self.error_event(*base[:-1], "--row", "missing")["code"], "unknown_row")
        self.assertIn("only once", self.invoke_error(*base, "--limit", "1", "--limit=2"))
        self.assertIn("only once", self.invoke_error(*base, "--compact"))
        self.assertEqual(self.error_event("--compact", "scan")["suggestion"], "scan")
        self.assertEqual(self.error_event("scan", "--compcat")["suggestion"], "--compact")
        self.assertIn("changed since intake", self.invoke_error(*base, "--csv-sha256",
                                                               case.magnify.source.ROWS_SHA256, code=8))
        self.assertIn("--key", self.invoke_error("verify", "--pdf", path, "--package", "ads", "--compact"))

    def test_verified_findings_preserve_intermediate_and_zero_gaps(self):
        # Real retained rows test the shared projection. No signed verifier is inferred.
        summary = case.findings(self.folded)["accounts"]["1FR048"]
        self.assertEqual(summary, {
            "observations": 1050, "different_observations": 1010, "closing_principal_cents": 224442500,
            "closing_gap_cents": -300, "change_count": 75, "first_change": "SRC-BLM-005:1FR048:p60:l17",
        })
        detail = case.findings(self.folded, "1FR048")["detail"]
        self.assertEqual([c["difference_cents"] for c in detail["difference_changes"][:2]], [-100, 0])
        observed = []
        while True:
            observed.extend(detail["difference_changes"])
            if detail["next_offset"] is None:
                break
            self.assertEqual(len(detail["difference_changes"]), 8)
            detail = case.findings(self.folded, "1FR048", detail["next_offset"])["detail"]
        self.assertEqual(len(observed), 75)
        self.assertEqual(len({item["row_id"] for item in observed}), 75)
        self.assertEqual(observed[-1]["difference_cents"], -300)
        with self.assertRaises(case.UsageError):
            case.findings(self.folded, "1FR048", 75)

    def test_unknown_account_never_appears_clean(self):
        with self.assertRaisesRegex(case.UsageError, "1FR048"):
            case.findings(self.folded, "missing")
        with self.assertRaisesRegex(case.UsageError, "unknown row"):
            case.explain_row(self.rows, "missing")
        self.assertIn("--offset", self.invoke_error("scan", "--pdf", "absent", "--offset", "3"))

    def test_selector_argv_replays_every_page_with_the_original_trust_context(self):
        summary = case.findings(self.folded)
        for base in (["scan", "--pdf", "original.pdf"],
                     ["verify", "--pdf", "original.pdf", "--package", "ads", "--key", "a" * 64,
                      "--expect-checkpoint", "b" * 64]):
            with self.subTest(action=base[0]):
                selectors = summary["selector_argv"]
                self.assertEqual(selectors["account"], ["--account", "1FR048"])
                self.assertEqual(selectors["row"], ["--row", "SRC-BLM-005:1FR048:p60:l17"])
                pages = []
                suffix = selectors["account"]
                while suffix:
                    args = case.parse_args(base + suffix)
                    self.assertEqual(args.action, base[0])
                    if args.action == "verify":
                        self.assertEqual((args.key, args.expect_checkpoint), ("a" * 64, "b" * 64))
                    page = case.findings(self.folded, args.account, args.offset)
                    changes = page["detail"]["difference_changes"]
                    selected = case.parse_args(base + page["selector_argv"]["row"])
                    self.assertEqual(selected.row, changes[0]["row_id"])
                    row = case.explain_row(self.rows, selected.row)
                    self.assertEqual(row["selector_argv"]["account"], selectors["account"])
                    pages.extend(changes)
                    suffix = page["selector_argv"].get("next_page")
                    self.assertLessEqual(len(pages), 75)
                self.assertEqual(pages, self.folded["1FR048"]["difference_changes"])

    def test_no_invented_row_or_cursor_on_a_flat_account(self):
        account = self.rows[0]["account"]
        rows = self.rows[:1]
        folded = case.source_fold(rows)
        self.assertEqual(folded[account]["difference_changes"], [])
        self.assertEqual(case.findings(folded)["selector_argv"], {"account": ["--account", account]})
        self.assertEqual(case.findings(folded, account)["selector_argv"], {})
        first = case.explain_row(rows, rows[0]["row_id"])
        self.assertEqual(first["selector_argv"], {"account": ["--account", account]})
        self.assertIsNone(first["row"]["previous_printed_balance_cents"])
        self.assertEqual(first["row"]["previous_difference_cents"], 0)

    def test_magnify_reaches_all_changed_accounts_without_repeating_flat_ones(self):
        rows, _ = case.magnify.source.load_fixture()
        folded = case.source_fold(rows)
        self.assertEqual(len(folded), 6)
        suffix = case.findings(folded)["selector_argv"]["account"]
        for account, count in [("1FN024", 56), ("1FN037", 278), ("1FN073", 1)]:
            for offset in range(0, count, 8):
                self.assertIsNotNone(suffix)
                args = case.parse_args(["scan", "--pdf", "original.pdf", *suffix])
                self.assertEqual((args.account, args.offset), (account, offset))
                page = case.findings(folded, args.account, args.offset)
                self.assertEqual(len(page["detail"]["difference_changes"]), min(count - offset, 8))
                links = page["selector_argv"]
                self.assertFalse("next_page" in links and "next_changed_account" in links)
                suffix = links.get("next_page") or links.get("next_changed_account")
        self.assertIsNone(suffix)

    def test_robot_switch_is_accepted_before_and_after_action(self):
        for position in (0, 3):
            args = ["scan", "--pdf", "unused.pdf"]
            args.insert(position, "--json")
            parsed = case.parse_args(args)
            self.assertEqual(parsed.action, "scan")
            self.assertEqual(parsed.pdf, Path("unused.pdf"))
        self.assertIn("--json", self.invoke_error("--json", "scan", "--pdf", "unused.pdf", "--json"))

    def test_zero_principal_row_stays_unposted_and_preserves_premises(self):
        source = next(row for row in self.rows if row["star"])
        # Artificial references test ordering and null handling only.
        monetary = [row for row in self.rows if row["principal_movement_cents"]]
        identifiers = [{"line_no": "1", "recorded_seq": str(i), "entry_id": f"{i:032x}"}
                       for i, _ in enumerate(monetary, 1)]
        zero = case.explain_row(self.rows, source["row_id"], identifiers)["row"]
        self.assertEqual(zero["before_cents"], zero["after_cents"])
        self.assertTrue(zero["footnote_premises"])
        self.assertIsNone(zero["journal"])
        monetary_row = next(row for row in self.rows[self.rows.index(source):] if row["principal_movement_cents"])
        selected = case.explain_row(self.rows, monetary_row["row_id"], identifiers[::-1])["row"]
        self.assertEqual(selected["journal"]["recorded_seq"], monetary.index(monetary_row) + 1)
        self.assertEqual(selected["raw_line_sha256"], monetary_row["raw_line_sha256"])
        with self.assertRaisesRegex(case.ledger.ReplayError, "missing"):
            case.explain_row(self.rows, monetary_row["row_id"], [])

    def test_verify_requires_external_trust_before_opening_files(self):
        verify = ["verify", "--pdf", "absent", "--package", "absent"]
        self.assertIn("--key", self.invoke_error(*verify))
        self.assertIn("--expect-checkpoint", self.invoke_error(*verify, "--key", "a" * 64))
        self.assertIn("--key", self.invoke_error(*verify, "--key", "a" * 63, "--expect-checkpoint", "b" * 64))
        self.assertIn("only once", self.invoke_error(*verify, "--key", "a" * 64, "--key=" + "b" * 64,
                                                       "--expect-checkpoint", "c" * 64))
        self.assertIn("--expect-checkpoint", self.invoke_error(*verify, "--key", "a" * 64, "--expect", "b" * 64))

    def test_unpinned_source_never_reaches_native_driver(self):
        error = self.invoke_error("run", "--out", "unreachable", "--pdf", __file__, "--fa", "absent", code=8)
        self.assertIn("pinned", error)

    def test_transcript_separates_retries_replays_and_refusals(self):
        calls = [(["fa", "--book", "book", "post"], 0, '{"event":"posted"}\n'),
                 (["fa", "--book", "book", "post"], 0, '{"event":"recorded"}\n'),
                 (["fa", "--book", "book", "replay"], 0, '{"event":"ledger"}\n{"event":"receipt"}\n'),
                 (["fa-verify", "ads", "altered"], 8, '{"reason":"Δ"}\n')]
        raw = b"".join((json.dumps({"command": cmd, "exit": rc, "stdout": out, "stderr": ""}) + "\n").encode()
                       for cmd, rc, out in calls)
        metrics = case.transcript(io.BytesIO(raw))
        self.assertEqual(metrics["commands"], 4)
        self.assertEqual(metrics["exit_counts"], {0: 3, 8: 1})
        self.assertEqual(metrics["calls"], {"retry": 1, "post": 1, "replay": 1, "verifier": 1})
        self.assertEqual(metrics["stdout_bytes"], sum(len(out.encode()) for _, _, out in calls))
        self.assertEqual(metrics["transcript_sha256"], hashlib.sha256(raw).hexdigest())
        for malformed in (b"", raw[:-1], b"{}\n", raw.replace(b"posted", b"unrelated")):
            with self.assertRaises(case.ledger.ReplayError):
                case.transcript(io.BytesIO(malformed))
        with self.assertRaisesRegex(case.ledger.ReplayError, "command 5"):
            case.transcript(io.BytesIO(raw + b"invalid\n"))
        with self.assertRaisesRegex(case.ledger.ReplayError, "post result at command 2"):
            case.transcript(io.BytesIO(raw.replace(b"recorded", b"not-a-post")))


if __name__ == "__main__":
    unittest.main()
