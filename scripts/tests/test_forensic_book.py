"""Source binding, balanced translation and an opt-in native issued-token round trip."""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import forensic_book as book


CSV = (b"Journal ID,Posting Date,Account Code,Debit,Credit,Currency\n"
       b"one,2026-03-01,1000,1.02,,USD\none,2026-03-01,4000,,1.02,USD\n"
       b"two,2026-03-02,4000,0.03,,USD\ntwo,2026-03-02,1000,,0.03,USD\n")


class ForensicBook(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "ledger.csv"
        self.source.write_bytes(CSV)
        self.scan = book.intake.scan(self.source, detail=True)

    def test_refuse_competing_selectors_before_access(self):
        for option in ("--token", "--expect-manifest", "--expect-units", "--book", "--draft", "--expect-proposal"):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(book.main([option, "first", option + "=last"]), 2)
            error = json.loads(output.getvalue())
            self.assertIn(option + " only once", error["message"])
            self.assertNotIn("first", output.getvalue())

    def test_intake_hands_off_only_pinned_interpretations_before_book_access(self):
        def inspect():
            args = [sys.executable, "-B", book.intake.__file__, self.root, "--date-order", "MDY",
                    "--unit", "USD", "--source-system", "Archive", "--bank-positive", "credit",
                    "--cash-account", "1000"]
            return json.loads(subprocess.check_output(args, timeout=15))

        inventory = inspect()
        handoff = inventory["rehearsal"]
        self.assertEqual(handoff["mode"], "dry-run")
        self.assertEqual(handoff["required"], ["--book", "--token", "--document"])
        prefix = handoff["argv_prefix"]
        self.assertEqual(prefix[:3], [sys.executable, "-B", str(Path(book.__file__).resolve())])
        self.assertEqual(prefix[3:], inventory["read_argv"][3:])
        self.assertFalse(set(prefix) & {"--fa", "--book", "--token", "--document", "--draft", "--expect-proposal"})
        for digest, code in [("invalid", 2), ("0" * 64, 8)]:
            args = [*prefix[3:], "--book", "absent", "--token", "private-name", "--fa", "absent",
                    "--document", "a" * 64]
            args[args.index("--expect-units") + 1] = digest
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(book.main(args), code)
            event = json.loads(output.getvalue())
            self.assertEqual(event["event"], "error")
            self.assertNotIn("private-name", output.getvalue())
            if code == 8:
                self.assertEqual(event["code"], "units_mismatch")
        (self.root / "duplicate.csv").write_bytes(CSV)
        self.assertNotIn("rehearsal", inspect())

    def test_native_envelope_and_recovery_never_mangle_the_token_flag(self):
        for value in (None, [], 1, "agent", {"profile": "agent"}):
            row = dict(v=1, data={}, book="B", authority=value)
            with self.assertRaises(book.Refused) as error:
                book.native_response(subprocess.CompletedProcess([], 0, json.dumps(row).encode()), Path("token"))
            self.assertIn("draft", error.exception.fix)
        for name in ("token", "a", "file", "/private/credentials", "max_extension_bytes"):
            data = {"message": f"--token {name}: cannot read the token file",
                    "fix": "fa --token <file> --book <dir> <command>"}
            result = subprocess.CompletedProcess([], 2, json.dumps({"data": data}).encode())
            with self.assertRaises(book.Refused) as error:
                book.native_response(result, Path(name))
            self.assertEqual(str(error.exception), "--token <token file>: cannot read the token file")
            self.assertEqual(error.exception.fix, data["fix"])
        data = {"message": "max_extension_bytes exceeded", "fix": "retry"}
        with self.assertRaises(book.Refused) as error:
            book.native_response(subprocess.CompletedProcess([], 3, json.dumps({"data": data}).encode()),
                                 Path("max_extension_bytes"))
        self.assertIn("--entry-limit", error.exception.fix)

    def test_precise_input_recovery_never_echoes_sensitive_values(self):
        args = ["absent", "--token", "private-token-file", "--book", "B", "--document", "a" * 64,
                "--expect-manifest", "b" * 64]
        for argv, expect in [
            (["absent", "--tokne=private-token-file"], "--token"),
            (["absent", "--tokne", "private-token-file"], "--token"),
            ([*args, "--entry-offest=4"], "--entry-offset"),
            ([*args, "--entry-offset", "1"], "--entry-limit"),
            ([*args, "--entry-limit", "private-token-file"], "--entry-limit"),
            ([*args, "--entry-limit", "not allowed with argument private-token-file"], "--entry-limit"),
            ([*args, "arguments are required private-token-file"], "one source path"),
            ([*args, "--entry-limit", "0"], "--entry-offset 0"),
            ([*args, "--draft", "pending"], "proposal_sha256"),
            ([*args, "--draft", "pending", "--expect-proposal", "bad"], "64 lowercase"),
            ([*args[:-1], "bad"], "manifest_sha256"),
            ([*args, "--document", "D:" + "a" * 64], "fa document list"),
            ([*args, "private-token-file"], "one source path"),
            ([*args, "--bank-positive", "deposit"], "credit|debit"),
        ]:
            with self.subTest(expect=expect):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(book.main(argv), 2)
                error = json.loads(output.getvalue())
                self.assertIn(expect, error["fix"])
                self.assertNotIn("private-token-file", output.getvalue())

    def test_missing_source_and_executable_have_distinct_repairs(self):
        args = ["--token", "private-token-file", "--fa", str(self.root / "absent"),
                "--book", "B", "--document", "a" * 64, "--expect-manifest", self.scan["manifest_sha256"]]
        for path, expect in [(self.root / "missing.csv", "forensic_intake.py"), (self.source, "--fa PATH")]:
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(book.main([str(path), *args]), 4)
            self.assertIn(expect, json.loads(output.getvalue())["fix"])
            self.assertNotIn("private-token-file", output.getvalue())

    def test_proposal_retains_exact_rows_and_units(self):
        original, = self.scan["files"]
        oid = "b" * 64
        payload, sources, totals = book.proposal(self.scan, [(original, oid)])
        self.assertEqual(totals, {"USD": "1.05 USD"})
        self.assertEqual(sources[0]["sha256"], hashlib.sha256(CSV).hexdigest())
        self.assertEqual(sources[0]["entries"], 2)
        self.assertEqual(payload["intents"][0]["evidence"], [oid])
        self.assertEqual(payload["intents"][1]["legs"][-1],
                         dict(side="credit", account="1000", amount="0.03 USD", memo="source row 5"))
        with self.assertRaisesRegex(book.Refused, "duplicate"):
            book.proposal(self.scan, [(original, oid), (original, "a" * 64)])
        self.assertEqual(book.amount(-44, 0, "JPY"), "44 JPY")
        self.assertEqual(book.amount(19, 3, "KWD"), "0.019 KWD")

    def test_refuse_substituted_or_redacted_evidence(self):
        oid = "a" * 64
        for content, view, identity in [(CSV + b" ", "full", oid), (CSV, "redacted", oid),
                                        (CSV, "full", "b" * 64)]:
            doc = dict(event="document_read", data=dict(oid=identity, view=view, bytes_hex=content.hex(),
                                                         size=len(content)))
            with self.assertRaises(book.Refused):
                book.checked_source(self.scan, doc, oid)

    def test_entry_ranges_keep_interleaved_legs_and_rows(self):
        lines = CSV.splitlines(keepends=True)
        file = self.root / "interleaved.csv"
        file.write_bytes(b"".join(lines[i] for i in (0, 1, 3, 2, 4)))
        scan = book.intake.scan(file, detail=True)
        item, = scan["files"]
        selected = [(item, "b" * 64)]
        first, info, gross = book.proposal(scan, selected, offset=0, limit=1)
        self.assertEqual([leg["memo"] for leg in first["legs"]], ["source row 2", "source row 4"])
        self.assertEqual(info[0]["next_offset"], 1)
        self.assertEqual(gross, {"USD": "1.02 USD"})
        second, info, gross = book.proposal(scan, selected, offset=1, limit=3)
        self.assertEqual([leg["memo"] for leg in second["legs"]], ["source row 3", "source row 5"])
        self.assertIsNone(info[0]["next_offset"])
        self.assertEqual(gross, {"USD": "0.03 USD"})
        self.assertNotEqual(first["idempotency_key"], second["idempotency_key"])
        for offset, limit in [(2, 1), (0, 0), (-1, 1), (1, None)]:
            with self.assertRaises(ValueError):
                book.proposal(scan, selected, offset=offset, limit=limit)
        with self.assertRaises(ValueError):
            book.proposal(scan, selected * 2, limit=1)

    def test_group_replay_retains_interleaved_rows_and_refuses_drift(self):
        lines = CSV.splitlines(keepends=True)
        path = self.root / "--token=not-an-option.csv"
        path.write_bytes(b"".join(lines[i] for i in (0, 1, 3, 2, 4)))
        scan = book.intake.scan(path, unit="USD", detail=True)
        options = book.intake.group_actions(scan, path, path.name, 0, 1, 1)

        def read(argv, expected=0):
            process = subprocess.run(argv, cwd=self.root, capture_output=True, timeout=15, check=False)
            self.assertEqual(process.returncode, expected, process)
            self.assertEqual(process.stderr, b"")
            return json.loads(process.stdout)

        first = read(options["group_argv"])
        self.assertEqual(first["entry_ids"], ["one"])
        self.assertEqual([r["row"] for r in first["rows"]], [2, 4])
        self.assertEqual(first["next_argv"], options["next_argv"])
        second = read(first["next_argv"])
        self.assertEqual(second["entry_ids"], ["two"])
        self.assertEqual([r["row"] for r in second["rows"]], [3, 5])
        self.assertIsNone(second["next_argv"])
        self.assertEqual(second["group_argv"], first["next_argv"])
        for old, new in [("--unit=USD", "--unit=EUR"), ("--file=" + path.name, "--file=other.csv")]:
            altered = [new if word == old else word for word in first["next_argv"]]
            self.assertEqual(read(altered, 8)["code"], "group_mismatch")
        changed = first["next_argv"].copy()
        changed[-1] = "0" + changed[-1][1:]
        self.assertEqual(read(changed, 8)["code"], "group_mismatch")
        with path.open("ab") as more:
            more.write(b"\n")
        self.assertEqual(read(first["next_argv"], 8)["code"], "manifest_mismatch")

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_agent_rehearses_then_appends_without_touching_trunk(self):
        # Exercise this workspace's build even with an RCH-specific target directory.
        meta = subprocess.check_output(["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"],
                                       cwd=Path(__file__).resolve().parents[2], timeout=30)
        fa = str((Path(json.loads(meta)["target_directory"]) / "debug/fa").resolve(strict=True))
        path = self.root / "analysis"
        token = self.root / "test-agent.token"
        # No access to the developer's default book, credentials or configuration.
        env = {"PATH": os.defpath, "HOME": str(self.root), "LANG": "C"}

        def run(argv, expected=0):
            p = subprocess.run(argv, capture_output=True, timeout=60, env=env, check=False)
            self.assertEqual(p.returncode, expected, (p.stdout[:700], p.stderr[:200]))
            return json.loads(p.stdout)

        def native(*argv):
            return run([fa, "--book", path, "--json", *argv])["data"]

        native("book", "create", "--name", "Forensic draft test")
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        period = "FY2026-P03"
        native("period", "open", period)
        # The two roles here are local fixture principals, never independent review.
        oid = native("document", "add", self.source, "--kind", "Spreadsheet",
                     "--grade", "AgentUpload", "--as", "test-uploader")["oid"]
        native("document", "attest", "review", "--document", oid, "--as", "test-reviewer", "--grant", "approve")
        native("capability", "issue", "--holder", "test-agent", "--profile", "agent", "--op", "read",
               "--op", "post", "--out", token, "--grant", "issue_capability", "--grant", "read", "--grant", "post")
        native("--token", token, "draft", "new", "case1")
        args = [sys.executable, "-B", book.__file__, self.source, "--fa", fa, "--token", token,
                "--book", path, "--document", oid, "--expect-manifest", self.scan["manifest_sha256"]]
        self.assertEqual(run([*args[:-1], "0" * 64], 8)["event"], "error")
        receipt = run(args)
        inventory = run([sys.executable, "-B", book.intake.__file__, self.source])
        prefix = inventory["rehearsal"]["argv_prefix"]
        self.assertEqual(prefix[:3], [sys.executable, "-B", str(Path(book.__file__).resolve())])
        resumed = run([*prefix, "--book", path, "--token", token, "--document", oid, "--fa", fa])
        self.assertEqual(resumed["proposal_sha256"], receipt["proposal_sha256"])
        self.assertEqual(resumed["units_sha256"], inventory["units_sha256"])
        self.assertEqual(resumed["event"], "analysis_rehearsal")
        self.assertEqual(receipt["event"], "analysis_rehearsal")
        self.assertEqual(receipt["gross_each_side"], {"USD": "1.05 USD"})
        self.assertNotIn("next_argv", receipt)
        group = run([*args, "--entry-limit", "1"])
        self.assertNotIn(str(token), json.dumps(group))
        for key, entry_id in [("group_argv", "one"), ("next_argv", "two")]:
            self.assertFalse(set(group[key]) & {"--fa", "--token", "--book", "--draft", "--expect-proposal"})
            result = run(group[key])
            self.assertEqual(result["event"], "forensic_entry_group")
            self.assertEqual(result["entry_ids"], [entry_id])
            self.assertEqual(result["sha256"], group["sources"][0]["sha256"])
        append = [*args, "--draft", "case1", "--expect-proposal"]
        crossed = run([*append, receipt["proposal_sha256"], "--entry-limit", "1"], 8)
        self.assertEqual(crossed["message"], "analysis proposal changed")
        self.assertEqual(run([*append, "0" * 64], 8)["event"], "error")
        accepted = run([*append, receipt["proposal_sha256"]])
        self.assertEqual(accepted["event"], "analysis_draft")
        self.assertEqual(accepted["entries"], 2)
        live = native("--token", token, "tb", "--period", period)
        preview = native("--token", token, "tb", "--period", period, "--branch", "draft:case1")
        self.assertTrue(preview["balanced"])
        self.assertIn("0.99 USD", json.dumps(preview["rows"]))
        self.assertNotIn("0.99 USD", json.dumps(live["rows"]))


if __name__ == "__main__":
    unittest.main()
