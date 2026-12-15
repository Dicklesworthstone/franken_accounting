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
        for option in ("--token", "--expect-manifest", "--book", "--draft", "--expect-proposal"):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(book.main([option, "first", option + "=last"]), 2)
            error = json.loads(output.getvalue())
            self.assertIn(option + " only once", error["message"])
            self.assertNotIn("first", output.getvalue())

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
        self.assertEqual(receipt["event"], "analysis_rehearsal")
        self.assertEqual(receipt["gross_each_side"], {"USD": "1.05 USD"})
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
