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

    def invoke_error(self, *argv, code=2):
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
        return event["message"]

    def test_missing_file_is_an_environment_failure(self):
        missing = str(Path(__file__) / "missing.pdf")
        self.assertIn("existing regular file", self.invoke_error("scan", "--pdf", missing, code=4))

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
