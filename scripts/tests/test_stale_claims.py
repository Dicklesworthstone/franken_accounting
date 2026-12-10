"""Unit tests and planted negative controls for scripts/stale_claims.sh --check-acceptance-blocks (fa-r8zg.15)."""

import json
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "stale_claims.sh"


def _write_repo(base: pathlib.Path, rows: list[dict]) -> pathlib.Path:
    repo = base / "repo"
    (repo / ".beads").mkdir(parents=True)
    with open(repo / ".beads" / "issues.jsonl", "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")
    return repo


class StaleClaimsAcceptanceBlocksTest(unittest.TestCase):
    def test_stale_claims_checks_missing_acceptance_tests_blocks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg15-stale-") as td:
            base = pathlib.Path(td)

            # Positive control: all non-closed beads carry valid acceptance-tests blocks -> exit 0.
            good_repo = _write_repo(
                base / "good",
                [
                    {
                        "id": "fa-good1",
                        "status": "open",
                        "issue_type": "task",
                        "title": "Wire step_round in crates/fa-canon",
                        "description": "Details\n\n```acceptance-tests\nfa-canon::rules::step_round_test\n```\n",
                    },
                    {
                        "id": "fa-good2",
                        "status": "in_progress",
                        "issue_type": "task",
                        "title": "Document release policy",
                        "description": "Docs only.\n\n```acceptance-tests\nnone: pure documentation policy update\n```\n",
                    },
                    {
                        "id": "fa-closed",
                        "status": "closed",
                        "issue_type": "task",
                        "title": "Legacy closed bead",
                        "description": "No acceptance block, ignored because closed.",
                    },
                ],
            )
            res = subprocess.run(
                ["bash", str(SCRIPT), "--repository", str(good_repo), "--check-acceptance-blocks", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["checked_count"], 2)
            self.assertEqual(payload["missing_count"], 0)
            self.assertEqual(payload["invalid_count"], 0)
            self.assertEqual(payload["code_none_violation_count"], 0)

            # Planted negative control 1: non-closed bead omitting acceptance-tests -> FAIL exit 1 naming exact bead ID.
            missing_repo = _write_repo(
                base / "missing",
                [
                    {
                        "id": "fa-miss99",
                        "status": "open",
                        "issue_type": "feature",
                        "title": "Unbacked feature",
                        "description": "Has no acceptance-tests fence.",
                    }
                ],
            )
            res_missing = subprocess.run(
                ["bash", str(SCRIPT), "--repository", str(missing_repo), "--check-acceptance-blocks", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_missing.returncode, 1, res_missing.stdout + res_missing.stderr)
            p_missing = json.loads(res_missing.stdout)
            self.assertEqual(p_missing["missing_count"], 1)
            self.assertEqual(p_missing["missing_acceptance"][0]["id"], "fa-miss99")

            # Planted negative control 2: code bead referencing crates/ falsely declaring `none:` -> FAIL exit 1.
            code_none_repo = _write_repo(
                base / "codenone",
                [
                    {
                        "id": "fa-dodge1",
                        "status": "open",
                        "issue_type": "bug",
                        "title": "Fix bug in crates/fa-journal/src/post.rs",
                        "description": "Touch crates/fa-journal/src/post.rs.\n\n```acceptance-tests\nnone: docs only\n```\n",
                    }
                ],
            )
            res_cn = subprocess.run(
                ["bash", str(SCRIPT), "--repository", str(code_none_repo), "--check-acceptance-blocks", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_cn.returncode, 1, res_cn.stdout + res_cn.stderr)
            p_cn = json.loads(res_cn.stdout)
            self.assertEqual(p_cn["code_none_violation_count"], 1)
            self.assertEqual(p_cn["code_none_violations"][0]["id"], "fa-dodge1")


if __name__ == "__main__":
    unittest.main()
