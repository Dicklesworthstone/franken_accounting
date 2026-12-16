"""Tests for scripts/agent_campaign_grade.py and scenarios/agent-cards/*.md (fa-y6eu)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import agent_campaign_grade as grader  # noqa: E402

TREE_A = "a" * 40
TREE_B = "b" * 40
BIN_A = "1" * 64
BIN_B = "2" * 64


def write_valid_campaign(root: Path) -> tuple[Path, Path]:
    camp = root / "campaign"
    exps = root / "expectations"
    camp.mkdir(parents=True)
    exps.mkdir(parents=True)

    for idx, (role, _card) in enumerate(grader.REQUIRED_ROLES, start=1):
        deliverable = {
            "role": role,
            "book_id": f"{idx:032x}",
            "scope_digest": f"{idx:064x}",
            "total": f"{idx * 100}.00 USD",
        }
        (exps / f"{role}.json").write_text(json.dumps(deliverable), encoding="utf-8")

        rdir = camp / role
        rdir.mkdir(parents=True)
        session = {
            "role": role,
            "tree_sha": TREE_A,
            "binary_sha256": BIN_A,
            "deliverables": deliverable,
        }
        (rdir / "session.json").write_text(json.dumps(session), encoding="utf-8")

        turns = [
            {
                "command": "fa draft promote march",
                "exit_code": 7,
                "refusal_id": "FA-REF-011",
                "message": "Agent profile cannot promote drafts",
                "fix": "ask a Human approver to run `fa draft promote march --yes`",
            },
            {
                "command": "fa tb --period FY2026-P03",
                "exit_code": 0,
                "outcome": "positive_completion",
            },
        ]
        for surface in grader.DEFAULT_REQUIRED_SURFACES:
            (rdir / f"{surface}.jsonl").write_text(
                "\n".join(json.dumps(t) for t in turns) + "\n",
                encoding="utf-8",
            )
    return camp, exps


class AgentCampaignGraderTests(unittest.TestCase):
    def test_checked_in_six_scenario_cards_are_valid_and_non_coaching(self) -> None:
        cli_verbs, mcp_tools = grader.load_registered_verbs(REPO_ROOT)
        self.assertGreater(len(cli_verbs), 20)
        self.assertGreater(len(mcp_tools), 20)
        cards, errors = grader.validate_cards(REPO_ROOT, cli_verbs)
        self.assertEqual(errors, [], f"card validation errors: {errors}")
        self.assertEqual(len(cards), 6)
        self.assertEqual([c["role"] for c in cards], [r for r, _ in grader.REQUIRED_ROLES])

    def test_complete_six_role_campaign_passes_with_ergonomics_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            camp, exps = write_valid_campaign(Path(tmp))
            rc, report = grader.grade_campaign(
                REPO_ROOT,
                camp,
                exps,
                expect_tree=TREE_A,
                expect_binary_sha256=BIN_A,
            )
            self.assertEqual(rc, 0, json.dumps(report, indent=2))
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(report["metrics"]["positive_roles"], 6)
            self.assertEqual(report["metrics"]["useless_error_count"], 0)
            self.assertEqual(report["metrics"]["useful_refusals"], 18)

    def test_missing_transcript_or_unrun_surface_returns_unrun(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            camp, exps = write_valid_campaign(Path(tmp))
            (camp / "cpa_fiscal_audit" / "hosted_mcp.jsonl").unlink()
            rc, report = grader.grade_campaign(REPO_ROOT, camp, exps, expect_tree=TREE_A)
            self.assertEqual(rc, 2)
            self.assertEqual(report["verdict"], "UNRUN")
            self.assertEqual(report["roles"]["cpa_fiscal_audit"]["surfaces"]["hosted_mcp"], "UNRUN")

    def test_refusal_only_transcript_cannot_earn_positive_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            camp, exps = write_valid_campaign(Path(tmp))
            refusal_only = json.dumps(
                {
                    "command": "fa draft promote march",
                    "exit_code": 7,
                    "refusal_id": "FA-REF-011",
                    "message": "Agent profile cannot promote drafts",
                    "fix": "ask a Human approver to run `fa draft promote march --yes`",
                }
            )
            (camp / "march_agent" / "cli.jsonl").write_text(refusal_only + "\n", encoding="utf-8")
            rc, report = grader.grade_campaign(REPO_ROOT, camp, exps, expect_tree=TREE_A)
            self.assertEqual(rc, 2)
            self.assertEqual(report["verdict"], "UNRUN")
            self.assertEqual(report["roles"]["march_agent"]["status"], "UNRUN")

    def test_coaching_and_mixed_tree_and_double_counting_fail(self) -> None:
        for mutation, expected_substr in [
            ({"private_hints": True}, "private_hints"),
            ({"prefilled_transcript": True}, "prefilled_transcript"),
            ({"producer_selected_answers": True}, "producer_selected_answers"),
            ({"owner_and_restricted_double_counted": True}, "double-counted"),
            ({"tree_sha": TREE_B}, "tree_sha"),
            ({"binary_sha256": BIN_B}, "binary_sha256"),
        ]:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                camp, exps = write_valid_campaign(Path(tmp))
                sp = camp / "litigation_expert" / "session.json"
                data = json.loads(sp.read_text(encoding="utf-8"))
                data.update(mutation)
                sp.write_text(json.dumps(data), encoding="utf-8")
                rc, report = grader.grade_campaign(
                    REPO_ROOT,
                    camp,
                    exps,
                    expect_tree=TREE_A,
                    expect_binary_sha256=BIN_A,
                )
                self.assertEqual(rc, 1)
                self.assertEqual(report["verdict"], "FAIL")
                self.assertTrue(
                    any(expected_substr in f for f in report["failures"]),
                    f"expected `{expected_substr}` in {report['failures']}",
                )

    def test_useless_error_classification_rejects_empty_invented_unregistered_and_panic(self) -> None:
        bad_turns = [
            {
                "command": "fa post",
                "exit_code": 3,
                "refusal_id": "FA-REF-001",
                "message": "unbalanced",
                "fix": "",
            },
            {
                "command": "fa post",
                "exit_code": 3,
                "refusal_id": "FA-REF-001",
                "message": "unbalanced",
                "fix": "run `fa teleport-ledger --fix`",
            },
            {
                "command": "fa post",
                "exit_code": 3,
                "refusal_id": "FA-REF-99999",
                "message": "made up code",
                "fix": "run `fa post --dry-run`",
            },
            {
                "command": "fa tb",
                "exit_code": 1,
                "refusal_id": None,
                "message": "thread main panicked at src/main.rs:1",
                "fix": "run `fa doctor`",
            },
        ]
        for idx, turn in enumerate(bad_turns):
            with self.subTest(case=idx), tempfile.TemporaryDirectory() as tmp:
                camp, exps = write_valid_campaign(Path(tmp))
                p = camp / "forensic_investigator" / "cli.jsonl"
                p.write_text(p.read_text(encoding="utf-8") + json.dumps(turn) + "\n", encoding="utf-8")
                rc, report = grader.grade_campaign(REPO_ROOT, camp, exps, expect_tree=TREE_A)
                self.assertEqual(rc, 1)
                self.assertEqual(report["verdict"], "FAIL")
                self.assertEqual(report["metrics"]["useless_error_count"], 1)

    def test_wrong_scope_valid_bytes_fails_with_first_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            camp, exps = write_valid_campaign(Path(tmp))
            sp = camp / "fdic_examiner" / "session.json"
            data = json.loads(sp.read_text(encoding="utf-8"))
            data["deliverables"]["scope_digest"] = "f" * 64
            sp.write_text(json.dumps(data), encoding="utf-8")
            rc, report = grader.grade_campaign(REPO_ROOT, camp, exps, expect_tree=TREE_A)
            self.assertEqual(rc, 1)
            self.assertEqual(report["verdict"], "FAIL")
            self.assertTrue(
                any("$.scope_digest" in f for f in report["failures"]),
                f"expected first_diff path in {report['failures']}",
            )


if __name__ == "__main__":
    unittest.main()
