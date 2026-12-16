"""Acceptance tests for scripts/release_acceptance.py (bead fa-wwip).

Implements and exercises all four named fa-wwip acceptance cases against the
real repository registries (`scoreboard.toml`, `verbs.toml`, `invariants.toml`,
`refusal_catalog.toml`, `scenarios/agent-cards/*.md`):
  - release_acceptance::all_six_reader_workflows_use_real_registered_surfaces
  - release_acceptance::missing_or_stale_domain_evidence_cannot_pass
  - release_acceptance::stronger_criterion_rejects_a_proxy_probe
  - release_acceptance::unauthorized_or_tampered_reader_workflow_fails
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "scripts" / "tests"))

import release_acceptance as ra  # noqa: E402
import test_agent_campaign_grade as campaign_fixtures  # noqa: E402


def head_commit_and_tree() -> tuple[str, str]:
    commit = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    tree = ra.git_tree_sha(REPO_ROOT, commit)
    return commit, tree


def valid_bundle() -> tuple[str, str, dict]:
    commit, tree = head_commit_and_tree()
    reg_blobs = {rel: ra.git_blob_sha(REPO_ROOT, commit, rel) for rel in ra.TRACKED_REGISTRIES}
    criteria, vision = ra.load_scoreboard_criteria(REPO_ROOT)

    domain_witnesses = {
        name: {
            "status": "PASS",
            "commit": commit,
            "tree": tree,
            "artifact_digest": f"{idx:064x}",
        }
        for idx, name in enumerate(ra.REQUIRED_DOMAINS, start=1)
    }

    role_invocations = {
        "march_agent": [
            {"surface": "cli", "argv": ["fa", "draft", "new", "march"], "exit_code": 0},
            {"surface": "hosted_mcp", "tool": "fa_bank_match", "fad_hosted": True, "exit_code": 0},
            {"surface": "cli", "argv": ["fa", "draft", "promote", "march", "--yes"], "exit_code": 0},
            {"surface": "embedded", "api": "fa::Book::trial_balance", "exit_code": 0},
        ],
        "cpa_fiscal_audit": [
            {"surface": "cli", "argv": ["fa", "jet", "--period", "FY2025"], "exit_code": 0},
            {"surface": "hosted_mcp", "tool": "fa_read_trial_balance", "fad_hosted": True, "exit_code": 0},
            {"surface": "cli", "argv": ["fa", "sample", "mus", "--population", "ar-open"], "exit_code": 0},
            {"surface": "embedded", "api": "fa::Book::plan_warnings", "exit_code": 0},
        ],
        "fdic_examiner": [
            {"surface": "cli", "argv": ["fa", "export", "part370", "--as-of", "2026-04-10"], "exit_code": 0},
            {"surface": "hosted_mcp", "tool": "fa_read_trial_balance", "fad_hosted": True, "exit_code": 0},
            {"surface": "offline_verifier", "binary": "fa-verify", "used_book_keys": False, "used_network": False, "exit_code": 0},
        ],
        "receiver_trustee": [
            {"surface": "cli", "argv": ["fa", "document", "hold", "place", "--through", "HEAD"], "exit_code": 0},
            {"surface": "cli", "argv": ["fa", "scenario", "fork", "receivership"], "exit_code": 0},
            {"surface": "hosted_mcp", "tool": "fa_read_trial_balance", "fad_hosted": True, "exit_code": 0},
            {"surface": "embedded", "api": "fa::Book::open", "exit_code": 0},
        ],
        "litigation_expert": [
            {"surface": "cli", "argv": ["fa", "scenario", "fork", "but-for-breach"], "exit_code": 0},
            {"surface": "cli", "argv": ["fa", "bundle", "produce", "--scope", "scenario:but-for-breach"], "exit_code": 0},
            {"surface": "hosted_mcp", "tool": "fa_scenario_diff", "fad_hosted": True, "exit_code": 0},
            {"surface": "offline_verifier", "binary": "fa-verify", "used_book_keys": False, "used_network": False, "exit_code": 0},
        ],
        "forensic_investigator": [
            {"surface": "cli", "argv": ["fa", "document", "hold", "place", "--scope", "party:P-412"], "exit_code": 0},
            {"surface": "cli", "argv": ["fa", "document", "hold", "workpaper", "abc"], "exit_code": 0},
            {"surface": "hosted_mcp", "tool": "fa_evidence_steward", "fad_hosted": True, "exit_code": 0},
            {"surface": "embedded", "api": "fa::Book::party_hold_workpaper", "exit_code": 0},
        ],
    }

    role_negatives = {
        "march_agent": [
            {
                "class": "unauthorized_observation_or_trunk_mutation",
                "rejected": True,
                "frontier_before": 10,
                "frontier_after": 10,
                "state_digest_before": "a" * 64,
                "state_digest_after": "a" * 64,
            },
            {
                "class": "self_or_shared_lineage_approval",
                "rejected": True,
                "frontier_before": 10,
                "frontier_after": 10,
                "state_digest_before": "a" * 64,
                "state_digest_after": "a" * 64,
            },
        ],
        "cpa_fiscal_audit": [
            {"class": "stale_aggregate_basis", "rejected": True},
            {"class": "omitted_or_out_of_scope_records", "rejected": True},
        ],
        "fdic_examiner": [
            {"class": "omitted_or_out_of_scope_records", "rejected": True},
            {"class": "altered_assumption_or_report", "rejected": True},
        ],
        "receiver_trustee": [
            {"class": "stale_aggregate_basis", "rejected": True},
            {"class": "bad_evidence", "rejected": True},
        ],
        "litigation_expert": [
            {"class": "altered_assumption_or_report", "rejected": True},
            {"class": "partial_or_cancelled_stream", "rejected": True},
        ],
        "forensic_investigator": [
            {
                "class": "revoked_or_expired_capability",
                "rejected": True,
                "frontier_before": 22,
                "frontier_after": 22,
                "state_digest_before": "b" * 64,
                "state_digest_after": "b" * 64,
            },
            {"class": "omitted_or_out_of_scope_records", "rejected": True},
        ],
    }

    reader_workflows = {}
    for idx, role in enumerate(ra.REQUIRED_READERS, start=1):
        req_surfs = sorted({inv["surface"] for inv in role_invocations[role]})
        wf: dict = {
            "tree": tree,
            "book_kind": "synthetic_planted_truth",
            "required_surfaces": req_surfs,
            "invocations": role_invocations[role],
            "coordinate": {"branch": "trunk", "known_at": 10 + idx},
            "authority_commitment": f"{idx:064x}",
            "state_digest_before": f"{idx:064x}",
            "state_digest_after": f"{idx + 100:064x}",
            "independent_predicate": {
                "passed": True,
                "used_producer_summary_only": False,
                "expected_ordered_effects": [f"E-{idx}-1", f"E-{idx}-2"],
                "observed_ordered_effects": [f"E-{idx}-1", f"E-{idx}-2"],
            },
            "falsification_checks": role_negatives[role],
        }
        if role in ("fdic_examiner", "litigation_expert"):
            wf["offline_verify"] = {
                "binary": "fa-verify",
                "used_book_keys": False,
                "used_network": False,
                "exit_code": 0,
                "expected_report_digest": f"{idx:064x}",
                "observed_report_digest": f"{idx:064x}",
            }
        reader_workflows[role] = wf

    bundle = {
        "candidate": {
            "commit": commit,
            "tree": tree,
            "unpublished_overlay": False,
            "dirty_worktree_claimed": False,
            "binaries": {b: f"{i:064x}" for i, b in enumerate(ra.REQUIRED_BINARIES, start=1)},
            "registry_blobs": reg_blobs,
        },
        "criterion_transcription": {
            "criteria_ids": criteria,
            "vision_claim_ids": vision,
            "probes": [
                {
                    "criterion_id": cid,
                    "probe_kind": "real_registered_surface",
                    "verdict": "PASS",
                    "underlying_status": "PASS",
                    "unexpected_ignores": 0,
                }
                for cid in criteria
            ],
        },
        "domain_witnesses": domain_witnesses,
        "reader_workflows": reader_workflows,
    }
    return commit, tree, bundle


class ReleaseAcceptanceTests(unittest.TestCase):
    def test_all_six_reader_workflows_use_real_registered_surfaces(self) -> None:
        commit, tree, bundle = valid_bundle()
        rc, report = ra.evaluate_release_acceptance(
            REPO_ROOT, bundle, expected_commit=commit, expected_tree=tree
        )
        self.assertEqual(rc, 0, json.dumps(report, indent=2))
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(set(report["readers"].keys()), set(ra.REQUIRED_READERS))

        # Reject stub tool, unregistered CLI verb, unregistered MCP tool, non-fad MCP, or unlabeled book.
        for label, mutate in [
            (
                "stub_tool",
                lambda b: b["reader_workflows"]["march_agent"]["invocations"][1].__setitem__("is_stub", True),
            ),
            (
                "unregistered_cli_verb",
                lambda b: b["reader_workflows"]["cpa_fiscal_audit"]["invocations"][0].__setitem__(
                    "argv", ["fa", "invented-audit"]
                ),
            ),
            (
                "unregistered_mcp_tool",
                lambda b: b["reader_workflows"]["litigation_expert"]["invocations"][2].__setitem__(
                    "tool", "fa_fake_damages_tool"
                ),
            ),
            (
                "unhosted_mcp",
                lambda b: b["reader_workflows"]["forensic_investigator"]["invocations"][2].__setitem__(
                    "fad_hosted", False
                ),
            ),
            (
                "unlabeled_synthetic_book",
                lambda b: b["reader_workflows"]["receiver_trustee"].__setitem__("book_kind", "mystery"),
            ),
        ]:
            with self.subTest(case=label):
                mut = copy.deepcopy(bundle)
                mutate(mut)
                rc_bad, rep_bad = ra.evaluate_release_acceptance(
                    REPO_ROOT, mut, expected_commit=commit, expected_tree=tree
                )
                self.assertEqual(rc_bad, 1, f"{label} must FAIL: {rep_bad}")
                self.assertEqual(rep_bad["verdict"], "FAIL")

    def test_missing_or_stale_domain_evidence_cannot_pass(self) -> None:
        commit, tree, bundle = valid_bundle()

        # Missing or UNRUN domain witness -> UNRUN (exit 2), NEVER PASS.
        for label, mutate in [
            ("missing_domain", lambda b: b["domain_witnesses"].pop("lab_sim")),
            ("unrun_domain", lambda b: b["domain_witnesses"]["tier1_verdict"].__setitem__("status", "UNRUN")),
            ("missing_binary", lambda b: b["candidate"]["binaries"].pop("fa-verify")),
            ("missing_reader", lambda b: b["reader_workflows"].pop("forensic_investigator")),
        ]:
            with self.subTest(unrun_case=label):
                mut = copy.deepcopy(bundle)
                mutate(mut)
                rc, rep = ra.evaluate_release_acceptance(
                    REPO_ROOT, mut, expected_commit=commit, expected_tree=tree
                )
                self.assertEqual(rc, 2, f"{label} must be UNRUN: {rep}")
                self.assertEqual(rep["verdict"], "UNRUN")

        # Stale tree union across domains, stale registry blob, or RED domain -> FAIL (exit 1).
        for label, mutate in [
            ("mixed_tree_domain", lambda b: b["domain_witnesses"]["canon"].__setitem__("tree", "0" * 40)),
            ("stale_registry_blob", lambda b: b["candidate"]["registry_blobs"].__setitem__("registries/verbs.toml", "f" * 40)),
            ("red_domain", lambda b: b["domain_witnesses"]["genesis"].__setitem__("status", "RED")),
            ("unpublished_overlay", lambda b: b["candidate"].__setitem__("unpublished_overlay", True)),
        ]:
            with self.subTest(fail_case=label):
                mut = copy.deepcopy(bundle)
                mutate(mut)
                rc, rep = ra.evaluate_release_acceptance(
                    REPO_ROOT, mut, expected_commit=commit, expected_tree=tree
                )
                self.assertEqual(rc, 1, f"{label} must FAIL: {rep}")
                self.assertEqual(rep["verdict"], "FAIL")

    def test_stronger_criterion_rejects_a_proxy_probe(self) -> None:
        commit, tree, bundle = valid_bundle()

        for label, mutate in [
            (
                "proxy_sample_probe",
                lambda b: b["criterion_transcription"]["probes"][0].__setitem__("probe_kind", "proxy_sample"),
            ),
            (
                "aggregate_total_only_probe",
                lambda b: b["criterion_transcription"]["probes"][0].__setitem__(
                    "checks_total_only_without_order_or_subjects", True
                ),
            ),
            (
                "producer_index_proxy",
                lambda b: b["criterion_transcription"]["probes"][0].__setitem__(
                    "uses_producer_index_instead_of_recompute", True
                ),
            ),
            (
                "forged_pass_over_unrun",
                lambda b: b["criterion_transcription"]["probes"][0].__setitem__("underlying_status", "UNRUN"),
            ),
            (
                "omitted_criterion",
                lambda b: b["criterion_transcription"]["criteria_ids"].pop(),
            ),
            (
                "cancelling_pair_ordered_effect_mismatch",
                lambda b: b["reader_workflows"]["litigation_expert"]["independent_predicate"].__setitem__(
                    "observed_ordered_effects", ["E-5-2", "E-5-1"]
                ),
            ),
            (
                "producer_summary_only_reader",
                lambda b: b["reader_workflows"]["cpa_fiscal_audit"]["independent_predicate"].__setitem__(
                    "used_producer_summary_only", True
                ),
            ),
        ]:
            with self.subTest(case=label):
                mut = copy.deepcopy(bundle)
                mutate(mut)
                rc, rep = ra.evaluate_release_acceptance(
                    REPO_ROOT, mut, expected_commit=commit, expected_tree=tree
                )
                self.assertEqual(rc, 1, f"{label} must FAIL: {rep}")
                self.assertEqual(rep["verdict"], "FAIL")

    def test_unauthorized_or_tampered_reader_workflow_fails(self) -> None:
        commit, tree, bundle = valid_bundle()

        for label, mutate in [
            (
                "unauthorized_mutation_not_rejected",
                lambda b: b["reader_workflows"]["march_agent"]["falsification_checks"][0].__setitem__(
                    "rejected", False
                ),
            ),
            (
                "unauthorized_refusal_still_mutated_frontier",
                lambda b: b["reader_workflows"]["march_agent"]["falsification_checks"][0].__setitem__(
                    "frontier_after", 11
                ),
            ),
            (
                "revoked_capability_mutated_state",
                lambda b: b["reader_workflows"]["forensic_investigator"]["falsification_checks"][0].__setitem__(
                    "state_digest_after", "c" * 64
                ),
            ),
            (
                "tampered_examiner_report_digest",
                lambda b: b["reader_workflows"]["fdic_examiner"]["offline_verify"].__setitem__(
                    "observed_report_digest", "9" * 64
                ),
            ),
            (
                "expert_verifier_used_book_keys",
                lambda b: b["reader_workflows"]["litigation_expert"]["offline_verify"].__setitem__(
                    "used_book_keys", True
                ),
            ),
            (
                "tampered_verifier_nonzero_exit",
                lambda b: b["reader_workflows"]["litigation_expert"]["offline_verify"].__setitem__(
                    "exit_code", 8
                ),
            ),
        ]:
            with self.subTest(case=label):
                mut = copy.deepcopy(bundle)
                mutate(mut)
                rc, rep = ra.evaluate_release_acceptance(
                    REPO_ROOT, mut, expected_commit=commit, expected_tree=tree
                )
                self.assertEqual(rc, 1, f"{label} must FAIL: {rep}")
                self.assertEqual(rep["verdict"], "FAIL")

        # Real CLI subprocess end-to-end check joining release_acceptance + agent_campaign_grade.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            camp, exps = campaign_fixtures.write_valid_campaign(tmp_path)
            # Align campaign tree & fa binary sha256 to the exact release candidate.
            fa_bin_sha = bundle["candidate"]["binaries"]["fa"]
            for role, _ in ra.campaign_grader.REQUIRED_ROLES:
                sp = camp / role / "session.json"
                sdata = json.loads(sp.read_text(encoding="utf-8"))
                sdata["tree_sha"] = tree
                sdata["binary_sha256"] = fa_bin_sha
                sp.write_text(json.dumps(sdata), encoding="utf-8")

            bundle_path = tmp_path / "candidate_bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "scripts" / "release_acceptance.py"),
                    "--repo",
                    str(REPO_ROOT),
                    "--bundle",
                    str(bundle_path),
                    "--expect-commit",
                    commit,
                    "--expect-tree",
                    tree,
                    "--campaign-dir",
                    str(camp),
                    "--expectations-dir",
                    str(exps),
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            cli_report = json.loads(proc.stdout)
            self.assertEqual(cli_report["verdict"], "PASS")
            self.assertEqual(len(cli_report["readers"]), 6)

            # Corrupt campaign with coaching flag -> real CLI subprocess MUST exit 1 (FAIL).
            sp = camp / "march_agent" / "session.json"
            sdata = json.loads(sp.read_text(encoding="utf-8"))
            sdata["private_hints"] = True
            sp.write_text(json.dumps(sdata), encoding="utf-8")
            proc_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "scripts" / "release_acceptance.py"),
                    "--repo",
                    str(REPO_ROOT),
                    "--bundle",
                    str(bundle_path),
                    "--expect-commit",
                    commit,
                    "--expect-tree",
                    tree,
                    "--campaign-dir",
                    str(camp),
                    "--expectations-dir",
                    str(exps),
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 1, proc_bad.stdout)
            self.assertEqual(json.loads(proc_bad.stdout)["verdict"], "FAIL")


class GateResult(unittest.TextTestResult):
    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        case = test.id().rsplit(".", 1)[-1].removeprefix("test_")
        print(f"PASS release_acceptance::{case}")


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=GateResult, verbosity=2))
