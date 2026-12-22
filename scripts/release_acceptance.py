#!/usr/bin/env python3
"""Bounded release-acceptance driver for all six §15.6 reader workflows (bead fa-wwip).

Joins the complete criterion transcription (`registries/scoreboard.toml`),
supported verb & MCP manifest (`registries/verbs.toml`), invariant and
artifact registries, per-domain work-witness artifacts, fresh-agent campaign
transcripts (`agent_campaign_grade.py`, fa-y6eu), and all six reader workflow
receipts across real registered CLI, fad-hosted MCP, embedded, and offline
`fa-verify` surfaces against ONE exact candidate commit, tree, and binary set.

Exit codes:
  0 — PASS  (all 6 reader workflows, all required surfaces, all domain
             witnesses, and all independent falsification checks passed on one
             exact candidate tree with zero proxy probes or stubs)
  1 — FAIL  (proxy probe, stub/unregistered surface, stale/mixed tree or blob,
             unauthorized mutation, tampered/altered report, or failed check)
  2 — UNRUN (missing domain artifact, missing binary/transcript/surface, or
             unrun upstream prerequisite; never upgraded to PASS)

Never mutates the repository or writes git notes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_DEFAULT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import agent_campaign_grade as campaign_grader  # noqa: E402
import release_verify as release_verifier  # noqa: E402

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_BINARIES: tuple[str, ...] = ("fa", "fad", "fa-mcp", "fa-verify")

REQUIRED_DOMAINS: tuple[str, ...] = (
    "genesis",
    "lab_sim",
    "canon",
    "consolidation",
    "caveats_sod",
    "tier1_verdict",
    "fresh_agent_campaign",
)

REQUIRED_READERS: tuple[str, ...] = tuple(r for r, _ in campaign_grader.REQUIRED_ROLES)

REQUIRED_FALSIFICATION_CLASSES: tuple[str, ...] = (
    "unauthorized_observation_or_trunk_mutation",
    "self_or_shared_lineage_approval",
    "revoked_or_expired_capability",
    "bad_evidence",
    "stale_aggregate_basis",
    "omitted_or_out_of_scope_records",
    "altered_assumption_or_report",
    "partial_or_cancelled_stream",
)

STUB_TOOL_PREFIXES: tuple[str, ...] = ("stub_", "mock_", "fake_", "synthetic_capture_")

FORBIDDEN_PROXY_PROBE_KINDS: set[str] = {
    "proxy_sample",
    "aggregate_total_only",
    "producer_index_attestation",
    "synthetic_capture",
    "sampled_commands_only",
}

TRACKED_REGISTRIES: tuple[str, ...] = (
    "registries/scoreboard.toml",
    "registries/verbs.toml",
    "registries/robot_schema/1.jsonl",
    "registries/invariants.toml",
    "registries/evidence_artifacts.toml",
    "registries/foundation_dependencies.toml",
    "registries/refusal_catalog.toml",
)


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def git_blob_sha(repo: Path, commit: str, rel_path: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", "rev-parse", "--verify", f"{commit}:{rel_path}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return proc.stdout.strip()


def git_tree_sha(repo: Path, commit: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", "rev-parse", "--verify", f"{commit}^{{tree}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return proc.stdout.strip()


def load_scoreboard_criteria(repo: Path) -> tuple[list[str], list[str]]:
    data = tomllib.loads((repo / "registries" / "scoreboard.toml").read_text(encoding="utf-8"))
    criteria = [
        row["id"]
        for row in data.get("gate_criterion", [])
        if isinstance(row.get("id"), str) and row["id"]
    ]
    vision = [
        row["id"]
        for row in data.get("vision_claim", [])
        if isinstance(row.get("id"), str) and row["id"]
    ]
    return criteria, vision


def check_surface_invocations(
    role: str,
    invocations: list[dict[str, Any]],
    cli_verbs: set[str],
    mcp_tools: set[str],
    failures: list[str],
) -> set[str]:
    """Validate every invocation uses a real registered surface, never a stub or proxy."""
    observed_surfaces: set[str] = set()
    for idx, inv in enumerate(invocations):
        surface = inv.get("surface")
        if surface not in ("cli", "hosted_mcp", "embedded", "offline_verifier"):
            failures.append(f"{role} invocation[{idx}]: unknown surface `{surface}`")
            continue
        if inv.get("is_stub") or inv.get("synthetic_capture_as_live"):
            failures.append(f"{role} invocation[{idx}]: stub tool or synthetic capture is forbidden")
            continue

        if surface == "cli":
            argv = inv.get("argv")
            if not isinstance(argv, list) or not argv:
                failures.append(f"{role} invocation[{idx}]: cli invocation missing argv")
                continue
            verb = _first_cli_verb(argv)
            if not verb or verb.startswith(STUB_TOOL_PREFIXES) or verb not in cli_verbs:
                failures.append(
                    f"{role} invocation[{idx}]: unregistered or stub CLI verb `{verb}` in argv={argv}"
                )
                continue
        elif surface == "hosted_mcp":
            tool = inv.get("tool")
            if (
                not isinstance(tool, str)
                or not tool
                or tool.startswith(STUB_TOOL_PREFIXES)
                or tool not in mcp_tools
            ):
                failures.append(
                    f"{role} invocation[{idx}]: unregistered or stub MCP tool `{tool}`"
                )
                continue
            if not inv.get("fad_hosted"):
                failures.append(
                    f"{role} invocation[{idx}]: MCP invocation `{tool}` must be fad-hosted"
                )
                continue
        elif surface == "embedded":
            api = inv.get("api")
            if not isinstance(api, str) or not api.startswith("fa::") or any(
                api.startswith(p) for p in STUB_TOOL_PREFIXES
            ):
                failures.append(f"{role} invocation[{idx}]: invalid embedded API symbol `{api}`")
                continue
        elif surface == "offline_verifier":
            binary = inv.get("binary")
            if binary != "fa-verify":
                failures.append(
                    f"{role} invocation[{idx}]: offline verifier must be `fa-verify`, got `{binary}`"
                )
                continue
            if inv.get("used_book_keys") or inv.get("used_network"):
                failures.append(
                    f"{role} invocation[{idx}]: offline `fa-verify` must run without book keys or network"
                )
                continue

        if not isinstance(inv.get("exit_code"), int):
            failures.append(f"{role} invocation[{idx}]: missing integer exit_code")
            continue
        observed_surfaces.add(surface)
    return observed_surfaces


def _first_cli_verb(argv: list[Any]) -> str | None:
    """Extract the first non-flag CLI verb token from argv, skipping global flags and values."""
    value_flags = {"--book", "--keys", "--as", "--via", "--format", "--token", "--files"}
    skip_next = False
    for tok in argv:
        if not isinstance(tok, str):
            return None
        if skip_next:
            skip_next = False
            continue
        if tok == "fa":
            continue
        if tok in value_flags:
            skip_next = True
            continue
        if tok.startswith("--"):
            continue
        return tok
    return None


def evaluate_release_acceptance(
    repo: Path,
    bundle: dict[str, Any],
    *,
    expected_commit: str | None = None,
    expected_tree: str | None = None,
    campaign_dir: Path | None = None,
    expectations_dir: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Evaluate a release-acceptance candidate bundle against all fa-wwip laws.

    Returns (exit_code, report) with exit_code in {0=PASS, 1=FAIL, 2=UNRUN}.
    """
    cli_verbs, mcp_tools = campaign_grader.load_registered_verbs(repo)
    scoreboard_criteria, vision_claims = load_scoreboard_criteria(repo)

    failures: list[str] = []
    unrun_reasons: list[str] = []
    reader_results: dict[str, dict[str, Any]] = {}
    domain_results: dict[str, str] = {}

    # 1. Exact candidate commit, tree, and binary hashes.
    cand = bundle.get("candidate")
    if not isinstance(cand, dict):
        unrun_reasons.append("missing `candidate` metadata object")
        return _finish(2, failures, unrun_reasons, reader_results, domain_results, scoreboard_criteria, vision_claims)

    commit = cand.get("commit")
    tree = cand.get("tree")
    if not isinstance(commit, str) or not HEX40_RE.match(commit):
        failures.append(f"invalid candidate commit `{commit}`")
    if not isinstance(tree, str) or not HEX40_RE.match(tree):
        failures.append(f"invalid candidate tree `{tree}`")
    if expected_commit and commit != expected_commit:
        failures.append(f"candidate commit `{commit}` != expected `{expected_commit}`")
    if expected_tree and tree != expected_tree:
        failures.append(f"candidate tree `{tree}` != expected `{expected_tree}`")

    if cand.get("unpublished_overlay") or cand.get("dirty_worktree_claimed"):
        failures.append("unpublished overlay or dirty worktree cannot qualify a release candidate")

    binaries = cand.get("binaries")
    if not isinstance(binaries, dict):
        unrun_reasons.append("missing candidate `binaries` sha256 map")
    else:
        for bname in REQUIRED_BINARIES:
            bhash = binaries.get(bname)
            if not bhash:
                unrun_reasons.append(f"missing candidate binary hash for `{bname}`")
            elif not isinstance(bhash, str) or not HEX64_RE.match(bhash):
                failures.append(f"malformed binary sha256 for `{bname}`: `{bhash}`")

    # Verify pinned tracked registry blobs match the exact commit when resolvable in git.
    reg_blobs = cand.get("registry_blobs")
    if not isinstance(reg_blobs, dict):
        unrun_reasons.append("missing candidate `registry_blobs` map")
    else:
        for rel in TRACKED_REGISTRIES:
            claimed = reg_blobs.get(rel)
            if not claimed:
                unrun_reasons.append(f"missing registry blob SHA for `{rel}`")
                continue
            if not isinstance(claimed, str) or not HEX40_RE.match(claimed):
                failures.append(f"malformed registry blob SHA for `{rel}`: `{claimed}`")
                continue
            if isinstance(commit, str) and HEX40_RE.match(commit):
                try:
                    actual = git_blob_sha(repo, commit, rel)
                except subprocess.CalledProcessError:
                    actual = None
                if actual is not None and claimed != actual:
                    failures.append(
                        f"stale or mismatched registry blob `{rel}`: claimed={claimed} actual={actual}"
                    )

    # 2. Criterion transcription completeness & stronger-criterion vs proxy-probe checks.
    transcription = bundle.get("criterion_transcription")
    if not isinstance(transcription, dict):
        unrun_reasons.append("missing `criterion_transcription` block")
    else:
        covered_ids = set(transcription.get("criteria_ids") or [])
        missing_criteria = sorted(set(scoreboard_criteria) - covered_ids)
        if missing_criteria:
            failures.append(
                f"criterion transcription omits {len(missing_criteria)} scoreboard criterion(s): "
                f"{', '.join(missing_criteria[:8])}"
            )
        covered_vision = set(transcription.get("vision_claim_ids") or [])
        missing_vision = sorted(set(vision_claims) - covered_vision)
        if missing_vision:
            failures.append(
                f"criterion transcription omits {len(missing_vision)} vision claim(s): "
                f"{', '.join(missing_vision[:8])}"
            )
        probes = transcription.get("probes") or []
        for idx, probe in enumerate(probes):
            if not isinstance(probe, dict):
                failures.append(f"criterion probe[{idx}] is malformed")
                continue
            pkind = str(probe.get("probe_kind") or "")
            pid = str(probe.get("criterion_id") or f"probe-{idx}")
            if pkind in FORBIDDEN_PROXY_PROBE_KINDS:
                failures.append(
                    f"proxy probe `{pkind}` rejected for stronger criterion `{pid}`"
                )
            if probe.get("checks_total_only_without_order_or_subjects"):
                failures.append(
                    f"criterion `{pid}`: total-only check without ordered effects/subjects is a forbidden proxy probe"
                )
            if probe.get("uses_producer_index_instead_of_recompute"):
                failures.append(
                    f"criterion `{pid}`: producer-index attestation cannot stand in for recomputed scope"
                )
            if probe.get("verdict") == "PASS" and probe.get("underlying_status") in ("UNRUN", "FAIL", "RED", "EXPECTED_REFUSAL_ONLY"):
                failures.append(
                    f"criterion `{pid}`: forged PASS over underlying status `{probe.get('underlying_status')}`"
                )
            if probe.get("unexpected_ignores", 0) > 0:
                failures.append(
                    f"criterion `{pid}`: unexpected ignored test count {probe.get('unexpected_ignores')} is RED"
                )

    # 3. Per-domain work-witness artifacts (no stale/mixed trees, no UNRUN promoted to PASS).
    domains = bundle.get("domain_witnesses")
    if not isinstance(domains, dict):
        unrun_reasons.append("missing `domain_witnesses` map")
    else:
        for dname in REQUIRED_DOMAINS:
            dw = domains.get(dname)
            if not isinstance(dw, dict):
                domain_results[dname] = "UNRUN"
                unrun_reasons.append(f"missing required domain witness `{dname}`")
                continue
            status = dw.get("status")
            dtree = dw.get("tree")
            dcommit = dw.get("commit")
            if status == "UNRUN":
                domain_results[dname] = "UNRUN"
                unrun_reasons.append(f"domain witness `{dname}` is UNRUN")
                continue
            if status != "PASS":
                domain_results[dname] = "FAIL"
                failures.append(f"domain witness `{dname}` has non-PASS status `{status}`")
                continue
            if tree and dtree != tree:
                domain_results[dname] = "FAIL"
                failures.append(
                    f"domain witness `{dname}` tree `{dtree}` != candidate tree `{tree}` (verdict union forbidden)"
                )
                continue
            if commit and dcommit and dcommit != commit:
                domain_results[dname] = "FAIL"
                failures.append(
                    f"domain witness `{dname}` commit `{dcommit}` != candidate commit `{commit}`"
                )
                continue
            artifact_digest = dw.get("artifact_digest")
            if not isinstance(artifact_digest, str) or not HEX64_RE.match(artifact_digest):
                domain_results[dname] = "FAIL"
                failures.append(f"domain witness `{dname}` missing 64-hex artifact_digest")
                continue
            domain_results[dname] = "PASS"

    # 4. All six §15.6 reader workflows across real registered surfaces + falsification checks.
    workflows = bundle.get("reader_workflows")
    if not isinstance(workflows, dict):
        unrun_reasons.append("missing `reader_workflows` map")
    else:
        for role in REQUIRED_READERS:
            wf = workflows.get(role)
            if not isinstance(wf, dict):
                reader_results[role] = {"status": "UNRUN", "reason": "missing workflow receipt"}
                unrun_reasons.append(f"missing reader workflow `{role}`")
                continue

            wf_failures_before = len(failures)
            wf_unrun_before = len(unrun_reasons)

            if tree and wf.get("tree") != tree:
                failures.append(f"{role}: workflow tree `{wf.get('tree')}` != candidate tree `{tree}`")

            book_kind = wf.get("book_kind")
            if book_kind not in ("synthetic_planted_truth", "real_book"):
                failures.append(
                    f"{role}: book_kind must explicitly label `synthetic_planted_truth` or `real_book`, got `{book_kind}`"
                )

            required_surfaces = set(wf.get("required_surfaces") or ["cli"])
            invocations = wf.get("invocations")
            if not isinstance(invocations, list) or not invocations:
                unrun_reasons.append(f"{role}: missing recorded surface invocations")
                observed_surfaces: set[str] = set()
            else:
                observed_surfaces = check_surface_invocations(
                    role, invocations, cli_verbs, mcp_tools, failures
                )

            missing_surfaces = sorted(required_surfaces - observed_surfaces)
            if missing_surfaces:
                unrun_reasons.append(
                    f"{role}: unrun required surface(s): {', '.join(missing_surfaces)}"
                )

            # Every reader must record coordinate, authority commitment, frontier/state digests, and independent predicates.
            for req_field in ("coordinate", "authority_commitment", "state_digest_before", "state_digest_after"):
                if not wf.get(req_field):
                    failures.append(f"{role}: missing required receipt field `{req_field}`")

            pred = wf.get("independent_predicate")
            if not isinstance(pred, dict) or not pred.get("passed"):
                failures.append(f"{role}: independent predicate failed or missing")
            elif pred.get("used_producer_summary_only"):
                failures.append(
                    f"{role}: independent predicate cannot rely on producer summary without recomputation"
                )

            if pred and pred.get("expected_ordered_effects") is not None:
                if pred.get("expected_ordered_effects") != pred.get("observed_ordered_effects"):
                    failures.append(
                        f"{role}: ordered effects/source identities mismatch despite any aggregate total agreement"
                    )

            # Expert & Examiner require offline independent fa-verify without book keys.
            if role in ("fdic_examiner", "litigation_expert"):
                ov = wf.get("offline_verify")
                if not isinstance(ov, dict):
                    unrun_reasons.append(f"{role}: missing offline_verify receipt")
                else:
                    if ov.get("binary") != "fa-verify" or ov.get("used_book_keys") or ov.get("used_network"):
                        failures.append(f"{role}: offline_verify violated independent no-key/no-network rule")
                    if ov.get("exit_code") != 0:
                        failures.append(f"{role}: offline_verify exited {ov.get('exit_code')}")
                    if ov.get("expected_report_digest") != ov.get("observed_report_digest"):
                        failures.append(f"{role}: offline_verify report_digest mismatch")

            # Independent falsification negative checks per reader.
            negatives = wf.get("falsification_checks")
            if not isinstance(negatives, list) or not negatives:
                unrun_reasons.append(f"{role}: missing independent falsification negative checks")
            else:
                for nidx, neg in enumerate(negatives):
                    if not isinstance(neg, dict):
                        failures.append(f"{role} falsification[{nidx}]: malformed entry")
                        continue
                    nclass = neg.get("class")
                    if nclass not in REQUIRED_FALSIFICATION_CLASSES:
                        failures.append(f"{role} falsification[{nidx}]: unknown class `{nclass}`")
                        continue
                    if not neg.get("rejected"):
                        failures.append(
                            f"{role} falsification `{nclass}` was NOT rejected (tampered/unauthorized workflow succeeded!)"
                        )
                    # Unauthorized observation/trunk mutation & revoked/expired capability MUST NOT mutate trunk frontier/state.
                    if nclass in (
                        "unauthorized_observation_or_trunk_mutation",
                        "self_or_shared_lineage_approval",
                        "revoked_or_expired_capability",
                    ):
                        if neg.get("frontier_before") != neg.get("frontier_after") or (
                            neg.get("state_digest_before") != neg.get("state_digest_after")
                        ):
                            failures.append(
                                f"{role} falsification `{nclass}` mutated state/frontier despite refusal"
                            )

            if len(failures) > wf_failures_before:
                rstatus = "FAIL"
            elif len(unrun_reasons) > wf_unrun_before:
                rstatus = "UNRUN"
            else:
                rstatus = "PASS"
            reader_results[role] = {
                "status": rstatus,
                "surfaces": sorted(observed_surfaces),
                "book_kind": book_kind,
                "falsification_count": len(negatives) if isinstance(negatives, list) else 0,
            }

    # 5. Optional live integration with fa-y6eu fresh-agent campaign directory.
    if campaign_dir is not None or expectations_dir is not None:
        if campaign_dir is None or expectations_dir is None:
            unrun_reasons.append("both --campaign-dir and --expectations-dir are required together")
        else:
            c_rc, c_rep = campaign_grader.grade_campaign(
                repo,
                campaign_dir,
                expectations_dir,
                expect_tree=tree if isinstance(tree, str) else None,
                expect_binary_sha256=(
                    binaries.get("fa") if isinstance(binaries, dict) else None
                ),
            )
            if c_rc == 1:
                failures.extend(f"agent_campaign: {f}" for f in c_rep["failures"])
            elif c_rc == 2:
                unrun_reasons.extend(f"agent_campaign: {u}" for u in c_rep["unrun_reasons"])

    if failures:
        return _finish(1, failures, unrun_reasons, reader_results, domain_results, scoreboard_criteria, vision_claims)
    if unrun_reasons:
        return _finish(2, failures, unrun_reasons, reader_results, domain_results, scoreboard_criteria, vision_claims)
    return _finish(0, failures, unrun_reasons, reader_results, domain_results, scoreboard_criteria, vision_claims)


def _finish(
    rc: int,
    failures: list[str],
    unrun_reasons: list[str],
    reader_results: dict[str, dict[str, Any]],
    domain_results: dict[str, str],
    scoreboard_criteria: list[str],
    vision_claims: list[str],
) -> tuple[int, dict[str, Any]]:
    verdict = {0: "PASS", 1: "FAIL", 2: "UNRUN"}[rc]
    return rc, {
        "schema": "fa.release_acceptance.v1",
        "verdict": verdict,
        "scoreboard_criteria_total": len(scoreboard_criteria),
        "vision_claims_total": len(vision_claims),
        "domains": domain_results,
        "readers": reader_results,
        "failures": failures,
        "unrun_reasons": unrun_reasons,
    }


def verify_release_commit_window(
    repo: Path,
    candidate_commit: str,
    release_commit: str = "HEAD",
    require_clean_worktree: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Refuse a release commit with changes outside evidence/ and .beads/ after candidate_commit."""
    res = release_verifier.verify_release_commit_window(
        repo,
        candidate_commit,
        release_commit=release_commit,
        require_clean_worktree=require_clean_worktree,
    )
    return (0 if res.ok else 1), {
        "schema": "fa.release_commit_window.v1",
        "verdict": res.status,
        "details": res.details,
        "failures": res.errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=REPO_DEFAULT)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--expect-commit", type=str)
    parser.add_argument("--expect-tree", type=str)
    parser.add_argument("--release-commit", type=str)
    parser.add_argument("--candidate-commit", type=str)
    parser.add_argument("--candidate-file", type=Path)
    parser.add_argument("--require-clean", action="store_true")
    parser.add_argument("--campaign-dir", type=Path)
    parser.add_argument("--expectations-dir", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.bundle is None:
        if args.release_commit is not None or args.candidate_commit is not None or args.candidate_file is not None:
            cand = args.candidate_commit
            if args.candidate_file is not None:
                cand = release_verifier.read_candidate_commit_file(args.candidate_file)
            if not cand:
                print("FAIL --candidate-commit or --candidate-file is required", file=sys.stderr)
                return 1
            rc, win_report = verify_release_commit_window(
                args.repo,
                cand,
                release_commit=args.release_commit or "HEAD",
                require_clean_worktree=args.require_clean,
            )
            if args.json:
                print(json.dumps(win_report, sort_keys=True))
            else:
                print(f"{win_report['verdict']} release_commit_window (failures={len(win_report['failures'])})")
                for f in win_report["failures"]:
                    print(f"FAIL {f}")
            return rc
        print("UNRUN --bundle is required", file=sys.stderr)
        return 2

    if not args.bundle.is_file():
        print(f"UNRUN missing bundle file: {args.bundle}", file=sys.stderr)
        return 2

    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    rc, report = evaluate_release_acceptance(
        args.repo,
        bundle,
        expected_commit=args.expect_commit,
        expected_tree=args.expect_tree,
        campaign_dir=args.campaign_dir,
        expectations_dir=args.expectations_dir,
    )
    if args.release_commit is not None:
        cand = args.candidate_commit or (
            bundle.get("candidate", {}).get("commit") if isinstance(bundle.get("candidate"), dict) else None
        )
        if args.candidate_file is not None:
            cand = release_verifier.read_candidate_commit_file(args.candidate_file)
        if not isinstance(cand, str) or not cand:
            report["failures"].append("missing candidate commit for --release-commit check")
            report["verdict"] = "FAIL"
            rc = 1
        else:
            win_rc, win_report = verify_release_commit_window(
                args.repo,
                cand,
                release_commit=args.release_commit,
                require_clean_worktree=args.require_clean,
            )
            report["release_commit_window"] = win_report
            if win_rc != 0:
                report["failures"].extend(win_report["failures"])
                report["verdict"] = "FAIL"
                rc = 1
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"{report['verdict']} release_acceptance "
            f"(readers={len(report['readers'])}/{len(REQUIRED_READERS)} "
            f"domains={len(report['domains'])}/{len(REQUIRED_DOMAINS)} "
            f"failures={len(report['failures'])} unrun={len(report['unrun_reasons'])})"
        )
        for f in report["failures"]:
            print(f"FAIL {f}")
        for u in report["unrun_reasons"]:
            print(f"UNRUN {u}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
