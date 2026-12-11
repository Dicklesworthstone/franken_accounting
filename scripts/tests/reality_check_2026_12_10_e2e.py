#!/usr/bin/env python3
"""End-to-end verification and planted-fault regression matrix for the
2026-12-10 reality-check bridge (bead `fa-r8zg.13`).

Emits one NDJSON object per positive probe or planted negative control:
  {"probe_id", "kind", "command", "expected_exit", "actual_exit",
   "duration_ms", "passed", "diagnostic_anchor", "commit", "tree"}
followed by one final summary JSON object with `failed_probes == 0` and
`unrun_probes == 0` on PASS.

Exit codes strictly follow `scripts/lib/gate_verdict.sh`:
  0 = PASS (every probe executed and matched its expected exit + anchor)
  1 = FAIL (one or more probes failed)
  2 = UNRUN (required tool/artifact unavailable)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def git_rev(ref: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", ref],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def run_probe(
    *,
    probe_id: str,
    kind: str,
    cmd: list[str],
    expected_exit: int | set[int],
    diagnostic_anchor: str,
    commit: str,
    tree: str,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd or ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        duration_ms = int((time.monotonic() - t0) * 1000)
        return {
            "probe_id": probe_id,
            "kind": kind,
            "command": " ".join(cmd),
            "expected_exit": sorted(expected_exit) if isinstance(expected_exit, set) else expected_exit,
            "actual_exit": 127,
            "duration_ms": duration_ms,
            "passed": False,
            "unrun": True,
            "diagnostic_anchor": f"UNRUN: {exc}",
            "commit": commit,
            "tree": tree,
            "stderr_tail": str(exc),
        }
    duration_ms = int((time.monotonic() - t0) * 1000)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    allowed = expected_exit if isinstance(expected_exit, set) else {expected_exit}
    exit_ok = proc.returncode in allowed
    anchor_ok = (diagnostic_anchor in combined) if diagnostic_anchor else True
    passed = exit_ok and anchor_ok
    return {
        "probe_id": probe_id,
        "kind": kind,
        "command": " ".join(cmd),
        "expected_exit": sorted(allowed) if isinstance(expected_exit, set) else expected_exit,
        "actual_exit": proc.returncode,
        "duration_ms": duration_ms,
        "passed": passed,
        "unrun": False,
        "diagnostic_anchor": diagnostic_anchor,
        "commit": commit,
        "tree": tree,
        "stderr_tail": "" if passed else combined[-800:],
    }


def check_static_invariants(commit: str, tree: str) -> list[dict[str, Any]]:
    """Direct file-level checks with zero mocking (bench pins + zero unwired_item rows)."""
    events: list[dict[str, Any]] = []

    # 1. Verify all 19 bench/manifests/*.toml carry live substrate pin matching franken-stack.lock
    # and either a resolvable git commit or pending_bootstrap linked to an fa-* owner bead.
    t0 = time.monotonic()
    stack_lock = tomllib.loads((ROOT / "franken-stack.lock").read_text(encoding="utf-8"))
    pinned_fgdb_rev = next(
        (
            str(f.get("rev", ""))
            for f in stack_lock.get("foundation", [])
            if f.get("name") == "frankengraphdb"
        ),
        "",
    )
    manifests = sorted((ROOT / "bench" / "manifests").glob("*.toml"))
    bad_manifests: list[str] = []
    for path in manifests:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        sub_rev = str(data.get("substrate_rev", ""))
        inc_sha = str(data.get("incumbent_sha", ""))
        inc_status = str(data.get("incumbent_status", ""))
        inc_owner = str(data.get("incumbent_owner", ""))
        sub_ok = bool(pinned_fgdb_rev) and len(sub_rev) >= 7 and pinned_fgdb_rev.startswith(sub_rev)
        bootstrap_ok = inc_status == "pending_bootstrap" and inc_owner.startswith("fa-")
        inc_ok = bootstrap_ok or (
            bool(inc_sha) and git_rev(f"{inc_sha}^{{commit}}") != "unknown"
        )
        if not sub_ok or not inc_ok:
            bad_manifests.append(
                f"{path.name}(substrate_rev={sub_rev},pinned={pinned_fgdb_rev[:8]},incumbent_sha={inc_sha},status={inc_status})"
            )
    events.append(
        {
            "probe_id": "P_BENCH_MANIFEST_PINS",
            "kind": "positive",
            "command": "inspect bench/manifests/*.toml",
            "expected_exit": 0,
            "actual_exit": 0 if (len(manifests) >= 19 and not bad_manifests) else 1,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "passed": len(manifests) >= 19 and not bad_manifests,
            "diagnostic_anchor": f"manifests={len(manifests)} stale=0",
            "commit": commit,
            "tree": tree,
            "stderr_tail": "" if not bad_manifests else ", ".join(bad_manifests),
        }
    )

    # 2. Verify zero [[unwired_item]] escape hatches remain in registries/unwired_modules.toml.
    t0 = time.monotonic()
    unwired_data = tomllib.loads(
        (ROOT / "registries" / "unwired_modules.toml").read_text(encoding="utf-8")
    )
    unwired_items = unwired_data.get("unwired_item", [])
    unwired_modules = unwired_data.get("unwired", [])
    passed = len(unwired_items) == 0 and len(unwired_modules) == 0
    events.append(
        {
            "probe_id": "P_ZERO_UNWIRED_ITEMS",
            "kind": "positive",
            "command": "inspect registries/unwired_modules.toml",
            "expected_exit": 0,
            "actual_exit": 0 if passed else 1,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "passed": passed,
            "diagnostic_anchor": f"unwired_items={len(unwired_items)} unwired_modules={len(unwired_modules)}",
            "commit": commit,
            "tree": tree,
            "stderr_tail": "" if passed else json.dumps(unwired_items),
        }
    )

    return events


def run_matrix(*, emit_stdout: bool = True) -> tuple[int, list[dict[str, Any]], dict[str, Any]]:
    commit = git_rev("HEAD")
    tree = git_rev("HEAD^{tree}")
    events: list[dict[str, Any]] = []
    unrun_count = 0

    def record(ev: dict[str, Any]) -> None:
        events.append(ev)
        if emit_stdout:
            print(json.dumps(ev, sort_keys=True), flush=True)

    for ev in check_static_invariants(commit, tree):
        record(ev)

    with tempfile.TemporaryDirectory(prefix="fa-rc-2026-12-10-e2e.") as tmp_str:
        tmp = Path(tmp_str)
        meta_path = tmp / "cargo-metadata.json"
        meta_proc = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if meta_proc.returncode != 0:
            unrun_count += 1
            record(
                {
                    "probe_id": "U_CARGO_METADATA",
                    "kind": "positive",
                    "command": "cargo metadata --format-version 1 --locked",
                    "expected_exit": 0,
                    "actual_exit": meta_proc.returncode,
                    "duration_ms": 0,
                    "passed": False,
                    "unrun": True,
                    "diagnostic_anchor": "UNRUN",
                    "commit": commit,
                    "tree": tree,
                    "stderr_tail": meta_proc.stderr[-500:],
                }
            )
        else:
            meta_path.write_text(meta_proc.stdout, encoding="utf-8")

            # Positive: topology_check (37/37 incl. fa-concordat & 0-dep fa-verify).
            record(
                run_probe(
                    probe_id="P_TOPOLOGY_LIVE",
                    kind="positive",
                    cmd=[
                        "bash",
                        str(ROOT / "scripts" / "topology_check.sh"),
                        str(ROOT / "registries" / "workspace_topology.toml"),
                        str(meta_path),
                    ],
                    expected_exit=0,
                    diagnostic_anchor="fa-concordat (analytics)",
                    commit=commit,
                    tree=tree,
                )
            )

            # Negative control: inject forbidden reverse path edge fa-concordat -> fa.
            poisoned_meta = json.loads(meta_proc.stdout)
            for pkg in poisoned_meta.get("packages", []):
                if pkg.get("name") == "fa-concordat":
                    pkg.setdefault("dependencies", []).append(
                        {"name": "fa", "kind": None, "req": "*", "path": str(ROOT / "crates" / "fa")}
                    )
            poisoned_path = tmp / "poisoned-metadata.json"
            poisoned_path.write_text(json.dumps(poisoned_meta), encoding="utf-8")
            record(
                run_probe(
                    probe_id="N_TOPOLOGY_CONCORDAT_REVERSE_EDGE",
                    kind="negative_control",
                    cmd=[
                        "bash",
                        str(ROOT / "scripts" / "topology_check.sh"),
                        str(ROOT / "registries" / "workspace_topology.toml"),
                        str(poisoned_path),
                    ],
                    expected_exit=1,
                    diagnostic_anchor="up the layer order",
                    commit=commit,
                    tree=tree,
                )
            )

        # Positive + Negative: docs_sync_check (incl. chronological note selftest & 37/37 step sync).
        record(
            run_probe(
                probe_id="P_DOCS_SYNC_AND_SELFTEST",
                kind="positive",
                cmd=["bash", str(ROOT / "scripts" / "docs_sync_check.sh"), str(ROOT)],
                expected_exit=0,
                diagnostic_anchor="docs-sync: 4 passed, 0 failed, 0 unrun",
                commit=commit,
                tree=tree,
            )
        )

        # Positive + Negative: docs-sync & trunk audit Python regression suite (fa-r8zg.7).
        record(
            run_probe(
                probe_id="N_DOCS_SYNC_STALE_AND_SELFTEST_NOTE",
                kind="negative_control",
                cmd=[
                    sys.executable,
                    "-m",
                    "unittest",
                    "scripts/tests/test_docs_sync_and_trunk_audit.py",
                ],
                expected_exit=0,
                diagnostic_anchor="OK",
                commit=commit,
                tree=tree,
            )
        )

        # Positive: forbidden-deps & foundations closure (retains posture trees for doctrine-negative).
        foundations_dir = tmp / "foundations"
        foundations_dir.mkdir(parents=True, exist_ok=True)
        record(
            run_probe(
                probe_id="P_FORBIDDEN_DEPS_AND_FOUNDATIONS",
                kind="positive",
                cmd=["bash", str(ROOT / "scripts" / "check-forbidden-deps.sh"), str(foundations_dir)],
                expected_exit=0,
                diagnostic_anchor="foundations: 4 passed, 0 failed, 0 unrun",
                commit=commit,
                tree=tree,
            )
        )

        # Negative control: foundation closure yanked crate & dual-Cx tests (fa-r8zg.4).
        record(
            run_probe(
                probe_id="N_FOUNDATION_CLOSURE_YANKED_AND_DUAL_CX",
                kind="negative_control",
                cmd=[
                    sys.executable,
                    "-m",
                    "unittest",
                    "scripts/tests/test_foundation_closure.py",
                ],
                expected_exit=0,
                diagnostic_anchor="OK",
                commit=commit,
                tree=tree,
            )
        )

        # Positive: doctrine_check (42/42 forbid unsafe, 0 floats, 0 serde derives).
        record(
            run_probe(
                probe_id="P_DOCTRINE_LIVE",
                kind="positive",
                cmd=[
                    "bash",
                    str(ROOT / "scripts" / "doctrine_check.sh"),
                    str(ROOT),
                    str(foundations_dir),
                ],
                expected_exit=0,
                diagnostic_anchor="doctrine: 7 passed, 0 failed, 0 unrun",
                commit=commit,
                tree=tree,
            )
        )

        # Negative control: doctrine planted faults.
        record(
            run_probe(
                probe_id="N_DOCTRINE_PLANTED_FAULTS",
                kind="negative_control",
                cmd=[
                    "bash",
                    str(ROOT / "scripts" / "tests" / "doctrine_negative.sh"),
                    str(foundations_dir),
                    str(tmp / "doctrine-negative"),
                ],
                expected_exit=0,
                diagnostic_anchor="doctrine-negative:",
                commit=commit,
                tree=tree,
            )
        )

        # Positive + Negative: Graham LPT sharding, Merkle closures & 8 set-cover tamper controls (fa-r8zg.6).
        record(
            run_probe(
                probe_id="P_N_SHARD_PLAN_AND_SET_COVER_CONTROLS",
                kind="negative_control",
                cmd=[sys.executable, "-m", "unittest", "scripts/tests/test_shard_plan.py"],
                expected_exit=0,
                diagnostic_anchor="OK",
                commit=commit,
                tree=tree,
            )
        )

        # Negative control: stale_claims.sh --check-acceptance-blocks (fa-r8zg.15).
        record(
            run_probe(
                probe_id="N_STALE_CLAIMS_ACCEPTANCE_BLOCKS",
                kind="negative_control",
                cmd=[sys.executable, "-m", "unittest", "scripts/tests/test_stale_claims.py"],
                expected_exit=0,
                diagnostic_anchor="OK",
                commit=commit,
                tree=tree,
            )
        )

        # Positive + Negative: web/ WASM-vs-native bit-for-bit parity & 3 tamper controls (fa-r8zg.11).
        record(
            run_probe(
                probe_id="P_N_WEB_WASM_NATIVE_PARITY",
                kind="positive",
                cmd=["bash", str(ROOT / "scripts" / "web_check.sh")],
                expected_exit=0,
                diagnostic_anchor="web-check: 3 passed, 0 failed, 0 unrun",
                commit=commit,
                tree=tree,
            )
        )

        # Positive: work-graph acyclic check & release_work_graph.py.
        record(
            run_probe(
                probe_id="P_BEADS_DEPENDENCY_ACYCLIC",
                kind="positive",
                cmd=["br", "dep", "cycles", "--include-closed"],
                expected_exit=0,
                diagnostic_anchor="No dependency cycles",
                commit=commit,
                tree=tree,
            )
        )
        record(
            run_probe(
                probe_id="P_RELEASE_WORK_GRAPH",
                kind="positive",
                cmd=[sys.executable, str(ROOT / "scripts" / "release_work_graph.py")],
                expected_exit=0,
                diagnostic_anchor="",
                commit=commit,
                tree=tree,
            )
        )

        # Positive: shellcheck on core gate & sharding scripts.
        record(
            run_probe(
                probe_id="P_SHELLCHECK_CORE_GATES",
                kind="positive",
                cmd=[
                    "shellcheck",
                    "-S",
                    "warning",
                    str(ROOT / "scripts" / "check.sh"),
                    str(ROOT / "scripts" / "local_proof.sh"),
                    str(ROOT / "scripts" / "local_proof_verify.sh"),
                    str(ROOT / "scripts" / "web_check.sh"),
                    str(ROOT / "scripts" / "docs_sync_check.sh"),
                ],
                expected_exit=0,
                diagnostic_anchor="",
                commit=commit,
                tree=tree,
            )
        )

        # Positive: gate-evidence-negative planted tamper checks.
        record(
            run_probe(
                probe_id="N_GATE_EVIDENCE_NEGATIVE",
                kind="negative_control",
                cmd=[
                    "bash",
                    str(ROOT / "scripts" / "tests" / "gate_evidence_negative.sh"),
                    str(ROOT),
                    str(tmp / "gate-ev-neg"),
                ],
                expected_exit=0,
                diagnostic_anchor="gate-evidence-negative:",
                commit=commit,
                tree=tree,
            )
        )

    unrun_probes = max(unrun_count, sum(1 for e in events if e.get("unrun")))
    failed_probes = sum(1 for e in events if not e["passed"] and not e.get("unrun"))
    passed_probes = sum(1 for e in events if e["passed"])
    if failed_probes > 0:
        status = "FAIL"
        rc = 1
    elif unrun_probes > 0:
        status = "UNRUN"
        rc = 2
    else:
        status = "PASS"
        rc = 0

    summary = {
        "probe_id": "SUMMARY",
        "kind": "summary",
        "status": status,
        "total_probes": len(events),
        "passed_probes": passed_probes,
        "failed_probes": failed_probes,
        "unrun_probes": unrun_probes,
        "commit": commit,
        "tree": tree,
    }
    if emit_stdout:
        print(json.dumps(summary, sort_keys=True), flush=True)
    return rc, events, summary


class RealityCheck20261210E2ETest(unittest.TestCase):
    def test_reality_check_2026_12_10_bridge_e2e_and_planted_fault_matrix(self) -> None:
        rc, events, summary = run_matrix(emit_stdout=False)
        failures = [e for e in events if not e["passed"]]
        self.assertEqual(
            rc,
            0,
            f"reality_check_2026_12_10_e2e failed ({summary}): {json.dumps(failures, indent=2)}",
        )
        self.assertEqual(summary["failed_probes"], 0)
        self.assertEqual(summary["unrun_probes"], 0)
        self.assertGreaterEqual(summary["passed_probes"], 14)


if __name__ == "__main__":
    code, _, _ = run_matrix(emit_stdout=True)
    sys.exit(code)
