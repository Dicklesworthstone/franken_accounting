#!/usr/bin/env python3
"""Deterministic Graham LPT test-binary sharding, exact set-cover proof,
and per-crate Merkle input-closure bridge for bounded-makespan Tier-1 proofs
(bead `fa-r8zg.6`, bridging `fa-0hs4.2` and `fa-xrl`).

Subcommands:
  plan         Partition workspace test targets across M shards using Graham's
               Longest-Processing-Time-First (LPT) algorithm (C_max <= (4/3 - 1/(3m)) C*_max)
               with deterministic lexicographic tie-breaking and per-crate Merkle
               input-closure roots.
  verify-cover Verify an exact set-cover proof over M shard proof directories:
               identical (commit, tree, check_script_blob, toolchain, cargo_lock_digest),
               zero FAIL/UNRUN steps, positive `test result: ok.` completion markers,
               set_cover_deficit == 0, and unexpected_duplicate_conflict == 0.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import os
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Reuse fa-xrl's exact input-closure hashing helpers when available.
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import crate_verdicts as cv  # noqa: E402


PLAN_SCHEMA_VERSION = 1
TEST_LINE_RE = re.compile(r"^\s*(.+): test$", re.M)
PASS_LINE_RE = re.compile(
    r"^test\s+(.+?)(?: - should panic)?\s+\.\.\.\s+(ok|FAILED|ignored(?:, .*)?)$", re.M
)
RESULT_OK_RE = re.compile(
    r"^test result: ok\.\s+(\d+)\s+passed;\s+0\s+failed;\s+(\d+)\s+ignored;", re.M
)
RESULT_FAILED_RE = re.compile(r"^test result: FAILED\.", re.M)
RUNNING_BANNER_RE = re.compile(r"^running \d+ tests?$", re.M)
RUNNING_TARGET_RE = re.compile(
    r"^\s*Running\s+(?:unittests\s+(\S+)|tests/(\S+)\.rs)\s+\(([^)]+)\)", re.M
)
DOCTEST_BANNER_RE = re.compile(r"^\s*Doc-tests\s+(\S+)\s*$", re.M)
FINISHED_IN_RE = re.compile(r"finished in ([0-9]+(?:\.[0-9]+)?)s")
TEST_ATTR_RE = re.compile(r"#\[(?:[\w:]+::)?test(?:\([^\)]*\))?\]")
BIN_HASH_SUFFIX_RE = re.compile(r"-[0-9a-f]{8,}$")
SCOPED_PREFIXES = ("lib::", "bin::", "test::", "doc::")


@dataclass(frozen=True)
class TestTarget:
    package: str
    target_kind: str  # "lib" | "bin" | "test"
    target_name: str
    test_count: int
    estimated_sec: float

    @property
    def target_id(self) -> str:
        return f"{self.package}::{self.target_kind}::{self.target_name}"

    def cargo_args(self) -> list[str]:
        if self.target_kind == "lib":
            return ["-p", self.package, "--lib"]
        if self.target_kind == "bin":
            return ["-p", self.package, "--bin", self.target_name]
        return ["-p", self.package, "--test", self.target_name]


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _scope_from_running_line(line: str) -> str | None:
    """Derive a canonical target scope (`lib::...`, `bin::...`, `test::...`, `doc::...`)
    from Cargo's `Running ...` or `Doc-tests ...` banner line."""
    rm = RUNNING_TARGET_RE.match(line)
    if rm:
        unit_src, test_stem, bin_path = rm.groups()
        if test_stem:
            norm = test_stem[:-5] if test_stem.endswith("/main") else test_stem
            return f"test::{norm}"
        bin_name = Path(bin_path).name
        if bin_name.endswith(".exe"):
            bin_name = bin_name[:-4]
        bin_stem = BIN_HASH_SUFFIX_RE.sub("", bin_name)
        if unit_src and unit_src.endswith("lib.rs"):
            return f"lib::{bin_stem}"
        return f"bin::{bin_stem}"
    dm = DOCTEST_BANNER_RE.match(line)
    if dm:
        return f"doc::{dm.group(1)}"
    return None


def parse_cargo_list_inventory(text: str) -> list[str]:
    """Extract sorted unique test identities from `cargo test -- --list` output.

    When Cargo's `Running ...` target banners are present, each test is qualified
    by its target scope (`lib::<crate>::<test>`, `test::<target>::<test>`, etc.)
    so distinct targets sharing a bare function name never silently collapse or
    trigger false duplicate conflicts across shards. Flat lists without banners
    retain bare test names for backward compatibility.
    """
    has_scopes = any(_scope_from_running_line(line) is not None for line in text.splitlines())
    if not has_scopes:
        return sorted(set(TEST_LINE_RE.findall(text)))

    items: set[str] = set()
    current_scope: str | None = None
    for line in text.splitlines():
        scope = _scope_from_running_line(line)
        if scope is not None:
            current_scope = scope
            continue
        tm = TEST_LINE_RE.match(line)
        if tm:
            tname = tm.group(1).strip()
            items.add(f"{current_scope}::{tname}" if current_scope else tname)
    return sorted(items)


def parse_manifest_test_targets(repo: Path) -> list[TestTarget]:
    """Enumerate all lib, bin, and integration test targets across workspace crates."""
    root_toml = tomllib.loads((repo / "Cargo.toml").read_text(encoding="utf-8"))
    members = sorted(root_toml.get("workspace", {}).get("members", []))
    targets: list[TestTarget] = []

    for member in members:
        crate_dir = repo / member
        manifest_path = crate_dir / "Cargo.toml"
        if not manifest_path.is_file():
            continue
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        pkg = manifest.get("package", {})
        pkg_name = pkg.get("name")
        if not pkg_name:
            continue

        # Library target
        lib_tbl = manifest.get("lib", {})
        lib_path = crate_dir / lib_tbl.get("path", "src/lib.rs")
        if lib_tbl.get("test", True) is not False and lib_path.is_file():
            est = estimate_static_duration(lib_path.parent)
            targets.append(
                TestTarget(
                    package=pkg_name,
                    target_kind="lib",
                    target_name=lib_tbl.get("name", pkg_name.replace("-", "_")),
                    test_count=count_test_attrs(lib_path.parent),
                    estimated_sec=est,
                )
            )

        # Binary targets (for crates without lib or with unit tests in main.rs)
        bins = manifest.get("bin", [])
        if not bins and (crate_dir / "src" / "main.rs").is_file():
            bins = [{"name": pkg_name, "path": "src/main.rs"}]
        for b in sorted(bins, key=lambda x: x.get("name", "")):
            if b.get("test", True) is False:
                continue
            bname = b.get("name")
            bpath = crate_dir / b.get("path", "src/main.rs")
            if bname and bpath.is_file():
                tcount = count_test_attrs_in_file(bpath)
                if tcount > 0 or not lib_path.is_file():
                    targets.append(
                        TestTarget(
                            package=pkg_name,
                            target_kind="bin",
                            target_name=bname,
                            test_count=max(tcount, 1),
                            estimated_sec=max(1.0, round(tcount * 0.15, 3)),
                        )
                    )

        # Integration tests: honor explicit [[test]] rows (including test=false overrides)
        # and, when autotests is enabled, Cargo's tests/*.rs and tests/*/main.rs discovery.
        autotests = pkg.get("autotests", True)
        discovered_tests: dict[str, Path] = {}
        disabled_tests: set[str] = set()
        if autotests is not False:
            tests_dir = crate_dir / "tests"
            if tests_dir.is_dir():
                for rs_file in sorted(tests_dir.glob("*.rs")):
                    discovered_tests[rs_file.stem] = rs_file
                for main_rs in sorted(tests_dir.glob("*/main.rs")):
                    discovered_tests.setdefault(main_rs.parent.name, main_rs)
        for row in manifest.get("test", []):
            tname = row.get("name")
            if not tname:
                continue
            if row.get("test", True) is False or row.get("harness", True) is False:
                disabled_tests.add(tname)
                discovered_tests.pop(tname, None)
                continue
            tpath = crate_dir / row.get("path", f"tests/{tname}.rs")
            if tpath.is_file():
                discovered_tests[tname] = tpath
        for tname in sorted(discovered_tests):
            if tname in disabled_tests:
                continue
            tpath = discovered_tests[tname]
            tcount = max(1, count_test_attrs_in_file(tpath))
            targets.append(
                TestTarget(
                    package=pkg_name,
                    target_kind="test",
                    target_name=tname,
                    test_count=tcount,
                    estimated_sec=max(1.0, round(tcount * 0.5, 3)),
                )
            )

    return sorted(targets, key=lambda t: (t.package, t.target_kind, t.target_name))


MOD_DECL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", re.M)
PATH_ATTR_RE = re.compile(r'^\s*#\[path\s*=\s*"([^"]+)"\]\s*$')


def count_test_attrs_in_file(path: Path, visited: set[Path] | None = None) -> int:
    """Count `#[test]` attributes in `path` and any `#[path]` / `mod name;` submodules."""
    resolved = path.resolve()
    seen = visited if visited is not None else set()
    if resolved in seen:
        return 0
    seen.add(resolved)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    total = len(TEST_ATTR_RE.findall(text))
    parent = path.parent
    stem_dir = parent / path.stem
    pending_path: str | None = None
    for line in text.splitlines():
        pm = PATH_ATTR_RE.match(line)
        if pm:
            pending_path = pm.group(1)
            continue
        mm = MOD_DECL_RE.match(line)
        if mm:
            mod_name = mm.group(1)
            if pending_path is not None:
                candidates = [parent / pending_path]
                pending_path = None
            else:
                candidates = [
                    parent / f"{mod_name}.rs",
                    parent / mod_name / "mod.rs",
                    stem_dir / f"{mod_name}.rs",
                    stem_dir / mod_name / "mod.rs",
                ]
            for cand in candidates:
                if cand.is_file():
                    total += count_test_attrs_in_file(cand, seen)
                    break
        elif line.strip() and not line.strip().startswith("#[") and not line.strip().startswith("//"):
            pending_path = None
    return total


def count_test_attrs(src_dir: Path) -> int:
    total = 0
    seen: set[Path] = set()
    for rs in sorted(src_dir.rglob("*.rs")):
        total += count_test_attrs_in_file(rs, seen)
    return max(total, 1)


def estimate_static_duration(src_dir: Path) -> float:
    count = count_test_attrs(src_dir)
    return max(1.0, round(count * 0.25, 3))


def load_empirical_timings(path: Path) -> dict[str, float]:
    """Load target_id -> seconds from a JSON map or a prior v3 proof directory."""
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): max(0.01, float(v)) for k, v in data.items() if isinstance(v, (int, float))}
    timings: dict[str, float] = {}
    if path.is_dir():
        step_log = path / "steps" / "test.log"
        if step_log.is_file():
            text = step_log.read_text(encoding="utf-8", errors="replace")
            current_target: str | None = None
            for line in text.splitlines():
                rm = RUNNING_TARGET_RE.search(line)
                if rm:
                    unit_src, test_stem, bin_path = rm.groups()
                    pkg = Path(bin_path).parent.parent.parent.name if "/" in bin_path else "unknown"
                    if test_stem:
                        norm = test_stem[:-5] if test_stem.endswith("/main") else test_stem
                        current_target = f"{pkg}::test::{norm}"
                    elif unit_src:
                        if unit_src.endswith("lib.rs"):
                            current_target = f"{pkg}::lib::{pkg.replace('-', '_')}"
                        else:
                            bname = BIN_HASH_SUFFIX_RE.sub("", Path(bin_path).name)
                            current_target = f"{pkg}::bin::{bname}"
                    continue
                fm = FINISHED_IN_RE.search(line)
                if fm and current_target:
                    timings[current_target] = max(0.01, float(fm.group(1)))
                    current_target = None
    return timings


def compute_crate_merkle_roots(repo: Path, rustc_version: str, target_triple: str) -> tuple[str, dict[str, str]]:
    """Compute per-crate cryptographic input-closure Merkle roots bridging `fa-xrl`."""
    global_digest = cv.compute_global_invalidation_digest(repo)
    cargo_lock_digest = sha256_hex((repo / "Cargo.lock").read_bytes()) if (repo / "Cargo.lock").is_file() else "missing"
    crates = cv.discover_workspace_crates(repo)

    own_tree_hash: dict[str, str] = {}
    for name, info in sorted(crates.items()):
        own_tree_hash[name] = cv.hash_directory_tree(info["dir"])

    memo: dict[str, str] = {}

    def merkle_of(name: str, visiting: set[str]) -> str:
        if name in memo:
            return memo[name]
        if name in visiting:
            return "cycle"
        visiting.add(name)
        deps = sorted(crates[name].get("workspace_deps", []))
        dep_roots = [f"{d}:{merkle_of(d, visiting)}".encode("utf-8") for d in deps if d in crates]
        parts = [
            own_tree_hash[name].encode("ascii"),
            *dep_roots,
            rustc_version.encode("utf-8"),
            cargo_lock_digest.encode("ascii"),
            target_triple.encode("utf-8"),
            global_digest.encode("ascii"),
        ]
        root = cv.sha256_domain(b"fa:crate-merkle-closure:v1", parts)
        visiting.remove(name)
        memo[name] = root
        return root

    roots = {name: merkle_of(name, set()) for name in sorted(crates)}
    return global_digest, roots


def schedule_lpt(targets: list[TestTarget], shard_count: int) -> dict[str, Any]:
    """Graham's Longest-Processing-Time-First (LPT, 1969) shard assignment.

    Sort targets descending by `estimated_sec` with deterministic ascending
    lexicographic tie-break on `(package, target_kind, target_name)`. Always
    assign the next target to the shard with minimum `(cumulative_sec, shard_id)`.
    """
    if shard_count < 1:
        raise ValueError("shard_count must be >= 1")
    ordered = sorted(
        targets,
        key=lambda t: (-t.estimated_sec, t.package, t.target_kind, t.target_name),
    )
    # Min-heap of (cumulative_sec, shard_id)
    heap: list[tuple[float, int]] = [(0.0, i) for i in range(shard_count)]
    heapq.heapify(heap)
    shards: list[list[TestTarget]] = [[] for _ in range(shard_count)]
    shard_secs = [0.0 for _ in range(shard_count)]

    for target in ordered:
        cur_sec, sid = heapq.heappop(heap)
        shards[sid].append(target)
        new_sec = round(cur_sec + target.estimated_sec, 6)
        shard_secs[sid] = new_sec
        heapq.heappush(heap, (new_sec, sid))

    # Canonical per-shard ordering for deterministic serialization.
    shard_records: list[dict[str, Any]] = []
    for sid in range(shard_count):
        assigned = sorted(shards[sid], key=lambda t: (t.package, t.target_kind, t.target_name))
        shard_records.append(
            {
                "shard_id": sid,
                "target_count": len(assigned),
                "test_count": sum(t.test_count for t in assigned),
                "estimated_sec": round(shard_secs[sid], 3),
                "targets": [
                    {
                        "target_id": t.target_id,
                        "package": t.package,
                        "target_kind": t.target_kind,
                        "target_name": t.target_name,
                        "test_count": t.test_count,
                        "estimated_sec": t.estimated_sec,
                        "cargo_args": t.cargo_args(),
                    }
                    for t in assigned
                ],
            }
        )

    total_sec = sum(shard_secs)
    max_sec = max(shard_secs) if shard_secs else 0.0
    mean_sec = total_sec / shard_count if shard_count else 0.0
    lower_bound = max(mean_sec, max((t.estimated_sec for t in targets), default=0.0))
    imbalance = round(max_sec / lower_bound, 4) if lower_bound > 0 else 1.0
    lpt_ceiling = round((4.0 / 3.0) - (1.0 / (3.0 * shard_count)), 4)

    plan_core = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "shard_count": shard_count,
        "shards": shard_records,
    }
    plan_digest = sha256_hex(canonical_json(plan_core).encode("utf-8"))

    return {
        "schema_version": PLAN_SCHEMA_VERSION,
        "algorithm": "graham-lpt-1969",
        "shard_count": shard_count,
        "total_targets": len(targets),
        "total_tests": sum(t.test_count for t in targets),
        "total_estimated_sec": round(total_sec, 3),
        "makespan_est_sec": round(max_sec, 3),
        "max_shard_est_sec": round(max_sec, 3),
        "mean_shard_est_sec": round(mean_sec, 3),
        "lower_bound_opt_sec": round(lower_bound, 3),
        "lpt_imbalance_ratio": imbalance,
        "lpt_theoretical_ceiling": lpt_ceiling,
        "plan_digest": plan_digest,
        "shards": shard_records,
    }


def parse_kv_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def verify_shard_set_cover(
    shard_dirs: list[Path],
    expected_tests: list[str],
    expected_plan_digest: str | None = None,
    *,
    forbid_ignored: bool = False,
) -> dict[str, Any]:
    """Verify exact set-cover proof across M shard proof bundles."""
    errors: list[str] = []
    if not shard_dirs:
        errors.append("no shard proof directories supplied")

    expected_set = set(expected_tests)
    if not expected_set:
        errors.append("expected test inventory is empty")
    scoped_mode = bool(expected_set) and all(
        t.startswith(SCOPED_PREFIXES) and t.count("::") >= 2 for t in expected_set
    )

    seen_identities: set[tuple[str, str, str, str, str]] = set()
    covered_by_shard: dict[str, list[int]] = {}
    all_ignored_tests: list[str] = []
    merkle_roots_recorded = 0
    shard_summaries: list[dict[str, Any]] = []

    for idx, sdir in enumerate(shard_dirs):
        if not sdir.is_dir():
            errors.append(f"shard[{idx}] directory missing: {sdir}")
            continue
        manifest = parse_kv_file(sdir / "manifest.txt")
        tools = parse_kv_file(sdir / "tools.txt")
        commit = manifest.get("commit", "")
        tree = manifest.get("tree", "")
        check_blob = manifest.get("check_script_blob", "")
        tree_stable = manifest.get("tree_stable", "")
        verdict = manifest.get("verdict", "")
        rustc = tools.get("rustc", "")
        lock_digest = manifest.get("cargo_lock_digest") or tools.get("cargo_lock_digest", "")
        plan_digest = manifest.get("shard_plan_digest") or tools.get("shard_plan_digest", "")

        if not commit or not tree or not check_blob or not rustc:
            errors.append(f"shard[{idx}] ({sdir.name}): missing identity metadata (commit/tree/check_script_blob/rustc)")
        if not lock_digest:
            errors.append(f"shard[{idx}] ({sdir.name}): missing cargo_lock_digest binding")
        if tree_stable != "true":
            errors.append(f"shard[{idx}] ({sdir.name}): tree_stable is `{tree_stable}`, expected `true`")
        if verdict != "pass":
            errors.append(f"shard[{idx}] ({sdir.name}): verdict is `{verdict}`, expected `pass`")
        if expected_plan_digest and plan_digest != expected_plan_digest:
            errors.append(
                f"shard[{idx}] ({sdir.name}): shard_plan_digest `{plan_digest}` != expected `{expected_plan_digest}`"
            )
        seen_identities.add((commit, tree, check_blob, rustc, lock_digest))

        # Verify step-verdicts.jsonl has 0 FAIL and 0 UNRUN.
        step_file = sdir / "step-verdicts.jsonl"
        if not step_file.is_file():
            errors.append(f"shard[{idx}] ({sdir.name}): missing step-verdicts.jsonl")
        else:
            for lineno, raw in enumerate(step_file.read_text(encoding="utf-8").splitlines(), 1):
                if not raw.strip():
                    continue
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError as exc:
                    errors.append(
                        f"shard[{idx}] ({sdir.name}): step-verdicts.jsonl:{lineno} invalid JSON: {exc}"
                    )
                    continue
                st = rec.get("status")
                if st != "PASS":
                    errors.append(
                        f"shard[{idx}] ({sdir.name}): step-verdicts.jsonl:{lineno} step `{rec.get('step')}` has status `{st}`"
                    )

        # Verify positive `test result: ok.` marker, zero `test result: FAILED.`,
        # consistent `ignored` counts, and that every started test binary completed cleanly.
        test_log = sdir / "steps" / "test.log"
        passed_in_shard: list[str] = []
        ignored_in_shard: list[str] = []
        if not test_log.is_file():
            errors.append(f"shard[{idx}] ({sdir.name}): missing steps/test.log")
        else:
            log_text = test_log.read_text(encoding="utf-8", errors="replace")
            ok_matches = RESULT_OK_RE.findall(log_text)
            if not ok_matches:
                errors.append(
                    f"shard[{idx}] ({sdir.name}): steps/test.log lacks positive `test result: ok. N passed; 0 failed; M ignored;` marker"
                )
            summary_passed = sum(int(p) for p, _ in ok_matches)
            summary_ignored = sum(int(ign) for _, ign in ok_matches)
            if ok_matches and summary_passed <= 0:
                errors.append(
                    f"shard[{idx}] ({sdir.name}): steps/test.log reported 0 passed tests across summary markers"
                )
            if RESULT_FAILED_RE.search(log_text):
                errors.append(f"shard[{idx}] ({sdir.name}): steps/test.log contains `test result: FAILED.`")
            running_count = max(
                len(RUNNING_TARGET_RE.findall(log_text)) + len(DOCTEST_BANNER_RE.findall(log_text)),
                len(RUNNING_BANNER_RE.findall(log_text)),
            )
            if running_count > len(ok_matches):
                errors.append(
                    f"shard[{idx}] ({sdir.name}): steps/test.log started {running_count} test binaries but only {len(ok_matches)} finished ok (truncated or killed mid-run)"
                )
            current_scope: str | None = None
            total_passed_lines = 0
            total_ignored_lines = 0
            for line in log_text.splitlines():
                scope = _scope_from_running_line(line)
                if scope is not None:
                    current_scope = scope
                    continue
                m = PASS_LINE_RE.match(line)
                if not m:
                    continue
                tname = m.group(1)
                status = m.group(2).split(",", 1)[0]
                if status == "ok":
                    total_passed_lines += 1
                elif status == "ignored":
                    total_ignored_lines += 1
                if scoped_mode:
                    if current_scope is None:
                        errors.append(
                            f"shard[{idx}] ({sdir.name}): test `{tname}` appeared without a preceding Cargo `Running ...` target header"
                        )
                        continue
                    qualified = f"{current_scope}::{tname}"
                else:
                    qualified = tname
                if status == "FAILED":
                    errors.append(f"shard[{idx}] ({sdir.name}): test `{qualified}` reported `{status}`")
                elif scoped_mode and current_scope and current_scope.startswith("doc::") and not any(
                    t.startswith("doc::") for t in expected_set
                ):
                    continue
                elif status == "ignored":
                    ignored_in_shard.append(qualified)
                    all_ignored_tests.append(qualified)
                    covered_by_shard.setdefault(qualified, []).append(idx)
                else:
                    passed_in_shard.append(qualified)
                    covered_by_shard.setdefault(qualified, []).append(idx)
            if ok_matches and summary_passed != total_passed_lines:
                errors.append(
                    f"shard[{idx}] ({sdir.name}): steps/test.log summary declared {summary_passed} passed test(s) but parsed {total_passed_lines} passed test line(s)"
                )
            if ok_matches and summary_ignored != total_ignored_lines:
                errors.append(
                    f"shard[{idx}] ({sdir.name}): steps/test.log summary declared {summary_ignored} ignored test(s) but parsed {total_ignored_lines} ignored test line(s)"
                )
            if forbid_ignored and (summary_ignored > 0 or ignored_in_shard):
                errors.append(
                    f"shard[{idx}] ({sdir.name}): steps/test.log contains {max(summary_ignored, len(ignored_in_shard))} ignored test(s); --forbid-ignored requires 0 ignored"
                )

        # Optional per-crate Merkle input-closure manifest attached to shard
        # (inside steps/ to stay strictly inside format-v3's allowed inventory).
        for merkle_path in (
            sdir / "steps" / "crate-merkle-closures.json",
            sdir / "crate-merkle-closures.json",
        ):
            if merkle_path.is_file():
                try:
                    mdata = json.loads(merkle_path.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    errors.append(f"shard[{idx}] ({sdir.name}): invalid {merkle_path.name}: {exc}")
                else:
                    merkle_roots_recorded += len(mdata.get("crate_merkle_roots", {}))
                break

        shard_summaries.append(
            {
                "shard_index": idx,
                "dir": str(sdir),
                "commit": commit,
                "tree": tree,
                "verdict": verdict,
                "passed_tests": len(passed_in_shard),
                "ignored_tests": len(ignored_in_shard),
            }
        )

    if len(seen_identities) > 1:
        errors.append(
            f"shards disagree on (commit, tree, check_script_blob, rustc, cargo_lock_digest): {len(seen_identities)} distinct identities"
        )

    covered_set = set(covered_by_shard.keys())
    missing_tests = sorted(expected_set - covered_set)
    unexpected_tests = sorted(covered_set - expected_set)
    duplicate_conflicts = sorted(t for t, owners in covered_by_shard.items() if len(owners) > 1)

    if missing_tests:
        errors.append(f"set_cover_deficit={len(missing_tests)} missing tests (first: {missing_tests[:5]})")
    if duplicate_conflicts:
        errors.append(
            f"unexpected_duplicate_conflict={len(duplicate_conflicts)} tests executed more than once across/within shards (first: {duplicate_conflicts[:5]})"
        )
    if unexpected_tests:
        errors.append(
            f"unexpected_tests={len(unexpected_tests)} tests not in expected inventory (first: {unexpected_tests[:5]})"
        )

    status = "PASS" if not errors else "FAIL"
    return {
        "schema_version": PLAN_SCHEMA_VERSION,
        "status": status,
        "shard_count": len(shard_dirs),
        "expected_tests": len(expected_set),
        "covered_tests": len(covered_set & expected_set),
        "ignored_count": len(all_ignored_tests),
        "ignored_tests": sorted(set(all_ignored_tests)),
        "set_cover_deficit": len(missing_tests),
        "unexpected_duplicate_conflict": len(duplicate_conflicts),
        "missing_tests": missing_tests,
        "duplicate_conflicts": duplicate_conflicts,
        "unexpected_tests": unexpected_tests,
        "merkle_roots_recorded": merkle_roots_recorded,
        "shards": shard_summaries,
        "errors": errors,
    }


def detect_rustc_and_triple() -> tuple[str, str]:
    try:
        rustc = subprocess.check_output(["rustc", "--version"], text=True, stderr=subprocess.DEVNULL, timeout=10).strip()
        vv = subprocess.check_output(["rustc", "-vV"], text=True, stderr=subprocess.DEVNULL, timeout=10)
        triple = next((l.split(":", 1)[1].strip() for l in vv.splitlines() if l.startswith("host:")), "unknown")
        return rustc, triple
    except Exception:
        return "unknown", "unknown"


def cmd_plan(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    targets = parse_manifest_test_targets(repo)
    if args.timings:
        timings = load_empirical_timings(Path(args.timings))
        targets = [
            TestTarget(
                package=t.package,
                target_kind=t.target_kind,
                target_name=t.target_name,
                test_count=t.test_count,
                estimated_sec=timings.get(t.target_id, t.estimated_sec),
            )
            for t in targets
        ]
    plan = schedule_lpt(targets, args.shards)
    rustc, triple = detect_rustc_and_triple()
    global_digest, merkle_roots = compute_crate_merkle_roots(repo, rustc, triple)
    plan["rustc_version"] = rustc
    plan["target_triple"] = triple
    plan["global_invalidation_digest"] = global_digest
    plan["cargo_lock_digest"] = (
        sha256_hex((repo / "Cargo.lock").read_bytes()) if (repo / "Cargo.lock").is_file() else "missing"
    )
    plan["merkle_roots_recorded"] = len(merkle_roots)
    plan["crate_merkle_roots"] = merkle_roots
    if args.test_list:
        listed = parse_cargo_list_inventory(Path(args.test_list).read_text(encoding="utf-8", errors="replace"))
        plan["expected_test_count"] = len(listed)
        plan["expected_test_inventory_digest"] = sha256_hex(("\n".join(listed) + "\n").encode("utf-8"))

    rendered = json.dumps(plan, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


def cmd_verify_cover(args: argparse.Namespace) -> int:
    expected_tests = parse_cargo_list_inventory(
        Path(args.expected_tests).read_text(encoding="utf-8", errors="replace")
    )
    plan_digest = None
    if args.plan:
        plan_digest = json.loads(Path(args.plan).read_text(encoding="utf-8")).get("plan_digest")
    result = verify_shard_set_cover(
        [Path(p) for p in args.shard_dirs],
        expected_tests,
        expected_plan_digest=plan_digest,
        forbid_ignored=args.forbid_ignored,
    )
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0 if result["status"] == "PASS" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Graham LPT test shard planner & set-cover verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan", help="Generate deterministic Graham LPT test shard plan")
    p_plan.add_argument("--repo", default=".", help="Workspace repository root")
    p_plan.add_argument("--shards", type=int, required=True, help="Number of worker shards (M >= 1)")
    p_plan.add_argument("--timings", default="", help="Optional JSON timing map or prior v3 proof dir")
    p_plan.add_argument("--test-list", default="", help="Optional `cargo test --workspace -- --list` file")
    p_plan.add_argument("--output", default="", help="Optional output file path (stdout if omitted)")

    p_verify = sub.add_parser("verify-cover", help="Verify exact set-cover across shard proof dirs")
    p_verify.add_argument("--expected-tests", required=True, help="File with `cargo test --workspace -- --list` output")
    p_verify.add_argument("--plan", default="", help="Optional shard plan JSON to bind plan_digest")
    p_verify.add_argument(
        "--forbid-ignored",
        action="store_true",
        help="Reject shards containing any #[ignore]d tests",
    )
    p_verify.add_argument("shard_dirs", nargs="+", help="Shard proof bundle directories")

    args = parser.parse_args(argv)
    if args.cmd == "plan":
        return cmd_plan(args)
    return cmd_verify_cover(args)


if __name__ == "__main__":
    raise SystemExit(main())
