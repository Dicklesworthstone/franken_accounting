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
import collections
import contextlib
import datetime
import fcntl
import hashlib
import heapq
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterator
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
INCLUDE_MACRO_RE = re.compile(r'^\s*include!\s*\(\s*"([^"]+)"\s*\)\s*;?\s*$')


def count_test_attrs_in_file(path: Path, visited: set[Path] | None = None) -> int:
    """Count `#[test]` attributes in `path` and any `#[path]` / `mod name;` / literal `include!()` files."""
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
        im = INCLUDE_MACRO_RE.match(line)
        if im:
            pending_path = None
            cand = parent / im.group(1)
            if cand.is_file():
                total += count_test_attrs_in_file(cand, seen)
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


# ---------------------------------------------------------------------------
# Per-job receipts and order-free CALM/LVar receipt merge (bead `fa-r8zg.52`)
# ---------------------------------------------------------------------------

JOB_RECEIPT_SCHEMA_VERSION = "fa-job-receipt-v1"
JOB_RUN_SCHEMA_VERSION = "fa-job-run-v1"
PASS_RECEIPT_TTL_SECONDS = 72 * 3600

REMOTE_STEPS = frozenset(
    {
        "check",
        "clippy",
        "test-list",
        "test",
        "conformance-mutation",
        "robot-schema",
        "fuzz-smoke",
        "bench-smoke",
        "registry-check",
        "reachability",
    }
)

REMOTE_EXIT_OK_RE = re.compile(r"Remote command finished: exit=0(?:\s|$)")
REMOTE_EXIT_ANY_RE = re.compile(r"Remote command finished: exit=(-?\d+)(?:\s|$)")
REMOTE_EXIT_NONZERO_RE = re.compile(r"Remote command finished: exit=[1-9]\d*(?:\s|$)")
RESULT_ANY_RE = re.compile(
    r"^test result: (ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed(?:;\s+(\d+)\s+ignored;?)?",
    re.M,
)
FAILED_TEST_LINE_RE = re.compile(r"^test ([\w:]+)(?: - should panic)? \.\.\. FAILED$", re.M)
CARGO_FINISHED_RE = re.compile(r"^\s*Finished ", re.M)
WORKER_LOG_RE = re.compile(r"Selected worker: (\S+) at |^\[RCH\] remote (\S+) \(", re.M)
RUNNING_ONE_RE = re.compile(r"^running 1 test$", re.M)
RUNNING_ZERO_RE = re.compile(r"^running 0 tests$", re.M)
RUNNING_POS_RE = re.compile(r"^running [1-9]\d* tests?$", re.M)
NO_SPACE_RE = re.compile(r"No space left on device", re.I)
UNSETTLED_LOG_RE = re.compile(
    r"^(?:RCH_(?:SCOPED_COMPLETION_UNCONFIRMED|SOURCE_NAMESPACE_CONTROL_UNSETTLED)(?:[\s:]|$)"
    r"|\[RCH\] remote .* completion unconfirmed; ownership retained for recovery"
    r"|remote execution completion is unconfirmed; automatic replay is unsafe"
    r'|RCH_EXTERNAL_DEADLINE:[A-Za-z0-9-]+_DISK_BUDGET:\{.*"reason":"monitor_unavailable".*"started":true[,}]'
    r"|\[RCH\] remote .* stopped \[RCH-E330\]: .*; execution cannot be replayed$"
    r"|Failed to persist acknowledged durable lease terminal state: .*acknowledgement refused)",
    re.M,
)
# Cargo's name for a test binary it starts, and what scripts/lib/mark_test_binary.sh
# prints around that binary's output.
CARGO_RUNNING_RE = re.compile(r"^\s*Running (?:unittests )?\S+ \((\S+)\)$")
BINARY_BEGINS_RE = re.compile(r"^==== test binary begins: (.+)$")
BINARY_ENDS_RE = re.compile(r"^==== test binary ends: (.+) \(exit \d+\)$")
RUSTDOC_BINARY_RE = re.compile(r"/rustdoctest[^/]*/")
BINARY_REPORT_RE = re.compile(r"^(?:test result: (?:ok|FAILED)\.|\d+ tests?, \d+ benchmarks?$)")
# What scripts/lib/invert_each_test.sh prints around each run of the one binary, and
# what one complete run of a test binary says.
INVERSION_RUN_RE = re.compile(r"^==== (list|baseline|inverted \S+) (?:begins|ends \(exit (\d+)\))$")
HARNESS_RESULT_RE = re.compile(
    r"^test ([\w:]+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)(?:(?<=ignored), .*)?$"
)
HARNESS_SUMMARY_RE = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out;"
)
LOCAL_PROOF_LISTED_RE = re.compile(r"^\s*(.+): test$", re.M)
LOCAL_PROOF_EXECUTED_RE = re.compile(
    r"^test (.+?)(?: - should panic)? \.\.\. (?:ok|ignored(?:, [^\n]*)?)$", re.M
)
RECEIPT_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "step",
        "job_label",
        "status",
        "commit",
        "tree",
        "command",
        "rch_env",
        "command_fingerprint",
        "check_script_blob",
        "toolchain",
        "target_triple",
        "worker",
        "started",
        "finished",
        "duration_secs",
        "exit_code",
        "passed",
        "failed",
        "ignored",
        "log_digest",
        "receipt_digest",
    }
)
RECEIPT_OPTIONAL_KEYS = frozenset(
    {"visit", "attempt", "run_id", "repeats_killed", "rerun_reason"}
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_utc_iso(ts: str) -> datetime.datetime:
    dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    return dt.replace(tzinfo=datetime.timezone.utc)


def format_utc_iso(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def job_command_fingerprint(
    step: str,
    job_label: str,
    command: list[str],
    rch_env: dict[str, str],
) -> str:
    """Hash job label + normalized command + forwarded env vars that can change the result.

    Worker assignment (`RCH_WORKER`), the time limit (`RCH_TEST_TIMEOUT_SEC`) and
    `reachability --today <DATE>` are recorded on the receipt but excluded from the key so
    reassigning a dead worker's jobs, giving a killed job more time or crossing midnight
    within the 72h window never invalidates finished PASS receipts. A limit can only stop
    a job, which is KILLED; it never turns a failed test into a passed one.
    """
    norm_cmd = list(command)
    if step == "reachability":
        out_cmd: list[str] = []
        skip_next = False
        for tok in norm_cmd:
            if skip_next:
                out_cmd.append("<DATE>")
                skip_next = False
                continue
            if tok == "--today":
                out_cmd.append("--today")
                skip_next = True
            elif tok.startswith("--today="):
                out_cmd.append("--today=<DATE>")
            else:
                out_cmd.append(tok)
        norm_cmd = out_cmd
    norm_env = {
        str(k): str(v)
        for k, v in sorted(rch_env.items())
        if str(k) not in ("RCH_WORKER", "RCH_TEST_TIMEOUT_SEC")
    }
    payload = {
        "step": step,
        "job_label": job_label,
        "command": norm_cmd,
        "rch_env": norm_env,
    }
    return sha256_hex(canonical_json_bytes(payload))


def receipt_body_digest(receipt: dict[str, Any]) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_digest"}
    return sha256_hex(canonical_json_bytes(body))


def _safe_filename_component(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", label).strip("._")
    return cleaned or "job"


TEST_STDOUT_HEADER_RE = re.compile(r"^---- \S+ stdout ----$")


def has_no_space_outside_test_output(plain_text: str) -> bool:
    """Return True iff 'No space left on device' appears outside captured failed-test stdout.

    Storage/ENOSPC tests legitimately print 'No space left on device' inside their own
    captured output; a failed test doing so is FAIL, not KILLED. Out-of-space errors in
    rustc/cargo/linker/worker framing outside test output blocks are KILLED.
    """
    outside_lines: list[str] = []
    in_test_stdout = False
    for line in plain_text.splitlines():
        if TEST_STDOUT_HEADER_RE.match(line):
            in_test_stdout = True
            continue
        if in_test_stdout:
            if (
                line == "failures:"
                or line.startswith("test result:")
                or line.startswith("Remote command finished:")
                or line.startswith("==== ")
            ):
                in_test_stdout = False
                outside_lines.append(line)
            continue
        outside_lines.append(line)
    return bool(NO_SPACE_RE.search("\n".join(outside_lines)))


def is_killed_run(exit_code: int, log_bytes: bytes) -> bool:
    """Return True iff the run died to a cap kill (137) or worker out-of-space outside test output."""
    if int(exit_code) == 137:
        return True
    text = log_bytes.decode("utf-8", errors="replace").replace("\r", "")
    plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    return has_no_space_outside_test_output(plain)


def is_killed_job(facts: dict[str, Any], exit_code: int, log_bytes: bytes) -> bool:
    """Whether the job was killed, or one of the runs that `judge_inversions` reads was."""
    return is_killed_run(exit_code, log_bytes) or any(
        verdict == "KILLED" for verdict, _, _ in facts["inversions"]
    )


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".tmp-{path.name}-{os.getpid()}"
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _new_run_id() -> str:
    ts = utc_now().strftime("%Y%m%dT%H%M%SZ")
    nonce = hashlib.sha256(
        f"{ts}:{os.getpid()}:{os.urandom(16).hex()}".encode("utf-8")
    ).hexdigest()[:12]
    return f"run-{ts}-{nonce}"


def load_run_file(
    store_dir: Path,
    *,
    now: datetime.datetime | None = None,
    check_expiry: bool = False,
    ttl_seconds: int = PASS_RECEIPT_TTL_SECONDS,
) -> dict[str, Any] | None:
    run_path = store_dir / "run.json"
    if not run_path.is_file():
        return None
    data = json.loads(run_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != JOB_RUN_SCHEMA_VERSION:
        raise ValueError(f"invalid run file at {run_path}")
    if check_expiry:
        created = parse_utc_iso(data["created_at_utc"])
        ref_now = now if now is not None else utc_now()
        age = (ref_now - created).total_seconds()
        if age > ttl_seconds:
            raise ValueError(
                f"run expired ({int(age)}s > {ttl_seconds}s since first visit "
                f"{data['created_at_utc']}); start a new run at a new commit"
            )
    return data


def init_or_load_run_file(
    store_dir: Path,
    *,
    commit: str,
    tree: str,
    check_script_blob: str,
    toolchain: str,
    target_triple: str,
    fresh: bool = False,
    now: datetime.datetime | None = None,
    ttl_seconds: int = PASS_RECEIPT_TTL_SECONDS,
) -> dict[str, Any]:
    """Create `<store_dir>/run.json` on the first visit, or load the frozen commit on later visits.

    Later visits NEVER overwrite the frozen commit/tree/check_script_blob from HEAD.
    A run has 72 hours from its first visit (`created_at_utc`): visits after 72h refuse
    and instruct the caller to start a new run at a new commit.
    When `fresh=True`, mints a new `active_run_id` and resets step cursors while keeping
    the exact same frozen commit, so earlier PASS receipts are ignored but FAIL and
    KILLED receipts remain in force.
    """
    existing = load_run_file(store_dir, now=now, check_expiry=True, ttl_seconds=ttl_seconds)
    if existing is not None:
        if fresh:
            existing["active_run_id"] = _new_run_id()
            existing.setdefault("run_ids", []).append(existing["active_run_id"])
            for step_state in existing.get("steps", {}).values():
                if isinstance(step_state, dict):
                    step_state["last_attempted"] = None
                    step_state["tried_in_visit"] = []
            _atomic_write_json(store_dir / "run.json", existing)
        return existing

    run_id = _new_run_id()
    created_dt = now if now is not None else utc_now()
    state: dict[str, Any] = {
        "schema_version": JOB_RUN_SCHEMA_VERSION,
        "commit": commit,
        "tree": tree,
        "check_script_blob": check_script_blob,
        "toolchain": toolchain,
        "target_triple": target_triple,
        "created_at_utc": format_utc_iso(created_dt),
        "active_run_id": run_id,
        "run_ids": [run_id],
        "steps": {},
    }
    _atomic_write_json(store_dir / "run.json", state)
    return state


@contextlib.contextmanager
def store_lock(store_dir: Path) -> Iterator[None]:
    """Hold `<store_dir>/run.json` for one read and write.

    check.sh's lanes record their jobs there side by side; without the lock, a lane would
    write back a state it read before another lane's entry."""
    store_dir.mkdir(parents=True, exist_ok=True)
    lock = os.open(store_dir, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        os.close(lock)


def update_step_cursor(
    store_dir: Path,
    step: str,
    *,
    bump_visit: bool = False,
    set_last: str | None = None,
    record_tried: str | None = None,
    clear_tried: bool = False,
) -> dict[str, Any]:
    """Read or update per-step visit & cursor state inside `<store_dir>/run.json` (or legacy cursor)."""
    with store_lock(store_dir):
        return _update_step_cursor(
            store_dir,
            step,
            bump_visit=bump_visit,
            set_last=set_last,
            record_tried=record_tried,
            clear_tried=clear_tried,
        )


def _update_step_cursor(
    store_dir: Path,
    step: str,
    *,
    bump_visit: bool,
    set_last: str | None,
    record_tried: str | None,
    clear_tried: bool,
) -> dict[str, Any]:
    run_path = store_dir / "run.json"
    if run_path.is_file():
        run_data = load_run_file(store_dir)
        assert run_data is not None
        steps = run_data.setdefault("steps", {})
        cur = steps.setdefault(
            step, {"visit": 0, "last_attempted": None, "tried_in_visit": []}
        )
        changed = False
        if bump_visit:
            cur["visit"] = int(cur.get("visit", 0)) + 1
            changed = True
        if clear_tried:
            cur["tried_in_visit"] = []
            changed = True
        if set_last is not None:
            cur["last_attempted"] = set_last
            changed = True
        if record_tried is not None:
            tried = list(cur.get("tried_in_visit", []))
            if record_tried not in tried:
                tried.append(record_tried)
            cur["tried_in_visit"] = tried
            changed = True
        if changed:
            _atomic_write_json(run_path, run_data)
        return dict(cur)

    # Standalone cursor fallback when caller did not initialize run.json (e.g. unit test).
    cursor_path = store_dir / f"cursor-{_safe_filename_component(step)}.json"
    cur = {"visit": 0, "last_attempted": None, "tried_in_visit": []}
    if cursor_path.is_file():
        try:
            loaded = json.loads(cursor_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cur.update(loaded)
        except Exception:
            pass
    changed = False
    if bump_visit:
        cur["visit"] = int(cur.get("visit", 0)) + 1
        changed = True
    if clear_tried:
        cur["tried_in_visit"] = []
        changed = True
    if set_last is not None:
        cur["last_attempted"] = set_last
        changed = True
    if record_tried is not None:
        tried = list(cur.get("tried_in_visit", []))
        if record_tried not in tried:
            tried.append(record_tried)
        cur["tried_in_visit"] = tried
        changed = True
    if changed:
        _atomic_write_json(cursor_path, cur)
    return cur


def order_test_log(text: str) -> tuple[str, list[str], list[str]]:
    """Put cargo's name for each test binary in front of that binary's output.

    Cargo writes `Running <target> (<executable>)` and `Doc-tests <crate>` to stderr, the
    test binaries write their results to stdout, and rch carries the two separately, so a
    name can arrive in the middle of another binary's results. The marks of
    scripts/lib/mark_test_binary.sh travel with the results. Every reader of a transcript
    credits a result to the last name before it, so each name moves to its mark; cargo runs
    a package's doc tests after its test binaries, so their name follows the last mark.

    Returns the ordered text, the names and marks that do not belong together, and the
    binaries that ended without a result (a test that calls `exit(0)` ends its binary like
    that, and cargo counts it as passed). Doc tests have no end mark, so without a result
    nobody can tell a silent run from a lost tail: that counts as not belonging together.
    Ordering an ordered text changes nothing.
    """
    names: list[tuple[str, str]] = []
    doc_names: list[str] = []
    body: list[tuple[str, str]] = []
    for raw in text.splitlines(keepends=True):
        plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw).rstrip("\r\n")
        running = CARGO_RUNNING_RE.match(plain)
        if running:
            names.append((running.group(1), raw))
        elif DOCTEST_BANNER_RE.match(plain):
            doc_names.append(raw)
        else:
            body.append((plain, raw))

    unmatched: list[str] = []
    silent: list[str] = []
    ordered: list[str] = []
    after_last_binary = 0
    open_binary: str | None = None
    reported = False
    doc_marks: list[str] = []
    for plain, raw in body:
        begins = BINARY_BEGINS_RE.match(plain)
        ends = BINARY_ENDS_RE.match(plain)
        if begins:
            if open_binary is not None:
                unmatched.append(f"`{open_binary}` began and has no end")
            path = begins.group(1)
            named = next(
                (n for n in names if path == n[0] or path.endswith("/" + n[0])), None
            )
            if named is None:
                # Cargo names every binary but a doc test's own, which rustdoc starts.
                if RUSTDOC_BINARY_RE.search(path):
                    doc_marks.append(path)
                else:
                    unmatched.append(f"`{path}` began and was not named")
                open_binary = None
            else:
                names.remove(named)
                ordered.append(named[1])
                open_binary, reported = path, False
        elif ends and open_binary is not None:
            if ends.group(1) != open_binary:
                unmatched.append(f"`{ends.group(1)}` ended inside `{open_binary}`")
            elif not reported:
                silent.append(open_binary)
            open_binary = None
            ordered.append(raw)
            after_last_binary = len(ordered)
            continue
        elif BINARY_REPORT_RE.match(plain):
            reported = True
        ordered.append(raw)
    if open_binary is not None:
        unmatched.append(f"`{open_binary}` began and has no end")
    unmatched.extend(f"`{name}` was named and never began" for name, _ in names)
    if len(doc_names) > 1:
        unmatched.append(f"{len(doc_names)} crates' doc tests in one job")
    elif doc_marks and not doc_names:
        unmatched.extend(f"`{path}` began and was not named" for path in doc_marks)
    if doc_names and not any(
        BINARY_REPORT_RE.match(line) for line in ordered[after_last_binary:]
    ):
        unmatched.extend(f"`{name.strip()}` was named and has no result" for name in doc_names)
    ordered[after_last_binary:after_last_binary] = doc_names
    return "".join(ordered), unmatched, silent


def judge_inversions(plain: str, *, cut_off: bool = False) -> list[tuple[str, str, str]]:
    """Judge the log of scripts/lib/invert_each_test.sh: (verdict, test, why) per run.

    A test counts only if the suite passes as it is and, with this one test inverted,
    exactly this test fails while every other listed test runs and passes. FAIL is a run
    that came back complete and shows something else, or ended by itself without a result.
    KILLED is a run that SIGKILL ended (exit 137), for want of memory say, with nothing wrong
    up to there; no verdict beside it is then FAIL. A log that does not hold every run
    from beginning to end is UNRUN. The step passes only if every verdict is PASS.

    With cut_off, the log is one that the kill of the whole job ended (fa-eudr): the runs it
    holds from beginning to end are judged, and the run it ends in, and every run after
    that, get no verdict. So a wrong result from before the kill can be named.
    """
    whole = "conformance-mutation"
    exits = REMOTE_EXIT_ANY_RE.findall(plain)
    if len(exits) != 1 and not cut_off:
        return [("UNRUN", whole, "the log shows no single remote completion")]
    runs: list[tuple[str, int, list[str]]] = []
    current: tuple[str, list[str]] | None = None
    for line in plain.splitlines():
        mark = INVERSION_RUN_RE.match(line)
        if mark is None:
            if current is not None:
                current[1].append(line)
            elif HARNESS_RESULT_RE.match(line) or BINARY_REPORT_RE.match(line):
                return [("UNRUN", whole, "a test result stands outside every marked run")]
        elif mark.group(2) is None and current is None:
            current = (mark.group(1), [])
        elif mark.group(2) is not None and current is not None and current[0] == mark.group(1):
            runs.append((current[0], int(mark.group(2)), current[1]))
            current = None
        else:
            return [("UNRUN", whole, f"the marks do not pair up at `{line}`")]
    if (current is not None and not cut_off) or not runs or runs[0][0] != "list":
        return [("UNRUN", whole, "the marked runs are missing or cut off")]

    _, list_exit, listed = runs[0]
    if list_exit == 137:
        return [("KILLED", whole, "the listing of the tests was killed (exit 137)")]
    names = [m.group(1) for line in listed if (m := re.match(r"^([\w:]+): test$", line))]
    counts = [line for line in listed if BINARY_REPORT_RE.match(line)]
    if (
        list_exit != 0
        or not names
        or len(set(names)) != len(names)
        or counts != [f"{len(names)} test{'' if len(names) == 1 else 's'}, 0 benchmarks"]
    ):
        return [("UNRUN", whole, "the list of compiled tests is empty, duplicated or incomplete")]

    def complaint(run_exit: int, lines: list[str], inverted: list[str]) -> str | None:
        results = [m.groups() for line in lines if (m := HARNESS_RESULT_RE.match(line))]
        summaries = [m.groups() for line in lines if (m := HARNESS_SUMMARY_RE.match(line))]
        if len(summaries) != 1:
            return f"the run ended (exit {run_exit}) without one complete result"
        if sorted(name for name, _ in results) != sorted(names):
            return "the tests that ran are not the listed ones"
        failed = sorted(name for name, result in results if result == "FAILED")
        numbers = (str(len(names) - len(inverted)), str(len(inverted)), "0", "0", "0")
        expected = (101, ("FAILED", *numbers)) if inverted else (0, ("ok", *numbers))
        if failed != inverted or (run_exit, summaries[0]) != expected:
            return f"expected failures {inverted}, observed {failed}; exit {run_exit}, summary {summaries[0]}"
        return None

    def killed(run_exit: int, lines: list[str], inverted: list[str]) -> bool:
        results = [m.groups() for line in lines if (m := HARNESS_RESULT_RE.match(line))]
        return (
            run_exit == 137
            and not any(HARNESS_SUMMARY_RE.match(line) for line in lines)
            and all(result == ("FAILED" if name in inverted else "ok") for name, result in results)
        )

    if len(runs) < 2 or runs[1][0] != "baseline":
        return [("UNRUN", "baseline", "the suite did not run as it is")]
    if killed(runs[1][1], runs[1][2], []):
        return [("KILLED", "baseline", "the run was killed (exit 137) before its result")]
    why = complaint(runs[1][1], runs[1][2], [])
    if why is not None:
        return [("FAIL", "baseline", f"the suite is not green as it is: {why}")]
    verdicts = [("PASS", "baseline", f"all {len(names)} compiled tests passed")]
    expected_runs = [f"inverted {name}" for name in names]
    if cut_off:
        expected_runs = expected_runs[: len(runs) - 2]
    if [what for what, _, _ in runs[2:]] != expected_runs:
        return [*verdicts, ("UNRUN", whole, "the inverted runs are not one per listed test")]
    for name, (_, run_exit, lines) in zip(names, runs[2:]):
        if killed(run_exit, lines, [name]):
            verdicts.append(("KILLED", name, "inverted, but the run was killed (exit 137) before its result"))
            continue
        why = complaint(run_exit, lines, [name])
        verdicts.append(
            ("FAIL", name, f"inverted, but not exactly it failed: {why}")
            if why is not None
            else ("PASS", name, "inverted, and exactly it failed; all other tests passed")
        )
    # A killed job may be repeated, a failed one never. So beside a failure a killed run only
    # has no result.
    if any(verdict == "FAIL" for verdict, _, _ in verdicts):
        verdicts = [("UNRUN" if verdict == "KILLED" else verdict, name, why) for verdict, name, why in verdicts]
    # A cut-off log has no single exit of its own to judge: the kill ended it.
    if not cut_off and exits != ["0"] and all(verdict == "PASS" for verdict, _, _ in verdicts):
        verdicts.append(("UNRUN", whole, f"every run is as expected, but the job ended with exit {exits[0]}"))
    return verdicts


FAILED_TEST_RE = re.compile(r"^test (.+?)(?: - should panic)? \.\.\. FAILED$", re.M)


def failures_a_kill_hid(step: str, log_bytes: bytes) -> list[str]:
    """What the log of a killed job already shows wrong (fa-eudr).

    A job killed after one of its tests failed stays KILLED: its exit decides that, since a
    stricter rule could turn a worker's time limit or a full disk into a lasting FAIL on a
    good commit. But what its log shows is named in the kill's FAIL line, by --rerun-killed
    before it submits the job again, and in the verdict note of the run that repeated it.
    For a test job these are the tests its log shows FAILED, in their order. For
    conformance-mutation, where each inverted run is meant to fail its one test, they are
    the runs the log holds in full whose result was wrong: `baseline`, or `inverted <test>`.
    """
    text = log_bytes.decode("utf-8", errors="replace").replace("\r", "")
    plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    if step == "conformance-mutation":
        return [
            name if name == "baseline" else f"inverted {name}"
            for verdict, name, _ in judge_inversions(plain, cut_off=True)
            if verdict == "FAIL"
        ]
    return list(dict.fromkeys(FAILED_TEST_RE.findall(plain)))


def what_a_kill_hid(step: str, shown: list[str]) -> str:
    """failures_a_kill_hid's list in words, or "" when it is empty."""
    if not shown:
        return ""
    if step == "conformance-mutation":
        return f"its log shows a wrong result in {', '.join(shown)}"
    return f"its log shows failed tests: {', '.join(shown)}"


def recompute_log_facts(log_bytes: bytes, *, step: str, job_label: str) -> dict[str, Any]:
    """Recompute every completion and test count fact directly from raw log bytes."""
    text = log_bytes.decode("utf-8", errors="replace").replace("\r", "")
    plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    remote_exits = [int(m) for m in REMOTE_EXIT_ANY_RE.findall(plain)]
    workers: list[str] = []
    for w1, w2 in WORKER_LOG_RE.findall(plain):
        w = w1 or w2
        if w and w not in workers:
            workers.append(w)

    passed = 0
    failed = 0
    ignored = 0
    has_ok_summary = False
    has_failed_summary = False
    for kind, p_s, f_s, i_s in RESULT_ANY_RE.findall(plain):
        passed += int(p_s)
        failed += int(f_s)
        ignored += int(i_s) if i_s else 0
        if kind == "ok":
            has_ok_summary = True
        else:
            has_failed_summary = True

    failed_test_names = FAILED_TEST_LINE_RE.findall(plain)
    ordered, unmatched_binaries, silent_binaries = order_test_log(plain)
    return {
        "names_precede_results": ordered == plain and not unmatched_binaries,
        "silent_binaries": silent_binaries,
        "log_digest": sha256_hex(log_bytes),
        "remote_exits": remote_exits,
        "has_remote_exit_0": bool(REMOTE_EXIT_OK_RE.search(plain)),
        "has_remote_exit_nonzero": bool(REMOTE_EXIT_NONZERO_RE.search(plain)),
        "unsettled": bool(UNSETTLED_LOG_RE.search(plain)),
        "no_space": has_no_space_outside_test_output(plain),
        "workers": workers,
        "worker": workers[-1] if workers else ("unassigned" if "[RCH]" in plain else "local"),
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "has_ok_summary": has_ok_summary,
        "has_failed_summary": has_failed_summary,
        "failed_test_names": failed_test_names,
        "has_failed_line": bool(failed_test_names),
        "has_cargo_finished": bool(CARGO_FINISHED_RE.search(plain)),
        "has_listed_tests": bool(LOCAL_PROOF_LISTED_RE.search(plain)),
        "has_running_1_test": bool(RUNNING_ONE_RE.search(plain)),
        "has_running_zero_tests": bool(RUNNING_ZERO_RE.search(plain)),
        "has_running_positive_tests": bool(RUNNING_POS_RE.search(plain)),
        "is_isolated": ".isolated." in job_label,
        "inversions": judge_inversions(plain) if step == "conformance-mutation" else [],
        "step": step,
        "job_label": job_label,
    }


def _check_pass_witness(
    facts: dict[str, Any],
    *,
    step: str,
    job_label: str,
    exit_code: int,
    command: list[str],
) -> str | None:
    if facts["unsettled"]:
        return "unsettled RCH completion marker in log"
    if facts["no_space"]:
        return "log contains 'No space left on device' (KILLED, never PASS)"
    if step not in REMOTE_STEPS:
        if exit_code != 0:
            return f"local PASS receipt has nonzero exit_code={exit_code}"
        return None
    if exit_code != 0:
        return f"PASS receipt has nonzero exit_code={exit_code}"
    if not facts["has_remote_exit_0"]:
        return "missing 'Remote command finished: exit=0' marker"
    if step == "conformance-mutation":
        # Its failed tests are the inverted ones, so the judge of the marked runs decides.
        wrong = [f"{subject}: {why}" for verdict, subject, why in facts["inversions"] if verdict != "PASS"]
        return "; ".join(wrong) if wrong else None
    if facts["has_remote_exit_nonzero"] or facts["has_failed_summary"] or facts["has_failed_line"]:
        return "contradictory failed execution in log"
    if step in ("test", "test-list") and any("mark_test_binary.sh" in word for word in command):
        # A command from before the marks (2026-12-26) keeps the rules it was recorded under.
        if not facts["names_precede_results"]:
            return "test binaries' names and results do not belong together"
        if facts["silent_binaries"]:
            return f"test binary without a result: {', '.join(facts['silent_binaries'])}"
    if step in ("check", "clippy"):
        if not facts["has_cargo_finished"]:
            return "missing cargo 'Finished' marker"
    elif step == "test-list":
        if not facts["has_listed_tests"]:
            return "zero listed tests in test-list log"
    elif step in ("robot-schema", "registry-check"):
        if not facts["has_ok_summary"] or facts["passed"] <= 0:
            return "zero executed tests in log"
    elif step == "test":
        if ".isolated." in job_label:
            if not facts["has_running_1_test"] or facts["passed"] <= 0:
                return "isolated test matched no executed test"
        else:
            # Individual jobs (such as `.doc` on crates without doctests) may pass with 0 tests;
            # positive passed count is required of the whole `test` step.
            if not facts["has_ok_summary"]:
                return "missing 'test result: ok.' summary line"
    return None


def build_job_receipt(
    *,
    step: str,
    job_label: str,
    status: str,
    commit: str,
    tree: str,
    command: list[str],
    rch_env: dict[str, str],
    check_script_blob: str,
    toolchain: str,
    target_triple: str,
    started: str,
    finished: str,
    duration_secs: int,
    exit_code: int,
    log_bytes: bytes,
    worker: str | None = None,
    visit: int | None = None,
    attempt: int | None = None,
    run_id: str | None = None,
    repeats_killed: list[str] | None = None,
    rerun_reason: str | None = None,
) -> dict[str, Any]:
    if status not in ("PASS", "FAIL", "KILLED"):
        raise ValueError(f"job receipt status must be PASS, FAIL, or KILLED, got {status!r}")
    start_dt = parse_utc_iso(started)
    finish_dt = parse_utc_iso(finished)
    if finish_dt < start_dt:
        raise ValueError(f"job {job_label}: finished {finished} precedes started {started}")
    if duration_secs < 0:
        raise ValueError(f"job {job_label}: negative duration_secs={duration_secs}")

    facts = recompute_log_facts(log_bytes, step=step, job_label=job_label)
    env_clean = {str(k): str(v) for k, v in sorted(rch_env.items())}
    if facts["unsettled"]:
        if status == "PASS":
            raise ValueError(f"job {job_label}: refusing to issue PASS receipt for unsettled RCH completion")
        if not facts["has_remote_exit_nonzero"] or int(exit_code) == 0:
            raise ValueError(
                f"job {job_label}: unsettled RCH completion without a finished nonzero exit leaves no receipt"
            )
    if status == "PASS":
        why = _check_pass_witness(
            facts, step=step, job_label=job_label, exit_code=exit_code, command=command
        )
        if why is not None:
            raise ValueError(f"job {job_label}: cannot record PASS receipt ({why})")
    elif status == "KILLED":
        if not is_killed_job(facts, exit_code, log_bytes):
            raise ValueError(
                f"job {job_label}: KILLED receipt requires exit_code=137, a marked run that ended so, "
                "or outside-test 'No space left on device'"
            )
    if repeats_killed is not None or rerun_reason is not None:
        if status != "PASS":
            raise ValueError(f"job {job_label}: only a PASS receipt may repeat a KILLED receipt")
        if not repeats_killed or not all(
            isinstance(d, str) and HEX64_RE.fullmatch(d) for d in repeats_killed
        ):
            raise ValueError(
                f"job {job_label}: repeats_killed must be a non-empty list of 64-hex receipt digests"
            )
        if not isinstance(rerun_reason, str) or not rerun_reason.strip():
            raise ValueError(f"job {job_label}: repeating a KILLED job requires a non-empty --reason")

    resolved_worker = worker or facts["worker"]
    receipt: dict[str, Any] = {
        "schema_version": JOB_RECEIPT_SCHEMA_VERSION,
        "step": step,
        "job_label": job_label,
        "status": status,
        "commit": commit,
        "tree": tree,
        "command": list(command),
        "rch_env": env_clean,
        "command_fingerprint": job_command_fingerprint(step, job_label, command, env_clean),
        "check_script_blob": check_script_blob,
        "toolchain": toolchain,
        "target_triple": target_triple,
        "worker": resolved_worker,
        "started": started,
        "finished": finished,
        "duration_secs": int(duration_secs),
        "exit_code": int(exit_code),
        "passed": int(facts["passed"]),
        "failed": int(facts["failed"]),
        "ignored": int(facts["ignored"]),
        "log_digest": facts["log_digest"],
    }
    if visit is not None:
        receipt["visit"] = int(visit)
    if attempt is not None:
        receipt["attempt"] = int(attempt)
    if run_id:
        receipt["run_id"] = str(run_id)
    if repeats_killed:
        receipt["repeats_killed"] = sorted(set(repeats_killed))
        receipt["rerun_reason"] = str(rerun_reason).strip()
    receipt["receipt_digest"] = receipt_body_digest(receipt)
    return receipt


def receipts_store_root(store_dir: Path, tree: str | None = None) -> Path:
    """Return the directory holding `receipts/` and `logs/`.

    In the canonical layout (fa-r8zg.52), `run.json`, `receipts/`, and `logs/` live
    directly under `store_dir` so receipts from foreign commits/trees are never
    silently skipped in a separate subdirectory; they are seen and refused by name.
    """
    if tree and (store_dir / tree / "receipts").is_dir() and not (store_dir / "receipts").is_dir():
        return store_dir / tree
    return store_dir


def write_job_receipt(store_dir: Path, receipt: dict[str, Any], log_bytes: bytes) -> Path:
    """Persist log bytes (content-addressed) and immutable receipt file atomically."""
    if sha256_hex(log_bytes) != receipt["log_digest"]:
        raise ValueError("log_bytes digest disagrees with receipt.log_digest")
    if receipt_body_digest(receipt) != receipt["receipt_digest"]:
        raise ValueError("receipt_digest disagrees with receipt body")

    root = receipts_store_root(store_dir)
    logs_dir = root / "logs"
    step_dir = root / "receipts" / _safe_filename_component(receipt["step"])
    logs_dir.mkdir(parents=True, exist_ok=True)
    step_dir.mkdir(parents=True, exist_ok=True)

    log_path = logs_dir / f"{receipt['log_digest']}.log"
    if not log_path.exists():
        tmp_log = logs_dir / f".tmp-{receipt['log_digest']}-{os.getpid()}.log"
        tmp_log.write_bytes(log_bytes)
        os.replace(tmp_log, log_path)
    elif sha256_hex(log_path.read_bytes()) != receipt["log_digest"]:
        raise ValueError(f"existing content-addressed log at {log_path} is corrupted")

    safe_label = _safe_filename_component(receipt["job_label"])
    digest_prefix = receipt["receipt_digest"][:16]
    rec_path = step_dir / f"{safe_label}.{digest_prefix}.json"
    encoded = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp_rec = step_dir / f".tmp-{safe_label}-{digest_prefix}-{os.getpid()}.json"
    tmp_rec.write_bytes(encoded)
    os.replace(tmp_rec, rec_path)
    return rec_path


def load_receipts_from_dir(receipts_dir: Path, *, recursive: bool = False) -> list[dict[str, Any]]:
    if not receipts_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    paths = sorted(receipts_dir.rglob("*.json") if recursive else receipts_dir.glob("*.json"))
    for path in paths:
        if path.name.startswith("."):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                out.append(data)
            else:
                out.append({"_corrupt_path": str(path), "_corrupt_error": "receipt JSON is not an object"})
        except Exception as exc:
            out.append({"_corrupt_path": str(path), "_corrupt_error": str(exc)})
    return out


def validate_job_receipt(
    receipt: dict[str, Any],
    *,
    logs_dir: Path,
    expected_tree: str,
    expected_toolchain: str,
    expected_target_triple: str,
    expected_check_blob: str,
    expected_commit: str | None = None,
    expected_step: str | None = None,
    expected_commands: dict[str, str] | None = None,
    now: datetime.datetime | None = None,
    pass_ttl_seconds: int = PASS_RECEIPT_TTL_SECONDS,
) -> dict[str, Any]:
    """Authenticate one receipt against its kept log and exact execution bindings.

    Never believes a receipt's own counts: always recomputes from kept log bytes.
    PASS receipts expire after `pass_ttl_seconds` (72h); FAIL and KILLED NEVER expire.
    """
    if "_corrupt_error" in receipt:
        return {
            "ok": False,
            "stale": False,
            "job_label": str(receipt.get("_corrupt_path", "<corrupt>")),
            "status": None,
            "error": f"corrupt receipt file {receipt.get('_corrupt_path')}: {receipt['_corrupt_error']}",
            "log_bytes": None,
        }
    job_label = str(receipt.get("job_label", "<unknown>"))
    keys = set(receipt.keys())
    if not RECEIPT_REQUIRED_KEYS.issubset(keys):
        missing = sorted(RECEIPT_REQUIRED_KEYS - keys)
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": None,
            "error": f"job `{job_label}`: receipt missing required fields {missing}",
            "log_bytes": None,
        }
    extra = keys - (RECEIPT_REQUIRED_KEYS | RECEIPT_OPTIONAL_KEYS)
    if extra:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": None,
            "error": f"job `{job_label}`: receipt has unexpected fields {sorted(extra)}",
            "log_bytes": None,
        }
    if receipt.get("schema_version") != JOB_RECEIPT_SCHEMA_VERSION:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": None,
            "error": f"job `{job_label}`: unsupported schema_version {receipt.get('schema_version')!r}",
            "log_bytes": None,
        }
    if receipt.get("receipt_digest") != receipt_body_digest(receipt):
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": None,
            "error": f"job `{job_label}`: receipt_digest mismatch (receipt was edited)",
            "log_bytes": None,
        }
    step = receipt["step"]
    status = receipt["status"]
    if status not in ("PASS", "FAIL", "KILLED"):
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": None,
            "error": f"job `{job_label}`: invalid status {status!r}",
            "log_bytes": None,
        }
    if expected_step is not None and step != expected_step:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: receipt step `{step}` != expected `{expected_step}`",
            "log_bytes": None,
            "foreign": True,
        }
    if expected_commit is not None and receipt["commit"] != expected_commit:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: foreign commit `{receipt['commit']}` != `{expected_commit}`",
            "log_bytes": None,
            "foreign": True,
        }
    if receipt["tree"] != expected_tree:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: foreign tree `{receipt['tree']}` != `{expected_tree}`",
            "log_bytes": None,
            "foreign": True,
        }
    if receipt["toolchain"] != expected_toolchain:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: foreign toolchain `{receipt['toolchain']}` != `{expected_toolchain}`",
            "log_bytes": None,
            "foreign": True,
        }
    if receipt["target_triple"] != expected_target_triple:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: foreign target_triple `{receipt['target_triple']}` != `{expected_target_triple}`",
            "log_bytes": None,
            "foreign": True,
        }
    if receipt["check_script_blob"] != expected_check_blob:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: foreign check.sh blob `{receipt['check_script_blob']}` != `{expected_check_blob}`",
            "log_bytes": None,
            "foreign": True,
        }
    expected_fp = job_command_fingerprint(
        step, job_label, receipt["command"], receipt["rch_env"]
    )
    if receipt["command_fingerprint"] != expected_fp:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: command_fingerprint does not match command and rch_env",
            "log_bytes": None,
        }
    if expected_commands is not None:
        if job_label not in expected_commands:
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: receipt names a job not in the expected job list",
                "log_bytes": None,
                "foreign": True,
            }
        # FAIL and KILLED count by job label on the commit whatever CHECK_JOBS/date/worker changed;
        # PASS still requires exact normalized command_fingerprint match.
        if status == "PASS" and receipt["command_fingerprint"] != expected_commands[job_label]:
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: command line or forwarded variables differ from current job list",
                "log_bytes": None,
                "foreign": True,
            }

    if "repeats_killed" in receipt or "rerun_reason" in receipt:
        rk = receipt.get("repeats_killed")
        rr = receipt.get("rerun_reason")
        if status != "PASS":
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: only PASS receipts may repeat KILLED receipts",
                "log_bytes": None,
            }
        if not isinstance(rk, list) or not rk or not all(
            isinstance(d, str) and HEX64_RE.fullmatch(d) for d in rk
        ):
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: malformed repeats_killed list",
                "log_bytes": None,
            }
        if not isinstance(rr, str) or not rr.strip():
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: repeats_killed requires a non-empty rerun_reason",
                "log_bytes": None,
            }

    try:
        start_dt = parse_utc_iso(receipt["started"])
        finish_dt = parse_utc_iso(receipt["finished"])
    except (TypeError, ValueError) as exc:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: invalid timestamp ({exc})",
            "log_bytes": None,
        }
    if finish_dt < start_dt:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: finished precedes started",
            "log_bytes": None,
        }

    log_digest = receipt["log_digest"]
    if not isinstance(log_digest, str) or not HEX64_RE.fullmatch(log_digest):
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: malformed log_digest",
            "log_bytes": None,
        }
    log_path = logs_dir / f"{log_digest}.log"
    if not log_path.is_file():
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: missing kept log `{log_path.name}`",
            "log_bytes": None,
        }
    log_bytes = log_path.read_bytes()
    actual_log_digest = sha256_hex(log_bytes)
    if actual_log_digest != log_digest:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: log digest mismatch (log was edited: expected {log_digest}, got {actual_log_digest})",
            "log_bytes": None,
        }

    facts = recompute_log_facts(log_bytes, step=step, job_label=job_label)
    if facts["unsettled"]:
        if status == "PASS":
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: PASS log contains unsettled RCH completion marker",
                "log_bytes": None,
            }
        if not facts["has_remote_exit_nonzero"] or int(receipt["exit_code"]) == 0:
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: unsettled log without finished nonzero exit cannot carry a receipt",
                "log_bytes": None,
            }
    if (
        int(receipt["passed"]) != facts["passed"]
        or int(receipt["failed"]) != facts["failed"]
        or int(receipt["ignored"]) != facts["ignored"]
    ):
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": (
                f"job `{job_label}`: receipt counts (passed={receipt['passed']}, failed={receipt['failed']}, "
                f"ignored={receipt['ignored']}) differ from log (passed={facts['passed']}, "
                f"failed={facts['failed']}, ignored={facts['ignored']})"
            ),
            "log_bytes": None,
        }
    if step in REMOTE_STEPS and facts["workers"] and receipt["worker"] not in facts["workers"]:
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: receipt worker `{receipt['worker']}` not witnessed in log ({facts['workers']})",
            "log_bytes": None,
        }
    if status == "KILLED" and not is_killed_job(facts, int(receipt["exit_code"]), log_bytes):
        return {
            "ok": False,
            "stale": False,
            "job_label": job_label,
            "status": status,
            "error": f"job `{job_label}`: KILLED receipt lacks exit_code=137, a marked run that ended so, or 'No space left on device'",
            "log_bytes": None,
        }
    if status == "PASS":
        why = _check_pass_witness(
            facts,
            step=step,
            job_label=job_label,
            exit_code=int(receipt["exit_code"]),
            command=receipt["command"],
        )
        if why is not None:
            return {
                "ok": False,
                "stale": False,
                "job_label": job_label,
                "status": status,
                "error": f"job `{job_label}`: PASS witness failed ({why})",
                "log_bytes": None,
            }
        ref_now = now if now is not None else utc_now()
        age_secs = (ref_now - finish_dt).total_seconds()
        if age_secs > pass_ttl_seconds:
            return {
                "ok": False,
                "stale": True,
                "job_label": job_label,
                "status": status,
                "error": (
                    f"job `{job_label}`: PASS receipt expired ({int(age_secs)}s > {pass_ttl_seconds}s TTL; "
                    f"finished {receipt['finished']})"
                ),
                "log_bytes": log_bytes,
            }
    # FAIL and KILLED receipts NEVER expire for their commit!
    return {
        "ok": True,
        "stale": False,
        "job_label": job_label,
        "status": status,
        "error": None,
        "log_bytes": log_bytes,
    }


def order_jobs_from_cursor(
    job_labels: list[str],
    last_attempted: str | None,
    tried_in_last_visit: list[str] | None = None,
) -> list[str]:
    """Start after `last_attempted` and wrap around, prioritizing jobs not tried in the previous visit."""
    if last_attempted and last_attempted in job_labels:
        idx = job_labels.index(last_attempted)
        rotated = job_labels[idx + 1 :] + job_labels[: idx + 1]
    else:
        rotated = list(job_labels)
    if not tried_in_last_visit:
        return rotated
    tried_set = set(tried_in_last_visit)
    untried = [lbl for lbl in rotated if lbl not in tried_set]
    tried = [lbl for lbl in rotated if lbl in tried_set]
    return untried + tried


def merge_job_receipts(
    receipts: list[dict[str, Any]],
    *,
    logs_dir: Path,
    expected_jobs: list[tuple[str, str]],
    expected_tree: str,
    expected_toolchain: str,
    expected_target_triple: str,
    expected_check_blob: str,
    expected_commit: str | None = None,
    step: str = "test",
    now: datetime.datetime | None = None,
    fresh: bool = False,
    active_run_id: str | None = None,
    ignore_pass_before: datetime.datetime | None = None,
    test_list_text: str | None = None,
    refused_count: int = 0,
    pass_ttl_seconds: int = PASS_RECEIPT_TTL_SECONDS,
) -> dict[str, Any]:
    """CALM/LVar order-free set-union receipt merge (fa-r8zg.52).

    Merging two sets of receipts is their set union (deduplicated by `receipt_digest`).
    Per-job verdict is a pure function of the union:
      1. any valid FAIL -> FAIL (never expires; never ignored by --fresh)
      2. otherwise any valid KILLED that no valid PASS names in `repeats_killed` -> KILLED (counts as failure)
      3. otherwise any valid PASS younger than 72h (matching `active_run_id` when set) -> PASS
      4. otherwise -> MISSING (UNRUN)

    A receipt that fails its own checks (unparseable, edited, a log that is gone or differs)
    is listed in `damaged_receipts` as well as `errors`: it may have held a FAIL, so it is
    never taken for a missing one (fa-ep5k). A receipt of another commit, tree, toolchain,
    check.sh, step or command, and an expired PASS, are only listed in `errors`.
    """
    expected_map = {label: fp for label, fp in expected_jobs}
    expected_order = [label for label, _ in expected_jobs]

    errors_set: set[str] = set()
    damaged_set: set[str] = set()
    stale_by_job: dict[str, dict[str, dict[str, Any]]] = {label: {} for label in expected_order}
    # All authenticated non-stale PASS receipts (including from earlier runs) can answer
    # KILLED receipts they name via `repeats_killed`, while only `valid_pass` (matching
    # `active_run_id` / `ignore_pass_before`) counts as a PASS of the current run.
    all_auth_pass: dict[str, dict[str, tuple[dict[str, Any], bytes]]] = {
        label: {} for label in expected_order
    }
    valid_pass: dict[str, dict[str, tuple[dict[str, Any], bytes]]] = {
        label: {} for label in expected_order
    }
    valid_fail: dict[str, dict[str, tuple[dict[str, Any], bytes]]] = {
        label: {} for label in expected_order
    }
    valid_killed: dict[str, dict[str, tuple[dict[str, Any], bytes]]] = {
        label: {} for label in expected_order
    }

    for rec in receipts:
        res = validate_job_receipt(
            rec,
            logs_dir=logs_dir,
            expected_tree=expected_tree,
            expected_toolchain=expected_toolchain,
            expected_target_triple=expected_target_triple,
            expected_check_blob=expected_check_blob,
            expected_commit=expected_commit,
            expected_step=step,
            expected_commands=expected_map,
            now=now,
            pass_ttl_seconds=pass_ttl_seconds,
        )
        if res["ok"]:
            label = res["job_label"]
            rdigest = rec["receipt_digest"]
            if res["status"] == "FAIL":
                valid_fail[label][rdigest] = (rec, res["log_bytes"])
            elif res["status"] == "KILLED":
                valid_killed[label][rdigest] = (rec, res["log_bytes"])
            else:
                all_auth_pass[label][rdigest] = (rec, res["log_bytes"])
                if active_run_id is not None and rec.get("run_id") != active_run_id:
                    continue
                if ignore_pass_before is not None and parse_utc_iso(rec["finished"]) < ignore_pass_before:
                    continue
                valid_pass[label][rdigest] = (rec, res["log_bytes"])
        elif res["stale"] and res["job_label"] in stale_by_job:
            stale_by_job[res["job_label"]][rec["receipt_digest"]] = rec
            if res["error"]:
                errors_set.add(res["error"])
        else:
            if res["error"]:
                errors_set.add(res["error"])
                # Another run's receipt is routine; one that fails its own checks is damaged.
                if not res["stale"] and not res.get("foreign"):
                    damaged_set.add(res["error"])

    job_states: dict[str, dict[str, Any]] = {}
    passed_jobs: list[str] = []
    failed_jobs: list[str] = []
    killed_jobs: list[str] = []
    # Of each job still KILLED, what its kills' logs already show wrong, in words (fa-eudr).
    killed_shows: dict[str, str] = {}
    missing_jobs: list[str] = []
    stale_jobs: list[str] = []
    conflicting_jobs: dict[str, dict[str, Any]] = {}
    repeated_killed: list[dict[str, str]] = []
    selected_pass_times: list[str] = []
    all_started_times: list[str] = []
    all_finished_times: list[str] = []
    joined_chunks: list[bytes] = []

    for label in expected_order:
        fails = sorted(
            valid_fail[label].values(),
            key=lambda pair: (pair[0]["finished"], pair[0]["receipt_digest"]),
        )
        killeds = sorted(
            valid_killed[label].values(),
            key=lambda pair: (pair[0]["finished"], pair[0]["receipt_digest"]),
        )
        all_passes_sorted = sorted(
            all_auth_pass[label].values(),
            key=lambda pair: (pair[0]["finished"], pair[0]["receipt_digest"]),
        )
        passes = sorted(
            valid_pass[label].values(),
            key=lambda pair: (pair[0]["finished"], pair[0]["receipt_digest"]),
        )
        stales = sorted(
            stale_by_job[label].values(),
            key=lambda r: (r["finished"], r["receipt_digest"]),
        )
        killed_by_digest = {rec["receipt_digest"]: rec for rec, _ in killeds}

        # Every `repeats_killed` reference on an authenticated PASS receipt answers those kills
        # even across `--fresh` run ids (a fresh run re-runs the job without reviving answered kills).
        covered_killed_digests: dict[str, tuple[dict[str, Any], bytes]] = {}
        for p_rec, p_log in all_passes_sorted:
            for k_dig in p_rec.get("repeats_killed", []):
                if k_dig not in killed_by_digest:
                    errors_set.add(
                        f"job `{label}`: PASS receipt {p_rec['receipt_digest'][:12]} names unknown KILLED receipt {k_dig[:12]}"
                    )
                else:
                    if k_dig not in covered_killed_digests:
                        covered_killed_digests[k_dig] = (p_rec, p_log)

        unrepeated_killeds = [
            (k_rec, k_log)
            for k_rec, k_log in killeds
            if k_rec["receipt_digest"] not in covered_killed_digests
        ]

        if fails:
            chosen_rec, chosen_log = fails[0]
            failed_jobs.append(label)
            all_started_times.append(chosen_rec["started"])
            all_finished_times.append(chosen_rec["finished"])
            entry: dict[str, Any] = {
                "status": "FAIL",
                "receipt_digest": chosen_rec["receipt_digest"],
                "log_digest": chosen_rec["log_digest"],
                "worker": chosen_rec["worker"],
                "started": chosen_rec["started"],
                "finished": chosen_rec["finished"],
                "exit_code": chosen_rec["exit_code"],
                "passed": chosen_rec["passed"],
                "failed": chosen_rec["failed"],
                "ignored": chosen_rec["ignored"],
            }
            if passes:
                pass_rec = passes[0][0]
                entry["conflicting_pass"] = {
                    "receipt_digest": pass_rec["receipt_digest"],
                    "worker": pass_rec["worker"],
                    "finished": pass_rec["finished"],
                }
                conflicting_jobs[label] = {
                    "fail": {
                        "receipt_digest": chosen_rec["receipt_digest"],
                        "worker": chosen_rec["worker"],
                        "finished": chosen_rec["finished"],
                        "exit_code": chosen_rec["exit_code"],
                    },
                    "pass": {
                        "receipt_digest": pass_rec["receipt_digest"],
                        "worker": pass_rec["worker"],
                        "finished": pass_rec["finished"],
                    },
                }
            job_states[label] = entry
            header = (
                f"==== {step} job {label}: {' '.join(chosen_rec['command'])} "
                f"(exit {chosen_rec['exit_code']}, receipt {chosen_rec['receipt_digest'][:16]})\n"
            ).encode("utf-8")
            joined_chunks.append(header + chosen_log)
        elif unrepeated_killeds:
            chosen_rec, chosen_log = unrepeated_killeds[0]
            killed_jobs.append(label)
            all_started_times.append(chosen_rec["started"])
            all_finished_times.append(chosen_rec["finished"])
            kill_shows = what_a_kill_hid(
                step,
                list(dict.fromkeys(
                    name for _, k_log in unrepeated_killeds for name in failures_a_kill_hid(step, k_log)
                )),
            )
            if kill_shows:
                killed_shows[label] = kill_shows
            job_states[label] = {
                "status": "KILLED",
                "receipt_digest": chosen_rec["receipt_digest"],
                "killed_digests": [k_rec["receipt_digest"] for k_rec, _ in unrepeated_killeds],
                "kill_shows": kill_shows,
                "log_digest": chosen_rec["log_digest"],
                "worker": chosen_rec["worker"],
                "started": chosen_rec["started"],
                "finished": chosen_rec["finished"],
                "exit_code": chosen_rec["exit_code"],
                "passed": chosen_rec["passed"],
                "failed": chosen_rec["failed"],
                "ignored": chosen_rec["ignored"],
            }
            header = (
                f"==== {step} job {label}: {' '.join(chosen_rec['command'])} "
                f"(exit {chosen_rec['exit_code']}, killed receipt {chosen_rec['receipt_digest'][:16]})\n"
            ).encode("utf-8")
            joined_chunks.append(header + chosen_log)
        elif not fresh and passes:
            # Prefer a PASS that explicitly names repeated KILLED receipts if any KILLED existed.
            if killeds:
                repeating = [pair for pair in passes if pair[0].get("repeats_killed")]
                chosen_rec, chosen_log = repeating[0] if repeating else passes[0]
                for k_rec, _ in killeds:
                    p_rec = covered_killed_digests[k_rec["receipt_digest"]][0]
                    repeated_killed.append(
                        {
                            "step": step,
                            "job_label": label,
                            "killed_receipt": k_rec["receipt_digest"],
                            "pass_receipt": p_rec["receipt_digest"],
                            "reason": p_rec["rerun_reason"],
                        }
                    )
            else:
                chosen_rec, chosen_log = passes[0]
            passed_jobs.append(label)
            selected_pass_times.append(chosen_rec["finished"])
            all_started_times.append(chosen_rec["started"])
            all_finished_times.append(chosen_rec["finished"])
            job_states[label] = {
                "status": "PASS",
                "receipt_digest": chosen_rec["receipt_digest"],
                "log_digest": chosen_rec["log_digest"],
                "worker": chosen_rec["worker"],
                "started": chosen_rec["started"],
                "finished": chosen_rec["finished"],
                "exit_code": chosen_rec["exit_code"],
                "passed": chosen_rec["passed"],
                "failed": chosen_rec["failed"],
                "ignored": chosen_rec["ignored"],
            }
            if chosen_rec.get("repeats_killed"):
                job_states[label]["repeats_killed"] = chosen_rec["repeats_killed"]
                job_states[label]["rerun_reason"] = chosen_rec["rerun_reason"]
            header = (
                f"==== {step} job {label}: {' '.join(chosen_rec['command'])} "
                f"(exit {chosen_rec['exit_code']}, receipt {chosen_rec['receipt_digest'][:16]})\n"
            ).encode("utf-8")
            joined_chunks.append(header + chosen_log)
        else:
            missing_jobs.append(label)
            reason = "fresh" if (fresh and passes) else ("stale" if stales else "missing")
            if stales and not fresh:
                stale_jobs.append(label)
            job_states[label] = {
                "status": "MISSING",
                "reason": reason,
            }

    joined_bytes = b"".join(joined_chunks)
    inventory_error: str | None = None
    if (
        step == "test"
        and not failed_jobs
        and not killed_jobs
        and not missing_jobs
        and not errors_set
    ):
        total_step_passed = sum(int(job_states[lbl].get("passed", 0)) for lbl in passed_jobs)
        if total_step_passed <= 0:
            errors_set.add("test step executed 0 passed tests in total")
        elif test_list_text is not None:
            listed = collections.Counter(LOCAL_PROOF_LISTED_RE.findall(test_list_text))
            executed = collections.Counter(
                LOCAL_PROOF_EXECUTED_RE.findall(joined_bytes.decode("utf-8", errors="replace"))
            )
            if not listed:
                inventory_error = "test-list inventory is empty"
                errors_set.add(inventory_error)
            elif listed != executed:
                missing_inv = sorted((listed - executed).elements())
                extra_inv = sorted((executed - listed).elements())
                inventory_error = (
                    f"listed/executed test inventories differ "
                    f"(missing={len(missing_inv)} first={missing_inv[:5]}, "
                    f"extra={len(extra_inv)} first={extra_inv[:5]})"
                )
                errors_set.add(inventory_error)

    oldest_pass = min(selected_pass_times) if selected_pass_times else "none"
    earliest_started = min(all_started_times) if all_started_times else "none"
    latest_finished = max(all_finished_times) if all_finished_times else "none"
    errors = sorted(errors_set)
    if failed_jobs or killed_jobs or inventory_error is not None:
        overall = "FAIL"
    elif missing_jobs or errors:
        overall = "UNRUN"
    else:
        overall = "PASS"

    progress_line = (
        f"job-receipts progress ({step}): finished={len(passed_jobs) + len(failed_jobs) + len(killed_jobs)} "
        f"passed={len(passed_jobs)} failed={len(failed_jobs)} killed={len(killed_jobs)} "
        f"missing={len(missing_jobs)} refused={refused_count} oldest_receipt={oldest_pass}"
    )
    return {
        "schema_version": JOB_RECEIPT_SCHEMA_VERSION,
        "step": step,
        "status": overall,
        "total_jobs": len(expected_order),
        "finished_count": len(passed_jobs) + len(failed_jobs) + len(killed_jobs),
        "passed_count": len(passed_jobs),
        "failed_count": len(failed_jobs),
        "killed_count": len(killed_jobs),
        "missing_count": len(missing_jobs),
        "stale_count": len(stale_jobs),
        "refused_count": int(refused_count),
        "oldest_pass_receipt": oldest_pass,
        "earliest_started": earliest_started,
        "latest_finished": latest_finished,
        "passed_jobs": passed_jobs,
        "failed_jobs": failed_jobs,
        "killed_jobs": killed_jobs,
        "killed_shows": killed_shows,
        "missing_jobs": missing_jobs,
        "stale_jobs": stale_jobs,
        "conflicting_jobs": conflicting_jobs,
        "repeated_killed": repeated_killed,
        "errors": errors,
        "damaged_receipts": sorted(damaged_set),
        "jobs": job_states,
        "joined_log_digest": sha256_hex(joined_bytes),
        "joined_log": joined_bytes.decode("utf-8", errors="replace"),
        "progress_line": progress_line,
    }


def _load_expected_jobs_file(path: Path) -> list[tuple[str, str]]:
    """Load JSON list of {"job_label", "command_fingerprint"} or {"step", "job_label", "command", "rch_env"}."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    out: list[tuple[str, str]] = []
    for item in raw:
        label = item["job_label"]
        fp = item.get("command_fingerprint")
        if not fp:
            fp = job_command_fingerprint(
                item["step"], label, item["command"], item.get("rch_env", {})
            )
        out.append((label, fp))
    return out


def cmd_receipt_run(args: argparse.Namespace) -> int:
    store_dir = Path(args.store_dir)
    now_dt = parse_utc_iso(args.now) if args.now else utc_now()
    try:
        if args.show:
            data = load_run_file(store_dir, now=now_dt, check_expiry=not args.allow_expired)
            if data is None:
                return 1
            sys.stdout.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
            return 0
        with store_lock(store_dir):
            data = init_or_load_run_file(
                store_dir,
                commit=args.commit,
                tree=args.tree,
                check_script_blob=args.check_script_blob,
                toolchain=args.toolchain,
                target_triple=args.target_triple,
                fresh=args.fresh,
                now=now_dt,
            )
    except ValueError as exc:
        print(f"receipt-run: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return 0


def cmd_receipt_write(args: argparse.Namespace) -> int:
    command = json.loads(args.command_json)
    rch_env = json.loads(args.rch_env_json)
    log_bytes = Path(args.log_file).read_bytes()
    repeats = [d for d in (args.repeats_killed or []) if d]
    receipt = build_job_receipt(
        step=args.step,
        job_label=args.job_label,
        status=args.status,
        commit=args.commit,
        tree=args.tree,
        command=command,
        rch_env=rch_env,
        check_script_blob=args.check_script_blob,
        toolchain=args.toolchain,
        target_triple=args.target_triple,
        started=args.started,
        finished=args.finished,
        duration_secs=args.duration_secs,
        exit_code=args.exit_code,
        log_bytes=log_bytes,
        worker=args.worker or None,
        visit=args.visit,
        attempt=args.attempt,
        run_id=args.run_id or None,
        repeats_killed=repeats or None,
        rerun_reason=args.rerun_reason or None,
    )
    path = write_job_receipt(Path(args.store_dir), receipt, log_bytes)
    sys.stdout.write(
        json.dumps(
            {
                "receipt_path": str(path),
                "receipt_digest": receipt["receipt_digest"],
                "log_digest": receipt["log_digest"],
                "status": receipt["status"],
                "worker": receipt["worker"],
                "passed": receipt["passed"],
                "failed": receipt["failed"],
                "ignored": receipt["ignored"],
            },
            sort_keys=True,
        )
        + "\n"
    )
    return 0


def cmd_order_log(args: argparse.Namespace) -> int:
    """Order one test job's log in place; the log as it arrived stays beside it.

    Exit 0: every binary cargo named began and reported. Exit 3: one ended without a
    result. Exit 4: names and marks do not belong together. The log's last lines say which.
    """
    path = Path(args.log)
    received = path.read_bytes()
    text, unmatched, silent = order_test_log(received.decode("utf-8", errors="surrogateescape"))
    notes = [f"==== test binary not accounted for: {why}\n" for why in unmatched]
    notes += [f"==== test binary without a result: {name}\n" for name in silent]
    if notes and text and not text.endswith("\n"):
        text += "\n"
    ordered = (text + "".join(notes)).encode("utf-8", errors="surrogateescape")
    if ordered != received:
        path.with_name(path.name + ".received").write_bytes(received)
        tmp = path.with_name(f".tmp-{path.name}-{os.getpid()}")
        tmp.write_bytes(ordered)
        os.replace(tmp, path)
    return 4 if unmatched else 3 if silent else 0


def cmd_judge_inversions(args: argparse.Namespace) -> int:
    """Print one tab-separated `verdict test why` line per run of a conformance-mutation log.

    KILLED stands for the whole job. UNSETTLED comes first when rch has not confirmed the
    completion: then nothing passes, but a failure or a kill still counts.
    """
    whole = "conformance-mutation"
    log_bytes = Path(args.log).read_bytes()
    facts = recompute_log_facts(log_bytes, step=whole, job_label="")
    verdicts = facts["inversions"]
    if is_killed_run(args.exit_code, log_bytes):
        why = f"stopped (exit {args.exit_code}) or out of disk space"
        hid = what_a_kill_hid(whole, failures_a_kill_hid(whole, log_bytes))
        verdicts = [("KILLED", whole, f"{why}; {hid}" if hid else why)]
    elif facts["remote_exits"] and facts["remote_exits"] != [args.exit_code]:
        why = f"the command ended with exit {args.exit_code}, the remote one with {facts['remote_exits']}"
        verdicts = [("UNRUN", whole, why)]
    if facts["unsettled"]:
        verdicts = [("UNSETTLED", whole, "recover the existing rch wrapper before another run")] + [
            verdict for verdict in verdicts if verdict[0] in ("FAIL", "KILLED")
        ]
    for verdict in verdicts:
        print(*verdict, sep="\t")
    return 0


def cmd_kill_shows(args: argparse.Namespace) -> int:
    """Print what the log of a killed job already shows wrong, in words, or nothing (fa-eudr)."""
    print(what_a_kill_hid(args.step, failures_a_kill_hid(args.step, Path(args.log_file).read_bytes())))
    return 0


def cmd_note_rerun_lines(args: argparse.Namespace) -> int:
    """Print a `rerun_killed=` verdict-note line for each kill that a named repeat answered.

    What the killed run's log showed stands beside the reason (fa-eudr), which comes last
    because it is free text.
    """
    verified = json.loads(Path(args.verify_json).read_text(encoding="utf-8"))
    for item in verified.get("repeated_killed", []):
        showed = item.get("killed_run_showed") or []
        print(
            f"rerun_killed={item['step']}:{item['job_label']} old={item['killed_receipt']} "
            f"new={item['pass_receipt']}"
            + (f" killed_run_showed={json.dumps(showed, separators=(',', ':'))}" if showed else "")
            + f" reason={item['reason']}"
        )
    return 0


def cmd_receipt_killed(args: argparse.Namespace) -> int:
    """Exit 0 when a job of this label was killed on the commit, 1 when none was.

    The listing of a package goes by `test-list.<package>`: the package's whole test job
    already has the package's name.
    """
    store_root = receipts_store_root(Path(args.store_dir), args.tree)
    for receipt in load_receipts_from_dir(store_root / "receipts", recursive=True):
        label = receipt.get("job_label")
        if receipt.get("step") == "test-list":
            label = f"test-list.{label}"
        if label == args.job_label and (receipt.get("status"), receipt.get("tree")) == (
            "KILLED",
            args.tree,
        ):
            return 0
    return 1


def cmd_receipt_status(args: argparse.Namespace) -> int:
    store_root = receipts_store_root(Path(args.store_dir), args.tree)
    step_dir = store_root / "receipts" / _safe_filename_component(args.step)
    receipts = load_receipts_from_dir(step_dir)
    expected_jobs = _load_expected_jobs_file(Path(args.expected_jobs))
    now_dt = parse_utc_iso(args.now) if args.now else utc_now()
    ignore_before_dt = (
        parse_utc_iso(args.ignore_pass_before) if args.ignore_pass_before else None
    )
    test_list_text = (
        Path(args.test_list).read_text(encoding="utf-8", errors="replace")
        if args.test_list
        else None
    )
    merged = merge_job_receipts(
        receipts,
        logs_dir=store_root / "logs",
        expected_jobs=expected_jobs,
        expected_tree=args.tree,
        expected_toolchain=args.toolchain,
        expected_target_triple=args.target_triple,
        expected_check_blob=args.check_script_blob,
        expected_commit=args.commit or None,
        step=args.step,
        now=now_dt,
        fresh=args.fresh,
        active_run_id=args.active_run_id or None,
        ignore_pass_before=ignore_before_dt,
        test_list_text=test_list_text,
        refused_count=args.refused_count,
    )
    if args.write_log:
        Path(args.write_log).write_text(merged["joined_log"], encoding="utf-8")
    if args.pending_out:
        cur = update_step_cursor(store_root, args.step)
        ordered = order_jobs_from_cursor(
            [lbl for lbl, _ in expected_jobs],
            cur.get("last_attempted"),
            cur.get("tried_in_visit"),
        )
        if merged["damaged_receipts"]:
            # Whose result a damaged receipt held is not known, so no job is run in its place
            # and taken for it (fa-ep5k).
            pending = []
        elif args.fresh:
            pending = ordered
        else:
            missing_set = set(merged["missing_jobs"])
            pending = [lbl for lbl in ordered if lbl in missing_set]
        Path(args.pending_out).write_text(
            "\n".join(pending) + ("\n" if pending else ""), encoding="utf-8"
        )
    summary = {k: v for k, v in merged.items() if k != "joined_log"}
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    if merged["status"] == "PASS":
        return 0
    if merged["status"] == "FAIL":
        return 1
    return 2


def cmd_receipt_cursor(args: argparse.Namespace) -> int:
    store_root = receipts_store_root(Path(args.store_dir), args.tree)
    state = update_step_cursor(
        store_root,
        args.step,
        bump_visit=args.bump_visit,
        set_last=args.set_last,
        record_tried=args.record_tried,
        clear_tried=args.clear_tried,
    )
    sys.stdout.write(json.dumps(state, sort_keys=True) + "\n")
    return 0


def cmd_receipt_verify_dir(args: argparse.Namespace) -> int:
    """Verify every receipt and run.json kept inside a proof bundle's job-receipts directory.

    Recomputes every log digest, completion marker, inverse-mutation witness, and test
    count directly from the kept log bytes (never trusting the receipt's own counts).
    """
    bundle_dir = Path(args.receipts_root)
    errors: list[str] = []

    # Reject unexpected files inside job-receipts/.
    for path in sorted(bundle_dir.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(bundle_dir)
        parts = rel.parts
        if rel == Path("run.json"):
            continue
        if len(parts) == 2 and parts[0] == "logs" and path.suffix == ".log":
            continue
        if len(parts) == 3 and parts[0] == "receipts" and path.suffix == ".json":
            continue
        errors.append(f"unexpected file inside job-receipts: {rel}")

    run_path = bundle_dir / "run.json"
    active_run_id: str | None = None
    if run_path.is_file():
        try:
            run_data = load_run_file(bundle_dir)
            assert run_data is not None
            if args.commit and run_data.get("commit") != args.commit:
                errors.append(
                    f"run.json commit {run_data.get('commit')} != proof commit {args.commit}"
                )
            if run_data.get("tree") != args.tree:
                errors.append(
                    f"run.json tree {run_data.get('tree')} != proof tree {args.tree}"
                )
            if run_data.get("check_script_blob") != args.check_script_blob:
                errors.append("run.json check_script_blob != proof check_script_blob")
            if run_data.get("toolchain") != args.toolchain:
                errors.append("run.json toolchain != proof toolchain")
            if run_data.get("target_triple") != args.target_triple:
                errors.append("run.json target_triple != proof target_triple")
            active_run_id = run_data.get("active_run_id")
        except Exception as exc:
            errors.append(f"invalid run.json: {exc}")

    receipts = load_receipts_from_dir(bundle_dir / "receipts", recursive=True)
    logs_dir = bundle_dir / "logs"
    now_dt = parse_utc_iso(args.now) if args.now else utc_now()
    oldest_pass: str | None = None
    fail_seen = False
    killed_by_key: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    pass_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    step_windows: dict[str, dict[str, str]] = {}

    for rec in receipts:
        res = validate_job_receipt(
            rec,
            logs_dir=logs_dir,
            expected_tree=args.tree,
            expected_toolchain=args.toolchain,
            expected_target_triple=args.target_triple,
            expected_check_blob=args.check_script_blob,
            expected_commit=args.commit or None,
            now=now_dt,
        )
        if not res["ok"]:
            errors.append(res["error"] or f"job `{res['job_label']}` failed verification")
            continue
        step_name = rec["step"]
        win = step_windows.setdefault(
            step_name, {"earliest_started": rec["started"], "latest_finished": rec["finished"]}
        )
        if rec["started"] < win["earliest_started"]:
            win["earliest_started"] = rec["started"]
        if rec["finished"] > win["latest_finished"]:
            win["latest_finished"] = rec["finished"]
        key = (step_name, rec["job_label"])
        if res["status"] == "FAIL":
            fail_seen = True
        elif res["status"] == "KILLED":
            killed_by_key.setdefault(key, {})[rec["receipt_digest"]] = rec
        elif res["status"] == "PASS":
            if active_run_id is None or rec.get("run_id") == active_run_id:
                pass_by_key.setdefault(key, []).append(rec)
                fin = rec["finished"]
                if oldest_pass is None or fin < oldest_pass:
                    oldest_pass = fin

    repeated_killed: list[dict[str, str]] = []
    unrepeated_killed = False
    for key, k_map in sorted(killed_by_key.items()):
        step_name, job_label = key
        p_list = sorted(
            pass_by_key.get(key, []),
            key=lambda r: (r["finished"], r["receipt_digest"]),
        )
        for k_dig, k_rec in sorted(k_map.items()):
            repeater = next(
                (p for p in p_list if k_dig in p.get("repeats_killed", [])),
                None,
            )
            if repeater is None:
                unrepeated_killed = True
                errors.append(
                    f"job `{job_label}` ({step_name}): KILLED receipt {k_dig[:12]} has no named repeat PASS receipt"
                )
            else:
                # What the killed run's log showed, named beside the reason (fa-eudr). A log
                # that is not kept is an error of its own above, and shows nothing here.
                k_log = logs_dir / f"{k_rec['log_digest']}.log"
                repeated_killed.append(
                    {
                        "step": step_name,
                        "job_label": job_label,
                        "killed_receipt": k_dig,
                        "pass_receipt": repeater["receipt_digest"],
                        "reason": repeater["rerun_reason"],
                        "killed_run_showed": (
                            failures_a_kill_hid(step_name, k_log.read_bytes()) if k_log.is_file() else []
                        ),
                    }
                )
    for key, p_list in sorted(pass_by_key.items()):
        k_map = killed_by_key.get(key, {})
        for p in p_list:
            for k_dig in p.get("repeats_killed", []):
                if k_dig not in k_map:
                    errors.append(
                        f"job `{key[1]}` ({key[0]}): PASS receipt {p['receipt_digest'][:12]} names missing KILLED receipt {k_dig[:12]}"
                    )

    result = {
        "status": "FAIL" if (errors or fail_seen or unrepeated_killed) else "PASS",
        "receipt_count": len(receipts),
        "fail_seen": fail_seen,
        "unrepeated_killed": unrepeated_killed,
        "oldest_pass_receipt": oldest_pass or "none",
        "repeated_killed": repeated_killed,
        "step_windows": step_windows,
        "errors": sorted(set(errors)),
    }
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0 if result["status"] == "PASS" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Graham LPT test shard planner, set-cover verifier, and per-job receipts"
    )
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

    p_run = sub.add_parser("receipt-run", help="Initialize, load, or refresh a frozen run.json file")
    p_run.add_argument("--store-dir", required=True)
    p_run.add_argument("--show", action="store_true")
    p_run.add_argument("--fresh", action="store_true")
    p_run.add_argument("--allow-expired", action="store_true")
    p_run.add_argument("--now", default="")
    p_run.add_argument("--commit", default="")
    p_run.add_argument("--tree", default="")
    p_run.add_argument("--check-script-blob", default="")
    p_run.add_argument("--toolchain", default="")
    p_run.add_argument("--target-triple", default="")

    p_rw = sub.add_parser("receipt-write", help="Persist a verified per-job receipt and log")
    p_rw.add_argument("--store-dir", required=True)
    p_rw.add_argument("--step", required=True)
    p_rw.add_argument("--job-label", required=True)
    p_rw.add_argument("--status", required=True, choices=["PASS", "FAIL", "KILLED"])
    p_rw.add_argument("--commit", required=True)
    p_rw.add_argument("--tree", required=True)
    p_rw.add_argument("--command-json", required=True)
    p_rw.add_argument("--rch-env-json", required=True)
    p_rw.add_argument("--check-script-blob", required=True)
    p_rw.add_argument("--toolchain", required=True)
    p_rw.add_argument("--target-triple", required=True)
    p_rw.add_argument("--started", required=True)
    p_rw.add_argument("--finished", required=True)
    p_rw.add_argument("--duration-secs", required=True, type=int)
    p_rw.add_argument("--exit-code", required=True, type=int)
    p_rw.add_argument("--log-file", required=True)
    p_rw.add_argument("--worker", default="")
    p_rw.add_argument("--visit", type=int, default=None)
    p_rw.add_argument("--attempt", type=int, default=None)
    p_rw.add_argument("--run-id", default="")
    p_rw.add_argument("--repeats-killed", action="append", default=[])
    p_rw.add_argument("--rerun-reason", default="")

    p_ol = sub.add_parser("order-log", help="Put cargo's names in front of their binaries' results")
    p_ol.add_argument("--log", required=True)

    p_ji = sub.add_parser("judge-inversions", help="Judge the marked runs of a conformance-mutation log")
    p_ji.add_argument("--log", required=True)
    p_ji.add_argument("--exit-code", type=int, required=True)

    p_ks = sub.add_parser("kill-shows", help="What the log of a killed job already shows wrong")
    p_ks.add_argument("--step", required=True)
    p_ks.add_argument("--log-file", required=True)

    p_nr = sub.add_parser("note-rerun-lines", help="The verdict note's lines for repeated kills")
    p_nr.add_argument("--verify-json", required=True)

    p_rk = sub.add_parser("receipt-killed", help="Whether a job of this label was killed")
    p_rk.add_argument("--store-dir", required=True)
    p_rk.add_argument("--tree", required=True)
    p_rk.add_argument("--job-label", required=True)

    p_rs = sub.add_parser("receipt-status", help="Merge per-job receipts and emit status/queue/log")
    p_rs.add_argument("--store-dir", required=True)
    p_rs.add_argument("--step", required=True)
    p_rs.add_argument("--commit", default="")
    p_rs.add_argument("--tree", required=True)
    p_rs.add_argument("--toolchain", required=True)
    p_rs.add_argument("--target-triple", required=True)
    p_rs.add_argument("--check-script-blob", required=True)
    p_rs.add_argument("--expected-jobs", required=True)
    p_rs.add_argument("--now", default="")
    p_rs.add_argument("--fresh", action="store_true")
    p_rs.add_argument("--active-run-id", default="")
    p_rs.add_argument("--ignore-pass-before", default="")
    p_rs.add_argument("--test-list", default="")
    p_rs.add_argument("--refused-count", type=int, default=0)
    p_rs.add_argument("--write-log", default="")
    p_rs.add_argument("--pending-out", default="")

    p_rc = sub.add_parser("receipt-cursor", help="Read or advance wrap-around visit cursor")
    p_rc.add_argument("--store-dir", required=True)
    p_rc.add_argument("--tree", default="")
    p_rc.add_argument("--step", required=True)
    p_rc.add_argument("--bump-visit", action="store_true")
    p_rc.add_argument("--set-last", default=None)
    p_rc.add_argument("--record-tried", default=None)
    p_rc.add_argument("--clear-tried", action="store_true")

    p_rv = sub.add_parser("receipt-verify-dir", help="Verify retained job-receipts inside a proof")
    p_rv.add_argument("--receipts-root", required=True)
    p_rv.add_argument("--commit", default="")
    p_rv.add_argument("--tree", required=True)
    p_rv.add_argument("--toolchain", required=True)
    p_rv.add_argument("--target-triple", required=True)
    p_rv.add_argument("--check-script-blob", required=True)
    p_rv.add_argument("--now", default="")

    args = parser.parse_args(argv)
    if args.cmd == "plan":
        return cmd_plan(args)
    if args.cmd == "verify-cover":
        return cmd_verify_cover(args)
    if args.cmd == "receipt-run":
        return cmd_receipt_run(args)
    if args.cmd == "receipt-write":
        return cmd_receipt_write(args)
    if args.cmd == "order-log":
        return cmd_order_log(args)
    if args.cmd == "judge-inversions":
        return cmd_judge_inversions(args)
    if args.cmd == "kill-shows":
        return cmd_kill_shows(args)
    if args.cmd == "note-rerun-lines":
        return cmd_note_rerun_lines(args)
    if args.cmd == "receipt-killed":
        return cmd_receipt_killed(args)
    if args.cmd == "receipt-status":
        return cmd_receipt_status(args)
    if args.cmd == "receipt-cursor":
        return cmd_receipt_cursor(args)
    return cmd_receipt_verify_dir(args)


if __name__ == "__main__":
    raise SystemExit(main())
