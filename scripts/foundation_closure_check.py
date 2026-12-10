#!/usr/bin/env python3
"""Total-order foundation-closure qualification harness (bead fa-r8zg.4).

Checks in one structured JSON verdict:
  1. Single shared-type identity across production postures (|asupersync IDs| == 1,
     |fgdb-types IDs| == 1, |fnx-classes IDs| == 1) via `foundation_check.py`.
  2. Exact Git revision parity between `franken-stack.lock`, `Cargo.lock`, and
     workspace `Cargo.toml`.
  3. Zero RUSTSEC advisories and zero yanked crates from `cargo deny --locked
     check advisories --format json`, with reverse dependency attribution back to
     the owning foundation crate in `Cargo.lock`.

Usage:
  python3 -B scripts/foundation_closure_check.py [--repo DIR] [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from collections import deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _load_foundation_check():
    spec = importlib.util.spec_from_file_location(
        "foundation_check", ROOT / "scripts" / "foundation_check.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _reverse_dep_owners(
    cargo_lock: dict[str, Any], foundation_prefixes: tuple[str, ...]
) -> dict[str, list[str]]:
    """Map each package name in Cargo.lock to the foundation packages that reach it."""
    rev_adj: dict[str, set[str]] = {}
    for pkg in cargo_lock.get("package", []):
        src = pkg["name"]
        for dep in pkg.get("dependencies", []):
            dep_name = dep.split()[0]
            rev_adj.setdefault(dep_name, set()).add(src)

    cache: dict[str, list[str]] = {}

    def owners_of(target: str) -> list[str]:
        if target in cache:
            return cache[target]
        seen = {target}
        q = deque([target])
        found: set[str] = set()
        while q:
            cur = q.popleft()
            for parent in rev_adj.get(cur, ()):
                if any(parent == p or parent.startswith(p + "-") for p in foundation_prefixes):
                    found.add(parent)
                if parent not in seen:
                    seen.add(parent)
                    q.append(parent)
        cache[target] = sorted(found)
        return cache[target]

    return {pkg["name"]: owners_of(pkg["name"]) for pkg in cargo_lock.get("package", [])}


def parse_deny_advisories_ndjson(
    ndjson_text: str, cargo_lock: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse `cargo deny check advisories --format json` NDJSON output."""
    advisories: list[dict[str, Any]] = []
    yanked: list[dict[str, Any]] = []
    owners = _reverse_dep_owners(
        cargo_lock, ("fastmcp", "asupersync", "fgdb", "fnx", "fsym")
    )
    for raw_line in ndjson_text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("type") != "diagnostic":
            continue
        fields = obj.get("fields", {})
        if fields.get("severity") != "error":
            continue
        code = fields.get("code", "")
        advisory = fields.get("advisory")
        graphs = fields.get("graphs") or []
        crate_name = ""
        crate_version = ""
        if graphs and isinstance(graphs[0], dict):
            krate = graphs[0].get("Krate") if isinstance(graphs[0].get("Krate"), dict) else graphs[0]
            crate_name = str(krate.get("name", ""))
            crate_version = str(krate.get("version", ""))
        if not crate_name:
            for lbl in fields.get("labels") or []:
                span = lbl.get("span", "")
                parts = span.split()
                if len(parts) >= 2:
                    crate_name, crate_version = parts[0], parts[1]
                    break
        if not crate_name:
            m = re.search(r"crate `([^`\s]+)\s+([^`]+)`", fields.get("message", ""))
            if m:
                crate_name, crate_version = m.group(1), m.group(2)
        if code == "yanked" or "yanked" in fields.get("message", "").lower():
            yanked.append(
                {
                    "crate": crate_name,
                    "version": crate_version,
                    "message": fields.get("message", ""),
                    "foundation_owners": owners.get(crate_name, []),
                }
            )
        elif advisory or code in ("vulnerability", "unmaintained", "unsound", "notice"):
            adv_id = advisory.get("id", code) if isinstance(advisory, dict) else code
            if not crate_name and isinstance(advisory, dict):
                crate_name = str(advisory.get("package", ""))
            advisories.append(
                {
                    "id": adv_id,
                    "crate": crate_name,
                    "version": crate_version,
                    "message": fields.get("message", ""),
                    "foundation_owners": owners.get(crate_name, []),
                }
            )
    return advisories, yanked


def check_stack_lock_parity(
    policy: dict[str, Any], cargo_lock: dict[str, Any], cargo_toml_text: str | None = None
) -> list[str]:
    """Verify every git foundation in franken-stack.lock matches Cargo.lock (and Cargo.toml)."""
    errors: list[str] = []
    lock_packages = cargo_lock.get("package", [])
    for f in policy.get("foundation", []):
        source = f.get("source", "")
        if not source.startswith("git+"):
            continue
        expected_rev = f["rev"]
        name = f["name"]
        patterns = f.get("package_patterns", [name])
        matched = []
        for pkg in lock_packages:
            pname = pkg["name"]
            if any(
                (pname == pat)
                or (pat.endswith("*") and pname.startswith(pat[:-1]))
                for pat in patterns
            ):
                matched.append(pkg)
        if not matched:
            errors.append(
                f"{name}: franken-stack.lock rev {expected_rev} has no matching Cargo.lock package"
            )
            continue
        for pkg in matched:
            pkg_src = pkg.get("source", "")
            if not pkg_src.startswith("git+"):
                errors.append(
                    f"{pkg['name']}: expected git source rev {expected_rev}, found {pkg_src!r}"
                )
                continue
            actual_rev = pkg_src.rsplit("#", 1)[-1]
            if actual_rev != expected_rev:
                errors.append(
                    f"{pkg['name']}: Cargo.lock rev {actual_rev} != franken-stack.lock rev {expected_rev}"
                )
        if cargo_toml_text is not None:
            repo_tail = source.removeprefix("git+").rstrip("/").rsplit("/", 1)[-1]
            for m in re.finditer(
                rf'{re.escape(repo_tail)}[^"\n]*"[^}}\n]*rev\s*=\s*"([0-9a-f]{{7,40}})"',
                cargo_toml_text,
            ):
                toml_rev = m.group(1)
                if toml_rev != expected_rev:
                    errors.append(
                        f"{name}: Cargo.toml rev {toml_rev} != franken-stack.lock rev {expected_rev}"
                    )
    return errors


def evaluate_closure(
    policy: dict[str, Any],
    metadata: dict[str, Any],
    cargo_lock: dict[str, Any],
    cargo_lock_bytes: bytes,
    trees: dict[str, str],
    license_policy: dict[str, Any],
    deny_ndjson: str,
    cargo_toml_text: str | None = None,
    deny_exit_code: int = 0,
) -> dict[str, Any]:
    fc = _load_foundation_check()
    failures: list[str] = []
    try:
        fc_failures, _ = fc.check(policy, metadata, cargo_lock, trees, license_policy)
        failures.extend(fc_failures)
    except fc.Invalid as err:
        failures.append(str(err))

    packages = {p["id"]: p for p in metadata.get("packages", [])}
    asupersync_ids = sorted(
        pid for pid, p in packages.items() if p.get("name") == "asupersync"
    )
    if len(asupersync_ids) != 1:
        failures.append(
            f"asupersync single-Cx violation: expected 1 package ID, found {len(asupersync_ids)}: {asupersync_ids}"
        )

    parity_errors = check_stack_lock_parity(policy, cargo_lock, cargo_toml_text)
    failures.extend(parity_errors)

    advisories, yanked = parse_deny_advisories_ndjson(deny_ndjson, cargo_lock)
    for adv in advisories:
        failures.append(
            f"advisory {adv['id']} on {adv['crate']} {adv['version']} (owners={adv['foundation_owners']})"
        )
    for y in yanked:
        failures.append(
            f"yanked crate {y['crate']} {y['version']} (owners={y['foundation_owners']})"
        )
    if deny_exit_code != 0 and not advisories and not yanked:
        failures.append(
            f"cargo deny exited {deny_exit_code} without structured advisory/yanked diagnostics (fail-closed)"
        )

    failures = list(dict.fromkeys(failures))
    return {
        "event": "foundation_closure_check",
        "status": "PASS" if not failures else "FAIL",
        "asupersync_ids": asupersync_ids,
        "stack_lock_match": len(parity_errors) == 0,
        "lock_digest": hashlib.sha256(cargo_lock_bytes).hexdigest(),
        "advisory_count": len(advisories),
        "yanked_count": len(yanked),
        "advisories": advisories,
        "yanked_crates": yanked,
        "failures": failures,
    }


def collect_live_report(repo: Path) -> dict[str, Any]:
    policy = tomllib.loads((repo / "franken-stack.lock").read_text(encoding="utf-8"))
    lock_bytes = (repo / "Cargo.lock").read_bytes()
    cargo_lock = tomllib.loads(lock_bytes.decode("utf-8"))
    license_policy = tomllib.loads((repo / "deny.toml").read_text(encoding="utf-8"))
    cargo_toml_text = (repo / "Cargo.toml").read_text(encoding="utf-8")

    host_line = subprocess.check_output(["rustc", "-vV"], cwd=repo, text=True)
    host = next(
        line.split(":", 1)[1].strip()
        for line in host_line.splitlines()
        if line.startswith("host:")
    )
    meta_out = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", host],
        cwd=repo,
        text=True,
    )
    metadata = json.loads(meta_out)
    trees: dict[str, str] = {}
    for posture in policy["production_gate"]["postures"]:
        trees[posture] = subprocess.check_output(
            [
                "cargo",
                "tree",
                "--locked",
                "-p",
                posture,
                "--edges",
                "normal,build",
                "--target",
                host,
                "--prefix",
                "none",
                "--color",
                "never",
                "--format",
                "{p}|{f}",
            ],
            cwd=repo,
            text=True,
        )

    deny_proc = subprocess.run(
        ["cargo", "deny", "--format", "json", "--locked", "check", "advisories"],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    deny_ndjson = deny_proc.stdout + "\n" + deny_proc.stderr
    return evaluate_closure(
        policy=policy,
        metadata=metadata,
        cargo_lock=cargo_lock,
        cargo_lock_bytes=lock_bytes,
        trees=trees,
        license_policy=license_policy,
        deny_ndjson=deny_ndjson,
        cargo_toml_text=cargo_toml_text,
        deny_exit_code=deny_proc.returncode,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Foundation-closure qualification harness")
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = collect_live_report(Path(args.repo))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"foundation-closure: {report['status']} "
            f"(asupersync_ids={len(report['asupersync_ids'])}, "
            f"stack_lock_match={report['stack_lock_match']}, "
            f"advisories={report['advisory_count']}, "
            f"yanked={report['yanked_count']})"
        )
        for fail in report["failures"]:
            print(f"FAIL foundation-closure — {fail}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
