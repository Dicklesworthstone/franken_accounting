#!/usr/bin/env python3
"""Total-order foundation-closure qualification harness (bead fa-r8zg.4).

Checks in one structured JSON verdict:
  1. Single shared-type identity across production postures (|asupersync IDs| == 1,
     |fgdb-types IDs| == 1, |fnx-classes IDs| == 1) via `foundation_check.py`.
  2. Exact Git revision parity across both locks, the workspace manifest
     (including the Cx patch) and the foundation capability registry.
  3. All four groups of `cargo deny --locked --format json check`, with
     advisory and yank attribution back to owning foundation crates.

Usage:
  python3 -B scripts/foundation_closure_check.py [--repo DIR] [--json]
"""

from __future__ import annotations

import argparse
import fnmatch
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


def parse_deny_report(ndjson_text: str, cargo_lock: dict[str, Any]):
    """Require positive completion evidence even when the process exits zero."""
    failures = []
    summaries = []
    advisories: list[dict[str, Any]] = []
    yanked: list[dict[str, Any]] = []
    owners = _reverse_dep_owners(
        cargo_lock, ("fastmcp", "asupersync", "fgdb", "fnx", "fsym")
    )
    for number, raw_line in enumerate(ndjson_text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            failures.append(f"cargo deny line {number}: invalid JSON: {line[:250]}")
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("fields"), dict):
            failures.append(f"cargo deny line {number}: missing fields")
            continue
        fields = obj["fields"]
        if obj.get("type") == "summary":
            summaries.append(fields)
            continue
        if obj.get("type") == "log":
            if fields.get("level") == "ERROR":
                failures.append(f"cargo deny: {fields.get('message')}")
            continue
        if obj.get("type") != "diagnostic" or not fields.get("severity"):
            failures.append(f"cargo deny line {number}: unknown record")
            continue
        code = fields.get("code", "")
        advisory = fields.get("advisory")
        if fields["severity"] != "error" and not advisory and code != "yanked":
            continue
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
        else:
            failures.append(f"cargo deny {code}: {fields.get('message', '')}")
    if len(summaries) != 1:
        failures.append(f"cargo deny: expected one complete summary, found {len(summaries)}")
    else:
        for group in ("advisories", "bans", "licenses", "sources"):
            counts = summaries[0].get(group)
            errors = counts.get("errors") if isinstance(counts, dict) else None
            if type(errors) is not int or errors < 0:
                failures.append(f"cargo deny: missing or invalid {group} error count")
            elif errors:
                failures.append(f"cargo deny: {group} reported {errors} errors")
    return advisories, yanked, failures


def check_stack_lock_parity(
    policy: dict[str, Any], cargo_lock: dict[str, Any], cargo_toml_text: str,
    registry: dict[str, Any],
) -> list[str]:
    """Resolve package names independently of TOML formatting and key order."""
    errors: list[str] = []
    rows = [f for f in policy["foundation"] if f["source"].startswith("git+")]
    revisions = {f["name"]: f["rev"] for f in rows}
    if not rows or len(revisions) != len(rows):
        errors.append("franken-stack.lock: missing or duplicate Git foundations")
    registered = registry.get("revisions", {})
    for name in sorted(revisions.keys() | registered.keys()):
        if name not in revisions or revisions[name] != registered.get(name):
            errors.append(
                f"{name}: foundation_dependencies.toml rev {registered.get(name)} "
                f"!= franken-stack.lock rev {revisions.get(name)}"
            )
    if not registry.get("capability"):
        errors.append("foundation_dependencies.toml: missing capability rows")
    names = {f["name"] for f in policy["foundation"]}
    for row in registry.get("capability", []):
        if row["foundation"] not in names:
            errors.append(f"foundation_dependencies.toml: unknown foundation {row['foundation']}")

    def owner(package):
        return next((f for f in rows if any(fnmatch.fnmatchcase(package, p)
                                            for p in f["package_patterns"])), None)

    locked = set()
    for pkg in cargo_lock["package"]:
        name, source = pkg["name"], pkg.get("source", "")
        f = owner(name)
        if not f:
            if source.startswith("git+"):
                errors.append(f"{name}: unregistered Git source in Cargo.lock")
            continue
        locked.add(f["name"])
        rev = f["rev"]
        origin, _, suffix = source.partition("?")
        if origin.removesuffix(".git") != f["source"].removesuffix(".git") or suffix != f"rev={rev}#{rev}":
            errors.append(f"{name}: Cargo.lock source {source} != {f['source']} rev {rev}")
    for name in sorted(revisions.keys() - locked):
        errors.append(f"{name}: no matching Cargo.lock package for rev {revisions[name]}")

    manifest = tomllib.loads(cargo_toml_text)
    deps = manifest.get("workspace", {}).get("dependencies", {})
    patch = manifest.get("patch", {}).get("crates-io", {})
    if "asupersync" not in patch or "asupersync" not in deps:
        errors.append("Cargo.toml: asupersync requires both a workspace pin and a crates.io patch")
    declared = set()
    for section, entries in (("workspace.dependencies", deps), ("patch.crates-io", patch)):
        for alias, spec in entries.items():
            spec = spec if isinstance(spec, dict) else {}
            name = spec.get("package", alias)
            f = owner(name)
            if not f:
                if "git" in spec:
                    errors.append(f"Cargo.toml {section}: unregistered Git dependency {name}")
                continue
            source = "git+" + spec.get("git", "").removesuffix(".git")
            if source != f["source"].removesuffix(".git") or spec.get("rev") != f["rev"]:
                errors.append(f"Cargo.toml {section} {name}: {source} rev {spec.get('rev')} "
                              f"!= {f['source']} rev {f['rev']}")
            if section == "workspace.dependencies":
                declared.add((source, spec.get("rev")))
    # Transitive siblings such as fmd-math share the direct repository pin.
    for f in rows:
        if (f["source"].removesuffix(".git"), f["rev"]) not in declared:
            errors.append(f"Cargo.toml: missing workspace pin for {f['name']} at {f['rev']}")
    return errors


def evaluate_closure(
    policy: dict[str, Any],
    metadata: dict[str, Any],
    cargo_lock: dict[str, Any],
    cargo_lock_bytes: bytes,
    trees: dict[str, str],
    license_policy: dict[str, Any],
    deny_ndjson: str,
    *,
    cargo_toml_text: str,
    registry: dict[str, Any],
    deny_exit_code: int,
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

    parity_errors = check_stack_lock_parity(policy, cargo_lock, cargo_toml_text, registry)
    failures.extend(parity_errors)

    advisories, yanked, deny_errors = parse_deny_report(deny_ndjson, cargo_lock)
    failures.extend(deny_errors)
    for adv in advisories:
        failures.append(
            f"advisory {adv['id']} on {adv['crate']} {adv['version']} (owners={adv['foundation_owners']})"
        )
    for y in yanked:
        failures.append(
            f"yanked crate {y['crate']} {y['version']} (owners={y['foundation_owners']})"
        )
    if deny_exit_code != 0:
        failures.append(f"cargo deny exited {deny_exit_code} (fail-closed)")

    failures = list(dict.fromkeys(failures))
    return {
        "event": "foundation_closure_check",
        "status": "PASS" if not failures else "FAIL",
        "asupersync_ids": asupersync_ids,
        "stack_lock_match": len(parity_errors) == 0,
        "lock_digest": hashlib.sha256(cargo_lock_bytes).hexdigest(),
        "deny_exit_code": deny_exit_code,
        "advisory_count": len(advisories),
        "yanked_count": len(yanked),
        "advisories": advisories,
        "yanked_crates": yanked,
        "failures": failures,
    }


def collect_live_report(repo: Path, receipts: Path) -> dict[str, Any]:
    policy = tomllib.loads((repo / "franken-stack.lock").read_text(encoding="utf-8"))
    lock_bytes = (repo / "Cargo.lock").read_bytes()
    cargo_lock = tomllib.loads(lock_bytes.decode("utf-8"))
    license_policy = tomllib.loads((repo / "deny.toml").read_text(encoding="utf-8"))
    cargo_toml_text = (repo / "Cargo.toml").read_text(encoding="utf-8")
    registry = tomllib.loads((repo / "registries/foundation_dependencies.toml").read_text())
    # Consume the ordinary gate's unfiltered metadata and separate per-posture
    # trees. Never substitute a workspace-wide feature union or stale receipts.
    foundation = subprocess.run(
        ["bash", "scripts/check-forbidden-deps.sh", str(receipts)],
        cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    (receipts / "foundations.log").write_text(foundation.stdout)
    deny_proc = subprocess.run(
        ["cargo", "deny", "--locked", "--format", "json", "check"],
        cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    (receipts / "deny.ndjson").write_text(deny_proc.stdout)
    metadata = json.loads((receipts / "metadata.json").read_text())
    trees = {p: (receipts / f"{p}.tree").read_text() for p in policy["production_gate"]["postures"]}
    report = evaluate_closure(
        policy=policy,
        metadata=metadata,
        cargo_lock=cargo_lock,
        cargo_lock_bytes=lock_bytes,
        trees=trees,
        license_policy=license_policy,
        deny_ndjson=deny_proc.stdout,
        cargo_toml_text=cargo_toml_text,
        registry=registry,
        deny_exit_code=deny_proc.returncode,
    )
    report["foundations_exit_code"] = foundation.returncode
    if foundation.returncode:
        report["failures"].append(f"check-forbidden-deps.sh exited {foundation.returncode}")
    if (repo / "Cargo.lock").read_bytes() != lock_bytes:
        report["failures"].append("Cargo.lock changed during qualification")
    if report["failures"]:
        report["status"] = "FAIL"
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Foundation-closure qualification harness")
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--receipts-dir", type=Path, help="Parent directory for fresh Cargo receipts")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    receipts = Path(tempfile.mkdtemp(prefix="fa-closure-", dir=args.receipts_dir)).resolve()
    try:
        report = collect_live_report(Path(args.repo).resolve(), receipts)
    except (OSError, ValueError, KeyError, TypeError) as err:
        report = {"event": "foundation_closure_check", "status": "UNRUN",
                  "failures": [f"incomplete evidence: {err}"]}
    report["receipts"] = str(receipts)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"foundation-closure: {report['status']} (receipts: {receipts})")
        if "asupersync_ids" in report:
            print(f"asupersync_ids={len(report['asupersync_ids'])}, "
                  f"stack_lock_match={report['stack_lock_match']}, "
                  f"advisories={report['advisory_count']}, yanked={report['yanked_count']}")
        for fail in report["failures"]:
            print(f"FAIL foundation-closure — {fail}")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
