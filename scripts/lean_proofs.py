#!/usr/bin/env python3
"""Execute the Lean 4 formal proof build, kernel axiom audit, and witness check (fa-09q8)."""

import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEAN_DIR = ROOT / "formal" / "lean"
SRC_DIR = LEAN_DIR / "FrankenAccounting"
MANIFEST_PATH = ROOT / "evidence" / "lean" / "franken_accounting_v1.toml"
FORBIDDEN_AXIOMS = {"sorryAx", "Classical.choice", "Lean.ofReduceBool", "Lean.trustCompiler"}

THEOREM_RE = re.compile(r"^(?!private\s+)theorem\s+([A-Za-z0-9_']+)\b", re.M)
NAMESPACE_RE = re.compile(r"^namespace\s+([A-Za-z0-9_.]+)\s*$", re.M)
END_NS_RE = re.compile(r"^end\s+([A-Za-z0-9_.]+)\s*$", re.M)


def find_lake() -> Path | None:
    found = shutil.which("lake")
    if found:
        return Path(found)
    elan = Path.home() / ".elan" / "bin" / "lake"
    return elan if elan.is_file() else None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def discover_theorems() -> list[tuple[str, str]]:
    """Return sorted list of (fully_qualified_name, module_name) from formal/lean/FrankenAccounting/*.lean."""
    found: list[tuple[str, str]] = []
    for path in sorted(SRC_DIR.glob("*.lean")):
        module = f"FrankenAccounting.{path.stem}"
        ns_stack: list[str] = []
        for raw_line in path.read_text().splitlines():
            line = raw_line.strip()
            m_ns = NAMESPACE_RE.match(line)
            if m_ns:
                ns_stack.append(m_ns.group(1))
                continue
            m_end = END_NS_RE.match(line)
            if m_end and ns_stack and ns_stack[-1] == m_end.group(1):
                ns_stack.pop()
                continue
            m_thm = THEOREM_RE.match(line)
            if m_thm:
                prefix = ".".join(ns_stack)
                fq = f"{prefix}.{m_thm.group(1)}" if prefix else m_thm.group(1)
                found.append((fq, module))
    return found


def check_no_sorry_in_sources() -> None:
    for path in sorted(SRC_DIR.glob("*.lean")):
        text = path.read_text()
        if re.search(r"\b(sorry|admit)\b", text):
            raise ValueError(f"{path.relative_to(ROOT)} contains forbidden sorry/admit token")


def deterministic_olean_tar_sha256() -> str:
    lib_dir = LEAN_DIR / ".lake" / "build" / "lib"
    oleans = sorted(lib_dir.rglob("*.olean"))
    if not oleans:
        raise ValueError(f"no .olean outputs found under {lib_dir}")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for path in oleans:
            rel = path.relative_to(lib_dir).as_posix()
            data = path.read_bytes()
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return sha256_bytes(buf.getvalue())


def query_kernel_axioms(lake: Path, theorems: list[tuple[str, str]]) -> dict[str, list[str]]:
    script_lines = ["import FrankenAccounting"]
    for fq, _mod in theorems:
        script_lines.append(f"#print axioms {fq}")
    script = "\n".join(script_lines) + "\n"
    proc = subprocess.run(
        [str(lake), "env", "lean", "--stdin"],
        cwd=LEAN_DIR,
        input=script,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"lean kernel axiom check failed (exit {proc.returncode}): {proc.stdout}\n{proc.stderr}")
    output = proc.stdout
    axioms_map: dict[str, list[str]] = {}
    # Parse both single-line and multi-line `#print axioms` responses.
    no_ax = re.compile(r"^'([^']+)' does not depend on any axioms$", re.M)
    for m in no_ax.finditer(output):
        axioms_map[m.group(1)] = []
    dep_ax = re.compile(r"^'([^']+)' depends on axioms:\s*\[([^\]]+)\]", re.M | re.S)
    for m in dep_ax.finditer(output):
        name = m.group(1)
        items = [tok.strip() for tok in m.group(2).split(",") if tok.strip()]
        axioms_map[name] = items
    for fq, _mod in theorems:
        if fq not in axioms_map:
            raise ValueError(f"kernel did not report axioms for `{fq}`")
        bad = sorted(set(axioms_map[fq]) & FORBIDDEN_AXIOMS)
        if bad:
            raise ValueError(f"theorem `{fq}` depends on forbidden axiom(s): {bad}")
    return axioms_map


def run_planted_period_negative(lake: Path) -> None:
    """Plant a non-case-bound Locked -> Open edge in a scratch copy of Period.lean and verify Lean rejects the proof."""
    period_src = (SRC_DIR / "Period.lean").read_text()
    marker = "  | reopenLockedToOpen : StepWithPolicy true .Locked .Open"
    if marker not in period_src:
        raise ValueError("Period.lean missing expected reopenLockedToOpen constructor")
    mutated = period_src.replace(
        marker,
        "  | reopenLockedToOpen : StepWithPolicy false .Locked .Open",
        1,
    )
    with tempfile.TemporaryDirectory(prefix="fa-lean-neg-") as td:
        neg_file = Path(td) / "PeriodNeg.lean"
        neg_file.write_text(mutated)
        proc = subprocess.run(
            [str(lake), "env", "lean", "-DautoImplicit=false", str(neg_file)],
            cwd=LEAN_DIR,
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
        if proc.returncode == 0:
            raise ValueError(
                "planted negative failed: adding non-case-bound Locked -> Open still typechecked Period.lean!"
            )
        combined = f"{proc.stdout}\n{proc.stderr}"
        proof_error_markers = (
            "unsolved goals",
            "type mismatch",
            "contradiction",
            "tactic 'cases' failed",
            "tactic 'assumption' failed",
            "no goals",
        )
        if "error:" not in combined or not any(m in combined for m in proof_error_markers):
            raise ValueError(
                "planted negative exited nonzero for an unexpected reason (not a Lean proof failure): "
                f"{combined.strip()[:400]}"
            )


def render_manifest(
    lean_version: str,
    git_commit: str,
    lake_manifest_sha256: str,
    olean_tar_sha256: str,
    theorems: list[tuple[str, str]],
    axioms_map: dict[str, list[str]],
) -> str:
    lines = [
        "# Work-witness manifest for FA-ART-LEAN-01: Lean 4 constructive kernel proofs",
        "# across all 7 FrankenAccounting modules (fa-09q8, fa-vtzt). Every theorem's",
        "# axioms are queried directly from Lean's kernel via `#print axioms`.",
        "schema_version = 1",
        'artifact_id = "FA-ART-LEAN-01"',
        'kind = "lean"',
        'produced_by = "cargo test -p fa-money --test formal_anchors theorem_inventory_matches_proof_lanes"',
        f'git_commit = "{git_commit}"',
        f'lean_version = "{lean_version}"',
        f'lake_manifest_sha256 = "{lake_manifest_sha256}"',
        f'olean_tar_sha256 = "{olean_tar_sha256}"',
        "",
    ]
    for fq, module in theorems:
        axs = axioms_map[fq]
        ax_list = ", ".join(f'"{a}"' for a in axs)
        lines.extend([
            "[[theorem_inventory]]",
            f'name = "{fq}"',
            f'module = "{module}"',
            "sorry_count = 0",
            f"axioms_used = [{ax_list}]",
            "",
        ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-manifest", action="store_true", help="Write evidence/lean/franken_accounting_v1.toml")
    args = parser.parse_args()

    lake = find_lake()
    if lake is None:
        print("UNRUN lean-proofs requires Lean 4 / lake (install via elan)")
        print("FAIL lean-proofs could not start Lean 4 toolchain")
        return 2

    check_no_sorry_in_sources()

    build = subprocess.run(
        [str(lake), "build"],
        cwd=LEAN_DIR,
        text=True,
        capture_output=True,
        timeout=300,
        check=False,
    )
    if build.returncode != 0:
        raise ValueError(f"lake build failed (exit {build.returncode}): {build.stdout}\n{build.stderr}")

    ver_proc = subprocess.run(
        [str(lake), "env", "lean", "--version"],
        cwd=LEAN_DIR,
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )
    lean_version = ver_proc.stdout.splitlines()[0].strip()

    lake_manifest = LEAN_DIR / "lake-manifest.json"
    if not lake_manifest.is_file():
        raise ValueError(f"missing {lake_manifest}")
    lake_manifest_sha256 = sha256_bytes(lake_manifest.read_bytes())
    olean_tar_sha256 = deterministic_olean_tar_sha256()

    theorems = discover_theorems()
    if not theorems:
        raise ValueError("no Lean theorems discovered under formal/lean/FrankenAccounting")
    axioms_map = query_kernel_axioms(lake, theorems)
    run_planted_period_negative(lake)

    git_commit = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
    ).strip()

    if args.write_manifest:
        MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
        content = render_manifest(
            lean_version, git_commit, lake_manifest_sha256, olean_tar_sha256, theorems, axioms_map
        )
        MANIFEST_PATH.write_text(content)
        compact = [
            f"{fq}:{mod}:0:{'|'.join(axioms_map[fq])}"
            for fq, mod in theorems
        ]
        b3 = subprocess.check_output(["b3sum", "--no-names", str(MANIFEST_PATH)], text=True).strip()
        print(f"WROTE {MANIFEST_PATH.relative_to(ROOT)} ({len(theorems)} theorems)")
        print(f"manifest_blake3 = \"{b3}\"")
        print(f"git_commit = \"{git_commit}\"")
        print(f"lean_version = \"{lean_version}\"")
        print(f"lake_manifest_sha256 = \"{lake_manifest_sha256}\"")
        print(f"olean_tar_sha256 = \"{olean_tar_sha256}\"")
        print(f"theorem_count = {len(compact)}")
        return 0

    if not MANIFEST_PATH.is_file():
        raise ValueError(f"missing Lean witness manifest {MANIFEST_PATH.relative_to(ROOT)}; run with --write-manifest")

    import tomllib
    manifest = tomllib.loads(MANIFEST_PATH.read_text())
    if manifest.get("lake_manifest_sha256") != lake_manifest_sha256:
        raise ValueError(
            f"lake_manifest_sha256 drift: manifest={manifest.get('lake_manifest_sha256')} actual={lake_manifest_sha256}"
        )
    if manifest.get("olean_tar_sha256") != olean_tar_sha256:
        raise ValueError(
            f"olean_tar_sha256 drift: manifest={manifest.get('olean_tar_sha256')} actual={olean_tar_sha256}"
        )
    expected_rows = [
        {
            "name": fq,
            "module": mod,
            "sorry_count": 0,
            "axioms_used": axioms_map[fq],
        }
        for fq, mod in theorems
    ]
    if manifest.get("theorem_inventory") != expected_rows:
        raise ValueError("theorem_inventory in evidence/lean/franken_accounting_v1.toml diverges from live Lean kernel")

    print(
        f"PASS scripts/check.sh::lean-build ({len(theorems)} constructive theorems, "
        f"0 sorry, 0 Classical.choice, planted Locked->Open rejected)"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as err:
        print(f"FAIL lean-proofs {err}")
        sys.exit(1)
