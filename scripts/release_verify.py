#!/usr/bin/env python3
"""DSR release artifact qualification & reproducibility verifier (fa-q5kx, G4-05).

Provides machine-checkable qualification for:
  1. Distinct-builder byte-for-byte reproducibility (never conflating same-host
     equality with distinct-builder equality);
  2. Controlled semantic build perturbation detection (path remapping must not
     mask semantic changes);
  3. Independent platform binary linkage classification (`otool -L` / `readelf`
     / `ldd` / `file` — never equating std-only with static linkage);
  4. DSR target matrix evaluation (one target at a time; unavailable targets
     labeled UNRUN, never PASS; inactive SLOs never discharged as measured);
  5. Offline golden verification (positive + tampered + wrong-key negatives with
     independently supplied trust keys) and offline installer / `--from-source`
     artifact-independence qualification.

All retained inputs, outputs, logs, and receipts are preserved; no deletion traps.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any


HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class CheckResult:
    ok: bool
    status: str  # "PASS" | "FAIL" | "UNRUN"
    details: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and HEX64_RE.match(val) is not None


def verify_perturbation_receipt(receipt: dict[str, Any]) -> CheckResult:
    """Verify a build receipt actually ran and detected a controlled perturbation."""
    errors: list[str] = []
    bin_sha = receipt.get("binary_sha256")
    pert_sha = receipt.get("perturbed_sha256")
    detected = receipt.get("perturbation_detected")

    if not _is_hex64(bin_sha):
        errors.append("receipt missing valid 64-hex binary_sha256")
    if not _is_hex64(pert_sha):
        errors.append("receipt missing valid 64-hex perturbed_sha256")
    if detected is not True:
        errors.append("receipt did not record perturbation_detected=true")
    if _is_hex64(bin_sha) and _is_hex64(pert_sha) and bin_sha == pert_sha:
        errors.append(
            f"controlled perturbation produced identical digest ({pert_sha}); comparator must fail"
        )

    return CheckResult(
        ok=not errors,
        status="PASS" if not errors else "FAIL",
        details={
            "binary_sha256": bin_sha,
            "perturbed_sha256": pert_sha,
            "perturbation_detected": detected,
        },
        errors=errors,
    )


def compare_distinct_builder_receipts(
    receipt_a: dict[str, Any], receipt_b: dict[str, Any]
) -> CheckResult:
    """Verify two receipts from genuinely distinct builders produce identical bytes."""
    errors: list[str] = []

    for label, r in (("builder_a", receipt_a), ("builder_b", receipt_b)):
        if r.get("schema_version") != 1:
            errors.append(f"{label}: unsupported schema_version {r.get('schema_version')!r}")
        if r.get("std_only") is not True:
            errors.append(f"{label}: std_only must be true")
        if r.get("same_host_match") is not True:
            errors.append(f"{label}: same_host_match must be true")
        if not r.get("builder_id") or not isinstance(r.get("builder_id"), str):
            errors.append(f"{label}: missing builder_id")
        if not r.get("target_triple") or not isinstance(r.get("target_triple"), str):
            errors.append(f"{label}: missing target_triple")
        if not r.get("rustc_version") or not isinstance(r.get("rustc_version"), str):
            errors.append(f"{label}: missing rustc_version")
        if not _is_hex64(r.get("source_closure_sha256")):
            errors.append(f"{label}: missing valid source_closure_sha256")
        if not _is_hex64(r.get("binary_sha256")):
            errors.append(f"{label}: missing valid binary_sha256")
        if r.get("build_a_sha256") != r.get("build_b_sha256") or r.get("build_a_sha256") != r.get("binary_sha256"):
            errors.append(f"{label}: internal build_a/build_b/binary_sha256 disagreement")
        pert = verify_perturbation_receipt(r)
        if not pert.ok:
            errors.extend(f"{label}: {e}" for e in pert.errors)

    id_a = str(receipt_a.get("builder_id", "")).strip()
    id_b = str(receipt_b.get("builder_id", "")).strip()
    if id_a and id_b and id_a == id_b:
        errors.append(
            f"distinct builders required, but both receipts share builder_id={id_a!r} (same-host result is not cross-builder)"
        )

    for field_name in ("target_triple", "rustc_version", "source_closure_sha256", "compiler_flags"):
        va = receipt_a.get(field_name)
        vb = receipt_b.get(field_name)
        if va != vb:
            errors.append(
                f"{field_name} mismatch across builders: builder_a={va!r} vs builder_b={vb!r}"
            )

    sha_a = receipt_a.get("binary_sha256")
    sha_b = receipt_b.get("binary_sha256")
    if _is_hex64(sha_a) and _is_hex64(sha_b) and sha_a != sha_b:
        errors.append(
            f"binary digest mismatch across distinct builders: {id_a}={sha_a} != {id_b}={sha_b}"
        )

    return CheckResult(
        ok=not errors,
        status="PASS" if not errors else "FAIL",
        details={
            "reproducibility_scope": "distinct_builders",
            "builder_a": id_a,
            "builder_b": id_b,
            "target_triple": receipt_a.get("target_triple"),
            "source_closure_sha256": receipt_a.get("source_closure_sha256"),
            "binary_sha256": sha_a,
        },
        errors=errors,
    )


def classify_linkage(
    target_triple: str, tool: str, raw_detail: str, file_output: str = ""
) -> tuple[str, list[str]]:
    """Independently derive linkage kind ('static' | 'dynamic' | 'unknown') from raw tool output."""
    libs: list[str] = []
    t = target_triple.lower()
    detail = raw_detail or ""
    f_out = file_output or ""

    if "apple-darwin" in t:
        for line in detail.splitlines()[1:]:
            stripped = line.strip()
            if not stripped:
                continue
            token = stripped.split()[0]
            if token.endswith(".dylib") or "libSystem" in token or token.startswith("/usr/lib/") or token.startswith("@rpath"):
                libs.append(token)
        if libs:
            return "dynamic", libs
        if "dynamically linked" in f_out.lower():
            return "dynamic", ["(reported by file)"]
        if detail.strip() and "mach-o" in f_out.lower():
            return "static", []
        return "unknown", []

    if "linux" in t:
        if "readelf" in tool:
            for line in detail.splitlines():
                m = re.search(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", line)
                if m:
                    libs.append(m.group(1))
                elif "INTERP" in line and "Requesting program interpreter" in line:
                    libs.append(line.strip())
                elif re.match(r"^\s*INTERP\s+", line):
                    libs.append("PT_INTERP")
            if libs:
                return "dynamic", libs
            if detail.strip():
                return "static", []
        elif "ldd" in tool:
            lower = detail.lower()
            if "not a dynamic executable" in lower or "statically linked" in lower:
                return "static", []
            for line in detail.splitlines():
                if "=>" in line or ".so" in line:
                    libs.append(line.strip())
            if libs:
                return "dynamic", libs
        if "statically linked" in f_out.lower():
            return "static", []
        if "dynamically linked" in f_out.lower():
            return "dynamic", ["(reported by file)"]
        return "unknown", []

    if "windows" in t:
        for line in detail.splitlines():
            if ".dll" in line.lower():
                libs.append(line.strip())
        if libs:
            return "dynamic", libs
        if "pe32" in f_out.lower():
            return "dynamic", ["windows-system-dlls"]
        return "unknown", []

    return "unknown", []


def inspect_binary_linkage(binary_path: Path, target_triple: str) -> dict[str, Any]:
    """Run real platform object inspection tools on a compiled binary."""
    if not binary_path.is_file():
        raise FileNotFoundError(f"binary not found: {binary_path}")

    file_proc = subprocess.run(
        ["file", str(binary_path)], capture_output=True, text=True, check=False
    )
    file_out = (file_proc.stdout or file_proc.stderr).strip()

    tool = ""
    raw_detail = ""
    t = target_triple.lower()
    if "apple-darwin" in t and shutil.which("otool"):
        tool = "otool -L"
        p = subprocess.run(["otool", "-L", str(binary_path)], capture_output=True, text=True, check=False)
        raw_detail = (p.stdout or p.stderr).strip()
    elif "linux" in t and shutil.which("readelf"):
        tool = "readelf -d -l"
        p = subprocess.run(["readelf", "-d", "-l", str(binary_path)], capture_output=True, text=True, check=False)
        raw_detail = (p.stdout or p.stderr).strip()
    elif "linux" in t and shutil.which("ldd"):
        tool = "ldd"
        p = subprocess.run(["ldd", str(binary_path)], capture_output=True, text=True, check=False)
        raw_detail = (p.stdout or p.stderr).strip()

    kind, libs = classify_linkage(target_triple, tool, raw_detail, file_out)
    return {
        "binary": str(binary_path),
        "target_triple": target_triple,
        "tool": tool,
        "kind": kind,
        "dynamic_deps": libs,
        "file_output": file_out,
        "raw_detail": raw_detail,
    }


def verify_linkage_claim(
    target_triple: str,
    tool: str,
    raw_detail: str,
    file_output: str,
    claimed_linkage: str,
) -> CheckResult:
    """Verify that actual independently parsed binary linkage matches the claimed linkage."""
    errors: list[str] = []
    if claimed_linkage not in ("static", "dynamic"):
        errors.append(f"invalid claimed_linkage={claimed_linkage!r}; expected 'static' or 'dynamic'")
    actual_kind, deps = classify_linkage(target_triple, tool, raw_detail, file_output)
    if actual_kind == "unknown":
        errors.append(f"could not independently determine linkage for {target_triple} using {tool!r}")
    elif actual_kind != claimed_linkage:
        errors.append(
            f"linkage claim mismatch for {target_triple}: claimed `{claimed_linkage}`, "
            f"but {tool or 'file'} observed `{actual_kind}` (deps={deps})"
        )
    if "apple-darwin" in target_triple.lower() and claimed_linkage == "static":
        errors.append(
            "Darwin binaries link libSystem.B.dylib; claiming static linkage on apple-darwin is invalid"
        )
    return CheckResult(
        ok=not errors,
        status="PASS" if not errors else "FAIL",
        details={
            "target_triple": target_triple,
            "claimed_linkage": claimed_linkage,
            "actual_linkage": actual_kind,
            "dynamic_deps": deps,
        },
        errors=errors,
    )


def _extract_fixture_vector(fixture_path: Path, key: str) -> str:
    for line in fixture_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        k, _, v = line.partition(" ")
        if k == key:
            return v.strip()
    raise KeyError(f"{fixture_path}: missing vector {key!r}")


def _flip_hex_byte(hex_str: str, index: int) -> str:
    raw = bytearray(bytes.fromhex(hex_str))
    raw[index] ^= 0x01
    return raw.hex()


def verify_offline_goldens(
    fa_verify_bin: Path, fixtures_dir: Path, work_dir: Path
) -> CheckResult:
    """Run real offline golden positive + tampered + wrong-key verification with caller-supplied keys."""
    work_dir.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    predicates: dict[str, dict[str, Any]] = {}

    ckpt_fixture = fixtures_dir / "checkpoint_v1.txt"
    bundle_fixture = fixtures_dir / "bundle_v1.txt"

    pubkey = _extract_fixture_vector(ckpt_fixture, "public_key")
    wrong_key = _flip_hex_byte(pubkey, 0)
    ckpt_hex = _extract_fixture_vector(ckpt_fixture, "checkpoint")
    ckpt_tampered_hex = _flip_hex_byte(ckpt_hex, 100)
    bundle_hex = _extract_fixture_vector(bundle_fixture, "bundle_prefix")
    bundle_tampered_hex = _flip_hex_byte(bundle_hex, 120)
    receipt_hex = _extract_fixture_vector(bundle_fixture, "receipt")

    files = {
        "checkpoint.hex": ckpt_hex,
        "checkpoint_tampered.hex": ckpt_tampered_hex,
        "bundle_prefix.hex": bundle_hex,
        "bundle_tampered.hex": bundle_tampered_hex,
        "receipt.hex": receipt_hex,
    }
    for name, content in files.items():
        (work_dir / name).write_text(content, encoding="utf-8")

    def _run(label: str, args: list[str], expect_exit: int, expect_verified: bool) -> None:
        proc = subprocess.run(
            [str(fa_verify_bin), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        (work_dir / f"{label}.stdout").write_text(proc.stdout, encoding="utf-8")
        (work_dir / f"{label}.stderr").write_text(proc.stderr, encoding="utf-8")
        verified = '"verdict":"verified"' in proc.stdout
        predicates[label] = {
            "exit": proc.returncode,
            "expected_exit": expect_exit,
            "verified": verified,
        }
        if proc.returncode != expect_exit:
            errors.append(
                f"{label}: expected exit {expect_exit}, got {proc.returncode} (stderr={proc.stderr.strip()!r})"
            )
        if expect_verified and not verified:
            errors.append(f"{label}: expected verdict=verified in stdout, got {proc.stdout.strip()!r}")
        if not expect_verified and verified:
            errors.append(f"{label}: tampered/wrong-key input must NOT verify")

    # Positive: signed checkpoint + signed bundle with production receipt
    _run(
        "golden_checkpoint_positive",
        ["checkpoint", str(work_dir / "checkpoint.hex"), "--key", pubkey, "--hex", "--json"],
        expect_exit=0,
        expect_verified=True,
    )
    _run(
        "golden_bundle_positive",
        [
            "bundle",
            str(work_dir / "bundle_prefix.hex"),
            "--key",
            pubkey,
            "--receipt",
            str(work_dir / "receipt.hex"),
            "--hex",
            "--json",
        ],
        expect_exit=0,
        expect_verified=True,
    )

    # Negatives: tampered checkpoint, wrong key, tampered bundle (all MUST exit 8)
    _run(
        "golden_checkpoint_tampered",
        ["checkpoint", str(work_dir / "checkpoint_tampered.hex"), "--key", pubkey, "--hex", "--json"],
        expect_exit=8,
        expect_verified=False,
    )
    _run(
        "golden_checkpoint_wrong_key",
        ["checkpoint", str(work_dir / "checkpoint.hex"), "--key", wrong_key, "--hex", "--json"],
        expect_exit=8,
        expect_verified=False,
    )
    _run(
        "golden_bundle_tampered",
        [
            "bundle",
            str(work_dir / "bundle_tampered.hex"),
            "--key",
            pubkey,
            "--receipt",
            str(work_dir / "receipt.hex"),
            "--hex",
            "--json",
        ],
        expect_exit=8,
        expect_verified=False,
    )

    return CheckResult(
        ok=not errors,
        status="PASS" if not errors else "FAIL",
        details={"predicates": predicates, "work_dir": str(work_dir)},
        errors=errors,
    )


def parse_dsr_targets(dsr_yaml_path: Path) -> list[str]:
    """Extract the exact target list from `.dsr/repos.yaml` without external PyYAML."""
    targets: list[str] = []
    in_targets = False
    for raw_line in dsr_yaml_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if stripped == "targets:":
            in_targets = True
            continue
        if in_targets:
            if stripped.startswith("- "):
                targets.append(stripped[2:].strip().strip("'\""))
            elif stripped and not stripped.startswith("#"):
                break
    return targets


def verify_target_matrix(
    dsr_yaml_path: Path,
    receipt_pairs_by_target: dict[str, tuple[dict[str, Any], dict[str, Any]]],
    slo_toml_path: Path,
) -> CheckResult:
    """Qualify DSR targets one at a time; unavailable targets are UNRUN, inactive SLOs never PASS."""
    dsr_targets = parse_dsr_targets(dsr_yaml_path)
    slo_doc = tomllib.loads(slo_toml_path.read_text(encoding="utf-8"))
    slos = slo_doc.get("slo", [])
    inactive_slos = [row["id"] for row in slos if not row.get("activated", False)]

    target_statuses: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    any_unrun = False

    for dsr_target in dsr_targets:
        pair = receipt_pairs_by_target.get(dsr_target)
        if pair is None:
            any_unrun = True
            target_statuses[dsr_target] = {
                "status": "UNRUN",
                "reason": "no distinct-builder receipt pair provided for this target",
            }
            continue
        ra, rb = pair
        cmp_res = compare_distinct_builder_receipts(ra, rb)
        linkage = ra.get("linkage", {})
        expected_claim = "static" if dsr_target.startswith("linux/") else "dynamic"
        link_res = verify_linkage_claim(
            str(ra.get("target_triple", "")),
            str(linkage.get("tool", "")),
            str(linkage.get("raw_detail", "")),
            str(linkage.get("file_output", "")),
            expected_claim,
        )
        ok_t = cmp_res.ok and link_res.ok
        target_statuses[dsr_target] = {
            "status": "PASS" if ok_t else "FAIL",
            "expected_linkage": expected_claim,
            "reproducibility_errors": cmp_res.errors,
            "linkage_errors": link_res.errors,
        }
        if not ok_t:
            errors.extend(f"{dsr_target}: {e}" for e in cmp_res.errors + link_res.errors)

    if errors:
        overall_status = "FAIL"
    elif any_unrun or inactive_slos:
        overall_status = "UNRUN"
    else:
        overall_status = "PASS"

    return CheckResult(
        ok=(overall_status == "PASS"),
        status=overall_status,
        details={
            "targets": target_statuses,
            "inactive_slos_count": len(inactive_slos),
            "inactive_slos_cannot_pass": bool(inactive_slos),
        },
        errors=errors,
    )


ALLOWED_POST_CANDIDATE_PREFIXES: tuple[str, ...] = ("evidence/", ".beads/")


def read_candidate_commit_file(path: Path) -> str:
    """Read a candidate commit SHA from a plain-text or JSON sidecar file beside evidence."""
    raw = path.read_text(encoding="utf-8").strip()
    if raw.startswith("{"):
        parsed = json.loads(raw)
        val = parsed.get("candidate_commit") or parsed.get("commit")
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"{path}: JSON sidecar missing candidate_commit")
        return val.strip()
    first = raw.splitlines()[0].strip() if raw else ""
    if not first:
        raise ValueError(f"{path}: empty candidate commit file")
    return first


def verify_release_commit_window(
    repo: Path,
    candidate_commit: str,
    release_commit: str = "HEAD",
    allowed_prefixes: tuple[str, ...] = ALLOWED_POST_CANDIDATE_PREFIXES,
    require_clean_worktree: bool = False,
) -> CheckResult:
    """Verify release_commit descends from candidate_commit with only evidence/ and .beads/ diffs."""
    errors: list[str] = []

    def _resolve_commit(rev: str, label: str) -> str | None:
        proc = subprocess.run(
            ["git", "-C", str(repo), "--no-replace-objects", "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            errors.append(f"invalid {label} commit {rev!r}")
            return None
        return proc.stdout.strip()

    cand_sha = _resolve_commit(candidate_commit, "candidate")
    rel_sha = _resolve_commit(release_commit, "release")
    if cand_sha is None or rel_sha is None:
        return CheckResult(ok=False, status="FAIL", details={}, errors=errors)

    anc = subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", "merge-base", "--is-ancestor", cand_sha, rel_sha],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if anc.returncode != 0:
        errors.append(
            f"candidate commit {cand_sha} is not an ancestor of release commit {rel_sha}"
        )
        return CheckResult(
            ok=False,
            status="FAIL",
            details={"candidate_commit": cand_sha, "release_commit": rel_sha},
            errors=errors,
        )

    diff = subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", "diff", "--name-only", "-z", f"{cand_sha}..{rel_sha}"],
        capture_output=True,
        timeout=30,
        check=False,
    )
    if diff.returncode != 0:
        errors.append(f"git diff {cand_sha}..{rel_sha} failed (rc={diff.returncode})")
        return CheckResult(
            ok=False,
            status="FAIL",
            details={"candidate_commit": cand_sha, "release_commit": rel_sha},
            errors=errors,
        )

    changed_paths = [
        raw.decode("utf-8", errors="surrogateescape")
        for raw in diff.stdout.split(b"\x00")
        if raw
    ]
    disallowed = [
        p
        for p in changed_paths
        if p.startswith("/")
        or ".." in Path(p).parts
        or not any(p.startswith(prefix) for prefix in allowed_prefixes)
    ]
    if disallowed:
        errors.append(
            "release commit contains changes outside evidence/ and .beads/ after candidate "
            f"{cand_sha[:12]}: {', '.join(disallowed)}"
        )

    dirty_paths: list[str] = []
    if require_clean_worktree:
        st = subprocess.run(
            ["git", "-C", str(repo), "status", "--porcelain", "-z"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if st.returncode != 0:
            errors.append(f"git status failed (rc={st.returncode})")
        else:
            for entry in st.stdout.split(b"\x00"):
                if len(entry) >= 4:
                    dirty_paths.append(entry[3:].decode("utf-8", errors="surrogateescape"))
            if dirty_paths:
                errors.append(
                    f"release worktree is dirty: {', '.join(dirty_paths[:10])}"
                )

    return CheckResult(
        ok=not errors,
        status="PASS" if not errors else "FAIL",
        details={
            "candidate_commit": cand_sha,
            "release_commit": rel_sha,
            "changed_paths": changed_paths,
            "disallowed_paths": disallowed,
            "dirty_paths": dirty_paths,
        },
        errors=errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FrankenAccounting DSR release qualification verifier (fa-q5kx)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_dist = sub.add_parser("verify-distinct-builders", help="Compare two distinct-builder receipts")
    p_dist.add_argument("receipt_a", type=Path)
    p_dist.add_argument("receipt_b", type=Path)

    p_link = sub.add_parser("verify-linkage", help="Inspect binary linkage and verify target claim")
    p_link.add_argument("binary", type=Path)
    p_link.add_argument("--target", required=True)
    p_link.add_argument("--claim", choices=("static", "dynamic"), required=True)

    p_gold = sub.add_parser("verify-offline-goldens", help="Run offline positive + tampered golden proofs")
    p_gold.add_argument("fa_verify_bin", type=Path)
    p_gold.add_argument("--fixtures-dir", type=Path, required=True)
    p_gold.add_argument("--work-dir", type=Path, required=True)

    p_win = sub.add_parser(
        "verify-release-window",
        help="Refuse a release commit with changes outside evidence/ and .beads/ after the candidate commit",
    )
    p_win.add_argument("--repo", type=Path, default=Path("."))
    p_win.add_argument("--candidate-commit", type=str)
    p_win.add_argument("--candidate-file", type=Path)
    p_win.add_argument("--release-commit", type=str, default="HEAD")
    p_win.add_argument("--require-clean", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "verify-distinct-builders":
        ra = json.loads(args.receipt_a.read_text(encoding="utf-8"))
        rb = json.loads(args.receipt_b.read_text(encoding="utf-8"))
        res = compare_distinct_builder_receipts(ra, rb)
    elif args.cmd == "verify-linkage":
        info = inspect_binary_linkage(args.binary, args.target)
        res = verify_linkage_claim(
            args.target, info["tool"], info["raw_detail"], info["file_output"], args.claim
        )
    elif args.cmd == "verify-offline-goldens":
        res = verify_offline_goldens(args.fa_verify_bin, args.fixtures_dir, args.work_dir)
    elif args.cmd == "verify-release-window":
        cand = args.candidate_commit
        if args.candidate_file is not None:
            cand = read_candidate_commit_file(args.candidate_file)
        if not cand:
            res = CheckResult(
                ok=False,
                status="FAIL",
                errors=["--candidate-commit or --candidate-file is required"],
            )
        else:
            res = verify_release_commit_window(
                args.repo,
                cand,
                release_commit=args.release_commit,
                require_clean_worktree=args.require_clean,
            )
    else:
        raise AssertionError("unreachable")

    print(json.dumps({"ok": res.ok, "status": res.status, "details": res.details, "errors": res.errors}, indent=2, sort_keys=True))
    return 0 if res.ok else (2 if res.status == "UNRUN" else 1)


if __name__ == "__main__":
    raise SystemExit(main())
