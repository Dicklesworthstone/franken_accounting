"""Shared acceptance-tests parser, verdict inventory matcher, and closure readiness checker.

Single source of truth imported by:
  - scripts/close_bead.sh
  - scripts/stale_claims.sh
  - scripts/release_work_graph.py

Bead: fa-r8zg.30 (building on fa-8jcr, fa-0hs4.22, fa-r8zg.15, fa-r8zg.17).
"""

from __future__ import annotations

import ast
from collections import defaultdict, deque
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PYTHON_TEST_DIRS = (
    "scripts/tests",
    "tools/case-fetch",
    "tools/dashboard/tests",
    "tools/public-data",
    "tools/public-data/tests",
)

PYTHON_STEP_NAME = "public-ledger-unit"
PYTHON_STEP_NORM = "public_ledger_unit"

_PASS_FAIL_RE = re.compile(r"^(PASS|FAIL|ok)\s+([A-Za-z0-9_.:/-]+)")
_PYTHON_LINE_RE = re.compile(
    r"^(PASS|FAIL)\s+([A-Za-z0-9_-]+)::([A-Za-z0-9_.-]+)(?:\s+.*)?$"
)
_RUST_TEST_RESULT_RE = re.compile(
    r"^test\s+(\S+)(?: - should panic)?\s+\.\.\.\s+(ok|FAILED)$"
)
_RUST_TEST_LIST_RE = re.compile(r"^\s*(\S+):\s+test\s*$")
_RUST_TEST_ATTR_RE = re.compile(
    r"^\s*#\[(?:\s*(?:core::prelude::v1::)?test\b|"
    r"[A-Za-z0-9_:]+::test\b|"
    r"cfg_attr\([^)]*,\s*(?:[A-Za-z0-9_:]+::)?test\s*\))"
)
_RUST_IGNORE_ATTR_RE = re.compile(
    r"^\s*#\[\s*ignore(?:\s*=|\s*\(|\s*\])"
)
_RUST_FN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_RUST_MOD_OPEN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{"
)
_RUST_MOD_DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"
)
_RUST_PATH_ATTR_RE = re.compile(r'^\s*#\[path\s*=\s*"([^"]+)"\]')


def die(msg: str) -> None:
    print(f"close-bead: REFUSED — {msg}", file=sys.stderr)
    sys.exit(2)


def parse_acceptance_block(text: str) -> tuple[str, list[str]]:
    """Extract and validate the ```acceptance-tests ... ``` fenced block.

    Returns ``(kind, items)`` where:
      - ``kind == "missing"``: no acceptance-tests fence present; ``items == []``
      - ``kind == "none"``: single ``none: <reason>`` entry; ``items == [reason]``
      - ``kind == "tests"``: validated test identifiers; ``items == [...]``

    Raises ``ValueError`` on malformed fences, empty block, empty/mixed ``none:``,
    identifiers lacking ``::`` or containing whitespace, or duplicate entries.
    """
    if not isinstance(text, str) or not text:
        return ("missing", [])
    lines = text.splitlines()
    in_block = False
    block_count = 0
    collected: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not in_block:
            if re.match(r"^`{3,}acceptance-tests\s*$", stripped):
                in_block = True
                block_count += 1
                if block_count > 1:
                    raise ValueError("multiple acceptance-tests blocks found")
        else:
            if re.match(r"^`{3,}\s*$", stripped):
                in_block = False
                continue
            collected.append(stripped)
    if in_block:
        raise ValueError("unclosed acceptance-tests fenced block")
    if block_count == 0:
        return ("missing", [])

    entries = [raw for raw in collected if raw and not raw.startswith("#")]
    if not entries:
        raise ValueError("acceptance-tests block is empty")

    if len(entries) == 1 and entries[0].startswith("none:"):
        reason = entries[0][5:].strip()
        if not reason:
            raise ValueError("`none:` in acceptance-tests requires a non-empty reason")
        return ("none", [reason])

    seen: set[str] = set()
    for item in entries:
        if item.startswith("none:"):
            raise ValueError("`none: <reason>` cannot be combined with test names")
        if "::" not in item or any(ch.isspace() for ch in item):
            raise ValueError(
                f"invalid acceptance test identifier `{item}` "
                "(expected crate::module::test_fn or script::case)"
            )
        if item in seen:
            raise ValueError(f"duplicate acceptance test `{item}`")
        seen.add(item)
    return ("tests", entries)


def parse_acceptance_block_safe(text: str) -> tuple[str, list[str]]:
    """Non-raising variant returning ``("invalid", [error_msg])`` on parse failure."""
    try:
        return parse_acceptance_block(text)
    except ValueError as err:
        return ("invalid", [str(err)])


def load_beads(repo: str | Path, require_graph: bool = False) -> dict[str, dict]:
    jsonl = Path(repo) / ".beads" / "issues.jsonl"
    if not jsonl.is_file():
        if require_graph:
            die(f"missing Beads graph: {jsonl}")
        return {}
    beads: dict[str, dict] = {}
    for lineno, line in enumerate(jsonl.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if require_graph:
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("id"), str)
                or not row["id"].strip()
            ):
                die(f"{jsonl}:{lineno}: missing bead id")
            if not isinstance(row.get("status"), str) or not row["status"].strip():
                die(f"{jsonl}:{lineno}: missing status for {row['id']}")
            if row["id"] in beads:
                die(f"{jsonl}:{lineno}: duplicate bead {row['id']}")
        if "id" in row:
            beads[row["id"]] = row
    if require_graph and not beads:
        die(f"empty Beads graph: {jsonl}")
    return beads


def discover_rust_crate_names(repo: str | Path) -> set[str]:
    """Return every Rust workspace package name (both hyphenated and underscored)."""
    root = Path(repo)
    names: set[str] = set()
    for base_name in ("crates", "tools"):
        base = root / base_name
        if not base.is_dir():
            continue
        for cargo_toml in base.glob("*/Cargo.toml"):
            try:
                text = cargo_toml.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            in_pkg = False
            for line in text.splitlines():
                s = line.strip()
                if s.startswith("["):
                    in_pkg = s == "[package]"
                    continue
                if in_pkg:
                    m = re.match(r'^name\s*=\s*"([A-Za-z0-9_-]+)"', s)
                    if m:
                        pkg = m.group(1)
                        names.add(pkg)
                        names.add(pkg.replace("-", "_"))
                        break
    return names


def _canonical_python_stem(prefix: str) -> str | None:
    """Extract normalized python stem (without leading ``test_``) from a prefix."""
    if prefix.endswith(".py"):
        stem = Path(prefix).stem
        if stem.startswith("test_"):
            return stem[len("test_") :]
        return stem
    return None


def matches_inventory(
    test_id: str, inv_set: set[str], unqual_set: set[str] | None = None
) -> bool:
    """Return True iff ``test_id`` is matched by the verified inventory set."""
    if test_id in inv_set:
        return True
    norm = test_id.replace("-", "_")
    if norm in inv_set:
        return True
    if "::" in test_id:
        prefix, rest = test_id.split("::", 1)
        py_stem = _canonical_python_stem(prefix)
        if py_stem:
            rest_no_test = rest[5:] if rest.startswith("test_") else rest
            for cand in (
                f"{py_stem}::{rest_no_test}",
                f"{py_stem}::{rest}",
                f"test_{py_stem}.py::{rest}",
                f"test_{py_stem}.py::test_{rest_no_test}",
            ):
                if cand in inv_set:
                    return True
        if rest.startswith("test_"):
            trimmed = f"{prefix}::{rest[5:]}"
            if trimmed in inv_set or trimmed.replace("-", "_") in inv_set:
                return True
        if unqual_set is not None:
            if rest in unqual_set:
                return True
            stem = Path(prefix).stem
            if (
                f"{stem}::{rest}" in inv_set
                or f"{stem}::{rest}" in unqual_set
                or rest in unqual_set
            ):
                return True
        else:
            stem = Path(prefix).stem
            if f"{stem}::{rest}" in inv_set:
                return True
    return False


def _add_python_case(
    target_set: set[str],
    stem: str,
    case: str,
    step_stem: str,
    step_norm: str,
) -> None:
    bare_stem = stem[5:] if stem.startswith("test_") else stem
    bare_case = case[5:] if case.startswith("test_") else case
    for s_form in (bare_stem, f"test_{bare_stem}.py"):
        for c_form in (bare_case, f"test_{bare_case}"):
            target_set.add(f"{s_form}::{c_form}")
    target_set.add(f"{step_stem}::{bare_stem}::{bare_case}")
    target_set.add(f"{step_norm}::{bare_stem}::{bare_case}")


def load_verdict_inventory(
    repo: str | Path,
    verdict_spec: str,
    verifier_script: str | None = None,
    for_close: bool = False,
) -> dict:
    """Load passed and failed test inventories from a verified proof dir or git note.

    Enforces strict step provenance:
      - Rust ``test <name> ... (ok|FAILED)`` lines are accepted ONLY from the ``test`` step.
      - Unprefixed Python ``<stem>::<case>`` lines are accepted ONLY from the
        ``public-ledger-unit`` step, never from ``SKIP`` lines, and never when
        ``<stem>`` matches a workspace Rust crate name.
      - Other gate steps remain qualified by ``<step>::<case>``.
    """
    verifier = verifier_script or os.environ.get(
        "FA_CLOSE_VERIFIER", str(Path(repo) / "scripts" / "local_proof_verify.sh")
    )
    passed: set[str] = set()
    failed: set[str] = set()
    passed_unqualified: set[str] = set()
    failed_unqualified: set[str] = set()
    rust_crates = discover_rust_crate_names(repo)

    p = Path(verdict_spec) if verdict_spec else None
    if p and p.exists():
        proof_dir = p if p.is_dir() else p.parent
        command = ["bash", verifier, "--repository", str(repo)]
        if for_close:
            command.append("--for-close")
        command.append(str(proof_dir))
        checked = subprocess.run(command, text=True, capture_output=True)
        if checked.returncode:
            print(checked.stdout, end="", file=sys.stderr)
            print(checked.stderr, end="", file=sys.stderr)
            die("verdict inventory has no verified full-scope retained evidence")
        checked_fields = dict(
            line.split("=", 1) for line in checked.stdout.splitlines() if "=" in line
        )
        if checked_fields.get("scope") != "full":
            die("verdict inventory requires full-scope retained v3 evidence")
        manifest_file = proof_dir / "manifest.txt"
        if not manifest_file.is_file():
            die(f"manifest file not found: {manifest_file}")
        kv: dict[str, str] = {}
        for line in manifest_file.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k] = v
        commit = kv.get("commit", "")
        tree = kv.get("tree", "")
        verdict = kv.get("verdict", "")
        stable = kv.get("tree_stable", "")
        note_id = hashlib.sha256((proof_dir / "SHA256SUMS").read_bytes()).hexdigest()[:40]
        records = [
            json.loads(line)
            for line in (proof_dir / "step-verdicts.jsonl").read_text().splitlines()
            if line.strip()
        ]
        # Only declared, checksum-bound step logs can supply executed cases.
        for record in records:
            step_stem = record["step"]
            step_norm = step_stem.replace("-", "_")
            if record.get("status") in ("PASS", "FAIL"):
                step_set = passed if record["status"] == "PASS" else failed
                step_set.add(f"scripts/check.sh::{step_stem}")
                step_set.add(f"check::{step_stem}")
            if record["log_digest"] == "none":
                continue
            lf = proof_dir / "steps" / (step_stem + ".log")
            text = lf.read_text(encoding="utf-8", errors="replace")
            if step_stem == "test":
                job_pkg = None
                section_pkg = None
                binary = None
                for line in text.splitlines():
                    if line.startswith("==== test job "):
                        mpkg = re.search(
                            r"(?:^|\s)(?:-p|--package)(?:=|\s+)([A-Za-z0-9_-]+)", line
                        )
                        job_pkg = mpkg.group(1) if mpkg else None
                        section_pkg = None
                        binary = None
                        continue
                    doc = re.match(r"^\s*Doc-tests\s+([A-Za-z0-9_-]+)", line)
                    if doc:
                        section_pkg = doc.group(1)
                        binary = None
                        continue
                    run = re.match(
                        r"^\s*Running\s+(?:(unittests)\s+(\S+)|(\S+))(?:\s+\(([^)]+)\))?",
                        line,
                    )
                    if run:
                        section_pkg = None
                        binary = None
                        exe_path = run.group(4) or ""
                        mbuild = re.search(
                            r"(?:^|/)build/([A-Za-z0-9_-]+)/[0-9a-f]{8,}/out/", exe_path
                        )
                        if mbuild:
                            section_pkg = mbuild.group(1)
                        if run.group(1) == "unittests":
                            src_path = run.group(2) or ""
                            if section_pkg is None and src_path.endswith("src/lib.rs"):
                                mdep = re.search(
                                    r"(?:^|/)([A-Za-z0-9_]+)-[0-9a-f]{8,}(?:\.exe)?$",
                                    exe_path,
                                )
                                if mdep:
                                    section_pkg = mdep.group(1)
                        else:
                            target_path = run.group(3) or ""
                            named = re.fullmatch(
                                r"tests/([A-Za-z0-9_-]+)(?:\.rs|/main\.rs)", target_path
                            )
                            binary = named.group(1) if named else None
                        continue
                    m = _RUST_TEST_RESULT_RE.match(line)
                    if m:
                        cname = m.group(1)
                        is_ok = m.group(2) == "ok"
                        cases = passed if is_ok else failed
                        unqual = passed_unqualified if is_ok else failed_unqualified
                        pkg = job_pkg or section_pkg
                        if pkg:
                            pkg_norm = pkg.replace("-", "_")
                            for pfx in {pkg, pkg_norm}:
                                cases.add(f"{pfx}::{cname}")
                                if binary:
                                    cases.add(f"{pfx}::{binary}::{cname}")
                            if "::" not in cname:
                                cases.add(cname)
                        else:
                            cases.add(cname)
                            unqual.add(cname)
                            if binary:
                                cases.add(f"{binary}::{cname}")
                                unqual.add(f"{binary}::{cname}")
            elif step_stem == PYTHON_STEP_NAME:
                # Only runner-emitted column-0 PASS/FAIL <stem>::<case> lines count.
                # SKIP lines are ignored; Rust crate prefixes offered by a Python step
                # are refused so a Python log can never impersonate a Rust test.
                for line in text.splitlines():
                    pm = _PYTHON_LINE_RE.match(line)
                    if not pm:
                        continue
                    kind, stem, case = pm.group(1), pm.group(2), pm.group(3)
                    stem_norm = stem.replace("-", "_")
                    if stem in rust_crates or stem_norm in rust_crates:
                        continue
                    target_set = failed if kind == "FAIL" else passed
                    _add_python_case(target_set, stem, case, step_stem, step_norm)
                continue

            for m in _PASS_FAIL_RE.finditer(text):
                kind, cname = m.group(1), m.group(2)
                is_fail = kind == "FAIL"
                target_set = failed if is_fail else passed
                # Script cases stay qualified by their owning step. A PASS in
                # one step can never impersonate a workspace Rust test or a
                # Python test in public-ledger-unit.
                target_set.add(f"{step_stem}::{cname}")
                target_set.add(f"{step_norm}::{cname}")
                if cname.startswith((f"{step_stem}::", f"{step_norm}::")):
                    target_set.add(cname)
        return {
            "commit": commit,
            "tree": tree,
            "verdict": verdict,
            "stable": stable,
            "note_id": note_id,
            "passed": passed,
            "failed": failed,
            "passed_unqualified": passed_unqualified,
            "failed_unqualified": failed_unqualified,
        }

    # Resolve via git notes --ref=fa-verdict in repo
    target = verdict_spec or "HEAD"
    note_id = ""
    commit = ""
    try:
        listing = subprocess.check_output(
            ["git", "-C", str(repo), "notes", "--ref=fa-verdict", "list"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).splitlines()
        exact = []
        prefix_matches = []
        for entry in listing:
            parts = entry.split()
            if len(parts) != 2:
                continue
            if parts[0] == target or parts[1] == target:
                exact.append((parts[0], parts[1]))
            elif len(target) >= 4 and (
                parts[0].startswith(target) or parts[1].startswith(target)
            ):
                prefix_matches.append((parts[0], parts[1]))
        chosen = exact if exact else prefix_matches
        commits = {c for _, c in chosen}
        if len(commits) > 1:
            die(f"ambiguous verdict reference `{target}` matches multiple notes in {repo}")
        if len(chosen) >= 1:
            note_id, commit = chosen[0]
    except SystemExit:
        raise
    except Exception:
        pass
    if not commit:
        try:
            commit = subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", "--verify", f"{target}^{{commit}}"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            out = subprocess.check_output(
                ["git", "-C", str(repo), "notes", "--ref=fa-verdict", "list", commit],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if out:
                note_id = out.split()[0]
        except Exception:
            die(f"cannot resolve verdict reference `{target}` in {repo}")
    if not note_id:
        die(f"no refs/notes/fa-verdict note found for `{target}` in {repo}")
    command = ["bash", verifier, "--repository", str(repo)]
    if for_close:
        command.append("--for-close")
    command.extend(["--note", commit])
    checked = subprocess.run(command, text=True, capture_output=True)
    if checked.returncode:
        print(checked.stdout, end="", file=sys.stderr)
        print(checked.stderr, end="", file=sys.stderr)
        die("note has no verified full-scope retained evidence")
    fields = dict(line.split("=", 1) for line in checked.stdout.splitlines() if "=" in line)
    inventory = load_verdict_inventory(repo, fields["path"], verifier, for_close)
    inventory["note_id"] = fields["note_id"]
    return inventory


# ---------------------------------------------------------------------------
# Fast inventory discovery for --readiness (no Cargo compilation required)
# ---------------------------------------------------------------------------


def discover_python_inventory(repo: str | Path) -> tuple[set[str], dict[str, set[str]]]:
    """Scan Python test suites via AST (exact match with scripts/python_tests.py).

    Returns ``(exact_names, by_case_name)`` where ``exact_names`` holds every
    canonical identifier accepted from ``public-ledger-unit`` and ``by_case_name``
    maps bare case names to canonical ``<stem>::<case>`` suggestions.
    """
    root = Path(repo)
    exact: set[str] = set()
    by_case: dict[str, set[str]] = defaultdict(set)
    for rel_dir in PYTHON_TEST_DIRS:
        directory = root / rel_dir
        if not directory.is_dir():
            continue
        for py_file in sorted(directory.glob("test_*.py")):
            stem = py_file.stem
            bare_stem = stem[5:] if stem.startswith("test_") else stem
            rel_path = py_file.relative_to(root).as_posix()
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            if item.name.startswith("test_"):
                                bare_case = item.name[5:]
                                canonical = f"{bare_stem}::{bare_case}"
                                for prefix in (
                                    bare_stem,
                                    py_file.name,
                                    rel_path,
                                ):
                                    exact.add(f"{prefix}::{bare_case}")
                                    exact.add(f"{prefix}::{item.name}")
                                exact.add(f"{PYTHON_STEP_NAME}::{canonical}")
                                exact.add(f"{PYTHON_STEP_NORM}::{canonical}")
                                by_case[bare_case].add(canonical)
                                by_case[item.name].add(canonical)
    return exact, by_case


def discover_script_inventory(repo: str | Path) -> tuple[set[str], dict[str, set[str]]]:
    """Discover check.sh canonical steps and shell selftest cases."""
    root = Path(repo)
    exact: set[str] = set()
    by_case: dict[str, set[str]] = defaultdict(set)

    check_sh = root / "scripts" / "check.sh"
    if check_sh.is_file():
        text = check_sh.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^#\s*CANONICAL_STEPS:\s*(.+)$", text, re.M)
        if m:
            for raw in m.group(1).split(","):
                step = raw.strip()
                if not step:
                    continue
                exact.add(f"check::{step}")
                exact.add(f"scripts/check.sh::{step}")
                by_case[step].add(f"check::{step}")

    scripts_dir = root / "scripts"
    if scripts_dir.is_dir():
        for sh_file in sorted(scripts_dir.rglob("*.sh")):
            rel = sh_file.relative_to(root).as_posix()
            stem = sh_file.stem
            step_dash = stem.replace("_", "-")
            try:
                text = sh_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            cases: set[str] = set()
            for pat in (
                r'gate_pass\s+"([A-Za-z0-9_.:/-]+)',
                r"gate_pass\s+'([A-Za-z0-9_.:/-]+)",
                r"printf\s+'PASS\s+([A-Za-z0-9_.:/-]+)",
                r'printf\s+"PASS\s+([A-Za-z0-9_.:/-]+)',
                r"^\s*#\s*(?:-\s*)?(?:scripts/[A-Za-z0-9_./-]+\.sh|[A-Za-z0-9_-]+)::([A-Za-z0-9_.-]+)",
                r'^\s*([a-z][a-z0-9_]+)\s*\(\)\s*\{',
                r"retained_evidence_refusal\s+\S+\s+([A-Za-z0-9_.:/-]+)",
                r"expect_(?:success|refusal)\s+'([A-Za-z0-9_.:/-]+)'",
                r'expect_(?:success|refusal)\s+"([A-Za-z0-9_.:/-]+)"',
            ):
                for found in re.findall(pat, text, re.M):
                    if "::" in found:
                        _, suffix = found.split("::", 1)
                        cases.add(suffix)
                    else:
                        cases.add(found)
            for case in cases:
                canonical = f"{stem}::{case}"
                for prefix in (stem, step_dash, sh_file.name, rel):
                    exact.add(f"{prefix}::{case}")
                by_case[case].add(canonical)
        # Also scan top-level script runners (e.g. tlc_models.py, lean_proofs.py)
        # invoked by scripts/check.sh / scripts/tests/*.sh that print explicit
        # `PASS scripts/<runner>.sh::<case>` receipts.
        for py_runner in sorted(scripts_dir.glob("*.py")):
            try:
                text = py_runner.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for runner_rel, case in re.findall(
                r'PASS\s+(scripts/[A-Za-z0-9_./-]+\.sh)::([A-Za-z0-9_.-]+)',
                text,
            ):
                runner_path = Path(runner_rel)
                stem = runner_path.stem
                step_dash = stem.replace("_", "-")
                canonical = f"{stem}::{case}"
                for prefix in (stem, step_dash, runner_path.name, runner_rel):
                    exact.add(f"{prefix}::{case}")
                by_case[case].add(canonical)
    return exact, by_case


def _scan_rust_file_tests(
    path: Path,
    pkg: str,
    target_kind: str,
    target_name: str | None,
    mod_prefix: list[str],
    visited: set[Path],
    exact: set[str],
    by_fn: dict[str, set[str]],
    ignored: set[str] | None = None,
) -> None:
    resolved = path.resolve()
    if resolved in visited or not resolved.is_file():
        return
    visited.add(resolved)
    try:
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return

    pkg_norm = pkg.replace("-", "_")
    brace_depth = 0
    mod_stack: list[tuple[int, str]] = []
    pending_test_attr = False
    pending_ignore_attr = False
    in_attr_depth = 0
    pending_path_attr: str | None = None

    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped.startswith("//"):
            continue
        if in_attr_depth > 0:
            in_attr_depth = max(0, in_attr_depth + raw_line.count("[") - raw_line.count("]"))
            continue
        mp = _RUST_PATH_ATTR_RE.match(raw_line)
        if mp:
            pending_path_attr = mp.group(1)
            continue
        if _RUST_IGNORE_ATTR_RE.match(raw_line):
            pending_ignore_attr = True
            in_attr_depth = max(0, raw_line.count("[") - raw_line.count("]"))
            continue
        if _RUST_TEST_ATTR_RE.match(raw_line):
            pending_test_attr = True
            in_attr_depth = max(0, raw_line.count("[") - raw_line.count("]"))
            continue
        if stripped.startswith("#["):
            in_attr_depth = max(0, raw_line.count("[") - raw_line.count("]"))
            continue

        mm_open = _RUST_MOD_OPEN_RE.match(raw_line)
        if mm_open:
            mod_name = mm_open.group(1)
            mod_stack.append((brace_depth, mod_name))
            brace_depth += raw_line.count("{") - raw_line.count("}")
            pending_path_attr = None
            pending_test_attr = False
            pending_ignore_attr = False
            continue

        mm_decl = _RUST_MOD_DECL_RE.match(raw_line)
        if mm_decl:
            mod_name = mm_decl.group(1)
            child_mods = mod_prefix + [m for _, m in mod_stack] + [mod_name]
            parent_dir = resolved.parent
            stem_dir = parent_dir / resolved.stem
            candidates: list[Path] = []
            if pending_path_attr:
                candidates.append(parent_dir / pending_path_attr)
                if resolved.name not in ("lib.rs", "main.rs", "mod.rs"):
                    candidates.append(stem_dir / pending_path_attr)
            else:
                if resolved.name in ("lib.rs", "main.rs", "mod.rs"):
                    candidates.append(parent_dir / f"{mod_name}.rs")
                    candidates.append(parent_dir / mod_name / "mod.rs")
                else:
                    candidates.append(stem_dir / f"{mod_name}.rs")
                    candidates.append(stem_dir / mod_name / "mod.rs")
                    candidates.append(parent_dir / f"{mod_name}.rs")
                    candidates.append(parent_dir / mod_name / "mod.rs")
            pending_path_attr = None
            pending_test_attr = False
            pending_ignore_attr = False
            for cand in candidates:
                if cand.is_file():
                    _scan_rust_file_tests(
                        cand,
                        pkg,
                        target_kind,
                        target_name,
                        child_mods,
                        visited,
                        exact,
                        by_fn,
                        ignored,
                    )
                    break
            continue

        if pending_test_attr:
            mf = _RUST_FN_RE.match(raw_line)
            if mf:
                fn_name = mf.group(1)
                is_ignored = pending_ignore_attr
                pending_test_attr = False
                pending_ignore_attr = False
                full_mod = mod_prefix + [m for _, m in mod_stack]
                rel_path = "::".join(full_mod + [fn_name]) if full_mod else fn_name
                if target_kind == "test" and target_name:
                    canonical = f"{pkg}::{target_name}::{rel_path}"
                else:
                    canonical = f"{pkg}::{rel_path}"
                for pfx in (pkg, pkg_norm):
                    forms = [f"{pfx}::{rel_path}", f"{pfx}::{fn_name}"]
                    if target_name:
                        forms.append(f"{pfx}::{target_name}::{rel_path}")
                        forms.append(f"{pfx}::{target_name}::{fn_name}")
                    for form in forms:
                        exact.add(form)
                        if is_ignored and ignored is not None:
                            ignored.add(form)
                by_fn[fn_name].add(canonical)
                by_fn[rel_path].add(canonical)
                if target_name:
                    by_fn[f"{target_name}::{fn_name}"].add(canonical)
                    by_fn[f"{target_name}::{rel_path}"].add(canonical)
            elif stripped:
                pending_test_attr = False
                pending_ignore_attr = False
        elif stripped:
            pending_ignore_attr = False

        brace_depth += raw_line.count("{") - raw_line.count("}")
        while mod_stack and brace_depth <= mod_stack[-1][0]:
            mod_stack.pop()


def discover_rust_source_inventory_with_ignored(
    repo: str | Path,
) -> tuple[set[str], dict[str, set[str]], set[str]]:
    """Discover Rust test names and `#[ignore]`d tests from source files."""
    root = Path(repo)
    exact: set[str] = set()
    by_fn: dict[str, set[str]] = defaultdict(set)
    ignored: set[str] = set()

    for base_name in ("crates", "tools"):
        base = root / base_name
        if not base.is_dir():
            continue
        for cargo_toml in sorted(base.glob("*/Cargo.toml")):
            crate_dir = cargo_toml.parent
            try:
                text = cargo_toml.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            pkg = None
            in_pkg = False
            explicit_tests: list[tuple[str, Path]] = []
            cur_section: str | None = None
            cur_name: str | None = None
            cur_path: str | None = None

            def flush_test() -> None:
                if cur_section == "test" and cur_name:
                    tpath = crate_dir / (cur_path or f"tests/{cur_name}.rs")
                    explicit_tests.append((cur_name, tpath))

            for line in text.splitlines():
                s = line.strip()
                if s.startswith("[["):
                    flush_test()
                    cur_section = "test" if s == "[[test]]" else None
                    cur_name = None
                    cur_path = None
                    in_pkg = False
                    continue
                if s.startswith("["):
                    flush_test()
                    cur_section = None
                    in_pkg = s == "[package]"
                    continue
                if in_pkg:
                    m = re.match(r'^name\s*=\s*"([A-Za-z0-9_-]+)"', s)
                    if m:
                        pkg = m.group(1)
                elif cur_section == "test":
                    mn = re.match(r'^name\s*=\s*"([A-Za-z0-9_-]+)"', s)
                    mp = re.match(r'^path\s*=\s*"([^"]+)"', s)
                    if mn:
                        cur_name = mn.group(1)
                    if mp:
                        cur_path = mp.group(1)
            flush_test()
            if not pkg:
                continue

            visited: set[Path] = set()
            for entry in ("src/lib.rs", "src/main.rs"):
                p = crate_dir / entry
                if p.is_file():
                    _scan_rust_file_tests(
                        p, pkg, "lib", None, [], visited, exact, by_fn, ignored
                    )
            tests_dir = crate_dir / "tests"
            seen_test_paths: set[Path] = set()
            for tname, tpath in explicit_tests:
                if tpath.is_file():
                    seen_test_paths.add(tpath.resolve())
                    _scan_rust_file_tests(
                        tpath, pkg, "test", tname, [], visited, exact, by_fn, ignored
                    )
            if tests_dir.is_dir():
                for tf in sorted(tests_dir.glob("*.rs")):
                    if tf.resolve() not in seen_test_paths:
                        _scan_rust_file_tests(
                            tf, pkg, "test", tf.stem, [], visited, exact, by_fn, ignored
                        )
                for tf in sorted(tests_dir.glob("*/main.rs")):
                    if tf.resolve() not in seen_test_paths:
                        _scan_rust_file_tests(
                            tf, pkg, "test", tf.parent.name, [], visited, exact, by_fn, ignored
                        )
    return exact, by_fn, ignored


def discover_rust_source_inventory(
    repo: str | Path,
) -> tuple[set[str], dict[str, set[str]]]:
    """Discover Rust test names from source files (no Cargo compilation)."""
    exact, by_fn, _ = discover_rust_source_inventory_with_ignored(repo)
    return exact, by_fn


def parse_rust_test_list(test_list_path: str | Path) -> tuple[set[str], dict[str, set[str]]]:
    """Parse ``cargo test -- --list`` output into exact & fn-indexed Rust inventory."""
    exact: set[str] = set()
    by_fn: dict[str, set[str]] = defaultdict(set)
    text = Path(test_list_path).read_text(encoding="utf-8", errors="replace")
    job_pkg: str | None = None
    section_pkg: str | None = None
    binary: str | None = None
    for line in text.splitlines():
        if line.startswith("==== test job "):
            mpkg = re.search(
                r"(?:^|\s)(?:-p|--package)(?:=|\s+)([A-Za-z0-9_-]+)", line
            )
            job_pkg = mpkg.group(1) if mpkg else None
            section_pkg = None
            binary = None
            continue
        run = re.match(
            r"^\s*Running\s+(?:(unittests)\s+(\S+)|(\S+))(?:\s+\(([^)]+)\))?",
            line,
        )
        if run:
            section_pkg = None
            binary = None
            exe_path = run.group(4) or ""
            mbuild = re.search(
                r"(?:^|/)build/([A-Za-z0-9_-]+)/[0-9a-f]{8,}/out/", exe_path
            )
            if mbuild:
                section_pkg = mbuild.group(1)
            if run.group(1) != "unittests":
                target_path = run.group(3) or ""
                named = re.fullmatch(
                    r"tests/([A-Za-z0-9_-]+)(?:\.rs|/main\.rs)", target_path
                )
                binary = named.group(1) if named else None
            continue
        m = _RUST_TEST_LIST_RE.match(line)
        if not m:
            continue
        cname = m.group(1)
        fn_name = cname.rsplit("::", 1)[-1]
        pkg = job_pkg or section_pkg
        if pkg:
            pkg_norm = pkg.replace("-", "_")
            canonical = f"{pkg}::{binary}::{cname}" if binary else f"{pkg}::{cname}"
            for pfx in (pkg, pkg_norm):
                exact.add(f"{pfx}::{cname}")
                if binary:
                    exact.add(f"{pfx}::{binary}::{cname}")
            by_fn[fn_name].add(canonical)
            by_fn[cname].add(canonical)
        else:
            exact.add(cname)
            by_fn[fn_name].add(cname)
            by_fn[cname].add(cname)
    return exact, by_fn


def release_blocking_closure(beads: dict[str, dict], root_id: str = "fa-wwip") -> set[str]:
    """Compute the blocking closure reachable from ``root_id`` via blocking/parent edges."""
    if root_id not in beads:
        return set()
    closure: set[str] = set()
    queue: deque[str] = deque([root_id])
    while queue:
        bid = queue.popleft()
        if bid in closure or bid not in beads:
            continue
        closure.add(bid)
        row = beads[bid]
        for dep in row.get("dependencies") or []:
            dep_type = dep.get("type") or dep.get("dependency_type") or ""
            target = dep.get("depends_on_id") or dep.get("target_id") or ""
            if dep_type in ("blocks", "parent-child") and target in beads and target not in closure:
                queue.append(target)
    return closure


def find_landing_commit(repo: str | Path, verdict_commit: str, bead_id: str) -> str | None:
    """Return the first commit reachable from ``verdict_commit`` mentioning ``bead_id``."""
    pat = re.compile(
        r"(?<![A-Za-z0-9_.-])"
        + re.escape(bead_id)
        + r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
    )
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo), "log", "--format=%H%x00%B%x1e", verdict_commit],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return None
    for rec in out.split("\x1e"):
        rec = rec.lstrip("\r\n")
        if "\x00" not in rec:
            continue
        sha, body = rec.split("\x00", 1)
        if pat.search(body):
            return sha.strip()
    return None


def _classify_name_kind(name: str, rust_crates: set[str], py_stems: set[str]) -> str:
    prefix = name.split("::", 1)[0]
    prefix_norm = prefix.replace("-", "_")
    if prefix in ("check", "scripts/check.sh") or prefix.endswith(".sh"):
        return "script"
    if prefix.endswith(".py") or prefix in py_stems or prefix_norm in py_stems:
        return "python"
    if prefix.startswith(("crates/", "tools/")) and not prefix.endswith(".py"):
        return "rust"
    if prefix in rust_crates or prefix_norm in rust_crates:
        return "rust"
    if prefix.startswith("fa-") or prefix.startswith("fa_"):
        return "rust"
    return "script"


def compute_readiness(
    repo: str | Path,
    test_list_path: str | None = None,
    verdict_spec: str | None = None,
    verifier_script: str | None = None,
    gate_mode: bool = False,
) -> dict:
    """Compute closure readiness for every live (non-closed) bead in ``repo``."""
    beads = load_beads(repo, require_graph=True)
    rust_crates = discover_rust_crate_names(repo)
    py_exact, py_by_case = discover_python_inventory(repo)
    py_stems = {name.split("::", 1)[0] for name in py_exact if "::" in name and not name.endswith(".py")}
    script_exact, script_by_case = discover_script_inventory(repo)

    src_exact, src_by_fn, rust_ignored = discover_rust_source_inventory_with_ignored(repo)
    if test_list_path:
        rust_exact, rust_by_fn = parse_rust_test_list(test_list_path)
        rust_inventory_source = "test_list"
    else:
        rust_exact, rust_by_fn = src_exact, src_by_fn
        rust_inventory_source = "source"

    verdict_inv = None
    if verdict_spec:
        verdict_inv = load_verdict_inventory(
            repo, verdict_spec, verifier_script=verifier_script, for_close=True
        )

    all_by_case: dict[str, set[str]] = defaultdict(set)
    for mapping in (py_by_case, script_by_case, rust_by_fn):
        for k, vals in mapping.items():
            all_by_case[k].update(vals)

    closure_ids = release_blocking_closure(beads, "fa-wwip")
    gate_scope_all = len(closure_ids) == 0

    counts = {
        "live_total": 0,
        "closable": 0,
        "block_refused": 0,
        "name_unresolved": 0,
        "ambiguous_name": 0,
        "ignored_test": 0,
        "no_block": 0,
    }
    bead_reports: list[dict] = []
    gate_failures: list[dict] = []
    open_future_scripts: list[dict] = []
    closable_with_verdict: list[dict] = []

    for bid, row in sorted(beads.items()):
        status = row.get("status", "")
        if status == "closed":
            continue
        counts["live_total"] += 1
        in_closure = (bid in closure_ids) if not gate_scope_all else True
        desc = row.get("description") or ""
        kind, items = parse_acceptance_block_safe(desc)

        if kind == "missing":
            counts["no_block"] += 1
            bead_reports.append(
                {
                    "id": bid,
                    "status": status,
                    "category": "no_block",
                    "in_release_closure": in_closure,
                    "names": [],
                    "decision": "no_block",
                }
            )
            continue

        if kind == "invalid":
            counts["block_refused"] += 1
            entry = {
                "id": bid,
                "status": status,
                "category": "block_refused",
                "error": items[0],
                "in_release_closure": in_closure,
                "names": [],
                "decision": "refused",
            }
            bead_reports.append(entry)
            if gate_mode and in_closure:
                gate_failures.append(
                    {"id": bid, "reason": "block_refused", "detail": items[0]}
                )
            continue

        if kind == "none":
            # Process / doc-only bead.
            verdict_ok = True
            close_cmd = None
            verdict_reason = None
            if verdict_inv is not None:
                landing = find_landing_commit(repo, verdict_inv["commit"], bid)
                if not landing:
                    verdict_ok = False
                    verdict_reason = "no_landing_commit_in_verdict"
                else:
                    changed = subprocess.check_output(
                        [
                            "git",
                            "-C",
                            str(repo),
                            "diff-tree",
                            "--root",
                            "--no-commit-id",
                            "--name-only",
                            "-r",
                            landing,
                        ],
                        text=True,
                    ).splitlines()
                    if any(
                        p.startswith("crates/") or p.startswith("scripts/") for p in changed
                    ):
                        verdict_ok = False
                        verdict_reason = "none_bead_touches_code"
                    else:
                        close_cmd = (
                            f'bash scripts/close_bead.sh {bid} '
                            f'--verdict {verdict_spec} '
                            f'--reason "verified process/doc closure"'
                        )
            counts["closable"] += 1
            entry = {
                "id": bid,
                "status": status,
                "category": "closable",
                "in_release_closure": in_closure,
                "names": [
                    {
                        "raw": f"none: {items[0]}",
                        "kind": "none",
                        "resolution": "none",
                        "inventory_source": "policy",
                    }
                ],
                "decision": "closable" if verdict_ok else f"not_closable_in_verdict:{verdict_reason}",
            }
            if close_cmd:
                entry["close_command"] = close_cmd
                closable_with_verdict.append(
                    {"id": bid, "close_command": close_cmd, "mode": "process"}
                )
            bead_reports.append(entry)
            continue

        # kind == "tests"
        name_details = []
        has_unresolved = False
        has_ambiguous = False
        has_ignored = False
        all_passed_in_verdict = verdict_inv is not None

        for raw_name in items:
            nkind = _classify_name_kind(raw_name, rust_crates, py_stems)
            norm_name = raw_name.replace("-", "_")
            tail = raw_name.rsplit("::", 1)[-1]
            tail_no_test = tail[5:] if tail.startswith("test_") else tail
            reason: str | None = None

            if nkind == "python":
                inv_source = "python_ast"
                if matches_inventory(raw_name, py_exact):
                    resolution = "resolved"
                    suggestion = None
                    candidates: list[str] = []
                else:
                    cands = sorted(
                        py_by_case.get(tail, set()) | py_by_case.get(tail_no_test, set())
                    )
                    if len(cands) > 1:
                        resolution = "ambiguous"
                        has_ambiguous = True
                        suggestion = None
                        candidates = cands
                    else:
                        resolution = "unresolved"
                        has_unresolved = True
                        suggestion = cands[0] if len(cands) == 1 else None
                        candidates = cands
            elif nkind == "script":
                inv_source = "scripts_scan"
                if matches_inventory(raw_name, script_exact) or matches_inventory(
                    raw_name, py_exact
                ):
                    resolution = "resolved"
                    suggestion = None
                    candidates = []
                else:
                    cands = sorted(
                        script_by_case.get(tail, set())
                        | py_by_case.get(tail, set())
                        | py_by_case.get(tail_no_test, set())
                    )
                    if not cands:
                        # A Rust test written without its crate prefix (e.g.
                        # `numbers::foo`) lands in the `script` branch; still
                        # offer exact Rust candidates so spelling fixes are surfaced.
                        cands = sorted(rust_by_fn.get(tail, set()))
                    if len(cands) > 1:
                        resolution = "ambiguous"
                        has_ambiguous = True
                        suggestion = None
                        candidates = cands
                    else:
                        resolution = "unresolved"
                        has_unresolved = True
                        suggestion = cands[0] if len(cands) == 1 else None
                        candidates = cands
            else:
                inv_source = rust_inventory_source
                if raw_name in rust_ignored or norm_name in rust_ignored:
                    resolution = "ignored"
                    has_ignored = True
                    reason = "never runs in a counted step"
                    suggestion = None
                    candidates = []
                elif raw_name in rust_exact or norm_name in rust_exact:
                    resolution = (
                        "resolved" if rust_inventory_source == "test_list" else "source_only"
                    )
                    suggestion = None
                    candidates = []
                else:
                    cands = sorted(rust_by_fn.get(tail, set()))
                    if not cands:
                        # Check whether it actually exists in python/script inventories.
                        cross = sorted(
                            all_by_case.get(tail, set())
                            | all_by_case.get(tail_no_test, set())
                        )
                        cands = cross
                    if len(cands) > 1:
                        resolution = "ambiguous"
                        has_ambiguous = True
                        suggestion = None
                        candidates = cands
                    else:
                        resolution = "unresolved"
                        has_unresolved = True
                        suggestion = cands[0] if len(cands) == 1 else None
                        candidates = cands

            detail: dict = {
                "raw": raw_name,
                "kind": nkind,
                "resolution": resolution,
                "inventory_source": inv_source,
            }
            if reason:
                detail["reason"] = reason
            if suggestion:
                detail["suggestion"] = suggestion
            if candidates:
                detail["candidates"] = candidates

            if verdict_inv is not None:
                if matches_inventory(
                    raw_name, verdict_inv["failed"], verdict_inv.get("failed_unqualified")
                ):
                    detail["verdict_status"] = "FAIL"
                    all_passed_in_verdict = False
                elif matches_inventory(
                    raw_name, verdict_inv["passed"], verdict_inv.get("passed_unqualified")
                ):
                    detail["verdict_status"] = "PASS"
                else:
                    detail["verdict_status"] = "MISSING"
                    all_passed_in_verdict = False

            name_details.append(detail)
            if gate_mode and in_closure:
                if resolution == "ambiguous":
                    gate_failures.append(
                        {
                            "id": bid,
                            "reason": f"{nkind}_ambiguous",
                            "name": raw_name,
                            "suggestion": suggestion,
                            "candidates": candidates,
                        }
                    )
                elif nkind in ("python", "script") and resolution == "unresolved":
                    if status != "open" or candidates:
                        gate_failures.append(
                            {
                                "id": bid,
                                "reason": f"{nkind}_unresolved",
                                "name": raw_name,
                                "suggestion": suggestion,
                                "candidates": candidates,
                            }
                        )
                    else:
                        open_future_scripts.append(
                            {
                                "id": bid,
                                "reason": f"open_future_{nkind}",
                                "name": raw_name,
                            }
                        )

        if has_ambiguous:
            category = "ambiguous_name"
            counts["ambiguous_name"] += 1
        elif has_unresolved:
            category = "name_unresolved"
            counts["name_unresolved"] += 1
        elif has_ignored:
            category = "ignored_test"
            counts["ignored_test"] += 1
        else:
            category = "closable"
            counts["closable"] += 1

        decision = category
        close_cmd = None
        if verdict_inv is not None:
            if all_passed_in_verdict:
                landing = find_landing_commit(repo, verdict_inv["commit"], bid)
                if landing:
                    decision = "closable_in_verdict"
                    close_cmd = (
                        f'bash scripts/close_bead.sh {bid} '
                        f'--verdict {verdict_spec} '
                        f'--reason "verified acceptance tests in verdict {verdict_inv["note_id"][:12]}"'
                    )
                    closable_with_verdict.append(
                        {"id": bid, "close_command": close_cmd, "mode": "tests"}
                    )
                else:
                    decision = "passed_tests_missing_landing_commit"
            else:
                decision = "not_passed_in_verdict"

        entry = {
            "id": bid,
            "status": status,
            "category": category,
            "in_release_closure": in_closure,
            "names": name_details,
            "decision": decision,
        }
        if close_cmd:
            entry["close_command"] = close_cmd
        bead_reports.append(entry)

    return {
        "rust_inventory_source": rust_inventory_source,
        "release_closure_root": "fa-wwip" if not gate_scope_all else None,
        "release_closure_size": len(closure_ids),
        "verdict_note_id": verdict_inv["note_id"] if verdict_inv else None,
        "verdict_commit": verdict_inv["commit"] if verdict_inv else None,
        "counts": counts,
        "gate_passed": len(gate_failures) == 0,
        "gate_failures": gate_failures,
        "open_future_scripts": open_future_scripts,
        "closable_with_verdict": closable_with_verdict,
        "beads": bead_reports,
    }


def _main(argv: list[str]) -> int:
    cmd = argv[1]

    if cmd == "parse-block":
        repo, target = argv[2], argv[3]
        p = Path(target)
        if p.is_file():
            text = p.read_text(encoding="utf-8")
        else:
            beads = load_beads(repo)
            if target not in beads:
                die(f"bead `{target}` not found in {repo}/.beads/issues.jsonl")
            text = beads[target].get("description", "")
        try:
            kind, items = parse_acceptance_block(text)
        except ValueError as err:
            die(str(err))
        print(json.dumps({"kind": kind, "items": items}))
        return 0

    if cmd == "readiness":
        repo, test_list, verdict_spec, as_json, gate_mode = (
            argv[2],
            argv[3],
            argv[4],
            int(argv[5]) == 1,
            int(argv[6]) == 1,
        )
        report = compute_readiness(
            repo,
            test_list_path=test_list or None,
            verdict_spec=verdict_spec or None,
            gate_mode=gate_mode,
        )
        if as_json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            c = report["counts"]
            print(
                f"READINESS live={c['live_total']} closable={c['closable']} "
                f"block_refused={c['block_refused']} name_unresolved={c['name_unresolved']} "
                f"ambiguous_name={c['ambiguous_name']} ignored_test={c['ignored_test']} "
                f"no_block={c['no_block']} rust_inventory={report['rust_inventory_source']}"
            )
            for b in report["beads"]:
                names_summary = ", ".join(
                    f"{n['raw']}={n['resolution']}({n['inventory_source']})"
                    + (f"[{n['reason']}]" if n.get("reason") else "")
                    + (f"->{n['suggestion']}" if n.get("suggestion") else "")
                    for n in b["names"]
                )
                print(
                    f"BEAD id={b['id']} status={b['status']} category={b['category']} "
                    f"decision={b['decision']} closure={b['in_release_closure']} "
                    f"names=[{names_summary}]"
                )
            if report["verdict_note_id"]:
                print(
                    f"VERDICT_YIELD note_id={report['verdict_note_id'][:12]} "
                    f"closable_now={len(report['closable_with_verdict'])}"
                )
                for item in report["closable_with_verdict"]:
                    print(f"CLOSE_CMD {item['id']}: {item['close_command']}")
            if gate_mode:
                for of in report.get("open_future_scripts", []):
                    print(
                        f"INFO acceptance-readiness — {of['id']} {of['reason']}: {of['name']} "
                        "(open bead; future script/python test not yet written)"
                    )
                if report["gate_passed"]:
                    print("PASS acceptance-readiness — release closure blocks valid")
                else:
                    for gf in report["gate_failures"]:
                        detail = gf.get("detail") or gf.get("name") or ""
                        sug = f" suggestion={gf['suggestion']}" if gf.get("suggestion") else ""
                        print(f"FAIL acceptance-readiness — {gf['id']} {gf['reason']}: {detail}{sug}")
        if gate_mode and not report["gate_passed"]:
            return 1
        return 0

    if cmd == "closure-debt":
        repo, verdict_spec, as_json = argv[2], argv[3], int(argv[4])
        beads = load_beads(repo, require_graph=True)
        inv = None
        if verdict_spec:
            try:
                inv = load_verdict_inventory(repo, verdict_spec)
            except SystemExit:
                inv = None
        else:
            try:
                inv = load_verdict_inventory(repo, "HEAD")
            except SystemExit:
                inv = None

        closed_total = 0
        verdict_cited = 0
        process_closures = 0
        debt_beads = []
        for bid, row in sorted(beads.items()):
            if row.get("status") != "closed":
                continue
            closed_total += 1
            close_reason = row.get("close_reason", "") or ""
            desc = row.get("description", "") or ""
            kind, items = parse_acceptance_block_safe(desc)
            if kind == "none" or "[process-closure:" in close_reason:
                process_closures += 1
                continue
            has_citation = any(
                tok in close_reason for tok in ("[verdict_note:", "[manifest:", "note_id=")
            )
            if has_citation:
                verdict_cited += 1
            if kind == "tests":
                if inv is None or any(
                    not matches_inventory(t, inv["passed"], inv.get("passed_unqualified"))
                    or matches_inventory(t, inv["failed"], inv.get("failed_unqualified"))
                    for t in items
                ):
                    debt_beads.append(bid)
            elif not has_citation:
                debt_beads.append(bid)

        zero_verified = not debt_beads
        if zero_verified:
            for bid, row in beads.items():
                if row["status"] != "closed":
                    continue
                reason = row.get("close_reason") or ""
                citation = re.search(
                    r"\[verdict_note: ([0-9a-f]{12,40}) commit=([0-9a-f]{12,40}) tree=([0-9a-f]{12,40})\]$",
                    reason,
                )
                if not citation:
                    zero_verified = False
                    break
                script = Path(os.environ["FA_CLOSE_VERIFIER"]).with_name("close_bead.sh")
                args = [
                    "bash",
                    str(script),
                    bid,
                    "--repository",
                    repo,
                    "--reason",
                    "read-only closure audit",
                ]
                process = re.search(r"\[process-closure: (.+)\] \[verdict_note:", reason, re.S)
                if process:
                    args.extend(["--no-tests", process[1]])
                for evidence in dict.fromkeys(filter(None, [citation[1], verdict_spec])):
                    result = subprocess.run(
                        args + ["--verdict", evidence],
                        env={**os.environ, "FA_CLOSE_BEAD_DRY_RUN": "1"},
                        capture_output=True,
                        text=True,
                    )
                    fields = dict(
                        word.split("=", 1) for word in result.stdout.split() if "=" in word
                    )
                    if (
                        not result.returncode
                        and fields.get("bead") == bid
                        and all(
                            fields.get(key, "").startswith(prefix)
                            for key, prefix in zip(("note_id", "commit", "tree"), citation.groups())
                        )
                    ):
                        break
                else:
                    zero_verified = False
                    break
        report = {
            "closed_total": closed_total,
            "zero_debt_verified": zero_verified,
            "verdict_cited_closures": verdict_cited,
            "process_closures": process_closures,
            "closure_debt_count": len(debt_beads),
            "closure_debt_beads": debt_beads,
        }
        if as_json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"closed_total={closed_total}")
            print(f"verdict_cited_closures={verdict_cited}")
            print(f"process_closures={process_closures}")
            print(f"closure_debt_count={len(debt_beads)}")
        return 0

    if cmd == "regression-check":
        repo, days_str, verdict_spec, br_bin = argv[2:6]
        days = int(days_str)
        beads = load_beads(repo)
        inv = (
            load_verdict_inventory(repo, verdict_spec)
            if verdict_spec
            else load_verdict_inventory(repo, "HEAD")
        )
        cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
        regressions = []
        checked = 0
        for bid, row in sorted(beads.items()):
            if row.get("status") != "closed":
                continue
            closed_at_str = row.get("closed_at") or row.get("updated_at") or ""
            if closed_at_str:
                try:
                    dt = datetime.datetime.fromisoformat(
                        closed_at_str.replace("Z", "+00:00")
                    )
                    if dt < cutoff:
                        continue
                except Exception:
                    pass
            desc = row.get("description", "") or ""
            kind, items = parse_acceptance_block_safe(desc)
            if kind != "tests":
                continue
            checked += 1
            for t in items:
                if matches_inventory(
                    t, inv["failed"], inv.get("failed_unqualified")
                ) or not matches_inventory(
                    t, inv["passed"], inv.get("passed_unqualified")
                ):
                    regressions.append((bid, t))
        if regressions:
            for bid, t in regressions:
                title = f"closure regression in {bid}: {t}"
                desc = (
                    f"Automated 30-day closure-regression check found acceptance test `{t}` "
                    f"for closed bead `{bid}` missing or failing in verdict {inv['note_id']} "
                    f"(commit {inv['commit']})."
                )
                print(
                    f"CLOSURE_REGRESSION bead={bid} test={t} verdict_note={inv['note_id']}"
                )
                try:
                    subprocess.run(
                        [
                            br_bin,
                            "create",
                            "--title",
                            title,
                            "--priority",
                            "0",
                            "--type",
                            "bug",
                            "--description",
                            desc,
                        ],
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                except Exception:
                    pass
            return 1
        print(
            f"CLOSURE_REGRESSION_OK checked_beads={checked} days={days} "
            f"verdict_note={inv['note_id']}"
        )
        return 0

    if cmd == "verify-close":
        (
            repo,
            bead_id,
            verdict_spec,
            landing_commit,
            no_tests_reason,
            require_block,
        ) = argv[2:8]
        inv = load_verdict_inventory(repo, verdict_spec, for_close=True)
        beads = load_beads(repo)
        row = beads.get(bead_id)

        kind = "missing"
        items: list[str] = []
        if row is not None:
            try:
                kind, items = parse_acceptance_block(row.get("description", "") or "")
            except ValueError as err:
                die(f"bead {bead_id}: {err}")

        if no_tests_reason:
            if kind == "tests":
                die(
                    f"bead {bead_id} declares acceptance-tests {items}; "
                    "cannot override with --no-tests"
                )
            kind = "none"
            items = [no_tests_reason]

        if kind == "missing" and require_block == "1":
            die(
                f"bead {bead_id} lacks an ```acceptance-tests``` fenced block "
                "(or --no-tests reason for pure doc/process beads)"
            )

        if kind == "none":
            reason_text = items[0]
            changed = subprocess.check_output(
                [
                    "git",
                    "-C",
                    repo,
                    "diff-tree",
                    "--root",
                    "--no-commit-id",
                    "--name-only",
                    "-r",
                    landing_commit,
                ],
                text=True,
            ).splitlines()
            code_paths = [
                p for p in changed if p.startswith("crates/") or p.startswith("scripts/")
            ]
            if code_paths:
                die(
                    f"bead {bead_id} landing commit {landing_commit[:12]} touches code paths "
                    f"({', '.join(code_paths[:3])}); `none:` / `--no-tests` is restricted "
                    "to pure doc/process beads"
                )
            print(
                f"CLOSE_BEAD_LOG bead={bead_id} landing={landing_commit} "
                f"verdict_commit={inv['commit']} tree={inv['tree']} note_id={inv['note_id']} "
                f"mode=process_closure reason={json.dumps(reason_text)} decision=ALLOW",
                file=sys.stderr,
            )
            print(
                json.dumps(
                    {
                        "decision": "ALLOW",
                        "mode": "process",
                        "process_reason": reason_text,
                        "commit": inv["commit"],
                        "tree": inv["tree"],
                        "note_id": inv["note_id"],
                    }
                )
            )
            return 0

        if kind == "tests":
            hits = []
            misses = []
            failed_hits = []
            for t in items:
                if matches_inventory(t, inv["failed"], inv.get("failed_unqualified")):
                    failed_hits.append(t)
                elif matches_inventory(t, inv["passed"], inv.get("passed_unqualified")):
                    hits.append(t)
                else:
                    misses.append(t)
            decision = "ALLOW" if (not misses and not failed_hits) else "REFUSE"
            print(
                f"CLOSE_BEAD_LOG bead={bead_id} landing={landing_commit} "
                f"verdict_commit={inv['commit']} tree={inv['tree']} note_id={inv['note_id']} "
                f"parsed_tests={json.dumps(items)} hits={json.dumps(hits)} "
                f"misses={json.dumps(misses)} failed={json.dumps(failed_hits)} "
                f"decision={decision}",
                file=sys.stderr,
            )
            if failed_hits:
                die(
                    f"acceptance test(s) FAILED in verdict {inv['note_id'][:12]}: "
                    f"{', '.join(failed_hits)}"
                )
            if misses:
                die(
                    f"acceptance test(s) missing from verdict {inv['note_id'][:12]} inventory: "
                    f"{', '.join(misses)}"
                )

        print(
            json.dumps(
                {
                    "decision": "ALLOW",
                    "mode": "tests" if kind == "tests" else "legacy-manifest",
                    "tests": items,
                    "commit": inv["commit"],
                    "tree": inv["tree"],
                    "note_id": inv["note_id"],
                }
            )
        )
        return 0

    die(f"unknown helper subcommand: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
