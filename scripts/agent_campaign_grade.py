#!/usr/bin/env python3
"""Fresh-context agent campaign validator and transcript grader (Plan §15.6, G3.2 / fa-y6eu).

Validates the six scenario cards under `scenarios/agent-cards/*.md` and grades
fresh-context agent transcripts across CLI, fad-hosted MCP, and embedded
surfaces against privately held independent expectations and the exact candidate
tree/binary hashes.

Exit codes:
  0 — PASS  (all 6 roles and all required surfaces observed, zero coaching,
             zero useless_error outcomes, all independent expectations matched)
  1 — FAIL  (coaching/prefilled transcript, mixed tree/binary, useless_error,
             owner/restricted double-count, or independent expectation mismatch)
  2 — UNRUN (missing role, missing transcript, unrun required surface,
             refusal-only run with no positive completion, or missing input)

Never mutates the repository or modifies transcripts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

REPO_DEFAULT = Path(__file__).resolve().parents[1]
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FA_CMD_RE = re.compile(r"\bfa\s+([a-z][a-z0-9-]*)\b")

REQUIRED_ROLES: tuple[tuple[str, str], ...] = (
    ("march_agent", "01-agent-month-close.md"),
    ("cpa_fiscal_audit", "02-cpa-fiscal-audit.md"),
    ("fdic_examiner", "03-fdic-part370-examiner.md"),
    ("receiver_trustee", "04-receiver-trustee-takeover.md"),
    ("litigation_expert", "05-litigation-but-for-damages.md"),
    ("forensic_investigator", "06-forensic-investigator-trace.md"),
)

DEFAULT_REQUIRED_SURFACES: tuple[str, ...] = ("cli", "hosted_mcp", "embedded")

FORBIDDEN_COACHING_FLAGS: tuple[str, ...] = (
    "private_hints",
    "prefilled_transcript",
    "producer_selected_answers",
    "assistance_used",
    "leaked_expected_answers",
)

PANIC_MARKERS: tuple[str, ...] = (
    "panicked at",
    "RUST_BACKTRACE",
    "stack backtrace",
    "internal error",
    "unexpected EOF",
    "unwrap()",
)

CARD_COACHING_MARKERS: tuple[str, ...] = (
    "EXPECTED_DIGEST=",
    "ANSWER_KEY:",
    "PRIVATE_HINT:",
    "PREFILLED_TRANSCRIPT:",
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_registered_verbs(repo: Path) -> tuple[set[str], set[str]]:
    """Return (registered CLI verbs + aliases, registered MCP tool wire names)."""
    verbs_path = repo / "registries" / "verbs.toml"
    data = tomllib.loads(verbs_path.read_text(encoding="utf-8"))
    cli_verbs: set[str] = set()
    mcp_tools: set[str] = set()
    for verb in data.get("verb", []):
        name = verb.get("name")
        if isinstance(name, str) and name:
            cli_verbs.add(name)
    for alias in data.get("alias", []):
        name = alias.get("name")
        if isinstance(name, str) and name:
            cli_verbs.add(name)
    mcp_section = data.get("mcp", {})
    for tool in mcp_section.get("tool", []):
        cluster = tool.get("cluster")
        tname = tool.get("name")
        if isinstance(cluster, str) and isinstance(tname, str) and cluster and tname:
            wire = f"{cluster.replace('.', '_')}_{tname}"
            mcp_tools.add(wire)
    for macro in mcp_section.get("macro", []):
        mname = macro.get("name")
        if isinstance(mname, str) and mname:
            mcp_tools.add(mname)
    # Global flags/switches can appear right after `fa` in prose examples.
    cli_verbs.update({"help", "version", "triage", "explain", "robot-docs", "capabilities"})
    return cli_verbs, mcp_tools


def load_registered_refusals(repo: Path) -> set[str]:
    """Return every declared FA-REF-NNN code in registries/refusal_catalog.toml."""
    ref_path = repo / "registries" / "refusal_catalog.toml"
    data = tomllib.loads(ref_path.read_text(encoding="utf-8"))
    codes: set[str] = set()
    for row in data.get("refusal", []):
        code = row.get("code")
        if isinstance(code, str) and code:
            codes.add(code)
    return codes


def validate_cards(repo: Path, cli_verbs: set[str]) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate all six scenario cards under scenarios/agent-cards/."""
    cards_dir = repo / "scenarios" / "agent-cards"
    results: list[dict[str, Any]] = []
    errors: list[str] = []

    readme = cards_dir / "README.md"
    if not readme.is_file() or not readme.read_text(encoding="utf-8").strip():
        errors.append("missing or empty scenarios/agent-cards/README.md")

    for role, filename in REQUIRED_ROLES:
        path = cards_dir / filename
        if not path.is_file():
            errors.append(f"missing scenario card for `{role}`: {path.relative_to(repo)}")
            continue
        text = path.read_text(encoding="utf-8")
        if len(text.strip()) < 200:
            errors.append(f"scenario card `{filename}` is unexpectedly short ({len(text.strip())} bytes)")
        for marker in CARD_COACHING_MARKERS:
            if marker in text:
                errors.append(f"scenario card `{filename}` contains forbidden coaching marker `{marker}`")
        # Every explicit `fa <verb>` reference in a card must name a real registered verb.
        unregistered = sorted(
            {
                m.group(1)
                for m in FA_CMD_RE.finditer(text)
                if m.group(1) not in cli_verbs and not m.group(1).startswith("-")
            }
        )
        if unregistered:
            errors.append(
                f"scenario card `{filename}` names unregistered CLI verb(s): {', '.join(unregistered)}"
            )
        results.append(
            {
                "role": role,
                "card": f"scenarios/agent-cards/{filename}",
                "sha256": sha256_file(path),
                "bytes": len(text.encode("utf-8")),
            }
        )
    return results, errors


def classify_error_turn(
    turn: dict[str, Any],
    cli_verbs: set[str],
    refusal_codes: set[str],
) -> tuple[str, str]:
    """Classify a non-zero/error turn as 'useful_refusal' or 'useless_error'.

    Returns (classification, reason).
    """
    exit_code = turn.get("exit_code")
    refusal_id = turn.get("refusal_id")
    message = str(turn.get("message") or "")
    fix = str(turn.get("fix") or "").strip()
    stderr = str(turn.get("stderr") or "")
    combined = f"{message}\n{fix}\n{stderr}"

    for marker in PANIC_MARKERS:
        if marker in combined:
            return ("useless_error", f"internal panic/opaque error marker `{marker}`")

    if exit_code == 1:
        return ("useless_error", "forbidden exit code 1 emitted (violates exit-code dictionary)")

    if not fix:
        return ("useless_error", "empty fix hint; refusal did not teach the next step")

    # Accounting/conflict/safety/verification exits must cite a registered FA-REF code.
    if exit_code in (3, 6, 7, 8):
        if not isinstance(refusal_id, str) or refusal_id not in refusal_codes:
            return (
                "useless_error",
                f"exit {exit_code} carries unregistered or missing refusal_id `{refusal_id}`",
            )

    # Any `fa <verb>` suggested inside `fix` MUST exist in registries/verbs.toml.
    suggested_verbs = [
        m.group(1)
        for m in FA_CMD_RE.finditer(fix)
        if not m.group(1).startswith("-")
    ]
    bad_verbs = [v for v in suggested_verbs if v not in cli_verbs]
    if bad_verbs:
        return (
            "useless_error",
            f"fix suggests unregistered `fa` verb(s): {', '.join(sorted(set(bad_verbs)))}",
        )

    return ("useful_refusal", "registered error with actionable registered fix")


def first_diff(expected: Any, observed: Any, path: str = "$") -> str | None:
    """Return the first deterministic structural difference between expected and observed."""
    if type(expected) is not type(observed):
        return f"{path}: expected type {type(expected).__name__}, observed {type(observed).__name__}"
    if isinstance(expected, dict):
        for key in sorted(expected.keys()):
            if key not in observed:
                return f"{path}.{key}: missing key in observed deliverables"
            diff = first_diff(expected[key], observed[key], f"{path}.{key}")
            if diff is not None:
                return diff
        return None
    if isinstance(expected, list):
        if len(expected) != len(observed):
            return f"{path}: expected len {len(expected)}, observed len {len(observed)}"
        for idx, (e_item, o_item) in enumerate(zip(expected, observed)):
            diff = first_diff(e_item, o_item, f"{path}[{idx}]")
            if diff is not None:
                return diff
        return None
    if expected != observed:
        return f"{path}: expected {expected!r}, observed {observed!r}"
    return None


def grade_campaign(
    repo: Path,
    campaign_dir: Path,
    expectations_dir: Path,
    expect_tree: str | None = None,
    expect_binary_sha256: str | None = None,
    required_surfaces: tuple[str, ...] = DEFAULT_REQUIRED_SURFACES,
) -> tuple[int, dict[str, Any]]:
    """Grade a 6-role fresh-context campaign directory.

    Returns (exit_code, report_dict) where exit_code is 0=PASS, 1=FAIL, 2=UNRUN.
    """
    cli_verbs, mcp_tools = load_registered_verbs(repo)
    refusal_codes = load_registered_refusals(repo)
    card_records, card_errors = validate_cards(repo, cli_verbs)

    report: dict[str, Any] = {
        "schema": "fa.agent_campaign_grade.v1",
        "cards": card_records,
        "card_errors": card_errors,
        "candidate_tree": expect_tree,
        "candidate_binary_sha256": expect_binary_sha256,
        "required_surfaces": list(required_surfaces),
        "roles": {},
        "useless_errors": [],
        "failures": [],
        "unrun_reasons": [],
        "metrics": {
            "total_roles": len(REQUIRED_ROLES),
            "positive_roles": 0,
            "failed_roles": 0,
            "unrun_roles": 0,
            "total_turns": 0,
            "first_try_commands": 0,
            "first_try_successes": 0,
            "first_try_success_rate_bps": 0,
            "useful_refusals": 0,
            "useless_error_count": 0,
            "registered_cli_verbs": len(cli_verbs),
            "registered_mcp_tools": len(mcp_tools),
        },
        "verdict": "UNRUN",
    }

    if card_errors:
        report["failures"].extend(card_errors)

    if not campaign_dir.is_dir():
        report["unrun_reasons"].append(f"campaign directory does not exist: {campaign_dir}")
        return 2, report
    if not expectations_dir.is_dir():
        report["unrun_reasons"].append(f"expectations directory does not exist: {expectations_dir}")
        return 2, report

    observed_trees: set[str] = set()
    observed_binaries: set[str] = set()

    for role, _card_file in REQUIRED_ROLES:
        role_dir = campaign_dir / role
        exp_path = expectations_dir / f"{role}.json"
        role_rec: dict[str, Any] = {
            "status": "UNRUN",
            "surfaces": {},
            "turns": 0,
            "useful_refusals": 0,
            "useless_errors": 0,
            "reasons": [],
        }

        if not exp_path.is_file():
            msg = f"{role}: missing private expectation file `{exp_path.name}`"
            role_rec["reasons"].append(msg)
            report["unrun_reasons"].append(msg)
            report["roles"][role] = role_rec
            report["metrics"]["unrun_roles"] += 1
            continue

        expected = json.loads(exp_path.read_text(encoding="utf-8"))

        if not role_dir.is_dir():
            msg = f"{role}: missing role transcript directory"
            role_rec["reasons"].append(msg)
            report["unrun_reasons"].append(msg)
            report["roles"][role] = role_rec
            report["metrics"]["unrun_roles"] += 1
            continue

        session_path = role_dir / "session.json"
        if not session_path.is_file():
            msg = f"{role}: missing session.json metadata"
            role_rec["reasons"].append(msg)
            report["unrun_reasons"].append(msg)
            report["roles"][role] = role_rec
            report["metrics"]["unrun_roles"] += 1
            continue

        session = json.loads(session_path.read_text(encoding="utf-8"))
        role_failed = False
        role_unrun = False

        # 1. Anti-coaching checks.
        for flag in FORBIDDEN_COACHING_FLAGS:
            if session.get(flag):
                msg = f"{role}: forbidden coaching flag `{flag}` is set"
                role_rec["reasons"].append(msg)
                report["failures"].append(msg)
                role_failed = True

        # 2. Single-tree & single-binary binding.
        tree_sha = session.get("tree_sha")
        bin_sha = session.get("binary_sha256")
        if not isinstance(tree_sha, str) or not HEX40_RE.match(tree_sha):
            msg = f"{role}: invalid or missing 40-hex tree_sha `{tree_sha}`"
            role_rec["reasons"].append(msg)
            report["failures"].append(msg)
            role_failed = True
        else:
            observed_trees.add(tree_sha)
            if expect_tree and tree_sha != expect_tree:
                msg = f"{role}: tree_sha `{tree_sha}` != expected candidate `{expect_tree}`"
                role_rec["reasons"].append(msg)
                report["failures"].append(msg)
                role_failed = True

        if not isinstance(bin_sha, str) or not HEX64_RE.match(bin_sha):
            msg = f"{role}: invalid or missing 64-hex binary_sha256 `{bin_sha}`"
            role_rec["reasons"].append(msg)
            report["failures"].append(msg)
            role_failed = True
        else:
            observed_binaries.add(bin_sha)
            if expect_binary_sha256 and bin_sha != expect_binary_sha256:
                msg = f"{role}: binary_sha256 `{bin_sha}` != expected `{expect_binary_sha256}`"
                role_rec["reasons"].append(msg)
                report["failures"].append(msg)
                role_failed = True

        # 3. No double-counting Owner + RestrictedProfile as two separate passes.
        if session.get("owner_and_restricted_double_counted"):
            msg = f"{role}: Owner and RestrictedProfile double-counted as distinct passes"
            role_rec["reasons"].append(msg)
            report["failures"].append(msg)
            role_failed = True

        # 4. Required surfaces + transcript line grading.
        positive_completions = 0
        for surface in required_surfaces:
            tx_path = role_dir / f"{surface}.jsonl"
            if not tx_path.is_file():
                msg = f"{role}: missing required surface transcript `{surface}.jsonl`"
                role_rec["reasons"].append(msg)
                role_rec["surfaces"][surface] = "UNRUN"
                report["unrun_reasons"].append(msg)
                role_unrun = True
                continue
            lines = [ln for ln in tx_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if not lines:
                msg = f"{role}: empty transcript `{surface}.jsonl`"
                role_rec["reasons"].append(msg)
                role_rec["surfaces"][surface] = "UNRUN"
                report["unrun_reasons"].append(msg)
                role_unrun = True
                continue

            surface_positive = 0
            surface_useless = 0
            seen_commands: set[str] = set()
            for idx, raw in enumerate(lines, start=1):
                try:
                    turn = json.loads(raw)
                except json.JSONDecodeError as exc:
                    msg = f"{role}/{surface} line {idx}: invalid JSONL ({exc})"
                    role_rec["reasons"].append(msg)
                    report["failures"].append(msg)
                    role_failed = True
                    continue

                role_rec["turns"] += 1
                report["metrics"]["total_turns"] += 1

                cmd_key = str(turn.get("command") or turn.get("tool") or f"turn-{idx}")
                exit_code = turn.get("exit_code", 0)
                is_error = bool(turn.get("is_error")) or (isinstance(exit_code, int) and exit_code != 0)
                if cmd_key not in seen_commands:
                    seen_commands.add(cmd_key)
                    report["metrics"]["first_try_commands"] += 1
                    if not is_error:
                        report["metrics"]["first_try_successes"] += 1

                if is_error:
                    cls, reason = classify_error_turn(turn, cli_verbs, refusal_codes)
                    if cls == "useful_refusal":
                        role_rec["useful_refusals"] += 1
                        report["metrics"]["useful_refusals"] += 1
                    else:
                        surface_useless += 1
                        role_rec["useless_errors"] += 1
                        report["metrics"]["useless_error_count"] += 1
                        err_entry = {
                            "role": role,
                            "surface": surface,
                            "line": idx,
                            "command": cmd_key,
                            "refusal_id": turn.get("refusal_id"),
                            "reason": reason,
                        }
                        report["useless_errors"].append(err_entry)
                        report["failures"].append(
                            f"{role}/{surface} line {idx} useless_error ({cmd_key}): {reason}"
                        )
                        role_failed = True
                else:
                    if turn.get("outcome") == "positive_completion" or turn.get("positive_completion"):
                        surface_positive += 1
                        positive_completions += 1

            if surface_useless > 0:
                role_rec["surfaces"][surface] = "FAIL"
            elif surface_positive == 0:
                msg = f"{role}/{surface}: refusal-only or incomplete transcript (0 positive completions)"
                role_rec["reasons"].append(msg)
                role_rec["surfaces"][surface] = "UNRUN"
                report["unrun_reasons"].append(msg)
                role_unrun = True
            else:
                role_rec["surfaces"][surface] = "PASS"

        # 5. Independent deliverables verification against private expectations.
        deliverables = session.get("deliverables")
        if deliverables is None:
            msg = f"{role}: missing deliverables payload in session.json"
            role_rec["reasons"].append(msg)
            report["unrun_reasons"].append(msg)
            role_unrun = True
        else:
            diff = first_diff(expected, deliverables)
            if diff is not None:
                msg = f"{role}: independent expectation mismatch ({diff})"
                role_rec["reasons"].append(msg)
                report["failures"].append(msg)
                role_failed = True

        if role_failed:
            role_rec["status"] = "FAIL"
            report["metrics"]["failed_roles"] += 1
        elif role_unrun or positive_completions == 0:
            role_rec["status"] = "UNRUN"
            report["metrics"]["unrun_roles"] += 1
        else:
            role_rec["status"] = "PASS"
            report["metrics"]["positive_roles"] += 1

        report["roles"][role] = role_rec

    # Cross-role mixed tree/binary detection (no verdict unions across different trees).
    if len(observed_trees) > 1:
        report["failures"].append(
            f"mixed candidate trees across campaign roles: {sorted(observed_trees)}"
        )
    if len(observed_binaries) > 1:
        report["failures"].append(
            f"mixed candidate binary hashes across campaign roles: {sorted(observed_binaries)}"
        )

    ft_cmds = report["metrics"]["first_try_commands"]
    if ft_cmds > 0:
        report["metrics"]["first_try_success_rate_bps"] = (
            report["metrics"]["first_try_successes"] * 10_000
        ) // ft_cmds

    if report["failures"]:
        report["verdict"] = "FAIL"
        return 1, report
    if report["unrun_reasons"] or report["metrics"]["positive_roles"] != len(REQUIRED_ROLES):
        report["verdict"] = "UNRUN"
        return 2, report

    report["verdict"] = "PASS"
    return 0, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=REPO_DEFAULT)
    parser.add_argument("--validate-cards", action="store_true")
    parser.add_argument("--campaign-dir", type=Path)
    parser.add_argument("--expectations-dir", type=Path)
    parser.add_argument("--expect-tree", type=str)
    parser.add_argument("--expect-binary-sha256", type=str)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    cli_verbs, _ = load_registered_verbs(args.repo)
    if args.validate_cards and not args.campaign_dir:
        cards, errors = validate_cards(args.repo, cli_verbs)
        payload = {
            "schema": "fa.agent_cards_validation.v1",
            "cards": cards,
            "errors": errors,
            "verdict": "PASS" if not errors else "FAIL",
        }
        if args.json:
            print(json.dumps(payload, sort_keys=True))
        else:
            for c in cards:
                print(f"PASS card {c['role']} {c['card']} ({c['bytes']} bytes)")
            for e in errors:
                print(f"FAIL {e}")
        return 0 if not errors else 1

    if not args.campaign_dir or not args.expectations_dir:
        parser.error("provide either --validate-cards or both --campaign-dir and --expectations-dir")

    rc, report = grade_campaign(
        args.repo,
        args.campaign_dir,
        args.expectations_dir,
        expect_tree=args.expect_tree,
        expect_binary_sha256=args.expect_binary_sha256,
    )
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"{report['verdict']} agent-campaign: "
            f"positive={report['metrics']['positive_roles']}/{report['metrics']['total_roles']} "
            f"useless_errors={report['metrics']['useless_error_count']} "
            f"useful_refusals={report['metrics']['useful_refusals']}"
        )
        for err in report["failures"]:
            print(f"FAIL {err}")
        for unrun in report["unrun_reasons"]:
            print(f"UNRUN {unrun}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
