"""Find, reproduce and independently challenge principal differences in public BLMIS exhibits.

Scan a pinned Glantz, Square One or Magnify original or a retained exhibit CSV offline.
CSV scans cover only the retained rows and never verify a PDF. Run builds a fresh
analysis book. Verify needs only the original PDF, ADS package, independent pins
and fa-verify. All successful commands emit one JSON object. Amounts are USD cents.
"""

from __future__ import annotations

import argparse
import csv
import difflib
import hashlib
import io
import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import blmis_magnify_replay as magnify
import blmis_replay as replay
import blmis_square_one_replay as square
from forensic_intake import OutputParser, emit_line, robot_help
import public_ledger as ledger
import public_ledger_portable_proof as portable

# Selection by authenticated bytes only. A renamed source keeps the same scope.
CASES = {
    replay.source.SOURCE_SHA256: ("glantz", "all", replay.run_glantz_native),
    square.source.SOURCE_SHA256: ("square-one", square.source.ACCOUNT, square.run_native),
    magnify.source.SOURCE_SHA256: ("magnify", "magnify", magnify.run_native),
}

# These readers verify both the retained CSV and its metadata against code-owned pins.
# Glantz's retained rows cover only one exhibit, unlike an original-PDF scan.
EXHIBITS = {
    module.ROWS_SHA256: (CASES[module.SOURCE_SHA256][0], module)
    for module in (replay.source, square.source, magnify.source)
}
DEFAULT_LIMIT = 64
MAX_LIMIT = 512


class UsageError(ValueError):
    """A selector or option the caller can fix without changing the evidence."""

    def __init__(self, message, *, code="invalid_arguments", suggestion=None, fix=None, valid_actions=None):
        super().__init__(message)
        self.code = code
        self.suggestion = suggestion
        self.fix = fix
        self.valid_actions = valid_actions


class PDFPathError(OSError):
    """The original exhibit cannot be opened at the given location."""


class Parser(OutputParser):
    def error(self, message):
        # argparse diagnostics can include trailing values or an explicit switch payload.
        if message.startswith("argument --limit:"):
            raise UsageError("--limit needs a page size", code="invalid_limit",
                             fix=f"Use --compact --limit {DEFAULT_LIMIT} or omit --limit.")
        if message.startswith("unrecognized arguments:"):
            message = "unexpected arguments, check the options for this command"
        elif "ignored explicit argument" in message:
            message = "the --compact, --json and --help switches do not take values"
        raise UsageError(message)


def change_index(value):
    try:
        return int(value)
    except ValueError:
        raise UsageError("invalid --offset", code="invalid_offset",
                         fix="Use the previous next_offset or omit --offset to restart.") from None


def page_limit(value):
    try:
        limit = int(value)
    except ValueError:
        limit = 0
    if 1 <= limit <= MAX_LIMIT:
        return limit
    raise UsageError("invalid --limit", code="invalid_limit",
                     fix=f"Use --compact --limit with an integer from 1 to {MAX_LIMIT}.")


def action_name(argv):
    return next((arg for arg in argv if arg != "--json"), "")


def reject_unknown(kind, value, commands, action=None):
    if kind == "option":
        # Match across all commands first. A local near-match may have a different effect.
        choices = {}
        for name, command in commands.items():
            for flag in command._option_string_actions:
                if flag.startswith("--"):
                    choices.setdefault(flag, []).append(name)
        prefixes = [name for name in choices if name.startswith(value)]
        suggestion = value if value in choices else prefixes[0] if len(prefixes) == 1 else None
        if not prefixes and len(value) >= 5:
            matches = difflib.get_close_matches(value[2:], [name[2:] for name in choices], n=1, cutoff=0.65)
            suggestion = "--" + matches[0] if matches else None
        if suggestion and action not in choices[suggestion]:
            owners = sorted(choices[suggestion], key=lambda name: name == "run")
            fix = f"Use {suggestion} with {' or '.join(owners)}. Inspect {owners[0]} --help before retrying."
            raise UsageError(f"{suggestion} requires a different command", code="option_for_other_action",
                             suggestion=suggestion if suggestion != value else None, fix=fix, valid_actions=owners)
    else:
        matches = difflib.get_close_matches(value, commands, n=1, cutoff=0.7)
        suggestion = matches[0] if matches else None
    message = f"unknown {kind}"
    if suggestion:
        message += f", did you mean {suggestion}?"
    raise UsageError(message, code=f"unknown_{kind}", suggestion=suggestion,
                     fix=f"Check the intended {kind} and retry with {suggestion}." if suggestion else None)


def parse_args(argv):
    parser = Parser(
        description=__doc__, allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Example from the repository root (new paths only)
  python3 -B scripts/blmis_source.py fetch --output glantz.pdf
  python3 -B scripts/forensic_case_run.py scan --pdf glantz.pdf
  python3 -B scripts/forensic_case_run.py scan --pdf glantz.pdf --compact --limit 512
  python3 -B scripts/forensic_case_run.py scan --pdf glantz.pdf --account 1ZR010
  python3 -B scripts/forensic_case_run.py run --pdf glantz.pdf --out new-case
  python3 -B scripts/forensic_case_run.py metrics --out new-case
  python3 -B scripts/forensic_case_run.py verify --pdf glantz.pdf --package new-case/ads \\
      --key "$TRUSTED_KEY" --expect-checkpoint "$EXPECTED_OID" --row SRC-BLM-001:1ZR010:p38:l23

Use a separately trusted key and checkpoint for verification. Never derive
trust from an incoming package. Exit 2 indicates usage, 4 environment and
8 an invalid proof, source, or comparison. Errors are JSON on stdout.""")
    sub = parser.add_subparsers(dest="action", required=True)
    scan = sub.add_parser("scan", help="fold source rows without a book or network", allow_abbrev=False)
    source = scan.add_mutually_exclusive_group(required=True)
    source.add_argument("--pdf", type=Path, help="original pinned trustee PDF")
    source.add_argument("--exhibit-csv", type=Path, help="pinned retained rows.csv, Glantz covers only 1ZA192")
    scan.add_argument("--csv-sha256", help="require the same SHA-256 as the original intake selection")
    scan.add_argument("--pdf-sha256", help="require the exact PDF selected at intake, even across recognized cases")
    run = sub.add_parser("run", help="issue, challenge and replay a new local book", allow_abbrev=False,
                         description="Post all monetary rows with a local fixture reviewer, then check native proofs "
                         "and altered copies. Keep the output private. Share only the public ADS directory.")
    verify = sub.add_parser("verify", help="verify a complete received ADS package offline", allow_abbrev=False,
                            description="Verify the signed package and original exhibit. Use --compact --limit 512 "
                                        "for changes with recorded_seq and entry. Both are null for unposted rows.")
    costs = sub.add_parser("metrics", help="measure a local native transcript without asserting verification",
                           allow_abbrev=False)
    for command in (parser, scan, run, verify, costs):
        command.add_argument("--json", action="store_true", help="emit one JSON event (default)")
    for command in (run, verify):
        command.add_argument("--pdf", required=True, type=Path, help="original pinned trustee PDF")
    for command in (scan, verify):
        command.epilog = ("For all changes use --compact --limit 512. Pair columns with each array in changes. "
                          "Follow selector_argv.next_page until absent. For full detail use selector_argv.account, "
                          "then next_page or next_changed_account. Use --row ROW_ID to inspect any change. "
                          "On a row, follow previous_row, previous_change or next_change within its account. "
                          "Replace all selectors (--account, --row, --offset, --compact, --limit) with one argument "
                          "array. Keep the original command, source and trust inputs.")
        select = command.add_mutually_exclusive_group()
        select.add_argument("--account", help="select one source account (eight changes per page unless compact)")
        select.add_argument("--row", help="explain the cumulative difference and its change on one source row, "
                            "including zero-movement rows")
        command.add_argument("--compact", action="store_true",
                             help="page changes ordered by account then exhibit row, in USD cents")
        command.add_argument("--limit", default=DEFAULT_LIMIT,
                             help=f"changes per --compact page (1 to {MAX_LIMIT}, default {DEFAULT_LIMIT})")
        command.add_argument("--offset", default=0,
                             help="zero-based change index with --account or --compact")
    for command in (run, verify):
        command.add_argument("--fa-verify", type=Path, default=replay.ROOT / "target/debug/fa-verify")
    run.add_argument("--fa", type=Path, default=replay.ROOT / "target/debug/fa")
    run.add_argument("--out", required=True, type=Path, help="new private output directory")
    costs.add_argument("--out", required=True, type=Path, help="existing replay directory with commands.jsonl")
    verify.add_argument("--package", required=True, type=Path, help="received ADS directory")
    verify.add_argument("--key", required=True, help="independently trusted public key, 64 hex digits")
    verify.add_argument("--expect-checkpoint", required=True, help="externally selected checkpoint OID, 64 hex digits")
    argv = sys.argv[1:] if argv is None else argv
    robot_help(parser, argv, tool=Path(__file__).name, commands=sub.choices)
    action = action_name(argv)
    command = sub.choices.get(action, parser)
    if (action.startswith("--") and action.partition("=")[0] not in parser._option_string_actions
            and any(action.partition("=")[0] in cmd._option_string_actions for cmd in sub.choices.values())):
        # Skip option values even if one happens to be spelled like a command.
        words = iter(argv)
        intended = None
        for word in words:
            if word in sub.choices:
                intended = word
                break
            if word.startswith("--") and word not in ("--json", "--compact") and "=" not in word:
                next(words, None)
        raise UsageError("command options precede the action", code="action_required_first",
                         suggestion=intended, fix=f"Put {intended or 'the action'} before command options. "
                         "Only --json can precede the action.")
    if action and not action.startswith("-") and command is parser:
        reject_unknown("command", action, sub.choices)
    seen = set()
    pdf_arg = ""
    for index, arg in enumerate(argv):
        if arg.startswith("--"):
            option, equals, value = arg.partition("=")
            if option not in command._option_string_actions:
                reject_unknown("option", option, sub.choices, action)
            if option in seen:
                raise UsageError(f"pass {option} only once")
            seen.add(option)
            if option == "--pdf":
                if equals:
                    pdf_arg = value
                elif index + 1 < len(argv) and not argv[index + 1].startswith("--"):
                    pdf_arg = argv[index + 1]
    if (command in (scan, run, verify) and not pdf_arg and "--exhibit-csv" not in seen
            and not {"--help", "-h"}.intersection(argv)):
        raise UsageError("--pdf requires the original trustee exhibit", code="pdf_required",
                         fix="Pass --pdf with the path to a pinned Glantz, Square One or Magnify PDF.")
    if "--row" in seen and seen.intersection(("--account", "--compact", "--limit", "--offset")):
        raise UsageError("--row selects one full row", code="invalid_selector",
                         fix="Keep --row and remove --account, --compact, --limit and --offset.")
    args = parser.parse_args(argv)
    if args.action == "scan" and args.csv_sha256 is not None:
        if args.exhibit_csv is None or not re.fullmatch("[0-9a-f]{64}", args.csv_sha256):
            raise UsageError("--csv-sha256 needs --exhibit-csv and 64 lowercase hex digits",
                             fix="Use the complete scan_argv from the intake file.")
    if args.action == "scan" and args.pdf_sha256 is not None:
        if args.pdf is None or not re.fullmatch("[0-9a-f]{64}", args.pdf_sha256):
            raise UsageError("--pdf-sha256 needs --pdf and 64 lowercase hex digits",
                             fix="Use the complete scan_argv from the intake file.")
    # Parse values here so argparse never includes caller data in numeric diagnostics.
    if "--limit" in seen:
        if not args.compact:
            raise UsageError("--limit requires --compact", code="invalid_limit",
                             fix="Add --compact for change pages or remove --limit for full detail.")
        args.limit = page_limit(args.limit)
    if "--offset" in seen:
        args.offset = change_index(args.offset)
        if (args.account is None and not args.compact) or args.offset < 0:
            raise UsageError("--offset requires --account or --compact and a nonnegative change index",
                             code="invalid_offset", fix="Use selector_argv.next_page or omit --offset to restart.")
    if args.action == "verify":
        for name, value in (("--key", args.key), ("--expect-checkpoint", args.expect_checkpoint)):
            if not re.fullmatch("[a-fA-F0-9]{64}", value):
                raise UsageError(f"{name} requires 64 independently supplied hexadecimal digits")
    return args


def read_rows(pdf: Path, case: str) -> list[dict]:
    if case == "square-one":
        return square.source.read_pdf_rows(pdf)
    if case == "magnify":
        return magnify.source.read_pdf_rows(pdf)
    return replay.source.read_glantz_pdf_rows(pdf, all_accounts=True)


def source_fold(rows: list[dict]) -> dict:
    """No native sequences exist at scan time. Zero movements remain observations."""
    movements = {}
    for row in rows:
        amount = row["principal_movement_cents"]
        if amount:
            channel = replay.source.CASH_ACCOUNT if row["cash_movement_cents"] else replay.source.TRANSFER_ACCOUNT
            movements[row["row_id"]] = (channel, amount, None)
    return replay.reconcile_exhibit_principal(rows, movements)


def check_offset(offset, count):
    if offset and offset >= count:
        raise UsageError(f"only {count} changes, omit --offset to start at the beginning", code="invalid_offset",
                         fix="Remove --offset and follow selector_argv.next_page for the same selection.")


def compact_page(accounts, offset, limit, *, verified):
    """Project the existing fold. A change's prior gap belongs to its account, even across pages."""
    columns = ["account", "row_id", "previous_difference_cents", "difference_cents",
               "signed_principal_cents" if verified else "source_principal_cents",
               "printed_principal_cents", "pdf_page", "source_line"]
    if verified:
        columns.extend(("recorded_seq", "entry"))
    page = []
    for code in sorted(accounts):
        changes = accounts[code]["difference_changes"]
        if offset >= len(changes):
            offset -= len(changes)
            continue
        for index in range(offset, min(len(changes), offset + limit - len(page))):
            item = changes[index]
            previous = changes[index - 1]["difference_cents"] if index else 0
            row = [code, item["row_id"], previous, item["difference_cents"], item["signed_principal_cents"],
                   item["printed_principal_cents"], item["pdf_page"], item["source_line"]]
            if verified:
                row.extend((item["recorded_seq"], item["entry"]))
            page.append(row)
        if len(page) == limit:
            break
        offset = 0
    return columns, page


def findings(accounts: dict, account: str | None = None, offset: int = 0, *,
             compact=False, limit=DEFAULT_LIMIT, verified=False) -> dict:
    if account is not None and account not in accounts:
        choices = ", ".join(sorted(accounts))
        raise UsageError(f"unknown account, choose one of {choices}", code="unknown_account",
                         fix=f"Use --account with one of {choices} or remove it for all accounts.")
    if compact and account is not None:
        accounts = {account: accounts[account]}
    changed = sorted(code for code, item in accounts.items() if item["difference_changes"])
    if account is not None and not compact:
        changes = accounts[account]["difference_changes"]
        check_offset(offset, len(changes))
        page = changes[offset:offset + 8]
        next_offset = offset + len(page) if offset + len(page) < len(changes) else None
        selectors = {"row": ["--row", page[0]["row_id"]]} if page else {}
        if next_offset is not None:
            selectors["next_page"] = ["--account", account, "--offset", str(next_offset)]
        elif following := next((code for code in changed if code > account), None):
            selectors["next_changed_account"] = ["--account", following]
        return {"account": account, "selector_argv": selectors, "detail": {**accounts[account], "offset": offset,
                "change_count": len(changes), "difference_changes": page, "next_offset": next_offset}}
    result = {}
    for code, detail in sorted(accounts.items()):
        changes = detail["difference_changes"]
        result[code] = {
            "observations": detail["source_observations"],
            "different_observations": detail["observations_with_difference"],
            "closing_principal_cents": detail["closing_principal_cents"],
            "closing_gap_cents": detail["difference_from_printed_cents"],
            "change_count": len(changes),
            "first_change": changes[0]["row_id"] if changes else None,
        }
    selectors = {}
    first = changed[0] if changed else next(iter(result), None)
    if first is not None:
        selectors["account"] = ["--account", first]
        if result[first]["first_change"] and not compact:
            selectors["row"] = ["--row", result[first]["first_change"]]
            selectors["compact"] = ["--compact", "--limit", str(MAX_LIMIT)]
    count = sum(item["change_count"] for item in result.values())
    summary = {"accounts": result, "changed_account_count": len(changed), "change_count": count,
               "expand": ["--account ACCOUNT", "--row ROW_ID"], "selector_argv": selectors}
    if compact:
        check_offset(offset, count)
        columns, page = compact_page(accounts, offset, limit, verified=verified)
        next_offset = offset + len(page) if offset + len(page) < count else None
        if page:
            selectors["account"] = ["--account", page[0][0]]
            selectors["row"] = ["--row", page[0][1]]
        if next_offset is not None:
            suffix = ["--compact", "--limit", str(limit), "--offset", str(next_offset)]
            if account is not None:
                suffix.extend(["--account", account])
            selectors["next_page"] = suffix
        summary.update(columns=columns, changes=page, unit="USD cents", offset=offset, limit=limit,
                       next_offset=next_offset)
        if account is not None:
            summary["account"] = account
    return summary


def explain_row(rows: list[dict], target: str, legs: list[dict] | None = None) -> dict:
    """Bind the source handle to the already verified recording order, never to an amount match."""
    balances = Counter()
    previous = {}
    last_change = {}
    entries = iter(sorted((leg for leg in legs if leg["line_no"] == "1"),
                          key=lambda leg: int(leg["recorded_seq"]))) if legs is not None else None
    observations = iter(rows)
    for row in observations:
        account = row["account"]
        movement = row["principal_movement_cents"]
        before = balances[account]
        balances[account] += movement
        prior = previous.get(account)
        prior_gap = before - prior["printed_balance_cents"] if prior else 0
        gap = balances[account] - row["printed_balance_cents"]
        leg = next(entries, None) if movement and entries is not None else None
        ledger.require(not movement or entries is None or leg is not None, "missing verified principal leg")
        if row["row_id"] == target:
            fields = ("row_id", "account", "date", "pdf_page", "source_line", "description", "raw_line_sha256",
                      "cash_movement_cents", "transfer_movement_cents", "printed_balance_cents")
            result = {key: row[key] for key in fields}
            for key in ("reported_literal", "transfer_credit_role", "footnote_premises", "excluded_reported_cents",
                        "reported_marker", "marker_source_line"):
                if key in row:
                    result[key] = row[key]
            result.update(before_cents=before, principal_movement_cents=movement, after_cents=balances[account],
                          previous_printed_balance_cents=prior["printed_balance_cents"] if prior else None,
                          previous_difference_cents=prior_gap, difference_cents=gap,
                          difference_change_cents=gap - prior_gap)
            if entries is not None:
                result["journal"] = ({"entry": "E:" + leg["entry_id"], "recorded_seq": int(leg["recorded_seq"])}
                                     if leg else None)
            selectors = {"account": ["--account", account]}
            if prior:
                selectors["previous_row"] = ["--row", prior["row_id"]]
            if account in last_change:
                selectors["previous_change"] = ["--row", last_change[account]]
            # A change can occur on an unposted observation. Navigate by
            # source order without consuming or inventing any journal identity.
            running = balances[account]
            for later in observations:
                if later["account"] == account:
                    running += later["principal_movement_cents"]
                    if running - later["printed_balance_cents"] != gap:
                        selectors["next_change"] = ["--row", later["row_id"]]
                        break
            return {"row": result, "selector_argv": selectors}
        previous[account] = row
        if gap != prior_gap:
            last_change[account] = row["row_id"]
    example = f" Example from the first observation: --row {rows[0]['row_id']}." if rows else ""
    raise UsageError("unknown row ID", code="unknown_row",
                     fix="Use the exact source row_id. --compact lists changed observations only." + example)


def transcript(stream: io.BufferedIOBase) -> dict:
    """Count complete issuer calls and UTF-8 output bytes. Never execute logged argv."""
    exits, phases = Counter(), Counter()
    stdout = stderr = 0
    digest = hashlib.sha256()
    for number, line in enumerate(iter(lambda: stream.readline(64 * 1024 * 1024), b""), 1):
        digest.update(line)
        ledger.require(line.endswith(b"\n"), f"partial or oversized command record {number} (64 MiB limit)")
        try:
            item = json.loads(line)
        except (ValueError, RecursionError) as error:
            raise ledger.ReplayError(f"invalid native transcript JSON at command {number}") from error
        ledger.require(isinstance(item, dict) and set(item) == {"command", "exit", "stdout", "stderr"},
                       "unexpected native transcript fields")
        command = item["command"]
        ledger.require(isinstance(command, list) and len(command) >= 2 and type(item["exit"]) is int
                       and all(isinstance(arg, str) for arg in command)
                       and isinstance(item["stdout"], str) and isinstance(item["stderr"], str)
                       and (command[1] != "--book" or len(command) >= 4),
                       "malformed native transcript record")
        exits[item["exit"]] += 1
        stdout += len(item["stdout"].encode())
        stderr += len(item["stderr"].encode())
        if command[1] != "--book":
            phases["verifier"] += 1
        elif command[3] == "post" and item["exit"] == 0:
            try:
                event = json.loads(item["stdout"])["event"]
            except (ValueError, KeyError, TypeError, RecursionError) as error:
                raise ledger.ReplayError(f"invalid post result at command {number}") from error
            ledger.require(event in ("posted", "recorded"), f"unexpected post result at command {number}")
            phases["retry" if event == "recorded" else "post"] += 1
        elif command[3] in ("replay", "procedure", "export", "verify", "registers"):
            phases[command[3]] += 1
        else:
            phases["other"] += 1
    ledger.require(bool(exits), "empty native transcript")
    return {"commands": sum(exits.values()), "exit_counts": dict(exits), "calls": dict(phases),
            "stdout_bytes": stdout, "stderr_bytes": stderr, "transcript_sha256": digest.hexdigest()}


def verify(pdf: Path, case: str, selection: str, verifier: Path, package: Path,
           key: str, checkpoint: str, account=None, row=None, offset=0, *, compact=False, limit=DEFAULT_LIMIT) -> dict:
    proof = replay.verify_recipient_audit(verifier, package, pdf, account=selection, public_key=key,
                                          checkpoint=checkpoint, format_name="ads", check_principal=True)
    ledger.require(proof["status"] == "PASS" and proof["source_account_selection"] == selection
                   and proof["recipient_selection"]["checkpoint_oid"] == checkpoint.lower(),
                   "recipient proof differs from requested source or checkpoint")
    if row is not None:
        # Only use leg identities from the exact package the verifier just checked.
        with portable.audit_package(package, "ads") as snapshot:
            ledger.require(snapshot.submitted == proof["proof_files"], "package changed before drill-down")
            detail = explain_row(read_rows(pdf, case), row, list(ledger.exported_rows(
                snapshot.directory / "GL_Detail.txt", "ads")))
    else:
        detail = findings(proof["principal_by_account"], account, offset, compact=compact, limit=limit, verified=True)
    keys = ("source_observations", "entries", "monetary_and_dimension_legs", "verified_turnover",
            "original_pdf_citations", "native_verifier_checks", "recipient_selection", "ads_bundle_sha256",
            "verifier_sha256")
    return {**{k: proof[k] for k in keys}, **detail}


def scan_findings(rows, args):
    """Project observations without claiming any journal identity or verification."""
    result = explain_row(rows, args.row) if args.row is not None else findings(
        source_fold(rows), args.account, args.offset, compact=args.compact, limit=args.limit)
    result.update(source_observations=len(rows), monetary_rows=sum(bool(r["principal_movement_cents"]) for r in rows))
    if args.account is not None and not args.compact:
        detail = result["detail"]
        detail["monetary_rows"] = detail.pop("journal_entries")
        for change in detail["difference_changes"]:
            change["source_principal_cents"] = change.pop("signed_principal_cents")
            del change["recorded_seq"]
    return result


def scan_exhibit(args):
    path = args.exhibit_csv
    if not path.is_file():
        raise FileNotFoundError("--exhibit-csv needs a readable retained rows.csv")
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("--exhibit-csv exceeds the largest supported retained extract")
    selected = ledger.RuntimeFile.capture(path)
    if args.csv_sha256 is not None and selected.digest != args.csv_sha256:
        raise ValueError("--exhibit-csv changed since intake")
    if selected.digest not in EXHIBITS:
        raise ValueError("--exhibit-csv must match the retained Glantz, Square One or Magnify rows exactly")
    case, module = EXHIBITS[selected.digest]
    # The selected bytes match the in-tree copy by digest. Ignore adjacent caller-supplied metadata.
    rows, _ = module.load_fixture()
    result = scan_findings(rows, args)
    selected.check()
    return {"event": "exhibit_csv_scanned", "case": case, "csv_sha256": selected.digest,
            "metadata_sha256": module.METADATA_SHA256, "account_scope": sorted({r["account"] for r in rows}),
            "scope": "Retained CSV only. No original PDF, book or ADS verification. "
                     "Gaps are computed principal minus printed balance in USD cents.", **result}


def execute(args) -> dict:
    if args.action == "scan" and args.exhibit_csv is not None:
        return scan_exhibit(args)
    if args.action == "metrics":
        with (args.out / "commands.jsonl").open("rb") as stream:
            return {"event": "issuer_transcript_measured", "scope": "logged calls only, no verification",
                    **transcript(stream)}
    if not args.pdf.is_file():
        raise PDFPathError(f"--pdf must point to an existing regular file, checked {args.pdf.absolute()}")
    if args.pdf.stat().st_size > magnify.source.SOURCE_BYTES:
        raise ValueError("--pdf exceeds the largest pinned original. Supply an unchanged trustee exhibit.")
    pdf = ledger.RuntimeFile.capture(args.pdf)
    if args.action == "scan" and args.pdf_sha256 is not None and pdf.digest != args.pdf_sha256:
        raise ValueError("PDF changed since intake. Restore the selected original and replay scan_argv unchanged.")
    if pdf.digest not in CASES:
        raise ValueError("PDF does not match a pinned Glantz, Square One or Magnify original")
    case, selection, issue = CASES[pdf.digest]
    result = {"case": case, "source_sha256": pdf.digest,
              "scope": "Exhibit principal with published transfer credits. Gaps are computed minus printed in USD cents."}
    if args.action == "scan":
        result.update(event="source_scanned", **scan_findings(read_rows(pdf.path, case), args))
    elif args.action == "verify":
        result.update(event="recipient_verified", **verify(pdf.path, case, selection, args.fa_verify,
                      args.package, args.key, args.expect_checkpoint, args.account, args.row, args.offset,
                      compact=args.compact, limit=args.limit))
    else:
        if args.out.exists() or args.out.is_symlink():
            raise UsageError("--out already exists, use a fresh directory or inspect it with metrics --out")
        pins = [ledger.RuntimeFile.capture(path) for path in (args.fa, args.fa_verify)]
        started = time.monotonic_ns()
        issued = issue(pins[0].path, pins[1].path, args.out, pdf.path)
        finished = time.monotonic_ns()
        ledger.require(issued["status"] == "PASS", "issuer did not complete the selected case")
        for pin in pins:
            pin.check()
        issued["elapsed_seconds"] = round((finished - started) / 1_000_000_000, 3)
        ledger.write_json(args.out / "report.json", issued)
        with (args.out / "commands.jsonl").open("rb") as stream:
            costs = transcript(stream)
        ledger.require(costs["commands"] == issued["commands"], "transcript command count mismatch")
        trusted = issued["ads_recipient_selection"]
        before = time.monotonic_ns()
        checked = verify(pdf.path, case, selection, pins[1].path, args.out / "ads",
                         trusted["checkpoint_public_key"], trusted["checkpoint_oid"])
        # Selector arguments are only valid on read-only scan and verify.
        checked.pop("selector_argv")
        after = time.monotonic_ns()
        pins[1].check()
        result.update(event="local_case_replayed", **checked, issuer_transcript=costs,
                      issuer_ms=(finished - started) // 1_000_000, recipient_ms=(after - before) // 1_000_000,
                      fa_sha256=issued["binaries"]["fa_sha256"], checkpoint_public_key=trusted["checkpoint_public_key"],
                      trust="Local fixture principals and issuer-selected checkpoint. Independently authenticate both pins before relying on verify.",
                      handoff=["verify", "--pdf", str(pdf.path), "--package", str(args.out / "ads"),
                               "--key", "<trusted-public-key>", "--expect-checkpoint", "<trusted-checkpoint-oid>"])
    pdf.check()
    return result


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        result = execute(parse_args(argv))
    except (UsageError, replay.source.EnvironmentError, OSError, subprocess.SubprocessError,
            ValueError, ledger.ReplayError, TypeError, KeyError, IndexError, csv.Error) as error:
        code = 2 if isinstance(error, UsageError) else 4 if isinstance(
            error, (replay.source.EnvironmentError, OSError, subprocess.SubprocessError)) else 8
        hint = {2: "Use scan --help, run --help, metrics --help or verify --help.",
                4: "Check input paths, executable permissions and Poppler pdftotext. Preserve partial runs.",
                8: "Keep the original evidence. Check the PDF digest, complete ADS package and external trust pins."}
        event = {"v": 1, "event": "error", "exit": code, "message": str(error)[:512], "fix": hint[code]}
        action = action_name(argv)
        if action == "scan" and code in (4, 8) and any(a.partition("=")[0] == "--exhibit-csv" for a in argv):
            event["fix"] = ("Recheck the retained rows.csv against the original intake SHA-256. "
                            "Use scan_argv unchanged. Keep the repository's pinned rows and source.json together.")
        if isinstance(error, UsageError):
            event["code"] = error.code
            if error.suggestion:
                event["suggestion"] = error.suggestion
                if error.code in ("unknown_command", "action_required_first"):
                    action = error.suggestion
            if error.fix:
                event["fix"] = error.fix
            if error.valid_actions:
                event["valid_actions"] = error.valid_actions
                action = error.valid_actions[0]
        if isinstance(error, PDFPathError):
            event.update(code="pdf_unavailable", fix="Pass --pdf with an absolute path to the readable original PDF.")
        scope = [action] if action in ("scan", "run", "verify", "metrics") else []
        event["help_argv"] = [sys.executable, "-B", str(Path(__file__).resolve()), "--json", *scope, "--help"]
        return emit_line(json.dumps(event, sort_keys=True), code)
    return emit_line(json.dumps({"v": 1, **result}, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
