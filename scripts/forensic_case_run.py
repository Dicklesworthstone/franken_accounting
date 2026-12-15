"""Find, reproduce and independently challenge principal differences in public BLMIS exhibits.

Scan a pinned Glantz, Square One or Magnify original offline. Run builds a fresh
analysis book. Verify needs only the original PDF, ADS package, independent pins
and fa-verify. All successful commands emit one JSON object. Amounts are USD cents.
"""

from __future__ import annotations

import argparse
import csv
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
import public_ledger as ledger
import public_ledger_portable_proof as portable

# Selection by authenticated bytes only. A renamed source keeps the same scope.
CASES = {
    replay.source.SOURCE_SHA256: ("glantz", "all", replay.run_glantz_native),
    square.source.SOURCE_SHA256: ("square-one", square.source.ACCOUNT, square.run_native),
    magnify.source.SOURCE_SHA256: ("magnify", "magnify", magnify.run_native),
}


class UsageError(ValueError):
    """A selector or option the caller can fix without changing the evidence."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)


def parse_args(argv):
    parser = Parser(
        description=__doc__, allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Example from the repository root (new paths only)
  python3 -B scripts/blmis_source.py fetch --output glantz.pdf
  python3 -B scripts/forensic_case_run.py scan --pdf glantz.pdf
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
    run = sub.add_parser("run", help="issue, challenge and replay a new local book", allow_abbrev=False,
                         description="Post all monetary rows with a local fixture reviewer, then check native proofs "
                         "and altered copies. Keep the output private. Share only the public ADS directory.")
    verify = sub.add_parser("verify", help="verify a complete received ADS package offline", allow_abbrev=False)
    costs = sub.add_parser("metrics", help="measure a local native transcript without asserting verification",
                           allow_abbrev=False)
    for command in (parser, scan, run, verify, costs):
        command.add_argument("--json", action="store_true", help="emit one JSON event (default)")
    for command in (scan, run, verify):
        command.add_argument("--pdf", required=True, type=Path, help="original pinned trustee PDF")
    for command in (scan, verify):
        select = command.add_mutually_exclusive_group()
        select.add_argument("--account", help="expand this source account, eight discrepancy changes at a time")
        select.add_argument("--row", help="explain one exact source row ID, including zero-movement rows")
        command.add_argument("--offset", type=int, default=0, help="start at this change index with --account")
    for command in (run, verify):
        command.add_argument("--fa-verify", type=Path, default=replay.ROOT / "target/debug/fa-verify")
    run.add_argument("--fa", type=Path, default=replay.ROOT / "target/debug/fa")
    run.add_argument("--out", required=True, type=Path, help="new private output directory")
    costs.add_argument("--out", required=True, type=Path, help="existing replay directory with commands.jsonl")
    verify.add_argument("--package", required=True, type=Path, help="received ADS directory")
    verify.add_argument("--key", required=True, help="independently trusted public key, 64 hex digits")
    verify.add_argument("--expect-checkpoint", required=True, help="externally selected checkpoint OID, 64 hex digits")
    seen = set()
    for arg in sys.argv[1:] if argv is None else argv:
        if arg.startswith("--"):
            option = arg.partition("=")[0]
            if option in seen:
                raise UsageError(f"pass {option} only once")
            seen.add(option)
    args = parser.parse_args(argv)
    if "--offset" in seen and (args.account is None or args.offset < 0):
        raise UsageError("--offset requires --account and a nonnegative change index")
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


def findings(accounts: dict, account: str | None = None, offset: int = 0) -> dict:
    if account is not None:
        if account not in accounts:
            raise UsageError(f"unknown account, choose one of {', '.join(sorted(accounts))}")
        changes = accounts[account]["difference_changes"]
        if offset and offset >= len(changes):
            raise UsageError(f"only {len(changes)} changes, omit --offset to start at the beginning")
        return {"account": account, "detail": {**accounts[account], "offset": offset,
                "change_count": len(changes), "difference_changes": changes[offset:offset + 8],
                "next_offset": offset + 8 if offset + 8 < len(changes) else None}}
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
    return {"accounts": result, "expand": ["--account ACCOUNT", "--row ROW_ID"]}


def explain_row(rows: list[dict], target: str, legs: list[dict] | None = None) -> dict:
    """Bind the source handle to the already verified recording order, never to an amount match."""
    balances = Counter()
    entries = iter(sorted((leg for leg in legs if leg["line_no"] == "1"),
                          key=lambda leg: int(leg["recorded_seq"]))) if legs is not None else None
    for row in rows:
        movement = row["principal_movement_cents"]
        before = balances[row["account"]]
        balances[row["account"]] += movement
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
            result.update(before_cents=before, after_cents=before + movement,
                          difference_cents=before + movement - row["printed_balance_cents"])
            if entries is not None:
                result["journal"] = ({"entry": "E:" + leg["entry_id"], "recorded_seq": int(leg["recorded_seq"])}
                                     if leg else None)
            return {"row": result}
    raise UsageError("unknown row ID, select a first_change or a row_id from --account")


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
           key: str, checkpoint: str, account=None, row=None, offset=0) -> dict:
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
        detail = findings(proof["principal_by_account"], account, offset)
    keys = ("source_observations", "entries", "monetary_and_dimension_legs", "verified_turnover",
            "original_pdf_citations", "native_verifier_checks", "recipient_selection", "ads_bundle_sha256",
            "verifier_sha256")
    return {**{k: proof[k] for k in keys}, **detail}


def execute(args) -> dict:
    if args.action == "metrics":
        with (args.out / "commands.jsonl").open("rb") as stream:
            return {"event": "issuer_transcript_measured", "scope": "logged calls only, no verification",
                    **transcript(stream)}
    if not args.pdf.is_file():
        raise OSError("--pdf must point to an existing regular file. Check the path relative to the working directory.")
    if args.pdf.stat().st_size > magnify.source.SOURCE_BYTES:
        raise ValueError("--pdf exceeds the largest pinned original. Supply an unchanged trustee exhibit.")
    pdf = ledger.RuntimeFile.capture(args.pdf)
    if pdf.digest not in CASES:
        raise ValueError("PDF does not match a pinned Glantz, Square One or Magnify original")
    case, selection, issue = CASES[pdf.digest]
    result = {"case": case, "source_sha256": pdf.digest,
              "scope": "Exhibit principal with published transfer credits. Gaps are computed minus printed in USD cents."}
    if args.action == "scan":
        rows = read_rows(pdf.path, case)
        result.update(event="source_scanned", source_observations=len(rows),
                      monetary_rows=sum(bool(item["principal_movement_cents"]) for item in rows))
        result.update(explain_row(rows, args.row) if args.row is not None else
                      findings(source_fold(rows), args.account, args.offset))
        if args.account is not None:
            detail = result["detail"]
            detail["monetary_rows"] = detail.pop("journal_entries")
            for change in detail["difference_changes"]:
                change["source_principal_cents"] = change.pop("signed_principal_cents")
                del change["recorded_seq"]
    elif args.action == "verify":
        result.update(event="recipient_verified", **verify(pdf.path, case, selection, args.fa_verify,
                      args.package, args.key, args.expect_checkpoint, args.account, args.row, args.offset))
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
    try:
        result = execute(parse_args(argv))
    except (UsageError, replay.source.EnvironmentError, OSError, subprocess.SubprocessError,
            ValueError, ledger.ReplayError, TypeError, KeyError, IndexError, csv.Error) as error:
        code = 2 if isinstance(error, UsageError) else 4 if isinstance(
            error, (replay.source.EnvironmentError, OSError, subprocess.SubprocessError)) else 8
        hint = {2: "Use scan --help, run --help, metrics --help or verify --help.",
                4: "Check input paths, executable permissions and Poppler pdftotext. Preserve partial runs.",
                8: "Keep the original evidence. Check the PDF digest, complete ADS package and external trust pins."}
        print(json.dumps({"v": 1, "event": "error", "exit": code, "message": str(error)[:512],
                          "fix": hint[code]}, sort_keys=True))
        return code
    print(json.dumps({"v": 1, **result}, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
