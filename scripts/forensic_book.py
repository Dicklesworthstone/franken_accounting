"""Rehearse a selected ledger in an existing analysis book with an issued Agent token.

Scan with forensic_intake.py first. Pass the same directory and options, the
pinned manifest, unit registry digest and OID of each reviewed source held by the book. By default
rehearse only. To append, repeat with --expect-proposal HEX --draft NAME.
This tool never issues tokens, attests, creates accounts or promotes a draft.
For workbooks and delimited text, start with the table's group_argv and
use the returned rehearsal.argv_prefix with the retained original document.
For one ledger, --entry-limit N selects a review group by first appearance of
each journal ID. Use --entry-offset K to start at a later complete entry.
Only use ranges when groups can be reviewed and appended independently.
Run group_argv or next_argv directly without a shell to read the current or
next group from the original input. Neither command needs a token or book.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

import forensic_intake as intake


class Refused(ValueError):
    def __init__(self, message, fix, code=8):
        super().__init__(message)
        self.fix, self.code = fix, code


def digest(value):
    return hashlib.sha256(intake.encoded(value).encode()).hexdigest()


def checked_source(scan, doc, oid, table_name=None, expected_sha=None):
    """Use only full, unredacted bytes. Filename, label and receipt alone do not suffice."""
    data = doc["data"]
    content = data.get("bytes_hex")
    if (doc["event"] != "document_read" or data.get("view") != "full" or data.get("oid") != oid
            or not isinstance(content, str) or len(content) > 2 * intake.MAX_FILE
            or data.get("size") * 2 != len(content) or not re.fullmatch("[0-9a-f]+", content)):
        raise Refused("missing or incomplete native source", "obtain full read access to the original document")
    sha = hashlib.sha256(bytes.fromhex(content)).hexdigest()
    if expected_sha is not None and sha != expected_sha:
        raise Refused("document belongs to a different source", "use the retained OID for the selected file")
    files = [f for f in scan["files"] if f["sha256"] == sha]
    if len(files) != 1:
        raise Refused("document does not identify exactly one input", "compare original bytes and duplicate paths")
    item = files[0]
    if table_name is not None:
        table = intake.draft_table(item, table_name)
        return dict(item, tables=[table], table_review=intake.table_context(item, table))
    if (item["kind"] != "csv" or item["issues"] or len(item["tables"]) != 1
            or not item["tables"][0].get("import_candidate")):
        raise Refused("selected source is not an unambiguous ledger CSV",
                      "Inspect the intake. For a workbook or delimited ledger follow tables[].group_argv "
                      "and use that group's rehearsal.argv_prefix.", 3)
    return item


def amount(minor, scale, unit):
    whole, fraction = divmod(abs(minor), 10 ** scale)
    return (f"{whole}.{fraction:0{scale}d}" if scale else str(whole)) + f" {unit}"


def proposal(scan, selection, *, offset=0, limit=None):
    """Project cited ledger rows, never inferred bank matches, into native intents."""
    registry = intake.UNIT_REGISTRY.read_bytes()
    if hashlib.sha256(registry).hexdigest() != scan["units_sha256"]:
        raise Refused("units changed after scan", "rescan with the current unit registry")
    scales = {r["code"]: r["scale"] for r in tomllib.loads(registry.decode())["unit"]}
    intents, sources, totals = [], [], {}
    if offset < 0 or (limit is not None and limit < 1) or (offset and limit is None):
        raise intake.Usage("invalid entry range", "Start with --entry-offset 0 --entry-limit 1 to select one entry.")
    if limit is not None and len(selection) != 1:
        raise intake.Usage("entry ranges require exactly one selected --document",
                           "Select one CSV for a range or omit both --entry-limit and --entry-offset.")
    for item, oid in sorted(selection, key=lambda pair: pair[0]["path"]):
        table, = item["tables"]
        if not table["rows"] or len(table["rows"]) != table["row_count"]:
            raise Refused("incomplete selected ledger", "recover all source rows")
        rows = table["rows"]
        ids, end, chosen = intake.entry_range(table, offset, limit)
        source = dict(path=item["path"], sha256=item["sha256"], oid=oid,
                      rows=len(chosen), entries=end - offset, **item.get("table_review", {}))
        citation = f"source {source['table']}" if "table" in source else "source"
        if limit is not None:
            source.update(entry_offset=offset, entry_limit=limit, source_entries=len(ids), source_rows=len(rows),
                          first_entry=ids[offset], last_entry=ids[end-1],
                          next_offset=end if end < len(ids) else None)
        sources.append(source)
        group = {}
        for row in chosen:
            key = row["entry_id"]
            if key not in group:
                group[key] = dict(
                    effective_date=row["date"], evidence=[oid],
                    idempotency_key=digest(["fa:analysis-entry:v1", scan["options"]["source_system"], key]),
                    description=key, legs=[])
            value, unit = int(row["signed_minor"]), row["unit"]
            if not value or group[key]["effective_date"] != row["date"]:
                raise Refused("zero leg or conflicting date", "check the original journal lines", 3)
            leg = dict(account=row["account"], side="debit" if value > 0 else "credit",
                       amount=amount(value, scales[unit], unit), memo=f"{citation} row {row['row']}")
            for column, target in (("party", "party"), ("legal_entity", "entity")):
                if column in row:
                    leg[target] = row[column]
            group[key]["legs"].append(leg)
            sides = totals.setdefault(unit, {"debit": 0, "credit": 0})
            sides[leg["side"]] += abs(value)
        intents.extend(group.values())
    if not intents or len({i["idempotency_key"] for i in intents}) != len(intents):
        raise Refused("empty selection or duplicate journal identities", "check cross-file entry IDs", 3)
    if any(v["debit"] != v["credit"] for v in totals.values()):
        raise Refused("unbalanced selection", "recheck the source, signs and currency", 3)
    payload = intents[0] if len(intents) == 1 else {
        "idempotency_key": digest(["fa:analysis-batch:v1", [i["idempotency_key"] for i in intents]]),
        "intents": intents}
    if len(intents) > 8190 or len(intake.encoded(payload).encode()) > 4 * 1024 * 1024:
        raise Refused("batch exceeds the analysis limit",
                      "select fewer sources or an independently reviewable --entry-limit group from one CSV", 2)
    return payload, sources, {u: amount(v["debit"], scales[u], u) for u, v in totals.items()}


def invoke(args, *argv, payload=None):
    """Always supply a token. Propagate refusals without copying credentials into diagnostics."""
    command = [str(args.fa), "--book", str(args.book), "--token", str(args.token), "--json", *argv]
    try:
        result = subprocess.run(command, capture_output=True, timeout=600, check=False,
                                input=b"" if payload is None else intake.encoded(payload).encode(),
                                env={k: v for k, v in os.environ.items() if k not in ("FA_TOKEN", "FA_BOOK")})
    except (FileNotFoundError, PermissionError) as error:
        raise Refused("cannot launch fa", "Set --fa PATH to the executable used for this analysis book.", 4) from error
    return native_response(result, args.token)


def native_response(result, token):
    """Check every native envelope before returning any draft result."""
    try:
        rows = [json.loads(line) for line in result.stdout.splitlines()]
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("invalid native JSON", "inspect the draft before retrying an interrupted append", 5) from error
    if any(not isinstance(r, dict) or not isinstance(r.get("data"), dict) for r in rows):
        raise Refused("unexpected native response", "check fa version and draft state", 5)
    if result.returncode:
        error = rows[-1].get("data", {}) if rows else {}
        message = str(error.get("message") or "native call failed")
        fix = str(error.get("fix") or "check the issued token and inspect draft status before retrying")
        diagnostic = message.removeprefix(f"--token {token}:")
        size_limit = any(text in diagnostic for text in ("max_extension_bytes", "does not fit native storage"))

        def redact(text):
            # A token file can itself be called "token". Retain the flag and its usage example.
            prefix = f"--token {token}:"
            if text.startswith(prefix):
                return "--token <token file>:" + text[len(prefix):]
            # Avoid replacing letters inside commands when a relative path is one letter long.
            return re.sub(r"(?<![\w<-])" + re.escape(str(token)) + r"(?![\w>])", "<token file>", text)

        fix = redact(fix)
        if size_limit:
            fix += (". For a table, run smaller_argv from the original group and review the new rehearsal. "
                    "For one CSV use --entry-limit N --entry-offset K. Never split a single entry.")
        raise Refused(redact(message), fix, result.returncode if result.returncode in range(2, 9) else 5)
    if not rows or any(r.get("v") != 1 or not r.get("book") or not isinstance(r.get("authority"), dict)
                       or r["authority"].get("profile") != "agent"
                       or r["authority"].get("posture") != "issued-token" for r in rows):
        raise Refused("unexpected native envelope", "Inspect the draft before retrying. Use fa with an issued "
                      "Agent token and a named book.")
    return rows


def run(args):
    if bool(args.draft) != bool(args.expect_proposal) or args.draft == "" or args.expect_proposal == "":
        raise intake.Usage("incomplete draft selection",
                           "Omit both --draft and --expect-proposal for rehearsal. To append, pair --draft NAME "
                           "with --expect-proposal from that exact rehearsal's proposal_sha256.")
    if args.entry_offset is not None and args.entry_limit is None:
        raise intake.Usage("--entry-offset requires --entry-limit",
                           "Add --entry-limit 1 to inspect one complete entry or omit --entry-offset.")
    if args.entry_limit is not None and (args.entry_limit < 1 or len(args.document) != 1
                                         or (args.entry_offset or 0) < 0):
        raise intake.Usage("invalid entry range", "Use one --document OID, a positive --entry-limit and a "
                           "nonnegative --entry-offset. Start with --entry-limit 1 --entry-offset 0.")
    intake.check_digest("--expect-manifest", args.expect_manifest, "forensic_intake.py manifest_sha256")
    intake.check_digest("--expect-units", args.expect_units, "forensic_intake.py units_sha256")
    intake.check_digest("--expect-source", args.expect_source, "intake file sha256")
    if args.expect_source and len(args.document) != 1:
        raise intake.Usage("a selected source needs exactly one document",
                           "Use the retained --document OID for the selected group's source.")
    if args.table is not None or args.expect_group is not None:
        if not (args.table and args.expect_group and args.expect_source and args.expect_units and args.entry_limit):
            raise intake.Usage("incomplete table selection",
                               "Run tables[].group_argv and use its rehearsal.argv_prefix unchanged with "
                               "--book, --token and the retained original --document.")
    intake.check_digest("--expect-proposal", args.expect_proposal, "rehearsal proposal_sha256")
    oids = [oid.removeprefix("D:") for oid in args.document]
    if len(oids) != len(set(oids)) or any(not re.fullmatch("[0-9a-f]{64}", oid) for oid in oids):
        raise intake.Usage("malformed or duplicate --document",
                           "Supply each retained --document D:OID once. OID is 64 lowercase hex digits from "
                           "fa document list --json, independent of the file SHA-256.")
    try:
        inventory = intake.scan(args.directory, unit=args.unit, date_order=args.date_order, detail=True,
                                bank_positive=args.bank_positive, cash_account=args.cash_account,
                                source_system=args.source_system, expect_units=args.expect_units)
    except OSError as error:
        raise Refused("cannot read the source inventory or unit registry",
                      "Rerun forensic_intake.py with the same readable input and options before using --book.", 4) from error
    if inventory["event"] == "error":
        return inventory
    if inventory["manifest_sha256"] != args.expect_manifest:
        raise Refused("source inventory changed", "rerun forensic_intake.py and review the new manifest")
    if args.expect_source:
        found = [f for f in inventory["files"] if f["sha256"] == args.expect_source]
        if not found:
            raise Refused("selected source absent", "recover the original group_argv and its source before rehearsal")
        if args.table:
            if len(found) != 1 or args.expect_group != intake.group_marker(
                    inventory, found[0]["path"], args.entry_offset or 0, args.entry_limit, args.table):
                raise Refused("ledger table or interpretation changed",
                              "Run tables[].group_argv again and use the returned rehearsal.argv_prefix unchanged.")
            intake.draft_table(found[0], args.table)
    selection = []
    book = None
    for oid in oids:
        doc, = invoke(args, "document", "read", oid)
        if book is not None and book != doc["book"]:
            raise Refused("book identity changed", "use the same book and token throughout")
        book = doc["book"]
        item = checked_source(inventory, doc, oid, args.table, args.expect_source)
        selection.append((item, oid))
    payload, sources, gross = proposal(inventory, selection, offset=args.entry_offset or 0, limit=args.entry_limit)
    bind = dict(book=book, sources=sources, manifest_sha256=args.expect_manifest,
                units_sha256=inventory["units_sha256"], options=inventory["options"])
    commitment = digest(["fa:analysis-proposal:v1", bind, payload])
    if args.draft and not hmac.compare_digest(commitment.encode(), args.expect_proposal.encode()):
        raise Refused("analysis proposal changed", "rehearse again and inspect the new selection before appending")
    batch = "intents" in payload
    mode = ["--draft", args.draft] if args.draft else ["--dry-run"]
    result = invoke(args, "batch" if batch else "post", "--intent", "-", *mode, payload=payload)
    expected = "draft_planned" if args.draft else ("batch_plan" if batch else "plan")
    count = sum(s["entries"] for s in sources)
    if (len(result) != (count if args.draft else 1)
            or any(r["book"] != book or r["event"] != expected for r in result)
            or (batch and not args.draft and len(result[0]["data"]["members"]) != count)):
        raise Refused("native receipt does not cover the selected journal", "inspect draft state before retrying")
    receipt = result[0]["data"]
    if args.draft and any(r["data"]["control_entry"] != receipt["control_entry"]
                          or r["data"]["name"] != args.draft for r in result):
        raise Refused("inconsistent draft control", "inspect draft history")
    followups = {}
    if args.entry_limit is not None:
        source, = sources
        followups = intake.group_actions(inventory, args.directory, source["path"], source["entry_offset"],
                                         args.entry_limit, source["next_offset"], args.table)
    if not args.draft:
        prefix = intake.book_argv(inventory, args.directory, source=args.expect_source,
                                  offset=args.entry_offset or 0, limit=args.entry_limit,
                                  table=args.table, marker=args.expect_group)
        for source in sources:
            prefix.extend(["--document", "D:" + source["oid"]])
        followups["append"] = dict(argv_prefix=[*prefix, "--expect-proposal", commitment],
                                   required=["--book", "--token", "--draft"], mode="draft-only")
    return dict(v=1, event="analysis_draft" if args.draft else "analysis_rehearsal", **bind, **followups,
                proposal_sha256=commitment, entries=count, gross_each_side=gross,
                excluded_files=len(inventory["files"]) - len(sources), issues=inventory["counts"]["issues"],
                native={k: receipt[k] for k in ("plan_digest", "snapshot_seq", "draft", "control_entry",
                                                "recorded_at", "already_recorded") if k in receipt},
                next=("Read fa tb --period PERIOD --branch draft:NAME --json with the same token. No promotion."
                      if args.draft else "Planning does not check draft storage size. For independent groups use "
                      "--entry-limit N --entry-offset K before approval. After review, supply --book, --token and "
                      "--draft NAME to append.argv_prefix for an existing agent draft."))


def main(argv=None):
    parser = intake.Arguments(description=__doc__, allow_abbrev=False,
                              usage="%(prog)s INPUT --book BOOK --token FILE --document OID --expect-manifest SHA256 [options]")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fa", type=Path, default=Path("fa"), help="path to the fa executable")
    parser.add_argument("--book", type=Path, required=True, help="existing analysis book")
    parser.add_argument("--token", type=Path, required=True, help="path to an issued Agent token file")
    parser.add_argument("--document", action="append", required=True, help="retained original OID, repeat for several CSVs")
    parser.add_argument("--entry-offset", type=int, metavar="K", help="zero-based index in order of first journal ID appearance")
    parser.add_argument("--entry-limit", type=int, metavar="N", help="positive count of complete entries from one ledger")
    parser.add_argument("--table", help="exact table supplied by the group's rehearsal.argv_prefix")
    parser.add_argument("--expect-group", help="pin the table and range from the group's rehearsal.argv_prefix")
    parser.add_argument("--expect-manifest", required=True, help="manifest_sha256 from forensic_intake.py")
    parser.add_argument("--expect-source", help="require the selected retained document to match this file SHA-256")
    parser.add_argument("--expect-units", help="units_sha256 from forensic_intake.py, checked before book access")
    parser.add_argument("--source-system", default="legacy-csv")
    parser.add_argument("--unit")
    parser.add_argument("--cash-account")
    parser.add_argument("--bank-positive", choices=("credit", "debit"), help="credit means cash inflow, debit outflow")
    parser.add_argument("--date-order", choices=("MDY", "DMY"), type=str.upper, help="order for year-last slash dates")
    parser.add_argument("--draft", help="append only to this existing agent draft with --expect-proposal")
    parser.add_argument("--expect-proposal", help="proposal_sha256 from rehearsal of this exact selection")
    parser.add_argument("--json", action="store_true", help="one JSON object (default)")
    try:
        intake.robot_help(parser, argv, tool=Path(__file__).name, repeatable=("--document",))
        result = run(parser.parse_args(argv, repeatable=("--document",)))
    except intake.Usage as exc:
        result = dict(v=1, event="error", exit=2, message=str(exc), fix=exc.fix,
                      help_argv=[sys.executable, "-B", str(Path(__file__).resolve()), "--json", "--help"])
    except Refused as exc:
        result = dict(v=1, event="error", exit=exc.code, message=str(exc), fix=exc.fix)
    except (ValueError, OSError, subprocess.TimeoutExpired, KeyError, TypeError) as exc:
        if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError):
            result = dict(v=1, event="error", exit=2, message=str(exc),
                          fix="Check the original intake with forensic_intake.py and identical options. " + str(exc))
        else:
            result = dict(v=1, event="error", exit=5, message=type(exc).__name__,
                          fix="check inputs and fa version. Inspect the draft before retrying any interrupted append.")
    return intake.emit_line(intake.encoded(result), result.get("exit", 0))


if __name__ == "__main__":
    raise SystemExit(main())
