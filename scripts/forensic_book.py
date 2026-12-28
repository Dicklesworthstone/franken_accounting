"""Rehearse a selected ledger in an existing analysis book with an issued Agent token.

Scan with forensic_intake.py first. Pass the same directory and options, the
pinned manifest, unit registry digest and OID of each reviewed source held by the book. By default
rehearse only. To append, repeat with --expect-proposal HEX --draft NAME.
After FA-REF-213, inspect the existing entries. Only for a distinct event
may you add --allow-duplicate REASON to that draft append. For a batch also
name the reviewed members with --duplicate-members, as the refusal lists them.
This tool never issues tokens, attests, creates accounts or promotes a draft.
For workbooks and delimited text, start with the table's group_argv and
use the returned rehearsal.argv_prefix with the retained original document.
For one ledger, --entry-limit N selects a review group by first appearance of
each journal ID. Use --entry-offset K to start at a later complete entry.
Only use ranges when groups can be reviewed and appended independently.
Run group_argv or next_argv directly without a shell to read the current or
next group from the original input. Neither command needs a token or book.
After the last append run readback.source_ledger.compare.argv_prefix with
the same book and token. It checks each journal ID against the retained
source citation and its own draft legs using close dry-run at the trunk
report prefix. It never appends.
Append a pages[].selector_argv to that command to expand the comparison.
For local processing, add --ledger-all to the original comparison command
to return all entry references and other activity in a single review.
Append a source row's selector_argv to read_argv for the original entry. For
the current native lines use trunk_argv and draft_argv separately with fa.

For a statement use files[].bank_preview.argv_prefix with --book, --token,
--instrument and --draft. This calls bank match on the supplied bytes only.
For files[].bank_layout use its pinned prefix and add --statement JSON from
independent controls. Repeat --statement for replay. No balances are inferred.
Follow replay.argv_prefix with the same authority for the same decision pages.
Append a posted row's entry_selector_argv to replay.argv_prefix to verify
the cash leg and inspect the complete entry at the original journal prefix.
The book can record access. No import, confirmation or draft change is requested.
"""

from __future__ import annotations

from collections import Counter
from datetime import date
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
    def __init__(self, message, fix, code=8, *, refusal_id=None):
        super().__init__(message)
        self.fix, self.code = fix, code
        self.refusal_id = refusal_id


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


def analysis_key(scan, entry_id):
    return digest(["fa:analysis-entry:v1", scan["options"]["source_system"], entry_id])


def unit_scales(scan):
    registry = intake.UNIT_REGISTRY.read_bytes()
    if hashlib.sha256(registry).hexdigest() != scan["units_sha256"]:
        raise Refused("units changed after scan", "rescan with the current unit registry")
    return {r["code"]: r["scale"] for r in tomllib.loads(registry.decode())["unit"]}


def proposal(scan, selection, *, offset=0, limit=None):
    """Project cited ledger rows, never inferred bank matches, into native intents."""
    scales = unit_scales(scan)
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
                    idempotency_key=analysis_key(scan, key),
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
        raw = b"" if payload is None else payload
        if not isinstance(raw, bytes):
            raw = intake.encoded(raw).encode()
        result = subprocess.run(command, capture_output=True, timeout=600, check=False, input=raw,
                                env={k: v for k, v in os.environ.items() if k not in ("FA_TOKEN", "FA_BOOK")})
    except (FileNotFoundError, PermissionError) as error:
        raise Refused("cannot launch fa", "Set --fa PATH to the executable used for this analysis book.", 4) from error
    return native_response(result, args.token, argv)


DRAFT_SCHEMA = ("robot-docs", "schema", "draft_detail")


def native_response(result, token, argv=()):
    """Check every native envelope before returning any draft result."""
    try:
        rows = [json.loads(line) for line in result.stdout.splitlines()]
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("invalid native JSON", "inspect the draft before retrying an interrupted append", 5) from error
    # Argument parsing can fail before a book is opened, with a top-level
    # robot error instead of the book's data envelope. Never retry unpinned.
    if result.returncode == 2 and argv[:2] == ("bank", "match") and len(rows) == 1:
        row = rows[0]
        if isinstance(row, dict) and row.get("event") == "error":
            error = row.get("data", row)
            for flag in ("--instrument", "--layout", "--as-known-at", "--expect-manifest"):
                if flag in argv and isinstance(error, dict) and error.get("message") == f"unknown flag {flag}":
                    raise Refused(f"fa bank match rejected {flag}",
                                  f"Set --fa PATH to a current fa supporting bank match {flag}. "
                                  "Retry the same preview with all instrument and replay controls intact.", 2)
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

        if (result.returncode == 3 and error.get("refusal_id") == "FA-REF-213"
                and argv[:4] == ("post", "--intent", "-", "--draft")):
            raise Refused(redact(message),
                          "Inspect the cited entries with fa entry show VID and fa draft show NAME using "
                          "the same book and token. Stop for the same event or if uncertain. Only for a "
                          "distinct event, add --allow-duplicate REASON to this exact single-entry "
                          "append.argv_prefix with the same --draft, --book and --token.",
                          3, refusal_id="FA-REF-213")
        if (result.returncode == 3 and error.get("refusal_id") == "FA-REF-213"
                and argv[:4] == ("batch", "--intent", "-", "--draft")):
            raise Refused(redact(message),
                          "Inspect the cited entries with fa entry show VID and fa draft show NAME using "
                          "the same book and token, and compare the named members with the source. Member 0 "
                          "is the first entry of this selection. Stop for the same event or if uncertain. Only "
                          "for distinct events, add --allow-duplicate REASON --duplicate-members LIST, with the "
                          "list from this message, to this exact append.argv_prefix with the same --draft, "
                          "--book and --token. Append members that need different reasons one at a time with "
                          "--entry-limit 1.",
                          3, refusal_id="FA-REF-213")
        fix = redact(fix)
        if size_limit:
            fix += (". For a table, run smaller_argv from the original group and review the new rehearsal. "
                    "For one CSV use --entry-limit N --entry-offset K. Never split a single entry.")
        raise Refused(redact(message), fix, result.returncode if result.returncode in range(2, 9) else 5)
    # Only robot-docs is bookless. Its contract is checked before sending a write.
    if not rows or any(r.get("v") != 1 or (argv != DRAFT_SCHEMA and not r.get("book"))
                       or not isinstance(r.get("authority"), dict)
                       or r["authority"].get("profile") != "agent"
                       or r["authority"].get("posture") != "issued-token" for r in rows):
        raise Refused("unexpected native envelope", "Inspect the draft before retrying. Use fa with an issued "
                      "Agent token and a named book.")
    return rows


def require_citation_readback(rows, authority):
    """Refuse an older fa before it can append an unverifiable control."""
    if (len(rows) == 1 and rows[0].get("event") == "robot_schema"
            and rows[0].get("authority") == authority and rows[0].get("book") is None):
        shapes = rows[0]["data"].get("shapes")
        if isinstance(shapes, list):
            for shape in shapes:
                if (isinstance(shape, dict) and shape.get("name") == "draft_intent"
                        and isinstance(shape.get("fields"), list)
                        and dict(name="evidence", type="[evidence_head]?") in shape["fields"]):
                    return
    raise Refused("fa cannot confirm draft citations",
                  "Set --fa PATH to a build with draft_intent.evidence in robot-docs schema draft_detail. "
                  "No append was requested.", 4)


def visible_draft(rows, book, authority, name):
    """A token can read an ungoverned spreadsheet yet have restricted draft visibility."""
    if (len(rows) != 1 or rows[0].get("event") != "draft_detail" or rows[0].get("warnings") != []
            or rows[0].get("book") != book or rows[0].get("authority") != authority):
        raise Refused("unexpected draft response", "Inspect the named draft, issued token and native warnings.")
    detail = rows[0]["data"]
    draft = detail.get("draft")
    if (not isinstance(draft, dict) or draft.get("name") != name or not isinstance(draft.get("draft"), str)
            or not re.fullmatch("[0-9a-f]{32}", draft["draft"])):
        raise Refused("unexpected draft identity", "Inspect fa draft show NAME with the same book and token.")
    if detail.get("evidence_visible") is False:
        raise Refused("draft citations are withheld",
                      "Use an issued Agent token with unredacted whole-book read access. "
                      "Inspect fa draft show NAME --json before retrying.", 7)
    if detail.get("evidence_visible") is not True:
        raise Refused("unknown draft citation visibility",
                      "Set --fa PATH to a build exposing draft_detail.evidence_visible.", 4)
    return detail


CASH_PAGES = ("proposals", "outstanding", "date_suggestions")
BANK_PAGES = CASH_PAGES + ("draft_entries", "unchanged_exact_lines", "added_exact_lines", "lost_exact_lines")


def bank_selection(args):
    if not args.bank_preview:
        if any(v is not None for v in (args.instrument, args.bank_replay, args.bank_page,
                                       args.bank_entry, args.statement, args.expect_layout)) or (
                args.cursor is not None and args.ledger_page is None):
            raise intake.Usage("bank options require --bank-preview",
                               "Start with files[].bank_preview or files[].bank_layout.")
        return
    intake.check_digest("--expect-layout", args.expect_layout, "bank_layout.layout_sha256")
    if any(v is not None for v in (args.expect_proposal, args.entry_offset, args.entry_limit,
                                    args.table, args.expect_group)):
        raise intake.Usage("statement preview cannot select ledger entries or append a proposal",
                           "Use bank_preview or bank_layout without ledger or append options.")
    if not (args.expect_source and args.expect_units and args.instrument and args.draft) or any(
            v.strip() != v or v.startswith("-") for v in (args.instrument, args.draft)):
        raise intake.Usage("incomplete statement selection",
                           "Use the bank_preview or bank_layout prefix with --book, --token, --instrument CODE "
                           "and --draft NAME. Include --statement JSON for bank_layout.")
    if args.bank_replay is not None and not re.fullmatch(
            r"(?:0|[1-9][0-9]{0,19})\.[0-9a-f]{64}\.[0-9a-f]{64}", args.bank_replay):
        raise intake.Usage("invalid --bank-replay", "Use replay.argv_prefix unchanged.")
    if (args.bank_page and not args.bank_replay) or (args.cursor is not None and not args.bank_page):
        raise intake.Usage("unbound statement page", "Append one pages[].selector_argv to replay.argv_prefix.")
    if args.bank_entry is not None and (
            not args.bank_replay or args.bank_page or args.cursor is not None
            or not re.fullmatch(r"[a-z_]+\.(?:0|[1-9][0-9]{0,9})\.[0-9a-f]{64}", args.bank_entry)
            or args.bank_entry.split(".", 1)[0] not in CASH_PAGES):
        raise intake.Usage("invalid or unbound --bank-entry",
                           "Append only a posted row's entry_selector_argv to replay.argv_prefix.")
    if args.bank_entry is not None:
        section, offset, _ = args.bank_entry.split(".")
        if args.bank_entry != entry_selector(args.bank_replay.split(".")[2], section, int(offset)):
            raise Refused("entry selection belongs to a different review or row",
                          "Use entry_selector_argv from the same review and section.")


def statement_layout(args, inventory, item):
    """Bind declared statement controls to the reviewed layout before any book access."""
    proposal = item.get("bank_layout")
    if not proposal:
        if args.expect_layout is not None or args.statement is not None:
            raise intake.Usage("unexpected CSV controls", "Use bank_preview without --statement or --expect-layout.")
        return None
    if args.expect_layout is None:
        raise intake.Usage("missing layout pin", "Review files[].bank_layout and use its argv_prefix unchanged.")
    if args.expect_layout != proposal["layout_sha256"]:
        raise Refused("bank layout changed", "Repeat intake with the original currency, date, sign and decimal options.")
    invalid = intake.Usage("invalid or missing --statement",
                           "Supply one JSON object with exactly " + ", ".join(intake.STATEMENT_FIELDS)
                           + ". Use a positive integer sequence, ISO date and exact decimal strings for balances.")

    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise invalid
        return dict(pairs)

    if not args.statement or len(args.statement) > 16384:
        raise invalid
    try:
        control = json.loads(args.statement, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise invalid from None
    if (not isinstance(control, dict) or control.keys() != set(intake.STATEMENT_FIELDS)
            or type(control["sequence_number"]) is not int or not 0 < control["sequence_number"] < 2**64
            or any(not isinstance(v, str) or not v or v.strip() != v
                   for k, v in control.items() if k != "sequence_number")
            or re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", control["instrument_id"])
            or len(control["instrument_id"].encode()) > 256 or not intake.day(control["statement_date"], "ISO")):
        raise invalid
    layout = dict(proposal["layout"], statement=control)
    if len(intake.encoded(layout)) > 16384:
        raise intake.Usage("bank layout exceeds 16384 bytes", "Use a reviewed export with shorter headers.")
    table, = item["tables"]
    rows = table["rows"]
    unit = proposal["currency"]
    if control["currency"] != unit or any(row["date"] > control["statement_date"] for row in rows):
        raise Refused("statement currency or date conflicts with the download",
                      "Verify the statement currency and closing date against every booking.", 3)
    try:
        opening, closing = (intake.minor(control[key], inventory["unit_scales"][unit], layout["decimal_separator"])
                            for key in ("opening_balance", "closing_balance"))
    except ValueError as error:
        raise intake.Usage("invalid statement balance", str(error) + ". Check bank_layout.layout.decimal_separator.")
    if opening + sum(int(row["signed_minor"]) for row in rows) != closing:
        raise Refused("statement does not balance", "Check independent balances, missing rows and sign convention.", 3)
    if "balance_checks" in table:
        check = table["balance_checks"][unit]
        by_row = {row["row"]: row for row in rows}
        first, last = by_row[check["first_row"]], by_row[check["last_row"]]
        if (opening + int(first["signed_minor"]) != int(first["balance_minor"])
                or closing != int(last["balance_minor"])):
            raise Refused("statement conflicts with running balances",
                          "Verify opening and closing controls against the first and last movements.", 3)
    return layout


def verify_bank_rows(data, table, scales, layout):
    """Compare every native decision with the original physical record before pagination."""
    rows = table["rows"]
    unit = rows[0]["unit"]
    scale = scales[unit]
    if layout:
        control = layout["statement"]
        closing = intake.minor(control["closing_balance"], scale, layout["decimal_separator"])
    else:
        control = table["statement"]
        closing = int(control["closing_minor"])
    rendered = ("-" if closing < 0 else "") + amount(closing, scale, unit)
    if (data["unit"] != unit or data["statement_date"] != control["statement_date"]
            or data["statement_closing_balance"] != rendered
            or len(rows) != len(data["proposals"])):
        raise Refused("native statement disagrees with the download", "Check the layout, controls and fa build.")

    def same_text(field, expected):
        if expected is None:
            return field is None
        return isinstance(field, dict) and field.get("untrusted_content") == expected

    for ordinal, (row, line) in enumerate(zip(rows, data["proposals"], strict=True), 1):
        signed = int(row["signed_minor"])
        if (type(line["line_ordinal"]) is not int or line["line_ordinal"] != ordinal
                or line["booking_date"] != row["date"] or line["value_date"] != row.get("value_date", row["date"])
                or line["direction"] != ("inflow" if signed > 0 else "outflow")
                or line["amount"] != amount(signed, scale, unit)
                or not same_text(line["counterparty"], row.get("party"))
                or not same_text(line["reference"], row.get("reference"))):
            raise Refused(f"native proposal disagrees with source row {row['row']}",
                          "Check the original row, column mapping, dates, signed amounts and fa build.")


def bank_targets(data, invalid):
    """A scratch VID must never become a request for a trunk entry, even on a digest conflict."""
    def identity(ref):
        if (not isinstance(ref, dict) or not isinstance(ref.get("vid"), str)
                or not re.fullmatch("[0-9a-f]{32}", ref["vid"])
                or not isinstance(ref.get("entry_digest"), str)
                or not re.fullmatch("[0-9a-f]{64}", ref["entry_digest"])):
            raise invalid
        return ref["vid"], ref["entry_digest"]

    identities = dict(identity(ref) for ref in data["draft_entries"])
    drafts = set(identities)
    if len(drafts) != len(data["draft_entries"]):
        raise invalid
    for section in CASH_PAGES:
        for row in data[section]:
            ref, leg = row["entry_ref"], row["leg_ordinal"]
            if section == "proposals" and row["status"] in ("unmatched", "occupied"):
                if ref is not None or leg is not None:
                    raise invalid
                continue
            vid, commitment = identity(ref)
            if (type(leg) is not int or not 0 <= leg < 2**16
                    or identities.setdefault(vid, commitment) != commitment
                    or (row.get("status") == "confirmed" and vid in drafts)):
                raise invalid
    return drafts


def entry_selector(review, section, index):
    check = digest(["fa:bank-entry:v1", review, section, index])
    return f"{section}.{index}.{check}"


def posted_leg(native, section, row, response):
    """Verify the actual posted leg, including its direction from the book's perspective."""
    data = native["data"]
    ref, ordinal = row["entry_ref"], row["leg_ordinal"]
    refused = Refused("journal entry disagrees with the reviewed cash leg",
                      "Verify the book, issued authority, reviewed sequence and entry digest before continuing.")
    if len(response) != 1:
        raise refused
    receipt, = response
    at = receipt.get("coordinate")
    entry = receipt["data"]
    legs = entry.get("legs")
    if (receipt["event"] != "entry_explained" or receipt["book"] != native["book"]
            or receipt["authority"] != native["authority"]
            or not isinstance(at, dict) or at.get("branch") != "trunk"
            or type(at.get("known_at")) is not int or at["known_at"] != data["known_at"]
            or entry.get("vid") != ref["vid"] or entry.get("entry_digest") != ref["entry_digest"]
            or type(entry.get("recorded_at")) is not int or not 0 <= entry["recorded_at"] <= data["known_at"]
            or not isinstance(legs, list) or len(legs) < 2 or ordinal >= len(legs)
            or any(not isinstance(leg, dict) or type(leg.get("ordinal")) is not int or leg["ordinal"] != i
                   for i, leg in enumerate(legs))
            or not all(isinstance(entry.get(k), list) for k in ("evidence", "supersedes", "superseded_by"))):
        raise refused
    leg = legs[ordinal]
    if section == "outstanding":
        line = row
        side = {"Debit": "debit", "Credit": "credit"}.get(row["side"])
        if entry["effective_date"] != row["effective_date"]:
            raise refused
    else:
        line = next((r for r in data["proposals"] if r["line_ordinal"] == row["line_ordinal"]), None)
        if line is None or (section == "date_suggestions" and not line["ambiguous"]):
            raise refused
        side = {"inflow": "debit", "outflow": "credit"}.get(line["direction"])
        try:
            days = abs((date.fromisoformat(line["booking_date"]) - date.fromisoformat(entry["effective_date"])).days)
        except (ValueError, TypeError) as exc:
            raise refused from exc
        if (section == "date_suggestions" and days != row["date_delta_days"]
                or line["status"] != "confirmed" and days > data["date_window"]):
            raise refused
    if (not side or leg["side"] != side or leg["amount"] != line["amount"]
            or leg["account_vid"] != data["account_ref"] or leg["account"] != data["account"]):
        raise refused
    return entry, line


def bank_result(args, inventory, item, native, layout=None):
    """Pin the native review, including unabridged decisions, before projecting any page."""
    data = native["data"]
    invalid = Refused("incomplete or inconsistent native statement preview",
                      "Use a matching fa build with supplied draft bank match support and retry.", 5)
    coordinate = native.get("coordinate")
    if (native["event"] != "bank_draft_matches_proposed" or data["continuity"] != "unretained_preview"
            or data["confirmed"] is not False or data["draft_source"] is not None
            or data["instrument"] != args.instrument or data["name"] != args.draft
            or type(data["known_at"]) is not int or data["known_at"] < 0
            or not isinstance(coordinate, dict) or coordinate.get("branch") != "trunk"
            or type(coordinate.get("known_at")) is not int or coordinate["known_at"] != data["known_at"]
            or not re.fullmatch("[0-9a-f]{64}", data["manifest_oid"])
            or not all(isinstance(data[k], list) for k in BANK_PAGES)):
        raise invalid
    lines = data["proposals"]
    statuses = Counter(line["status"] for line in lines)
    allowed = ("proposed", "confirmed", "occupied", "unmatched")
    if (len(lines) != data["line_count"] or len(data["outstanding"]) != data["outstanding_count"]
            or statuses.keys() - set(allowed)
            or any(statuses[k] != data[k + "_count"] for k in allowed)
            or any(line["confirmation_command"] is not None for line in lines)
            or len({line["line_ordinal"] for line in lines}) != len(lines)
            or sum(line["ambiguous"] is True for line in lines) != data["ambiguous_count"]):
        raise invalid
    if args.cash_account is not None and args.cash_account != data["account"]:
        raise Refused("instrument does not mirror the selected cash account",
                      "Check the book's instrument mapping and restart intake with the correct --cash-account.", 3)
    drafts = bank_targets(data, invalid)
    source = dict(path=item["path"], sha256=item["sha256"], bank_format=item["preview_format"])
    if item["preview_format"] == "csv":
        table, = item["tables"]
        verify_bank_rows(data, table, inventory["unit_scales"], layout)
        source["rows_sha256"] = digest(table["rows"])
    if layout:
        source.update(layout_sha256=item["bank_layout"]["layout_sha256"], statement_sha256=digest(layout["statement"]))
    binding = dict(book=native["book"], source=source, manifest_sha256=inventory["manifest_sha256"],
                   units_sha256=inventory["units_sha256"], options=inventory["options"])
    review_hash = digest(["fa:bank-preview:v1", binding, data])
    pin = f"{data['known_at']}.{data['manifest_oid']}.{review_hash}"
    if args.bank_replay is not None and not hmac.compare_digest(pin, args.bank_replay):
        raise Refused("statement preview changed", "Check source, book, owner, draft and analysis options. "
                      "Start a new preview before relying on a changed comparison.")
    prefix = intake.book_argv(inventory, args.directory, source=item["sha256"])
    prefix.extend(["--bank-preview", "--draft=" + args.draft, "--instrument=" + args.instrument,
                   "--bank-replay", pin])
    required = ["--book", "--token"]
    if layout:
        prefix.extend(["--expect-layout", source["layout_sha256"]])
        required.append("--statement")
    if args.bank_entry:
        section, offset, _ = args.bank_entry.split(".")
        index = int(offset)
        if (index >= len(data[section]) or args.bank_entry != entry_selector(review_hash, section, index)
                or not (ref := data[section][index]["entry_ref"]) or ref["vid"] in drafts):
            raise Refused("no posted entry at this selection",
                          "Use entry_selector_argv from the same review. Draft entries exist only in rehearsal.")
        row = data[section][index]
        target, at = "E:" + ref["vid"], str(data["known_at"])
        response = invoke(args, "explain", "entry", target, "--as-known-at", at)
        entry, line = posted_leg(native, section, row, response)
        selection = dict(section=section, index=index, leg_ordinal=row["leg_ordinal"])
        if section != "outstanding":
            selection.update(line_ordinal=line["line_ordinal"], line_document_oid=line["line_document_oid"],
                             status="date_suggestion" if section == "date_suggestions" else line["status"],
                             ambiguous=line["ambiguous"])
            if item["preview_format"] == "csv":
                local = table["rows"][line["line_ordinal"] - 1]
                selection["source_row"] = local["row"]
                if "cash_review" in local:
                    selection["local_status"] = local["cash_review"]["status"]
        return dict(v=1, event="analysis_bank_entry", **binding, review_sha256=review_hash,
                    selection=selection, coordinate=response[0]["coordinate"], entry=entry,
                    lineage_argv=["explain", "lineage", target, "--as-known-at", at, "--json"],
                    next="Read entry.legs[selection.leg_ordinal]. Pass lineage_argv to fa with the same --book "
                         "and --token for corrections at this prefix. This read confirms no match.")
    result = dict(v=1, event="analysis_bank_preview", **binding,
                  native={k: v for k, v in data.items() if k not in BANK_PAGES},
                  review_sha256=review_hash, replay=dict(argv_prefix=prefix, required=required),
                  pages=[dict(name=k, count=len(data[k]), selector_argv=["--bank-page", k])
                         for k in BANK_PAGES if data[k]],
                  scope="Supplied statement only. Book access may be recorded. No retention, draft edits or "
                        "confirmation requested. Inspect unmatched lines and outstanding_scope before conclusions.",
                  next="Append one pages[].selector_argv to replay.argv_prefix and supply replay.required again.")
    if args.bank_page:
        rows = data[args.bank_page]
        bounds = intake.page_bounds(inventory, args.cursor, ["fa:bank-page:v1", pin, args.bank_page], len(rows))
        if bounds is None:
            return intake.cursor_mismatch()
        start, end, marker = bounds
        follow = ["--bank-page", args.bank_page, "--cursor", marker] if marker else None
        result["page"] = dict(name=args.bank_page, rows=rows[start:end], offset=start, total=len(rows),
                              next_selector_argv=follow)
        result["next"] = "Append page.next_selector_argv to replay.argv_prefix until null. Reuse the same authority."
        if item["preview_format"] == "csv" and args.bank_page == "proposals":
            result["page"]["rows"] = cited = []
            for line, row in zip(rows[start:end], table["rows"][start:end], strict=True):
                projected = dict(line, source_row=row["row"])
                if "cash_review" in row:
                    projected["local_cash_review"] = intake.cash_links(inventory, row)["cash_review"]
                cited.append(projected)
            if args.cash_account:
                result["read_argv"] = intake.read_argv(inventory, args.directory)
                result["next"] += (" Local cash comparisons use inventory files only. Append a "
                                   "local_cash_review.selector_argv to read_argv for the ledger entry, "
                                   "group_selector_argv for ties or reference_selector_argv to compare "
                                   "the same reference across dates and amounts, when present.")
        if args.bank_page in CASH_PAGES:
            projected = result["page"]["rows"]
            for i, row in enumerate(projected):
                if ref := row["entry_ref"]:
                    if ref["vid"] in drafts:
                        projected[i] = dict(row, entry_scope="draft")
                    else:
                        selector = entry_selector(review_hash, args.bank_page, start + i)
                        projected[i] = dict(row, entry_scope="posted", entry_selector_argv=["--bank-entry", selector])
            result["next"] += (" Append a posted row's entry_selector_argv to replay.argv_prefix for original "
                               "journal evidence. Draft entries have no trunk lookup.")
    return result


def bank_preview(args, inventory, found):
    if len(found) != 1 or "preview_format" not in found[0]:
        raise Refused("duplicate or ineligible statement",
                      "Resolve source issues and select one files[].bank_preview or files[].bank_layout.", 3)
    item, = found
    # Use the descriptor-based reader again and send exactly the checked bytes.
    # Neither a path from the export nor a later path reopen goes to the CLI.
    raw = next((data for path, data in intake.sources(args.directory) if path == item["path"]), None)
    if raw is None or hashlib.sha256(raw).hexdigest() != item["sha256"]:
        raise Refused("statement changed during review", "Restart intake on a stable copy of the original files.")
    command = ["bank", "match", "-", "--bank-format", item["preview_format"],
               "--instrument", args.instrument, "--draft", args.draft]
    layout = statement_layout(args, inventory, item)
    if layout:
        command.extend(["--layout", intake.encoded(layout)])
    if args.bank_replay:
        at, manifest, _ = args.bank_replay.split(".")
        command.extend(["--as-known-at", at, "--expect-manifest", manifest])
    rows = invoke(args, *command, payload=raw)
    if len(rows) != 1:
        raise Refused("unexpected number of statement receipts", "Check the native bank match version.", 5)
    return bank_result(args, inventory, item, rows[0], layout)


def citations(member):
    """Read only public evidence heads. A withheld list is different from an empty one."""
    heads = member.get("evidence")
    if (not isinstance(heads, list)
            or any(not isinstance(head, dict) or type(head.get("role")) is not int
                   or any(not isinstance(head.get(key), str) or not re.fullmatch("[0-9a-f]{64}", head[key])
                          for key in ("document_oid", "doc_commit")) for head in heads)):
        raise Refused("missing or invalid native citations",
                      "Use --fa PATH with draft_intent.evidence and unredacted whole-book read access. Inspect "
                      "fa draft show NAME --json before retrying. The control may already exist.")
    return [dict(document_oid=h["document_oid"], doc_commit=h["doc_commit"], role=h["role"]) for h in heads]


def verify_plan(payload, plan, documents):
    """A balanced plan of the right size could still post to the wrong accounts."""
    refused = Refused("native plan differs from the selected journal",
                      "Recheck the original rows, units and fa version before appending.")
    batch = "intents" in payload
    expected = payload["intents"] if batch else [payload]
    members = plan.get("members") if batch else [plan]
    if (plan.get("idempotency_key") != payload["idempotency_key"].encode().hex()
            or not isinstance(members, list) or len(members) != len(expected)):
        raise refused
    for index, (intent, member) in enumerate(zip(expected, members, strict=True)):
        if (not isinstance(member, dict)
                or (batch and (type(member.get("index")) is not int or member["index"] != index))
                or member.get("idempotency_key") != intent["idempotency_key"].encode().hex()
                or member.get("effective_date") != intent["effective_date"]
                or citations(member) != [documents[oid] for oid in intent["evidence"]]
                or not isinstance(member.get("legs"), list) or len(member["legs"]) != len(intent["legs"])):
            raise refused
        for ordinal, (leg, planned) in enumerate(zip(intent["legs"], member["legs"], strict=True)):
            if (not isinstance(planned, dict) or type(planned.get("ordinal")) is not int
                    or planned["ordinal"] != ordinal
                    or any(planned.get(field) != leg[field] for field in ("account", "side", "amount"))):
                raise refused


def verify_control(name, payload, receipts, detail, documents):
    """Join the exact recorded control, even if a later append has changed the draft tail."""
    refused = Refused("draft readback differs from the acknowledged journal",
                      "The append may already be recorded. Inspect fa draft show NAME --json with the same "
                      "book and token before retrying.")
    expected = payload.get("intents", [payload])
    draft, rows = detail.get("draft"), detail.get("intents")
    if (not isinstance(draft, dict) or draft.get("name") != name or len(receipts) != len(expected)
            or not isinstance(rows, list) or type(draft.get("intents")) is not int or draft["intents"] != len(rows)
            or not all(isinstance(row, dict) for row in rows)):
        raise refused
    first = receipts[0]
    control = first.get("control_entry")
    for vid in (control, draft.get("draft"), draft.get("owner")):
        if not isinstance(vid, str) or not re.fullmatch("[0-9a-f]{32}", vid):
            raise refused
    stored = [row for row in rows if row.get("record") == control]
    if len(stored) != len(expected):
        raise refused
    seen = set()
    for intent, receipt, row in zip(expected, receipts, stored, strict=True):
        entry = receipt.get("entry")
        if (receipt.get("name") != name or receipt.get("draft") != draft["draft"]
                or receipt.get("control_entry") != control
                or type(receipt.get("already_recorded")) is not bool
                or receipt["already_recorded"] != first["already_recorded"]
                or type(receipt.get("recorded_at")) is not int or receipt["recorded_at"] != first["recorded_at"]
                or type(row.get("recorded_at")) is not int or row["recorded_at"] != receipt["recorded_at"]
                or not isinstance(entry, str) or not re.fullmatch("[0-9a-f]{32}", entry) or entry in seen
                or row.get("entry") != entry or row.get("principal") != draft["owner"]
                or row.get("idempotency_key") != intent["idempotency_key"].encode().hex()
                or row.get("effective_date") != intent["effective_date"]
                or citations(row) != [documents[oid] for oid in intent["evidence"]]
                or type(row.get("legs")) is not int or row["legs"] != len(intent["legs"])):
            raise refused
        seen.add(entry)
    return dict(members=len(stored), members_sha256=digest(["fa:draft-members:v1", draft["draft"], stored]),
                inspect_argv=["draft", "show", name, "--json"])


def source_ledger(name, selection):
    """Offer current-head reads for the checked tables, without opening either branch."""
    rows = [row for item, _ in selection for table in item["tables"] for row in table["rows"]]
    accounts = sorted({r["account"] for r in rows})
    units = sorted({r["unit"] for r in rows})
    # Native gl splits comma lists and trims each code. Never change the
    # selection or truncate it to make an argument fit.
    if any(not code or code.startswith("-") or "," in code or code.strip() != code
           or not code.isprintable() for code in accounts + units):
        return dict(fix="Use readback.inspect_argv. The ledger selector cannot preserve every code literally.")
    if len(accounts) * len(units) > 65_536 or sum(len(c.encode()) + 1 for c in accounts + units) > 32_768:
        return dict(fix="Use readback.inspect_argv and split gl detail by account and unit for this large selection.")
    common = ["gl", "detail", "--account", ",".join(accounts), "--unit", ",".join(units),
              "--from", min(r["date"] for r in rows), "--to", max(r["date"] for r in rows)]
    return dict(source_rows=len(rows), trunk_argv=[*common, "--branch", "trunk", "--json"],
                draft_argv=[*common, "--branch", "draft:" + name, "--json"],
                scope="Current heads across all selected source groups. May include other entries in the same "
                      "accounts, units and date range. Check both coordinates and every leg. "
                      "The last group does not establish completeness or certify either view.")


def ledger_entries(response, branch, start, end, accounts, units, scales):
    """Keep native entry and leg identity. Check reported cell totals before subtracting trunk."""
    bad = Refused("inconsistent general ledger read", "Inspect both gl detail views and their coordinates.")
    coord = response.get("coordinate")
    data = response["data"]
    if (not isinstance(coord, dict) or coord.get("branch") != branch
            or coord.get("effective") != f"between:{start}..{end}"
            or type(coord.get("known_at")) is not int or coord["known_at"] < 0
            or type(data.get("known_at")) is not int or data["known_at"] != coord["known_at"]
            or data.get("effective_from") != start or data.get("effective_through") != end
            or not isinstance(data.get("lines"), list) or not isinstance(data.get("cells"), list)):
        raise bad
    entries, totals = {}, {}
    for line in data["lines"]:
        if not isinstance(line, dict):
            raise bad
        entry, index = line.get("entry_digest"), line.get("leg_index")
        account, unit, day = line.get("account"), line.get("unit"), line.get("effective_date")
        if (not isinstance(entry, str) or not re.fullmatch("[0-9a-f]{64}", entry)
                or type(index) is not int or index < 0
                or not isinstance(account, str) or account not in accounts
                or not isinstance(unit, str) or unit not in units or not isinstance(day, str)
                or not start <= day <= end or type(line.get("recorded_at")) is not int
                or not 0 <= line["recorded_at"] <= coord["known_at"] or not isinstance(line.get("class"), str)):
            raise bad
        legs = entries.setdefault(entry, {})
        if index in legs or intake.day(day, "ISO") != day:
            raise bad
        amounts = []
        for side in ("debits", "credits"):
            text = line.get(side)
            if not isinstance(text, str):
                raise bad
            try:
                n = intake.minor(text.partition(" ")[0], scales[unit])
            except ValueError as exc:
                raise bad from exc
            if n < 0 or text != amount(n, scales[unit], unit):
                raise bad
            amounts.append(n)
        debit, credit = amounts
        if bool(debit) == bool(credit):
            raise bad
        legs[index] = (day, account, unit, debit - credit, line["class"])
        sums = totals.setdefault((account, unit), [0, 0, 0])
        sums[0] += 1
        sums[1] += debit
        sums[2] += credit
    expected = {(a, u) for a in accounts for u in units}
    for cell in data["cells"]:
        if not isinstance(cell, dict):
            raise bad
        key = cell.get("account"), cell.get("unit")
        if not all(isinstance(code, str) for code in key) or key not in expected:
            raise bad
        expected.remove(key)
        count, debit, credit = totals.get(key, (0, 0, 0))
        unit = key[1]
        if (type(cell.get("line_count")) is not int or cell["line_count"] != count
                or cell.get("debits") != amount(debit, scales[unit], unit)
                or cell.get("credits") != amount(credit, scales[unit], unit)):
            raise bad
    if expected:
        raise bad
    return entries


def ledger_difference(source, trunk, draft, linked=None):
    """Subtract by digest, then compare ordered entry shapes with multiplicity."""
    if any(draft.get(entry) != lines for entry, lines in trunk.items()):
        raise Refused("draft does not preserve trunk lines", "Inspect the two views for other changes.")
    # Reserve exact matches first. A second sale of the same amount must
    # never make the correctly identified sale appear in the extra sample.
    matched = {key: entry for key, entry in (linked or {}).items()
               if draft.get(entry) == dict(enumerate(source[key]))}
    # A filtered leg can leave an index gap. Never renumber a partial entry.
    actual = {}
    for entry in sorted(draft.keys() - trunk.keys() - set(matched.values())):
        actual.setdefault(tuple(sorted(draft[entry].items())), []).append(entry)
    missing = []
    for key, legs in source.items():
        if key in matched:
            continue
        candidates = actual.get(tuple(enumerate(legs)))
        if candidates:
            candidates.pop()
        else:
            missing.append(key)
    return missing, [entry for entries in actual.values() for entry in entries]


def comparison_pin(commitment, authority, draft_id):
    return digest(["fa:compare-ledger:v1", commitment, authority, draft_id])


def review_period(response, day):
    """Choose a stock report window from the book. The rehearsal covers all its draft entries."""
    periods = response["data"].get("periods")
    if isinstance(periods, list):
        codes = [p.get("code") for p in periods if isinstance(p, dict) and p.get("kind") == "Normal"
                 and isinstance(p.get("start"), str) and isinstance(p.get("end"), str)
                 and intake.day(p["start"], "ISO") == p["start"] and intake.day(p["end"], "ISO") == p["end"]
                 and p["start"] <= day < p["end"]]
        if (len(codes) == 1 and isinstance(codes[0], str) and codes[0].isprintable()
                and codes[0].strip() == codes[0] and not codes[0].startswith("-")):
            return codes[0]
    raise Refused("cannot identify one normal review period", "Inspect fa period list for " + day + ".")


def draft_digests(review, history, period, at):
    """Join draft show to the atomic rehearsal by VID, independently of response ordering."""
    bad = Refused("draft review does not identify the original intents",
                  "Check draft show and close dry-run for the same draft, period and trunk prefix.")
    data, coord = review["data"], review.get("coordinate")
    draft, intents = history["draft"], history["intents"]
    entries = data.get("entries")
    if (not isinstance(coord, dict) or coord.get("branch") != "trunk"
            or coord.get("effective") != "period:" + period or data.get("period") != period
            or type(coord.get("known_at")) is not int or coord["known_at"] != at
            or type(data.get("source_known_at")) is not int or data["source_known_at"] != at
            or type(data.get("rehearsal_known_at")) is not int or data["rehearsal_known_at"] != at + 1
            or any(data.get(k) != draft[k] for k in ("draft", "owner", "name"))
            or type(data.get("plans")) is not int or data["plans"] != len(intents)
            or not isinstance(entries, list) or len(entries) != len(intents)):
        raise bad
    refs = {}
    for row in entries:
        if (not isinstance(row, dict) or not isinstance(row.get("vid"), str)
                or not re.fullmatch("[0-9a-f]{32}", row["vid"]) or row["vid"] in refs
                or not isinstance(row.get("digest"), str) or not re.fullmatch("[0-9a-f]{64}", row["digest"])):
            raise bad
        refs[row["vid"]] = row["digest"]
    if (len(set(refs.values())) != len(entries)
            or set(refs) != {intent.get("entry") for intent in intents}):
        raise bad
    return refs


def comparison_leg(leg):
    if leg is None:
        return None
    day, account, unit, value, kind = leg
    return dict(date=day, account=account, unit=unit, signed_minor=str(value), entry_class=kind)


def comparison_page(args, scan, result, sections, binding, describe):
    # Access events can advance both heads between calls. Bind every identity
    # and visible line instead of invalidating a cursor on a read-only retry.
    def selector(name):
        return ["--ledger-page", name + "." + digest(["fa:ledger-page:v1", binding, name])]

    result["pages"] = [dict(name=name, count=len(keys), selector_argv=selector(name))
                       for name, keys in sections.items() if keys]
    if args.ledger_all:
        # A script can check the entire result against one review without
        # replaying the book per page. Differences are already in entries.
        result["detail"] = {name: [describe(name, key) for key in sections[name]]
                            for name in ("entries", "other")}
        result["read_argv"] = intake.read_argv(scan, args.directory)
        return result
    if args.ledger_page is None:
        return result
    name = args.ledger_page.partition(".")[0]
    if selector(name)[1] != args.ledger_page or not sections.get(name):
        raise Refused("ledger comparison changed", "Repeat compare.argv_prefix without page or cursor.")
    keys = sections[name]
    bounds = intake.page_bounds(scan, args.cursor, ["fa:ledger-page:v1", args.ledger_page], len(keys))
    if bounds is None:
        return intake.cursor_mismatch()
    start, end, marker = bounds
    result["page"] = dict(name=name, offset=start, count=len(keys),
                          rows=[describe(name, key) for key in keys[start:end]],
                          next_selector_argv=[*selector(name), "--cursor", marker] if marker else None)
    result["read_argv"] = intake.read_argv(scan, args.directory)
    return result


def compare_ledger(args, scan, selection, book, authority, commitment, documents):
    """Read the whole selection even if only its last group was rehearsed."""
    pair = source_ledger(args.draft, selection)
    if "fix" in pair:
        raise Refused("ledger scope unavailable", pair["fix"])
    scales = unit_scales(scan)
    source, refs, line_numbers = {}, {}, {}
    # Use the same canonical document order as proposal(), including on retries.
    for item, oid in sorted(selection, key=lambda pair: pair[0]["path"]):
        table, = item["tables"]
        for row in table["rows"]:
            key = row["entry_id"]
            if key in refs and refs[key]["oid"] != oid:
                raise Refused("duplicate journal identities", "Review cross-file entry IDs.")
            refs.setdefault(key, dict(oid=oid, table=table["name"], entry_id=key, first_row=row["row"]))
            line_numbers.setdefault(key, []).append(row["row"])
            source.setdefault(key, []).append((row["date"], row["account"], row["unit"],
                                               int(row["signed_minor"]), "Original"))

    def checked(event, rows):
        if (len(rows) != 1 or rows[0]["event"] != event or rows[0]["book"] != book
                or rows[0]["authority"] != authority or rows[0].get("warnings") != []):
            raise Refused("unexpected comparison response", "Check book, authority and native warnings.")
        return rows[0]

    def draft_history():
        return visible_draft(invoke(args, "draft", "show", args.draft, "--all"), book, authority, args.draft)

    history = draft_history()
    draft = history["draft"]
    intents = history.get("intents")
    if (draft.get("state") != "open" or not isinstance(intents, list) or type(draft.get("intents")) is not int
            or draft["intents"] != len(intents) or not draft.get("owner")
            or comparison_pin(commitment, authority, draft["draft"]) != args.compare_ledger):
        raise Refused("comparison selection or draft changed", "Use compare.argv_prefix from the last accepted group.")
    membership = {}
    for intent in intents:
        if (not isinstance(intent, dict) or intent.get("principal") != draft["owner"]
                or type(intent.get("legs")) is not int or not isinstance(intent.get("idempotency_key"), str)
                or intent["idempotency_key"] in membership or not isinstance(intent.get("entry"), str)
                or not isinstance(intent.get("effective_date"), str)):
            raise Refused("draft membership changed", "Inspect draft show before comparing.")
        membership[intent["idempotency_key"]] = intent
    # Check visibility before replaying an entire book. A missing citation
    # list is an unusable read, but a visible wrong list is a review finding.
    wrong_evidence = {}
    for key, ref in refs.items():
        intent = membership.get(analysis_key(scan, key).encode().hex())
        if intent is not None:
            observed = citations(intent)
            if observed != [documents[ref["oid"]]]:
                wrong_evidence[key] = observed
    days, accounts, units = ({leg[i] for legs in source.values() for leg in legs} for i in range(3))
    scope = min(days), max(days), accounts, units, scales
    # Draft reports replay on a scratch book. Its known_at is never a trunk selector.
    base = checked("general_ledger", invoke(args, *pair["trunk_argv"][:-1]))
    trunk = ledger_entries(base, "trunk", *scope)
    at = base["coordinate"]["known_at"]
    period = review_period(checked("periods", invoke(args, "period", "list")), min(days))
    review = checked("draft_diff", invoke(args, "close", "dry-run", "--draft", args.draft,
                                          "--period", period, "--as-known-at", str(at)))
    digests = draft_digests(review, history, period, at)
    view = checked("general_ledger", invoke(args, *pair["draft_argv"][:-1]))
    added = ledger_entries(view, "draft:" + args.draft, *scope)
    if draft_history() != history:
        raise Refused("draft changed during comparison", "Inspect draft show and repeat the comparison.")
    by_digest = {value: vid for vid, value in digests.items()}
    new = added.keys() - trunk.keys()
    if not new <= by_digest.keys() or trunk.keys() & by_digest.keys():
        raise Refused("ledger entries disagree with the draft review",
                      "Check for concurrent trunk changes and repeat the comparison.")
    linked, missing_keys, mismatches = {}, [], []
    for key, legs in source.items():
        intent = membership.get(analysis_key(scan, key).encode().hex())
        if intent is None:
            missing_keys.append(key)
            continue
        entry = digests[intent["entry"]]
        linked[key] = entry
        if (intent["effective_date"] != legs[0][0] or intent["legs"] != len(legs)
                or intent.get("class") != "Original"):
            missing_keys.append(key)
        if added.get(entry) != dict(enumerate(legs)):
            mismatches.append(key)
    missing, extra = ledger_difference(source, trunk, added, linked)
    others = sorted(new - set(linked.values()))
    failed = set(missing_keys) | set(mismatches) | wrong_evidence.keys()

    def describe(section, key):
        if section == "other":
            legs = added[key]
            first = min(legs)
            return dict(entry=by_digest[key], entry_digest=key, scoped_legs=len(legs),
                        first_leg_index=first, first_leg=comparison_leg(legs[first]))
        row = dict(refs[key], doc_commit=documents[refs[key]["oid"]]["doc_commit"],
                   selector_argv=["--entry=" + key], matched=key not in failed)
        if key not in linked:
            return dict(row, issue="missing_intent")
        entry = linked[key]
        row.update(entry=by_digest[entry], entry_digest=entry)
        if key in failed:
            expected, observed = source[key], added.get(entry, {})
            row["issue"] = "intent_mismatch"
            if key in wrong_evidence:
                heads = wrong_evidence[key]
                row.update(issue="evidence_mismatch", draft_evidence=heads[:3], draft_evidence_count=len(heads))
            for index in sorted(set(range(len(expected))) | observed.keys()):
                original = expected[index] if index < len(expected) else None
                if original != observed.get(index):
                    row.update(issue="leg_mismatch", difference=dict(
                        leg_index=index, source_row=line_numbers[key][index] if original else None,
                        source=comparison_leg(original), draft=comparison_leg(observed.get(index))))
                    break
        return row

    def sample(keys):
        return [dict(refs[key], selector_argv=["--entry=" + key]) for key in keys[:3]]

    matched = not (missing or extra or failed or others)
    differences = [k for k in source if k in failed]
    result = dict(v=1, event="analysis_comparison", matched=matched, book=book,
                  manifest_sha256=scan["manifest_sha256"], proposal_sha256=commitment,
                  draft=view["coordinate"], trunk=base["coordinate"], source_entries=len(source),
                  source_rows=pair["source_rows"], draft_lines=len(view["data"]["lines"]),
                  trunk_lines=len(base["data"]["lines"]), missing_intents=len(missing_keys),
                  missing_entries=len(missing), extra_entries=len(extra), missing_sample=sample(missing),
                  intent_sample=sample(missing_keys), extra_sample=extra[:3],
                  review=dict(period=period, source_known_at=at, plans=len(intents)),
                  verified_entries=len(source) - len(failed), entry_mismatches=len(mismatches),
                  evidence_mismatches=len(wrong_evidence),
                  entry_sample=[describe("entries", key) for key in differences[:3]],
                  other_entries=len(others),
                  scope="Journal keys, retained source citations and ordered legs in the selected accounts, "
                        "units and dates. Separate scratch coordinate. No memo, dimension or snapshot certification.")
    if not matched:
        result.update(exit=8, read_argv=intake.read_argv(scan, args.directory),
                      fix="Append a sample's selector_argv to read_argv. Expand differences and other entries "
                          "before taking action.")
    sections = dict(entries=list(source), differences=differences, other=others)
    binding = digest([args.compare_ledger, period, history, digests, trunk, added])
    return comparison_page(args, scan, result, sections, binding, describe)


def member_numbers(text, count):
    """The members that a list such as `0-3, 7` names, in order, each once."""
    named = set()
    for part in text.split(","):
        found = re.fullmatch(r"\s*([0-9]{1,5})(?:-([0-9]{1,5}))?\s*", part, re.ASCII)
        first, last = (int(found[1]), int(found[2] or found[1])) if found else (1, 0)
        if not first <= last < count or named.intersection(range(first, last + 1)):
            raise intake.Usage("invalid --duplicate-members",
                               "Copy the member list from the FA-REF-213 message, such as 0-3,7. This selection has "
                               f"members 0 to {count - 1}.")
        named.update(range(first, last + 1))
    return sorted(named)


def member_ranges(members):
    """Ascending members as fa writes them: `0-3, 7`."""
    runs = []
    for member in members:
        if runs and runs[-1][1] + 1 == member:
            runs[-1][1] = member
        else:
            runs.append([member, member])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in runs)


def run(args):
    reason = args.allow_duplicate
    if args.duplicate_members is not None and reason is None:
        raise intake.Usage("--duplicate-members requires --allow-duplicate",
                           "State why the named members are distinct events, or omit --duplicate-members.")
    if reason is not None:
        if (not args.draft or not args.expect_proposal or args.bank_preview or args.compare_ledger is not None):
            raise intake.Usage("--allow-duplicate requires a pinned draft append",
                               "Omit --allow-duplicate for rehearsal, comparison and statement preview.")
        reason = reason.strip()
        if (not reason or reason.startswith("-") or len(reason.encode()) > 512
                or re.search(r"[\x00-\x1f\x7f-\x9f]", reason)):
            raise intake.Usage("invalid --allow-duplicate reason",
                               "Explain why the event is distinct in one line of at most 512 UTF-8 bytes.")
    if args.ledger_all and (args.compare_ledger is None or args.bank_preview
                            or args.ledger_page is not None or args.cursor is not None):
        raise intake.Usage("invalid or unbound --ledger-all",
                           "Add --ledger-all to compare.argv_prefix without --ledger-page or --cursor.")
    if args.ledger_page is not None and (args.compare_ledger is None or args.bank_preview
            or not re.fullmatch(r"(?:entries|differences|other)\.[0-9a-f]{64}", args.ledger_page)):
        raise intake.Usage("invalid or unbound --ledger-page",
                           "Append pages[].selector_argv to compare.argv_prefix.")
    bank_selection(args)
    if args.compare_ledger is not None:
        if args.bank_preview or args.expect_proposal is not None or not args.draft or not args.expect_units:
            raise intake.Usage("ledger comparison requires a draft and excludes append or bank preview",
                               "Use the returned compare.argv_prefix with --book and --token only.")
        intake.check_digest("--compare-ledger", args.compare_ledger, "comparison action")
    elif not args.bank_preview and (bool(args.draft) != bool(args.expect_proposal)
                                    or args.draft == "" or args.expect_proposal == ""):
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
    if args.expect_source and not args.bank_preview and len(args.document) != 1:
        raise intake.Usage("a selected source needs exactly one document",
                           "Use the retained --document OID for the selected group's source.")
    if args.table is not None or args.expect_group is not None:
        if not (args.table and args.expect_group and args.expect_source and args.expect_units and args.entry_limit):
            raise intake.Usage("incomplete table selection",
                               "Run tables[].group_argv and use its rehearsal.argv_prefix unchanged with "
                               "--book, --token and the retained original --document.")
    intake.check_digest("--expect-proposal", args.expect_proposal, "rehearsal proposal_sha256")
    oids = [oid.removeprefix("D:") for oid in args.document or ()]
    if len(oids) != len(set(oids)) or any(not re.fullmatch("[0-9a-f]{64}", oid) for oid in oids):
        raise intake.Usage("malformed or duplicate --document",
                           "Supply each retained --document D:OID once. OID is 64 lowercase hex digits from "
                           "fa document list --json, independent of the file SHA-256.")
    try:
        inventory = intake.scan(args.directory, unit=args.unit, date_order=args.date_order, detail=True,
                                bank_positive=args.bank_positive, bank_decimal=args.bank_decimal,
                                cash_account=args.cash_account, columns=args.columns,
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
            raise Refused("selected source absent",
                          "Recover the original intake and its bank_preview, bank_layout or group_argv.")
        if args.bank_preview:
            return bank_preview(args, inventory, found)
        if args.table:
            if len(found) != 1 or args.expect_group != intake.group_marker(
                    inventory, found[0]["path"], args.entry_offset or 0, args.entry_limit, args.table):
                raise Refused("ledger table or interpretation changed",
                              "Run tables[].group_argv again and use the returned rehearsal.argv_prefix unchanged.")
            intake.draft_table(found[0], args.table)
    selection, documents = [], {}
    book = None
    authority = None
    for oid in oids:
        doc, = invoke(args, "document", "read", oid)
        if book is not None and (book != doc["book"] or authority != doc["authority"]):
            raise Refused("book or authority changed", "use the same book and token throughout")
        book, authority = doc["book"], doc["authority"]
        item = checked_source(inventory, doc, oid, args.table, args.expect_source)
        doc_commit = doc["data"].get("doc_commit")
        if not isinstance(doc_commit, str) or not re.fullmatch("[0-9a-f]{64}", doc_commit):
            raise Refused("missing document commitment", "Inspect fa document read D:OID --json with the same token.")
        # Bare evidence OIDs in a native posting use Source (evidence_policy.toml tag 1).
        documents[oid] = dict(document_oid=oid, doc_commit=doc_commit, role=1)
        selection.append((item, oid))
    payload, sources, gross = proposal(inventory, selection, offset=args.entry_offset or 0, limit=args.entry_limit)
    bind = dict(book=book, sources=sources, manifest_sha256=args.expect_manifest,
                units_sha256=inventory["units_sha256"], options=inventory["options"])
    commitment = digest(["fa:analysis-proposal:v1", bind, payload])
    if args.compare_ledger is not None:
        return compare_ledger(args, inventory, selection, book, authority, commitment, documents)
    if args.draft and not hmac.compare_digest(commitment.encode(), args.expect_proposal.encode()):
        raise Refused("analysis proposal changed", "rehearse again and inspect the new selection before appending")
    batch = "intents" in payload
    mode = ["--draft", args.draft] if args.draft else ["--dry-run"]
    sent, acknowledged = payload, None
    if reason is not None:
        if batch != (args.duplicate_members is not None):
            raise intake.Usage("a batch and only a batch names its --duplicate-members",
                               "For several entries add --duplicate-members with the list from the FA-REF-213 "
                               "message. For a single entry omit it.")
        if batch:
            # The reason is no part of the reviewed proposal. Each named member
            # records it, and fa refuses again if another one needs a reason.
            intents = list(payload["intents"])
            named = member_numbers(args.duplicate_members, len(intents))
            for member in named:
                intents[member] = dict(intents[member], allow_duplicate=reason)
            sent = dict(payload, intents=intents)
            acknowledged = f"PossibleDuplicate opt-in recorded (allow_duplicate) for member {member_ranges(named)}"
        else:
            mode.extend(["--allow-duplicate", reason])
            acknowledged = f"PossibleDuplicate opt-in recorded (--allow-duplicate): {reason}"
    if args.draft:
        require_citation_readback(invoke(args, *DRAFT_SCHEMA), authority)
        draft_id = visible_draft(invoke(args, "draft", "show", args.draft, "--all"),
                                 book, authority, args.draft)["draft"]["draft"]
    result = invoke(args, "batch" if batch else "post", "--intent", "-", *mode, payload=sent)
    expected = "draft_planned" if args.draft else ("batch_plan" if batch else "plan")
    count = sum(s["entries"] for s in sources)
    if (len(result) != (count if args.draft else 1)
            or any(r["book"] != book or r["authority"] != authority or r["event"] != expected for r in result)):
        raise Refused("native receipt does not cover the selected journal", "inspect draft state before retrying")
    receipt = result[0]["data"]
    followups = {}
    if acknowledged is not None:
        # The last line of an append carries the warnings of the whole command.
        warnings = result[-1].get("warnings")
        if not isinstance(warnings, list) or acknowledged not in warnings:
            raise Refused("draft append lacks native duplicate acknowledgment",
                          "Inspect fa draft show NAME before retrying. The append may already be recorded.")
        followups["duplicate_reason_sha256"] = hashlib.sha256(reason.encode()).hexdigest()
    if args.entry_limit is not None:
        source, = sources
        followups.update(intake.group_actions(inventory, args.directory, source["path"], source["entry_offset"],
                                              args.entry_limit, source["next_offset"], args.table))
    prefix = intake.book_argv(inventory, args.directory, source=args.expect_source,
                              offset=args.entry_offset or 0, limit=args.entry_limit,
                              table=args.table, marker=args.expect_group)
    for source in sources:
        prefix.extend(["--document", "D:" + source["oid"]])
    if args.draft:
        try:
            history = invoke(args, "draft", "show", args.draft, "--all")
        except (Refused, OSError, subprocess.TimeoutExpired) as exc:
            raise Refused("append acknowledged but draft readback failed",
                          "Inspect fa draft show NAME --json with the same book and token before retrying.",
                          exc.code if isinstance(exc, Refused) else 5) from exc
        detail = visible_draft(history, book, authority, args.draft)
        if detail["draft"]["draft"] != draft_id:
            raise Refused("draft changed during append", "Inspect the acknowledged record before retrying.")
        followups["readback"] = verify_control(args.draft, payload, [r["data"] for r in result],
                                               detail, documents)
        next_step = "Follow next_argv for the next group. No promotion."
        if followups.get("next_argv") is None:
            pair = source_ledger(args.draft, selection)
            followups["readback"]["source_ledger"] = pair
            next_step = "Review readback.source_ledger.fix and inspect the draft. No promotion."
            if "draft_argv" in pair:
                pin = comparison_pin(commitment, authority, receipt["draft"])
                pair["compare"] = dict(argv_prefix=[*prefix, "--draft=" + args.draft, "--compare-ledger", pin],
                                       required=["--book", "--token"], mode="read-only",
                                       all_rows_selector_argv=["--ledger-all"])
                next_step = "Run readback.source_ledger.compare.argv_prefix with the same book and token. No promotion."
    else:
        verify_plan(payload, receipt, documents)
        followups["append"] = dict(argv_prefix=[*prefix, "--expect-proposal", commitment],
                                   required=["--book", "--token", "--draft"], mode="draft-only")
    return dict(v=1, event="analysis_draft" if args.draft else "analysis_rehearsal", **bind, **followups,
                proposal_sha256=commitment, entries=count, gross_each_side=gross,
                excluded_files=len(inventory["files"]) - len(sources), issues=inventory["counts"]["issues"],
                native={k: receipt[k] for k in ("plan_digest", "snapshot_seq", "draft", "control_entry",
                                                "recorded_at", "already_recorded") if k in receipt},
                next=(next_step if args.draft else "Planning does not check draft storage size. For independent groups use "
                      "--entry-limit N --entry-offset K before approval. After review, supply --book, --token and "
                      "--draft NAME to append.argv_prefix for an existing agent draft."))


def main(argv=None):
    parser = intake.Arguments(description=__doc__, allow_abbrev=False,
                              usage="%(prog)s INPUT --book BOOK --token FILE (--document OID | --bank-preview) --expect-manifest SHA256 [options]")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fa", type=Path, default=Path("fa"), help="path to the fa executable")
    parser.add_argument("--book", type=Path, required=True, help="existing analysis book")
    parser.add_argument("--token", type=Path, required=True, help="path to an issued Agent token file")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--document", action="append", help="retained original OID, repeat for several CSVs")
    source.add_argument("--bank-preview", action="store_true", help="compare one supplied statement with an agent draft")
    parser.add_argument("--instrument", help="registered bank instrument for the supplied preview")
    parser.add_argument("--expect-layout", help="reviewed bank_layout.layout_sha256 for ordinary downloads")
    parser.add_argument("--statement", metavar="JSON", help="independent statement controls for files[].bank_layout")
    parser.add_argument("--bank-replay", help="pinned native comparison from replay.argv_prefix")
    parser.add_argument("--bank-page", choices=BANK_PAGES, help="section of a pinned statement comparison")
    parser.add_argument("--bank-entry", help="verify and explain the posted cash leg via entry_selector_argv")
    parser.add_argument("--cursor", help="continue via page.next_selector_argv from the previous comparison page")
    parser.add_argument("--entry-offset", type=int, metavar="K", help="zero-based index in order of first journal ID appearance")
    parser.add_argument("--entry-limit", type=int, metavar="N", help="positive count of complete entries from one ledger")
    parser.add_argument("--table", help="exact table supplied by the group's rehearsal.argv_prefix")
    parser.add_argument("--expect-group", help="pin the table and range from the group's rehearsal.argv_prefix")
    parser.add_argument("--expect-manifest", required=True, help="manifest_sha256 from forensic_intake.py")
    parser.add_argument("--expect-source", help="require the selected document or supplied statement to match this SHA-256")
    parser.add_argument("--expect-units", help="units_sha256 from forensic_intake.py, checked before book access")
    parser.add_argument("--source-system", default="legacy-csv")
    parser.add_argument("--unit")
    parser.add_argument("--columns", action="append", metavar="JSON", help=intake.COLUMNS_HELP)
    parser.add_argument("--cash-account")
    parser.add_argument("--bank-positive", choices=("credit", "debit"), help="credit means cash inflow, debit outflow")
    parser.add_argument("--bank-decimal", choices=("dot", "comma"), help="ordinary bank download decimal mark")
    parser.add_argument("--date-order", choices=("MDY", "DMY"), type=str.upper, help="order for year-last slash dates")
    parser.add_argument("--draft", help="draft for --bank-preview, --compare-ledger or --expect-proposal")
    parser.add_argument("--compare-ledger", help="read-only comparison pin from readback.source_ledger.compare")
    parser.add_argument("--ledger-page", help="expand entries, differences or other activity via pages[].selector_argv")
    parser.add_argument("--ledger-all", action="store_true",
                        help="include detail.entries and detail.other for local processing in one comparison")
    parser.add_argument("--expect-proposal", help="proposal_sha256 from rehearsal of this exact selection")
    parser.add_argument("--allow-duplicate", metavar="REASON",
                        help="explain a reviewed distinct event in a pinned draft append after FA-REF-213")
    parser.add_argument("--duplicate-members", metavar="LIST",
                        help="members of a batch that --allow-duplicate speaks for, as FA-REF-213 lists them: 0-3,7")
    parser.add_argument("--json", action="store_true", help="one JSON object (default)")
    try:
        repeatable = ("--document", "--columns")
        intake.robot_help(parser, argv, tool=Path(__file__).name, repeatable=repeatable)
        result = run(parser.parse_args(argv, repeatable=repeatable))
    except intake.Usage as exc:
        result = dict(v=1, event="error", exit=2, message=str(exc), fix=exc.fix,
                      help_argv=[sys.executable, "-B", str(Path(__file__).resolve()), "--json", "--help"])
    except Refused as exc:
        result = dict(v=1, event="error", exit=exc.code, message=str(exc), fix=exc.fix)
        if exc.refusal_id:
            result["refusal_id"] = exc.refusal_id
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
