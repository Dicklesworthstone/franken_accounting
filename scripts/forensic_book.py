"""Rehearse a selected ledger in an existing analysis book with an issued Agent token.

Scan with forensic_intake.py first. Pass the same directory and options, the
pinned manifest and the OID of each reviewed CSV held by the book. By default
rehearse only. To append, repeat with --expect-proposal HEX --draft NAME.
This tool never issues tokens, attests, creates accounts or promotes a draft.
For one CSV, --entry-limit N selects a review group by first appearance of
each journal ID. Use --entry-offset K to start at a later complete entry.
Only use ranges when groups can be reviewed and appended independently.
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


def checked_source(scan, doc, oid):
    """Use only full, unredacted bytes. Filename, label and receipt alone do not suffice."""
    data = doc["data"]
    content = data.get("bytes_hex")
    if (doc["event"] != "document_read" or data.get("view") != "full" or data.get("oid") != oid
            or not isinstance(content, str) or len(content) > 2 * intake.MAX_FILE
            or data.get("size") * 2 != len(content) or not re.fullmatch("[0-9a-f]+", content)):
        raise Refused("missing or incomplete native source", "obtain full read access to the original document")
    sha = hashlib.sha256(bytes.fromhex(content)).hexdigest()
    files = [f for f in scan["files"] if f["sha256"] == sha]
    if len(files) != 1:
        raise Refused("document does not identify exactly one input", "compare original bytes and duplicate paths")
    item = files[0]
    if (item["kind"] != "csv" or item["issues"] or len(item["tables"]) != 1
            or not item["tables"][0].get("import_candidate")):
        raise Refused("selected source is not an unambiguous ledger CSV",
                      "inspect file and table issues with forensic_intake.py --detail", 3)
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
        raise ValueError("use a positive --entry-limit and a nonnegative --entry-offset")
    if limit is not None and len(selection) != 1:
        raise ValueError("entry ranges require exactly one selected --document")
    for item, oid in sorted(selection, key=lambda pair: pair[0]["path"]):
        table, = item["tables"]
        if not table["rows"] or len(table["rows"]) != table["row_count"]:
            raise Refused("incomplete selected ledger", "recover all source rows")
        rows = table["rows"]
        ids = list(dict.fromkeys(row["entry_id"] for row in rows))
        if len(ids) != table["entry_count"] or offset >= len(ids):
            raise ValueError(f"expected an entry offset below {len(ids)}")
        end = len(ids) if limit is None else min(offset + limit, len(ids))
        selected = set(ids[offset:end])
        # Legs can be interleaved. Slicing raw rows would cut a journal entry.
        chosen = [row for row in rows if row["entry_id"] in selected]
        source = dict(path=item["path"], sha256=item["sha256"], oid=oid,
                      rows=len(chosen), entries=len(selected))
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
                       amount=amount(value, scales[unit], unit), memo=f"source row {row['row']}")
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
    result = subprocess.run(command, capture_output=True, timeout=600, check=False,
                            input=b"" if payload is None else intake.encoded(payload).encode(),
                            env={k: v for k, v in os.environ.items() if k not in ("FA_TOKEN", "FA_BOOK")})
    try:
        rows = [json.loads(line) for line in result.stdout.splitlines()]
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("invalid native JSON", "inspect the draft before retrying an interrupted append", 5) from error
    if any(not isinstance(r, dict) or not isinstance(r.get("data"), dict) for r in rows):
        raise Refused("unexpected native response", "check fa version and draft state", 5)
    if result.returncode:
        error = rows[-1].get("data", {}) if rows else {}
        fix = error.get("fix") or "check the issued token and inspect draft status before retrying"
        if any(text in str(error.get("message")) for text in ("max_extension_bytes", "does not fit native storage")):
            fix += ". Rehearse one CSV with --entry-limit N --entry-offset K and inspect the new proposal."
        raise Refused(error.get("message") or "native call failed", fix,
                      result.returncode if result.returncode in range(2, 9) else 5)
    if not rows or any(r.get("v") != 1 or not r.get("book") or r.get("authority", {}).get("profile") != "agent"
                       or r["authority"].get("posture") != "issued-token" for r in rows):
        raise Refused("unexpected native envelope", "use fa with an issued Agent token and a named book")
    return rows


def run(args):
    if bool(args.draft) != bool(args.expect_proposal) or args.draft == "" or args.expect_proposal == "":
        raise ValueError("supply both --draft NAME and --expect-proposal HEX or neither")
    if args.entry_offset is not None and args.entry_limit is None:
        raise ValueError("--entry-offset requires --entry-limit")
    if args.entry_limit is not None and (args.entry_limit < 1 or len(args.document) != 1
                                         or (args.entry_offset or 0) < 0):
        raise ValueError("entry ranges require one CSV, positive --entry-limit and nonnegative --entry-offset")
    inventory = intake.scan(args.directory, unit=args.unit, date_order=args.date_order, detail=True,
                            bank_positive=args.bank_positive, cash_account=args.cash_account,
                            source_system=args.source_system)
    if inventory["manifest_sha256"] != args.expect_manifest:
        raise Refused("source inventory changed", "rerun forensic_intake.py and review the new manifest")
    oids = [oid.removeprefix("D:") for oid in args.document]
    if len(oids) != len(set(oids)) or any(not re.fullmatch("[0-9a-f]{64}", oid) for oid in oids):
        raise ValueError("supply each retained --document OID exactly once, in 64 lowercase hex digits")
    selection = []
    book = None
    for oid in oids:
        doc, = invoke(args, "document", "read", oid)
        if book is not None and book != doc["book"]:
            raise Refused("book identity changed", "use the same book and token throughout")
        book = doc["book"]
        selection.append((checked_source(inventory, doc, oid), oid))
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
    return dict(v=1, event="analysis_draft" if args.draft else "analysis_rehearsal", **bind,
                proposal_sha256=commitment, entries=count, gross_each_side=gross,
                excluded_files=len(inventory["files"]) - len(sources), issues=inventory["counts"]["issues"],
                native={k: receipt[k] for k in ("plan_digest", "snapshot_seq", "draft", "control_entry",
                                                "recorded_at", "already_recorded") if k in receipt},
                next=("Read fa tb --period PERIOD --branch draft:NAME --json with the same token. No promotion."
                      if args.draft else "Planning does not check draft storage size. For independent groups use "
                      "--entry-limit N --entry-offset K before approval. Repeat the exact selection with "
                      "--draft NAME --expect-proposal HEX to append to an existing agent draft."))


def main(argv=None):
    parser = intake.Arguments(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fa", type=Path, default=Path("fa"))
    parser.add_argument("--book", type=Path, required=True)
    parser.add_argument("--token", type=Path, required=True)
    parser.add_argument("--document", action="append", required=True, help="retained CSV OID, repeat to select several")
    parser.add_argument("--entry-offset", type=int, help="zero-based index in order of first journal ID appearance")
    parser.add_argument("--entry-limit", type=int, help="select up to N complete entries from one eligible CSV")
    parser.add_argument("--expect-manifest", required=True)
    parser.add_argument("--source-system", default="legacy-csv")
    parser.add_argument("--unit")
    parser.add_argument("--cash-account")
    parser.add_argument("--bank-positive", choices=("credit", "debit"))
    parser.add_argument("--date-order", choices=("MDY", "DMY"), type=str.upper)
    parser.add_argument("--draft")
    parser.add_argument("--expect-proposal")
    parser.add_argument("--json", action="store_true", help="one JSON object (default)")
    try:
        result = run(parser.parse_args(argv, repeatable=("--document",)))
    except Refused as exc:
        result = dict(v=1, event="error", exit=exc.code, message=str(exc), fix=exc.fix)
    except (ValueError, OSError, subprocess.TimeoutExpired, KeyError, TypeError) as exc:
        if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError):
            result = dict(v=1, event="error", exit=2, message=str(exc), fix="see forensic_book.py --help")
        else:
            result = dict(v=1, event="error", exit=5, message=type(exc).__name__,
                          fix="check inputs and fa version. Inspect the draft before retrying any interrupted append.")
    print(intake.encoded(result))
    return result.get("exit", 0)


if __name__ == "__main__":
    raise SystemExit(main())
