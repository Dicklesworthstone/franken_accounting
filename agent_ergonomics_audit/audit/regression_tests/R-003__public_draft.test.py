"""Test the issued Agent path from a pinned public PDF to an isolated draft.

Only a newly created private fixture directory is accepted. Fixture reviews
establish no external trust. No promotion or signed recipient proof is attempted.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

SCRIPTS = Path(__file__).resolve().parents[3] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import blmis_magnify as magnify
import blmis_source as glantz
import public_ledger as ledger


def exercise(pdf, out, fa, verifier):
    started = time.monotonic_ns()
    if pdf.stat().st_size > magnify.SOURCE_BYTES:
        raise ValueError("expected an original Glantz or Magnify PDF")
    digest = ledger.sha256(pdf)
    if digest == glantz.SOURCE_SHA256:
        source, system = glantz, glantz.SOURCE_SYSTEM
        rows = glantz.read_glantz_pdf_rows(pdf, all_accounts=False)
    elif digest == magnify.SOURCE_SHA256:
        source, system = magnify, "Magnify"
        rows = magnify.read_pdf_rows(pdf)
    else:
        raise ValueError("expected an original Glantz or Magnify PDF")
    manifest = source.prepare_pdf(out, pdf)
    ledger.require(manifest["source_sha256"] == digest, "source changed during extraction")
    native = ledger.Native(fa, verifier, out)
    native.call("book", "create", "--name", "Agent draft fixture only", "--base-unit", "USD", "--calendar", "monthly")
    native.call("chart", "import", out / "chart.json")
    periods = sorted({f"FY{r['date'][:4]}-P{r['date'][5:7]}" for r in rows if r["principal_movement_cents"]})
    for year in sorted({p[2:6] for p in periods}):
        native.call("period", "create", "--fiscal-year", year)
    for period in periods:
        native.call("period", "open", period)
    csv = out / "legacy.csv"
    token = out / "agent.token"
    oid = native.document(csv)
    native.call("capability", "issue", "--holder", "fixture-agent", "--profile", "agent", "--op", "read",
                "--op", "post", "--out", token, "--grant", "issue_capability", "--grant", "read", "--grant", "post")
    native.call("--token", token, "draft", "new", "review")
    setup_end = time.monotonic_ns()
    options = [csv, "--source-system", system, "--unit", "USD"]

    def driver(name, args):
        native.fa_file.check()
        response = subprocess.run([sys.executable, "-B", SCRIPTS / name, *args], timeout=900,
                                  capture_output=True, stdin=subprocess.DEVNULL, env=native.environment, check=False)
        event = json.loads(response.stdout)
        ledger.require(response.returncode == 0, f"{name} refused: {event.get('message')} {event.get('fix')}")
        ledger.require(event["v"] == 1 and event["event"] != "error", "invalid forensic driver response")
        return event

    scan = driver("forensic_intake.py", options)
    ledger.require(scan["counts"]["import_candidates"] == 1 and not scan["counts"]["issues"], "ambiguous ledger")
    select = [*options, "--fa", native.binary, "--token", token, "--book", native.book, "--document", oid,
              "--expect-manifest", scan["manifest_sha256"]]
    count = sum(bool(row["principal_movement_cents"]) for row in rows)
    ledger.require(count == manifest["monetary_rows"] and scan["counts"]["rows"] == count * 2,
                   "entry or leg count differs")
    # Each published movement has its own two-legged entry without dependencies.
    # Declare the groups here, never split a general user's request on failure.
    proposals = []
    size = 8
    for start in range(0, count, size):
        group = [*select, "--entry-offset", str(start), "--entry-limit", str(size)]
        plan = driver("forensic_book.py", group)
        end = min(start + size, count)
        ledger.require(plan["event"] == "analysis_rehearsal" and plan["entries"] == end-start
                       and plan["sources"][0]["next_offset"] == (end if end < count else None),
                       "incorrect proposal boundary")
        draft = driver("forensic_book.py", [*group, "--draft", "review", "--expect-proposal", plan["proposal_sha256"]])
        ledger.require(draft["event"] == "analysis_draft" and draft["entries"] == end-start
                       and plan["proposal_sha256"] == draft["proposal_sha256"], "different proposal appended")
        proposals.append(plan["proposal_sha256"])
    # Independent raw exhibit movements, before the CSV sign transformation.
    expected = {source.CASH_ACCOUNT: 0, source.TRANSFER_ACCOUNT: 0}
    for row in rows:
        account = "BLMIS-" + row["account"]
        expected[account] = expected.get(account, 0) - row["principal_movement_cents"]
        expected[source.CASH_ACCOUNT] += row["cash_movement_cents"]
        expected[source.TRANSFER_ACCOUNT] += row["transfer_movement_cents"]
    for label, flags in (("trunk", []), ("draft", ["--branch", "draft:review"])):
        reply = native.call("--token", token, "tb", "--period", periods[-1], *flags)
        ledger.require(reply["authority"]["profile"] == "agent" and reply["data"]["balanced"], "invalid balance")
        cells, gross = ledger.trial_balance_cells(reply["data"], periods[-1], None)
        ledger.same_cells(cells, expected if flags else {}, label)
        if not flags:
            ledger.same_cells(gross, {}, "empty trunk debit and credit columns")
    return dict(v=1, event="public_draft_checked", scope="local fixture, normalized CSV, no promotion",
                pdf_sha256=digest, csv_sha256=ledger.sha256(csv), observations=len(rows), entries=count,
                proposals=proposals, closing_cells_cents=expected,
                setup_ms=(setup_end-started)//1_000_000, review_ms=(time.monotonic_ns()-setup_end)//1_000_000,
                fa_sha256=ledger.sha256(native.binary))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("--pdf", "--out", "--fa", "--fa-verify"):
        parser.add_argument(flag, required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(exercise(args.pdf, args.out, args.fa, args.fa_verify), sort_keys=True))
