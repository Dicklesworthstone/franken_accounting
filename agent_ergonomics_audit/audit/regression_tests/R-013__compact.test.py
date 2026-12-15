"""Replay both navigation paths on the same retained exhibits. No book or network."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
INPUTS = {"glantz_1za192": (75, 1, 0), "square_one": (1050, 1, 75), "magnify": (2364, 6, 335)}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(source, compact, outputs):
    start = time.monotonic_ns()
    receipts = []

    def call(argv):
        p = subprocess.run(argv, cwd=ROOT, capture_output=True, check=True, timeout=30)
        require(not p.stderr and len(p.stdout.splitlines()) == 1, "unexpected output")
        outputs.append(p.stdout.decode())
        receipts.append({"bytes": len(p.stdout), "sha256": hashlib.sha256(p.stdout).hexdigest()})
        return json.loads(p.stdout)

    item, = call([sys.executable, "-B", "scripts/forensic_intake.py", source])["files"]
    base = item["scan_argv"]
    summary = call(base + (["--compact", "--limit", "512"] if compact else []))
    require(summary["event"] == "exhibit_csv_scanned" and summary["csv_sha256"] == item["sha256"], "scope")
    changes = []
    if compact:
        page = summary
        while True:
            require(page["offset"] == len(changes) and page["unit"] == "USD cents", "compact page")
            changes.extend(dict(zip(page["columns"], row, strict=True)) for row in page["changes"])
            if page["next_offset"] is None:
                break
            require(page["changes"] and len(changes) < summary["change_count"], "compact progress")
            page = call(base + page["selector_argv"]["next_page"])
    else:
        suffix = summary["selector_argv"]["account"]
        visited = set()
        previous = {}
        while suffix:
            require(tuple(suffix) not in visited, "page cycle")
            visited.add(tuple(suffix))
            page = call(base + suffix)
            account = page["account"]
            for change in page["detail"]["difference_changes"]:
                changes.append(dict(account=account, previous_difference_cents=previous.get(account, 0), **change))
                previous[account] = change["difference_cents"]
            selectors = page["selector_argv"]
            suffix = selectors.get("next_page") or selectors.get("next_changed_account")

    cited = []
    for account, detail in sorted(summary["accounts"].items()):
        rows = [c for c in changes if c["account"] == account]
        require(len(rows) == detail["change_count"], account)
        if rows:
            first = rows[0]
            require(first["row_id"] == detail["first_change"], "first change")
            row = call(base + ["--row", first["row_id"]])["row"]
            for key in ("row_id", "account", "pdf_page", "source_line", "difference_cents"):
                require(row[key] == first[key], key)
            require(row["after_cents"] == first["source_principal_cents"], "principal")
            require(row["printed_balance_cents"] == first["printed_principal_cents"], "printed")
            cited.append(row)
    require(len(changes) == len({c["row_id"] for c in changes}) == summary["change_count"], "coverage")
    evidence = [summary["csv_sha256"], summary["metadata_sha256"], summary["scope"], summary["accounts"],
                summary["source_observations"], changes, cited]
    stats = dict(calls=len(receipts), stdout_bytes=sum(c["bytes"] for c in receipts),
                 elapsed_ms=(time.monotonic_ns() - start) // 1_000_000,
                 responses_sha256=hashlib.sha256(json.dumps(receipts, sort_keys=True).encode()).hexdigest())
    return evidence, stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--responses", type=Path, help="new local JSON file of raw stdout for external token counts")
    options = parser.parse_args()
    outputs = {"detailed": [], "compact": []}
    for name, expected in INPUTS.items():
        source = f"crates/fa-oracles/data/blmis_{name}/rows.csv"
        full, detailed = run(source, False, outputs["detailed"])
        short, compact = run(source, True, outputs["compact"])
        require(short == full, name)
        digest, metadata, scope, accounts, observations, changes, citations = full
        require((observations, len(accounts), len(changes)) == expected, name)
        print(json.dumps(dict(source=source, csv_sha256=digest, metadata_sha256=metadata, scope=scope,
                              accounts=len(accounts), observations=observations, changes=len(changes),
                              first_change_rows=[c["row_id"] for c in citations], detailed=detailed, compact=compact,
                              evidence_sha256=hashlib.sha256(json.dumps(full, sort_keys=True).encode()).hexdigest())))
    if options.responses:
        with options.responses.open("x", encoding="utf-8") as stream:
            json.dump(outputs, stream)


if __name__ == "__main__":
    main()
