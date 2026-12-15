"""Probe agent navigation without a book. Baseline mode records misses."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def probes():
    yield "--robot-triage", 0, lambda d, a: (
        d["daemon"] is None and "fa robot-docs investigate --json" in a
        and "fa capabilities --summary --json" in a)
    yield "--robot-triage post --json", 2, lambda d, _: "alone" in d["fix"]
    yield "capabilities --summary --json", 0, lambda d, _: (
        d["contract_version"] == 1 and "explain" in d["verbs"]
        and "FA_TOKEN" in d["environment"] and "procedures" not in d
        and [r["code"] for r in d["exit_codes"]] == [0, 2, 3, 4, 5, 6, 7, 8])
    yield "capabilities --json", 0, lambda d, _: (
        d["procedures"] and d["contract_version"] == 1 and "FA_BOOK" in d["environment"])
    yield "capabilities explain --json", 2, lambda d, _: "fa robot-docs commands explain --json" in d["fix"]
    yield "robot-docs commands explain --json", 0, lambda d, _: (
        d["command"]["verb"] == "explain" and "--as-known-at" in d["command"]["flags"]
        and "--summary" in d["command"]["switches"] and "entry" in d["command"]["subcommands"]
        and "balance_explained" in d["command"]["events"])
    yield "robot-docs commands trial-balance --json", 0, lambda d, _: (
        d["command"]["verb"] == "tb" and d["command"]["writes"] is True)
    yield "robot-docs commands fa_read_explain_balance --json", 0, lambda d, _: (
        d["command"]["verb"] == "explain" and any(
            r["tool"] == "fa_read_explain_balance" and r["subcommands"] == ["balance"]
            for r in d["command"]["mcp"]))
    yield "robot-docs commands balance_explained --json", 0, lambda d, a: (
        "explain" in d["matches"] and "fa robot-docs schema balance_explained --json" in a)
    yield "robot-docs commands as-known-at --json", 0, lambda d, _: (
        "explain" in d["matches"] and "diff" not in d["matches"])
    yield "robot-docs investigate trace --json", 0, lambda d, _: (
        d["name"] == "trace" and "explain" in d["matches"])
    for wrong, right in (("balance_explianed", "balance_explained"),
                         ("trial-balnace", "trial-balance"), ("as-knwon-at", "as-known-at"),
                         ("fa_read_explain_balnace", "fa_read_explain_balance")):
        yield f"robot-docs commands {wrong} --json", 2, (
            lambda d, _, right=right: d["fix"] == f"fa robot-docs commands {right} --json")
    yield "help tb invented --json", 2, lambda d, _: "fa help tb --json" in d["fix"]
    yield "help explain entry extra --json", 2, lambda d, _: "fa help explain entry" in d["fix"]
    yield "robot-docs commands --json -- --as-known-at", 0, lambda d, _: "explain" in d["matches"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with binary.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    env = {k: v for k, v in os.environ.items() if not k.startswith("FA_")}
    failed = 0
    for cmd, expected, predicate in probes():
        argv = cmd.split()
        runs = [subprocess.run([binary, *argv], env=env | options, capture_output=True,
                               timeout=30, stdin=subprocess.DEVNULL, check=False)
                for options in ({"NO_COLOR": "1", "TERM": "dumb"},
                                {"CI": "true", "SOURCE_DATE_EPOCH": "42"})]
        first, repeat = runs
        stable = (first.returncode, first.stdout) == (repeat.returncode, repeat.stdout)
        row = {}
        try:
            row = json.loads(first.stdout)
            ok = (stable and len(first.stdout.splitlines()) == 1 and b"\x1b" not in first.stdout
                  and first.returncode == expected and row["v"] == 1
                  and (row["event"] == "error" if expected else not first.stderr and not repeat.stderr)
                  and (cmd == "capabilities --json" or len(first.stdout) < 6000)
                  and predicate(row["data"], [a["command"] for a in row["next_actions"]]))
        except (ValueError, KeyError, TypeError):
            ok = False
        failed += int(not ok)
        print(json.dumps(dict(argv=argv, exit=first.returncode, event=row.get("event"),
                              stderr_bytes=len(first.stderr), stdout_bytes=len(first.stdout),
                              stable=stable, passed=bool(ok), binary_sha256=digest,
                              stdout_sha256=hashlib.sha256(first.stdout).hexdigest(),
                              fix=row.get("data", {}).get("fix")), sort_keys=True))
    return int(bool(failed) and not args.baseline)


if __name__ == "__main__":
    raise SystemExit(main())
