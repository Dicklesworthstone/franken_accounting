"""Exercise genuine closed streams and navigation without opening a book."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def invoke(binary, argv, closed):
    env = {"PATH": os.defpath, "CI": "true", "NO_COLOR": "1", "TERM": "dumb", "SOURCE_DATE_EPOCH": "42"}
    streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with open(os.devnull, "rb") as stdin:
        if closed:
            read, write = os.pipe()
            os.close(read)
            streams[closed] = write
        try:
            result = subprocess.run([binary, *argv], stdin=stdin, env=env, timeout=20, check=False, **streams)
        finally:
            if closed:
                os.close(write)
    return result.returncode, result.stdout or b"", result.stderr or b""


def probes():
    yield ["help", "--json"], "stdout", 5, "stdout"
    yield ["--help"], "stdout", 5, "stdout"
    yield ["--version", "--json"], "stdout", 5, "stdout"
    yield ["no-such-command", "--json"], "stderr", 2, '"error"'
    yield ["help", "fa_read_explain_balance", "--json"], None, 0, "explain balance"
    yield ["help", "fa_orient_explain", "--json"], None, 0, "explain"
    yield ["help", "fa_read_explain_balnace", "--json"], None, 2, "fa_read_explain_balance"
    yield ["fa_read_explain_balance", "--json"], None, 2, "fa robot-docs commands fa_read_explain_balance --json"
    yield ["help", "balance_explained", "--json"], None, 2, "fa robot-docs schema balance_explained --json"
    yield ["help", "intake", "--json"], None, 2, "fa robot-docs investigate intake --json"
    yield ["help", "schema", "--json"], None, 2, "fa robot-docs schema"
    yield ["robot-docs", "investigate", "case", "--json"], None, 0, "--compact"
    yield ["robot-docs", "investigate", "intake", "--json"], None, 0, "group_argv"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fa", type=Path)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    digest = hashlib.sha256(args.fa.read_bytes()).hexdigest()
    failed = False
    for argv, closed, expected, clue in probes():
        result = invoke(args.fa, argv, closed)
        code, out, err = result
        stable = result == invoke(args.fa, argv, closed)
        passed = (stable and code == expected and b"panicked" not in err and b"FA-REF-153" not in err
                  and clue.encode() in (err if closed == "stdout" else out)
                  and b"\x1b" not in out + err and (code != 0 or not err))
        row = {}
        if closed != "stdout":
            try:
                row = json.loads(out)
                passed = passed and row["v"] == 1 and len(out.splitlines()) == 1
                passed = passed and row["event"] == ("error" if code else "help" if argv[0] == "help" else "robot_docs")
            except (ValueError, TypeError, KeyError):
                passed = False
        failed |= not passed
        print(json.dumps(dict(argv=argv, closed=closed, exit=code, passed=passed, stable=stable,
                              event=row.get("event"), fix=row.get("data", {}).get("fix"), binary_sha256=digest,
                              stdout_bytes=len(out), stderr_bytes=len(err), panic=b"panicked" in err,
                              stdout_sha256=hashlib.sha256(out).hexdigest()), sort_keys=True))
    return int(failed and not args.baseline)


if __name__ == "__main__":
    raise SystemExit(main())
