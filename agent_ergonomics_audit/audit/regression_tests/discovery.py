"""Run without a book or credentials. Emit comparable NDJSON receipts on stdout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fa", type=Path)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    binary = args.fa.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    env = dict(os.environ, CI="1", NO_COLOR="1", TERM="dumb")
    for name in ("FA_BOOK", "FA_TOKEN", "FA_TEST_PANIC"):
        env.pop(name, None)
    # All probes are discovery or usage failures. No implicit posting authority.
    probes = [
        ("--help", 0, "help", "robot-docs investigate", 16000),
        ("help explain entry", 0, "help", "explain entry", 1800),
        ("explain entry --help", 0, "help", "explain entry", 1800),
        ("help explain entyr", 2, "error", "explain entry", 2048),
        ("robot-docs commands", 0, "robot_docs", "explain", 3000),
        ("robot-docs commands balance_explained", 0, "robot_docs", "fa help explain", 3800),
        ("robot-docs commands certificate-out", 0, "robot_docs", "fa help", 4500),
        ("robot-docs schema explain", 2, "error", "balance_explained", 2500),
        ("robot-docs investigate", 0, "robot_docs", "trace", 3500),
        ("robot-docs investigate resume", 0, "robot_docs", "fa replay", 2500),
        ("robot-docs investigate intake", 0, "robot_docs", "forensic_intake", 2500),
        ("robot-docs investigate verfy", 2, "error", "investigate verify", 2500),
        ("robot-docs guide extra", 2, "error", "guide", 2500),
        ("investigate", 2, "error", "robot-docs investigate", 2048),
        ("help --book", 2, "error", "--book", 2048),
    ]
    failed = 0
    for command, code, event, need, limit in probes:
        argv = [*command.split(), "--json"]
        start = time.monotonic_ns()
        runs = [subprocess.run([binary, *argv], env=env, capture_output=True,
                               stdin=subprocess.DEVNULL, timeout=30, check=False) for _ in range(2)]
        elapsed = (time.monotonic_ns() - start) // 1000000
        first, second = runs
        try:
            row = json.loads(first.stdout)
        except ValueError:
            row = {}
        stable = (first.returncode, first.stdout) == (second.returncode, second.stdout)
        ok = (stable and first.returncode == code and row.get("event") == event
              and need.encode() in first.stdout and len(first.stdout) <= limit
              and len(first.stdout.splitlines()) == 1 and (code or not first.stderr))
        failed += int(not ok)
        print(json.dumps(dict(argv=argv, exit=first.returncode, event=row.get("event"),
                              stdout_bytes=len(first.stdout), stderr_bytes=len(first.stderr),
                              two_calls_ms=elapsed, stable=stable, passed=bool(ok),
                              binary_sha256=digest, stdout_sha256=hashlib.sha256(first.stdout).hexdigest(),
                              fix=row.get("data", {}).get("fix")), sort_keys=True))
    return 0 if args.baseline or not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
