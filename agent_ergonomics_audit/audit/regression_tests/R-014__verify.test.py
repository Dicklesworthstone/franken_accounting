"""Probe the independent recipient binary without opening a proof."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verifier", type=Path, help="path to the trusted fa-verify executable")
    binary = parser.parse_args().verifier.resolve(strict=True)
    if binary.name not in {"fa-verify", "fa-verify.exe"} or not binary.is_file():
        parser.error("expected a regular fa-verify executable")
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()

    def call(args, event, fix=None):
        expected = 2 if event == "error" else 0
        result = subprocess.run([binary, *args], capture_output=True, timeout=10, check=False)
        repeat = subprocess.run([binary, *args], capture_output=True, timeout=10, check=False)
        if (result.returncode, result.stdout, result.stderr) != (repeat.returncode, repeat.stdout, repeat.stderr):
            raise AssertionError(("unstable", args))
        data = json.loads(result.stdout)
        if not (len(result.stdout.splitlines()) == 1 and result.returncode == expected
                and data["event"] == event and data["v"] == 1 and data.get("fix") == fix
                and not data.get("verified") and (expected or not result.stderr)):
            raise AssertionError(args)
        print(json.dumps(dict(argv=args, exit=expected, event=event, fix=fix, stable=True, bytes=len(result.stdout),
                              sha256=hashlib.sha256(result.stdout).hexdigest(), binary_sha256=digest)))
        return data

    index = call(["help", "--json"], "help")
    topics = index["commands"] + index["subcommands"]
    if len(set(topics)) != len(topics) or len(topics) < 26:
        raise AssertionError(topics)
    for topic in topics:
        before = call(["--json", "help", *topic.split()], "help")
        after = call([*topic.split(), "--help", "--json"], "help")
        if not (before == after and before["command"] == topic and before["usage"]):
            raise AssertionError(topic)
    call(["--json", "--version"], "version")
    call(["balnace", "--proof", "absent", "--json"], "error", "fa-verify help balance --json")
    call(["help", "madeup", "--json"], "error", "fa-verify help --json")


if __name__ == "__main__":
    main()
