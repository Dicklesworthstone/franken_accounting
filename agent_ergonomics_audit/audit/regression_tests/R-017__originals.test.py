"""Run on a directory of pinned originals. Require at least two distinct trustee PDFs."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory.resolve(strict=True)
    if not directory.is_dir():
        parser.error("expected a directory of trustee PDFs")
    inventory = json.loads(subprocess.check_output(
        [sys.executable, "-B", str(ROOT / "scripts/forensic_intake.py"), str(directory), "--detail"], timeout=60))
    originals = {f["public_case"]: f for f in inventory["files"] if f["kind"] == "pdf" and "public_case" in f}
    if len(originals) < 2:
        raise ValueError("supply at least two distinct pinned trustee PDFs")
    failed = False
    for case, item in sorted(originals.items()):
        base = [sys.executable, "-B", str(ROOT / "scripts/forensic_case_run.py"), "scan",
                "--pdf", str(directory / item["path"]), "--pdf-sha256", item["sha256"]]
        if base != item["scan_argv"]:
            raise AssertionError("PDF command differs from the pinned read-only scan")
        # Cross two real recognized cases without modifying a single evidence file.
        other = next(value for key, value in originals.items() if key != case)
        crossed = base.copy()
        crossed[crossed.index("--pdf") + 1] = str(directory / other["path"])
        wrong = subprocess.run(crossed, capture_output=True, check=False, timeout=60)
        if wrong.returncode != 8 or wrong.stderr or "PDF changed since intake" not in json.loads(wrong.stdout)["message"]:
            raise AssertionError("incorrectly accepted a substituted exhibit")
        p = subprocess.run([*base, "--compact", "--limit", "512"], capture_output=True, check=False, timeout=90)
        result = json.loads(p.stdout)
        if p.stderr or len(p.stdout.splitlines()) != 1:
            raise AssertionError("unexpected output")
        if p.returncode:
            failed = True
            print(json.dumps(dict(case=case, crossed_exit=8, exit=p.returncode, error=result["message"])))
            continue
        if (result["event"] != "source_scanned" or result["source_sha256"] != item["sha256"]
                or result["case"] != case or result["next_offset"] is not None
                or result["change_count"] != len(result["changes"])):
            raise AssertionError("partial or mismatched source scan")
        print(json.dumps(dict(case=case, crossed_exit=8, exit=0, observations=result["source_observations"],
                              source_sha256=item["sha256"], accounts=len(result["accounts"]),
                              changes=result["change_count"], stdout_bytes=len(p.stdout),
                              stdout_sha256=hashlib.sha256(p.stdout).hexdigest())))
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
