"""Run the project's Python tests with per-file discovery and per-test receipts."""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import contextlib
import io
import multiprocessing
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
TEST_DIRS = ("scripts/tests", "tools/case-fetch", "tools/dashboard/tests",
             "tools/public-data", "tools/public-data/tests")


def modules(root):
    paths = []
    for directory in TEST_DIRS:
        files = sorted((root / directory).glob("test_*.py"))
        if not files:
            raise ValueError(f"no test modules in {directory}")
        paths.extend(files)
    # These used to be imported by name. Retain the error if either disappears.
    for name in ("test_plaintext_oracle.py", "test_xbrl_fasb_oracle.py"):
        if root / "scripts/tests" / name not in paths:
            raise ValueError(f"missing required oracle {name}")
    # Start expensive, independent Git fixture suites first.
    first = {"test_composed_candidate.py", "test_g1_release_check.py", "test_release_work_graph.py"}
    return sorted(paths, key=lambda path: path.name not in first)


def cases(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from cases(test)
        else:
            yield test


def identity(test):
    return type(test).__qualname__, test._testMethodName


class TimedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.elapsed = {}

    def startTest(self, test):
        super().startTest(test)
        self.start = time.monotonic()

    def stopTest(self, test):
        self.elapsed[test] = time.monotonic() - self.start
        super().stopTest(test)


def _indent_captured(raw: str) -> str:
    """Indent every line of child test output so no test can forge a column-0 result line."""
    if not raw:
        return ""
    return "".join(f"  | {line}\n" for line in raw.splitlines())


def run_module(path, listing):
    # Test files add product directories to sys.path. In a reused worker that
    # can put scripts/test_shard_plan.py ahead of the same-named test file.
    saved = sys.path.copy()
    sys.path.insert(0, str(path.parent))
    if listing:
        try:
            report, error = collect(path, listing)
            return report, error, ""
        finally:
            sys.path[:] = saved

    # Capture both Python streams and OS-level fd 1/2 so a test's own prints or
    # uncaptured child output can never write a forged PASS/FAIL line at col 0.
    sys.stdout.flush()
    sys.stderr.flush()
    saved_stdout_fd = os.dup(1)
    saved_stderr_fd = os.dup(2)
    capture_file = tempfile.TemporaryFile(mode="w+b")
    try:
        os.dup2(capture_file.fileno(), 1)
        os.dup2(capture_file.fileno(), 2)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            report, error = collect(path, listing)
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(saved_stdout_fd, 1)
        os.dup2(saved_stderr_fd, 2)
        capture_file.seek(0)
        fd_text = capture_file.read().decode("utf-8", errors="replace")
        combined = buf.getvalue() + fd_text
        return report, error, _indent_captured(combined)
    finally:
        try:
            os.dup2(saved_stdout_fd, 1)
            os.dup2(saved_stderr_fd, 2)
        finally:
            os.close(saved_stdout_fd)
            os.close(saved_stderr_fd)
            capture_file.close()
            sys.path[:] = saved


def collect(path, listing):
    relative = path.relative_to(ROOT).as_posix()
    loader = unittest.TestLoader()
    suite = loader.discover(str(path.parent), pattern=path.name)
    tests = list(cases(suite))
    if loader.errors:
        raise ValueError("\n".join(loader.errors))
    if not tests or len({identity(t) for t in tests}) != len(tests):
        raise ValueError(f"{relative} has an empty or duplicate inventory")
    if path.name == "test_plaintext_oracle.py" and not any(
            type(t).__name__ == "ExactControlsTests" for t in tests):
        raise ValueError("missing plaintext oracle ExactControlsTests")
    report = ET.Element("testsuite", name=relative, tests=str(len(tests)))
    rows = {}
    for test in tests:
        cls, name = identity(test)
        rows[test] = ET.SubElement(report, "testcase", file=relative, classname=cls, name=name)
    if listing:
        return report, ""

    log = io.StringIO()
    result = unittest.TextTestRunner(stream=log, resultclass=TimedResult).run(suite)
    # A failed/skipped setUpClass has no method callbacks. Never emit a pass for those methods.
    if rows.keys() != result.elapsed.keys() or result.testsRun != len(rows):
        raise ValueError(f"{relative} incomplete execution ({result.testsRun}/{len(rows)})\n{log.getvalue()}")
    for test, elapsed in result.elapsed.items():
        rows[test].set("time", f"{elapsed:.6f}")
    for tag, outcomes in (("failure", result.failures), ("error", result.errors),
                          ("skipped", result.skipped), ("skipped", result.expectedFailures)):
        for test, reason in outcomes:
            owner = getattr(test, "test_case", test)  # unittest subTest
            # Captured CLI output can contain control characters forbidden in XML.
            ET.SubElement(rows[owner], tag).text = re.sub(
                r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", lambda m: ascii(m[0])[1:-1], reason)
    for test in result.unexpectedSuccesses:
        ET.SubElement(rows[test], "failure").text = "unexpected success"
    return report, "" if result.wasSuccessful() else log.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--list", action="store_true", help="list selected identities without running")
    action.add_argument("--junit", type=Path, help="write per-test timings, failures and skips")
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    paths = modules(ROOT)
    reports = ET.Element("testsuites")
    failed = False
    # Isolate module globals, temporary Git fixtures and loopback servers from other workers.
    with ProcessPoolExecutor(max_workers=args.jobs, mp_context=multiprocessing.get_context("spawn")) as pool:
        # Let the native draft round trips overlap the long Git fixtures.
        # Keep discovery order for the reports regardless of submission order.
        queue = paths
        if not args.list and os.getenv("FA_FORENSIC_NATIVE") == "1":
            queue = sorted(paths, key=lambda path: path.name != "test_forensic_book.py")
        jobs = {p: pool.submit(run_module, p, args.list) for p in queue}
        captured_logs = []
        for path in paths:
            future = jobs[path]
            try:
                report, error, captured = future.result()
            except Exception as exc:
                print(f"{path.name}: {exc}", file=sys.stderr)
                failed = True
                continue
            reports.append(report)
            if captured:
                captured_logs.append((path.name, captured))
            if error:
                print(f"{path.name}: {error}", file=sys.stderr)
                failed = True
    if args.list:
        for case in reports.iter("testcase"):
            print("::".join(case.attrib[key] for key in ("file", "classname", "name")))
    else:
        for fname, captured in captured_logs:
            print(f"  [captured output: {fname}]", file=sys.stderr)
            print(captured, end="", file=sys.stderr)
        skipped_count = 0
        passed_count = 0
        failed_count = 0
        for case in reports.iter("testcase"):
            file_stem = Path(case.attrib["file"]).stem
            stem = file_stem[5:] if file_stem.startswith("test_") else file_stem
            raw_name = case.attrib["name"]
            case_name = raw_name[5:] if raw_name.startswith("test_") else raw_name
            if case.find("failure") is not None or case.find("error") is not None:
                failed_count += 1
                print(f"FAIL {stem}::{case_name}")
            elif case.find("skipped") is not None:
                skipped_count += 1
                reason = (case.findtext("skipped") or "").replace("\n", " ").strip()
                print(f"SKIP {stem}::{case_name} {reason}".rstrip())
            else:
                passed_count += 1
                print(f"PASS {stem}::{case_name}")
        total = len(reports.findall(".//testcase"))
        print(
            f"Python gate reported {total} tests in {len(reports)}/{len(paths)} files "
            f"({passed_count} passed, {failed_count} failed, {skipped_count} skipped)"
        )
        if args.junit and len(reports) == len(paths):
            with args.junit.open("xb") as stream:
                ET.ElementTree(reports).write(stream, encoding="utf-8", xml_declaration=True)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
