"""Exercise Python gate failures in an isolated, deliberately broken suite."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET


class GateExecution(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        for index, folder in enumerate(("scripts/tests", "tools/case-fetch", "tools/dashboard/tests",
                                        "tools/public-data", "tools/public-data/tests")):
            directory = self.root / folder
            directory.mkdir(parents=True, exist_ok=True)
            self.write(directory / f"test_suite_{index}.py", "    def test_pass(self): pass")
        self.runner = self.root / "scripts/python_tests.py"
        shutil.copyfile(Path(__file__).resolve().parents[1] / self.runner.name, self.runner)
        self.tests = self.root / "scripts/tests"
        self.write(self.tests / "test_plaintext_oracle.py", "    def test_control(self): pass")
        self.write(self.tests / "test_xbrl_fasb_oracle.py", "    def test_calculation(self): pass")

    @staticmethod
    def write(file, methods):
        file.write_text("import unittest\nclass ExactControlsTests(unittest.TestCase):\n" + methods + "\n")

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-B", self.runner, "--jobs", "1", *args],
                              cwd=self.root, text=True, capture_output=True, timeout=30, check=False)

    def test_discovery_and_junit_agree_after_a_subtest_failure_and_a_skip(self):
        self.write(self.tests / "test_new_consumer.py", """
    def test_broken(self):
        with self.subTest(account="cash"):
            self.fail("wrong balance" + chr(27))
    def test_missing(self):
        self.skipTest("original absent")
""")
        listed = self.invoke("--list")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        xml = self.root / "execution.xml"
        result = self.invoke("--junit", xml)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("wrong balance", result.stderr)
        rows = ET.parse(xml).findall(".//testcase")
        self.assertEqual(len(rows), 9)
        self.assertCountEqual(listed.stdout.splitlines(), [
            "::".join(row.get(key) for key in ("file", "classname", "name")) for row in rows])
        self.assertEqual([t.get("name") for t in rows if t.find("failure") is not None], ["test_broken"])
        self.assertEqual([t.get("name") for t in rows if t.find("skipped") is not None], ["test_missing"])
        out_lines = result.stdout.splitlines()
        self.assertIn("PASS plaintext_oracle::control", out_lines)
        self.assertIn("FAIL new_consumer::broken", out_lines)
        self.assertTrue(
            any(line.startswith("SKIP new_consumer::missing") for line in out_lines),
            out_lines,
        )
        self.assertNotIn("PASS new_consumer::missing", out_lines)
        self.assertNotIn("PASS new_consumer::broken", out_lines)

    def test_child_output_cannot_forge_pass_line(self):
        self.write(self.tests / "test_forger.py", """
    def test_honest(self):
        import os, sys
        print("PASS forger::forged_print")
        sys.stdout.write("PASS fa_journal::fake_rust\\n")
        os.write(1, b"PASS forger::forged_fd1\\n")
""")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        out_lines = result.stdout.splitlines()
        self.assertIn("PASS forger::honest", out_lines)
        for forged in (
            "PASS forger::forged_print",
            "PASS fa_journal::fake_rust",
            "PASS forger::forged_fd1",
        ):
            self.assertNotIn(forged, out_lines, out_lines)
            self.assertIn(f"  | {forged}", result.stderr)

    def test_broken_setup_and_empty_modules_cannot_produce_a_complete_report(self):
        self.write(self.tests / "test_broken_setup.py", """
    @classmethod
    def setUpClass(cls):
        raise RuntimeError("cannot open fixture")
    def test_unreached(self): pass
""")
        self.write(self.tests / "test_empty_module.py", "    pass")
        xml = self.root / "execution.xml"
        result = self.invoke("--junit", xml)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn("cannot open fixture", result.stderr)
        self.assertIn("empty or duplicate inventory", result.stderr)
        self.assertFalse(xml.exists())
