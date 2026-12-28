"""scripts/mutants_execute.sh against a small repository, with stand-ins for `rch` and `cargo`.

The stand-in cargo reads the source as it is when the test runs, so a kill, a survivor and a
restored file are seen, not assumed.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAW = "pub fn same(a: u8, b: u8) -> bool {\n    if a == b { true } else { false }\n}\n"
OTHER = "pub fn other() {}\n"

RCH = """#!/bin/sh
[ "$1 $2 $3" = "exec --job --" ] || { echo "unexpected: $*"; exit 2; }
shift 3
if [ "$FAKE_RCH" = refuse ]; then
  echo "[RCH] remote required; refusing local fallback (all workers at capacity)"; exit 103
fi
echo "  INFO rch::hook: Selected worker: w1 at user@host (0 slots remaining)"
"$@"; rc=$?
if [ "$FAKE_RCH" = die ]; then echo "connection lost"; exit 137; fi
echo "  INFO rch::hook::transfer_orchestration: Remote command finished: exit=$rc in 5ms"
exit $rc
"""

CARGO = f"""#!{sys.executable}
import subprocess, sys
name = sys.argv[-1]
law = open("crates/m/src/law.rs").read()
if "loop {{" in law:
    subprocess.run(["sleep", "600"])
if "syntax(" in law:
    print("error: could not compile `m` (lib test) due to 1 previous error")
    sys.exit(101)
if name == "law::tests::absent":
    print("running 0 tests\\n\\ntest result: ok. 0 passed; 0 failed")
    sys.exit(0)
red = name == "law::tests::always_red" or (name == "law::tests::guard" and "if true" in law)
print(f"running 1 test\\ntest {{name}} ... {{'FAILED' if red else 'ok'}}\\n")
print("test result: " + ("FAILED. 0 passed; 1 failed" if red else "ok. 1 passed; 0 failed"))
sys.exit(101 if red else 0)
"""


def row(n, replace, *tests, find="if a == b {", file="crates/m/src/law.rs"):
    killed_by = json.dumps([f"m::lib::law::tests::{t}" for t in tests])
    return (f'[[mutant]]\nid = "MUT-{n:03}"\nfile = "{file}"\nfind = {json.dumps(find)}\n'
            f'replace = {json.dumps(replace)}\nlaw = "FA-INV-01"\nkilled_by = {killed_by}\n\n')


class MutantsExecute(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="fa-mutants-test."))
        self.addCleanup(shutil.rmtree, self.base)
        self.repo, self.bin = self.base / "repo", self.base / "bin"
        for rel in ("scripts/mutants_execute.sh", "scripts/mutants_ledger.py", "scripts/lib/gate_verdict.sh"):
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, self.repo / rel)
        self.bin.mkdir()
        for name, text in (("rch", RCH), ("cargo", CARGO), ("rustc", "#!/bin/sh\necho rustc 1.0-test\n")):
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        self.source = self.repo / "crates/m/src"
        self.source.mkdir(parents=True)
        (self.source / "law.rs").write_text(LAW)
        (self.source / "other.rs").write_text(OTHER)
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                              cwd=self.repo, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, *rows):
        (self.repo / "registries").mkdir(exist_ok=True)
        (self.repo / "registries/mutants.toml").write_text("schema_version = 1\n\n" + "".join(rows))
        self.git("add", ".")
        self.git("commit", "-qm", "x")

    def script(self, *args, rch=""):
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", FAKE_RCH=rch)
        return subprocess.run(["bash", str(self.repo / "scripts/mutants_execute.sh"), *map(str, args)],
                              cwd=self.base, env=env, capture_output=True, text=True)

    def test_kills_are_counted_and_the_checkout_is_never_edited(self):
        self.commit(row(1, "if true || a == b {", "guard"), row(2, "if true {", "guard"))
        (self.source / "law.rs").write_text(LAW + "// someone is editing this file\n")
        done = self.script("--out", "run")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual([line[:12] for line in done.stdout.splitlines() if line.startswith("PASS")],
                         ["PASS MUT-001", "PASS MUT-002"])
        self.assertEqual((self.source / "law.rs").read_text(), LAW + "// someone is editing this file\n")
        self.assertEqual((self.base / "run/src/crates/m/src/law.rs").read_text(), LAW, "restored after each mutant")
        kept = json.loads((self.base / "run/run.json").read_text())
        self.assertEqual((kept["commit"], kept["worker"]), (self.git("rev-parse", "HEAD"), "w1"))
        self.assertEqual(kept["mutants"][0]["kills"],
                         [{"test": "m::lib::law::tests::guard", "excerpt": "test law::tests::guard ... FAILED"}])

    def test_a_mutant_that_a_test_does_not_notice_never_passes(self):
        self.commit(
            row(1, "if true {", "guard", "blind"),
            row(2, "if true {", "guard", find="no such text"),
            row(3, "if syntax( {", "guard"),
            row(4, "pub fn changed() {}", "guard", find="pub fn other() {}", file="crates/m/src/other.rs"),
            row(5, "if true {", "guard"),
        )
        done = self.script("--out", "run")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        verdicts = {line.split()[1]: line for line in done.stdout.splitlines() if line.startswith(("PASS", "FAIL"))}
        self.assertIn("blind (passed)", verdicts["MUT-001"])
        self.assertIn("occurs 0 times", verdicts["MUT-002"])
        self.assertIn("does not compile", verdicts["MUT-003"])
        self.assertIn("guard (passed)", verdicts["MUT-004"])
        self.assertTrue(verdicts["MUT-005"].startswith("PASS"), "judged on the restored source")
        self.assertEqual(sum(v.startswith("FAIL") for v in verdicts.values()), 4)

    def test_a_test_that_is_not_green_unmutated_cannot_judge(self):
        self.commit(row(1, "if true {", "always_red"), row(2, "if true {", "absent"))
        done = self.script("--out", "run")
        unrun = [line.split()[1] for line in done.stdout.splitlines() if line.startswith("UNRUN")]
        self.assertEqual(unrun, ["MUT-001", "MUT-002"], done.stdout)
        self.assertNotIn("PASS", done.stdout)
        self.assertNotEqual(done.returncode, 0)

    def test_a_mutant_that_never_ends_is_unrun_and_the_next_one_still_runs(self):
        self.commit(row(1, "loop { if a == b {", "guard"), row(2, "if true {", "guard"))
        with unittest.mock.patch.dict(os.environ, MUTANTS_CARGO_SECONDS="8"):
            done = self.script("--out", "run")
        self.assertIn("UNRUN MUT-001 — did not run: m::lib::law::tests::guard (no result within 8 s)", done.stdout)
        self.assertIn("PASS MUT-002", done.stdout)
        self.assertNotEqual(done.returncode, 0)

    def test_a_refused_or_unfinished_job_is_unrun_never_a_pass(self):
        self.commit(row(1, "if true {", "guard"))
        for rch in ("refuse", "die"):
            done = self.script("--out", rch, rch=rch)
            self.assertIn("UNRUN MUT-001 — the job was refused or did not finish", done.stdout)
            self.assertNotIn("PASS", done.stdout)
            self.assertNotEqual(done.returncode, 0)
        self.assertIn("MUTANT", (self.base / "die/job.log").read_text(), "the dead job had printed its verdict")

    def test_the_worker_side_refuses_a_checkout(self):
        self.commit(row(1, "if true {", "guard"))
        done = subprocess.run([sys.executable, "-B", str(self.repo / "scripts/mutants_ledger.py"), str(self.repo), "run", "MUT-001"],
                              capture_output=True, text=True, env=dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}"))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("is a Git checkout", done.stderr)
        self.assertEqual((self.source / "law.rs").read_text(), LAW)

    def test_a_record_needs_every_mutant_once_from_one_commit(self):
        self.commit(row(1, "if true {", "guard"), row(2, "if true || a == b {", "guard"))
        for folder, mutant in (("one", "MUT-001"), ("two", "MUT-002"), ("again", "MUT-002")):
            self.assertEqual(self.script("--out", folder, mutant).returncode, 0)
        self.git("commit", "-qm", "later", "--allow-empty")
        self.assertEqual(self.script("--out", "later", "MUT-002").returncode, 0)
        path = lambda *names: [self.base / n for n in names]
        for folders, why in ((("one",), "MUT-002: not run"), (("one", "two", "again"), "run twice"), (("one", "later"), "differ in commit")):
            refused = self.script("--record", self.base / "record", *path(*folders))
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(why, refused.stderr)
            self.assertFalse((self.base / "record").exists())
        done = self.script("--record", self.base / "record", *path("two", "one"))
        self.assertEqual(done.returncode, 0, done.stderr)
        results = (self.base / "record/kernel_laws.results").read_text().splitlines()
        self.assertEqual([line.split()[:2] for line in results], [["MUT-001", "KILLED"], ["MUT-002", "KILLED"]])
        self.assertIn("mutants = 2\nkilled = 2\n", (self.base / "record/kernel_laws.toml").read_text())

    def test_a_record_names_a_landed_commit_only_if_it_has_the_tree_of_the_runs(self):
        self.commit(row(1, "if true {", "guard"))
        self.assertEqual(self.script("--out", "one").returncode, 0)
        exported = self.git("rev-parse", "HEAD")
        self.git("commit", "-qm", "the same tree, landed", "--allow-empty")
        landed = self.git("rev-parse", "HEAD")
        (self.source / "other.rs").write_text(OTHER + "// one byte more\n")
        self.git("commit", "-qam", "another tree")
        record, one = self.base / "record", self.base / "one"
        for args, why in (
            (("--landed-commit", "HEAD", one), "the runs judged tree"),
            (("--landed-commit", "no-such-commit", one), "has tree unknown"),
            (("--landed-commit", landed), "usage:"),
            ((one, "--landed-commit", landed), "usage:"),
            (("--landed-commit", landed, "--landed-commit", landed, one), "usage:"),
        ):
            refused = self.script("--record", record, *args)
            self.assertNotEqual(refused.returncode, 0, args)
            self.assertIn(why, refused.stderr)
            self.assertFalse(record.exists())
        done = self.script("--record", record, "--landed-commit", landed, one)
        self.assertEqual(done.returncode, 0, done.stderr)
        written = (record / "kernel_laws.toml").read_text()
        self.assertIn(f'\ncommit = "{landed}"\ntree = "{self.git("rev-parse", landed + "^{tree}")}"\n', written)
        self.assertIn(f"\n# The runs exported commit {exported}, which has the same tree.\n", written)


if __name__ == "__main__":
    unittest.main()
