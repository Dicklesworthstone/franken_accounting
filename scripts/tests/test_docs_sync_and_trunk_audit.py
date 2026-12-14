"""Unit tests and planted negative controls for docs_sync_check.sh and trunk_audit.sh (fa-r8zg.7)."""

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS_SYNC = ROOT / "scripts" / "docs_sync_check.sh"
TRUNK_AUDIT = ROOT / "scripts" / "trunk_audit.sh"

MINIMAL_REGISTRY = """[global]
flags = ["--token", "--book"]
switches = ["--json"]
flag_aliases = ["--robot=--json"]
[[verb]]
name = "period"
subcommands = ["close"]
"""


def _git(repo: pathlib.Path, *args: str, date: str | None = None) -> str:
    env = os.environ.copy()
    if date is not None:
        env["GIT_AUTHOR_DATE"] = date
        env["GIT_COMMITTER_DATE"] = date
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_fixture(base: pathlib.Path, status_line: str, commit_date: str) -> pathlib.Path:
    repo = base / "repo"
    repo.mkdir()
    (repo / "registries").mkdir()
    (repo / "scripts").mkdir()
    (repo / "registries" / "verbs.toml").write_text(MINIMAL_REGISTRY, encoding="utf-8")
    (repo / "scripts" / "check.sh").write_text("# CANONICAL_STEPS: fmt\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("<!-- check-sh-steps: fmt -->\n", encoding="utf-8")
    (repo / "README.md").write_text(f"{status_line}\n## TL;DR\n", encoding="utf-8")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "initial fixture", date=commit_date)
    return repo


class DocsSyncAndTrunkAuditTest(unittest.TestCase):
    def test_pass_cannot_borrow_a_different_ancestors_test_witness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg7-citation-") as td:
            repo = _init_fixture(
                pathlib.Path(td), "> **Status (2026-12-09):** fixture", "2026-12-09T12:00:00Z"
            )
            cited = _git(repo, "rev-parse", "HEAD")
            _git(repo, "commit", "-q", "--allow-empty", "-m", "next", date="2026-12-09T12:01:00Z")
            newer = _git(repo, "rev-parse", "HEAD")
            (repo / "README.md").write_text(
                f"Verified at {cited[:12]} (2026-12-09): PASS\n> **Status (2026-12-09):** fixture\n## TL;DR\n",
                encoding="utf-8",
            )

            def note(commit: str, minute: int, witness: str) -> None:
                _git(
                    repo, "notes", "--ref=refs/notes/fa-verdict", "add", "-f", "-m",
                    f"fa-verdict v3\nverdict=pass\ncommit={commit}\n"
                    f"finished_utc=2026-12-09T12:{minute:02}:00Z\ntest_inventory_digest=abc123\n"
                    f"step_verdict={witness}\n", commit,
                )

            def check(expected: int) -> None:
                res = subprocess.run(["bash", str(DOCS_SYNC), str(repo)], capture_output=True, text=True)
                self.assertEqual(res.returncode, expected, res.stdout + res.stderr)
                if expected:
                    self.assertIn(cited[:12], res.stdout + res.stderr)

            # Keep the latest genuine witness and both commit dates fixed.
            # Only the evidence on the cited revision varies.
            passed = '{"step":"test","status":"PASS"}'
            note(newer, 10, passed)
            check(1)
            note(cited, 5, '{"step":"docs-sync","status":"PASS"}')
            check(1)
            note(cited, 5, '{"step":"test","status":"FAIL","detail":{"status":"PASS"}}')
            check(1)
            note(cited, 5, passed)
            check(0)

    def test_docs_sync_head_staleness_and_selftest_only_pass_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg7-docs-") as td:
            base = pathlib.Path(td)
            repo = _init_fixture(
                base,
                "> **Status (2026-12-09):** fixture",
                "2026-12-09T12:00:00Z",
            )
            c1 = _git(repo, "rev-parse", "HEAD")

            # Negative control 1: PASS claim with no verdict note at all must fail.
            (repo / "README.md").write_text(
                f"Verified at {c1[:12]} (2026-12-09): PASS\n> **Status (2026-12-09):** fixture\n## TL;DR\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                ["bash", str(DOCS_SYNC), str(repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("no refs/notes/fa-verdict note present", res.stdout + res.stderr)

            # Negative control 2: selftest-only verdict=pass (test_inventory_digest=none) must fail.
            _git(
                repo,
                "notes",
                "--ref=refs/notes/fa-verdict",
                "add",
                "-f",
                "-m",
                (
                    f"fa-verdict v3\nverdict=pass\ncommit={c1}\n"
                    "finished_utc=2026-12-09T12:05:00Z\ntest_inventory_digest=none\n"
                    '{"step":"docs-sync","status":"PASS"}\n'
                ),
                c1,
            )
            res = subprocess.run(
                ["bash", str(DOCS_SYNC), str(repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("lacks an authentic Rust test PASS witness", res.stdout + res.stderr)

            # Positive control: authentic Rust test PASS witness on fresh ancestor -> PASS.
            _git(
                repo,
                "notes",
                "--ref=refs/notes/fa-verdict",
                "add",
                "-f",
                "-m",
                (
                    f"fa-verdict v3\nverdict=pass\ncommit={c1}\n"
                    "finished_utc=2026-12-09T12:10:00Z\ntest_inventory_digest=abc123def456\n"
                    '{"step":"test","status":"PASS"}\n'
                ),
                c1,
            )
            res = subprocess.run(
                ["bash", str(DOCS_SYNC), str(repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            # Negative control 3: non-ancestor commit SHA cited in Verified at ... PASS must fail.
            _git(repo, "checkout", "-q", "-b", "side-branch")
            _git(repo, "commit", "-q", "--allow-empty", "-m", "side", date="2026-12-09T13:00:00Z")
            side_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-q", "main")
            (repo / "README.md").write_text(
                f"Verified at {side_sha[:12]} (2026-12-09): PASS\n> **Status (2026-12-09):** fixture\n## TL;DR\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                ["bash", str(DOCS_SYNC), str(repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("not an ancestor of HEAD", res.stdout + res.stderr)

            # Negative control 4: HEAD advances 16 days past verdict -> PASS fails; RED with --require-fresh-verdict fails.
            (repo / "README.md").write_text(
                f"Verified at {c1[:12]} (2026-12-09): PASS\n> **Status (2026-12-09):** fixture\n## TL;DR\n",
                encoding="utf-8",
            )
            _git(repo, "commit", "-q", "--allow-empty", "-m", "advance 16d", date="2026-12-25T12:00:00Z")
            res = subprocess.run(
                ["bash", str(DOCS_SYNC), str(repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("16 days", res.stdout + res.stderr)

            (repo / "README.md").write_text(
                f"Verified at {c1[:12]} (2026-12-09): RED\n> **Status (2026-12-09):** fixture\n## TL;DR\n",
                encoding="utf-8",
            )
            res_default_red = subprocess.run(
                ["bash", str(DOCS_SYNC), str(repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_default_red.returncode, 0, res_default_red.stdout + res_default_red.stderr)
            self.assertIn("DOCS_SYNC_STALE_VERDICT", res_default_red.stdout)

            res_strict_red = subprocess.run(
                ["bash", str(DOCS_SYNC), "--require-fresh-verdict", str(repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_strict_red.returncode, 1, res_strict_red.stdout + res_strict_red.stderr)
            self.assertIn("readme-verdict-stale", res_strict_red.stdout + res_strict_red.stderr)

    def test_trunk_audit_detects_missing_tier0_streak(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg7-tier0-") as td:
            base = pathlib.Path(td)
            repo = _init_fixture(base, "> **Status (2026-12-10):** fixture", "2026-12-10T10:00:00Z")
            anchor = _git(repo, "rev-parse", "HEAD")

            # Create 3 subsequent commits lacking refs/notes/fa-tier0 notes.
            streak = []
            for idx in range(1, 4):
                (repo / f"f{idx}.txt").write_text(f"payload {idx}\n", encoding="utf-8")
                _git(repo, "add", f"f{idx}.txt")
                _git(repo, "commit", "-q", "-m", f"unverified-{idx}", date=f"2026-12-10T10:0{idx}:00Z")
                streak.append(_git(repo, "rev-parse", "HEAD"))

            # Planted negative control: 3-commit unverified streak -> JSON lists all 3 and exits 1.
            res = subprocess.run(
                ["bash", str(TRUNK_AUDIT), "--repository", str(repo), "--since", anchor, "--head", "HEAD", "--tier0", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["mode"], "tier0")
            self.assertEqual(payload["status"], "FAIL")
            self.assertEqual(payload["checked"], 3)
            self.assertEqual(payload["missing"], 3)
            self.assertEqual([item["sha"] for item in payload["unverified"]], streak)

            # Planted negative control: wrong tree hash on tier0 note must STILL fail.
            _git(
                repo,
                "notes",
                "--ref=fa-tier0",
                "add",
                "-f",
                "-m",
                "verdict=pass\ntree=0000000000000000000000000000000000000000\n",
                streak[0],
            )
            res_wrong_tree = subprocess.run(
                ["bash", str(TRUNK_AUDIT), "--repository", str(repo), "--since", anchor, "--head", "HEAD", "--tier0", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_wrong_tree.returncode, 1, res_wrong_tree.stdout + res_wrong_tree.stderr)
            self.assertEqual(json.loads(res_wrong_tree.stdout)["missing"], 3)

            # Positive control: attach exact-tree tier0 PASS notes to all 3 -> PASS exit 0.
            for sha in streak:
                tree = _git(repo, "rev-parse", f"{sha}^{{tree}}")
                _git(
                    repo,
                    "notes",
                    "--ref=fa-tier0",
                    "add",
                    "-f",
                    "-m",
                    f"verdict=pass\ntree={tree}\n",
                    sha,
                )
            res_ok = subprocess.run(
                ["bash", str(TRUNK_AUDIT), "--repository", str(repo), "--since", anchor, "--head", "HEAD", "--tier0", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
            ok_payload = json.loads(res_ok.stdout)
            self.assertEqual(ok_payload["status"], "PASS")
            self.assertEqual(ok_payload["checked"], 3)
            self.assertEqual(ok_payload["missing"], 0)
            self.assertEqual(ok_payload["unverified"], [])

    def test_trunk_audit_without_since_audits_head_and_rejects_selftest_only_verdicts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-trunk-audit-default-") as td:
            base = pathlib.Path(td)
            repo = _init_fixture(base, "> **Status (2026-12-10):** fixture", "2026-12-10T10:00:00Z")
            head = _git(repo, "rev-parse", "HEAD")
            head_tree = _git(repo, "rev-parse", f"{head}^{{tree}}")

            # Planted negative 1: bare invocation without --since must audit HEAD (not vacuous 0 commits).
            res_tier0 = subprocess.run(
                ["bash", str(TRUNK_AUDIT), "--repository", str(repo), "--tier0", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_tier0.returncode, 1, res_tier0.stdout + res_tier0.stderr)
            payload_tier0 = json.loads(res_tier0.stdout)
            self.assertEqual(payload_tier0["status"], "FAIL")
            self.assertEqual(payload_tier0["checked"], 1)
            self.assertEqual(payload_tier0["missing"], 1)
            self.assertEqual([item["sha"] for item in payload_tier0["unverified"]], [head])

            # Planted negative 2: selftest-only verdict note (test_inventory_digest=none) must NOT pass.
            _git(
                repo,
                "notes",
                "--ref=fa-verdict",
                "add",
                "-f",
                "-m",
                f"verdict=pass\ntree={head_tree}\ntest_inventory_digest=none\n",
                head,
            )
            res_selftest = subprocess.run(
                ["bash", str(TRUNK_AUDIT), "--repository", str(repo), "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_selftest.returncode, 1, res_selftest.stdout + res_selftest.stderr)
            self.assertEqual(json.loads(res_selftest.stdout)["missing"], 1)

            # Positive: real verdict digest and exact-tree tier0 note both pass bare invocation.
            _git(
                repo,
                "notes",
                "--ref=fa-verdict",
                "add",
                "-f",
                "-m",
                f"verdict=pass\ntree={head_tree}\ntest_inventory_digest=abc123\n",
                head,
            )
            _git(
                repo,
                "notes",
                "--ref=fa-tier0",
                "add",
                "-f",
                "-m",
                f"verdict=pass\ntree={head_tree}\n",
                head,
            )
            for extra in ([], ["--tier0"]):
                res_ok = subprocess.run(
                    ["bash", str(TRUNK_AUDIT), "--repository", str(repo), *extra, "--json"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
                ok_payload = json.loads(res_ok.stdout)
                self.assertEqual(ok_payload["status"], "PASS")
                self.assertEqual(ok_payload["checked"], 1)
                self.assertEqual(ok_payload["missing"], 0)


if __name__ == "__main__":
    unittest.main()
