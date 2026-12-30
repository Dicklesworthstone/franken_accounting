"""Unit and planted-negative-control tests for scripts/test_shard_plan.py (fa-r8zg.6)."""

import contextlib
import datetime
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

# Discovery has already registered this test file as "test_shard_plan".
from scripts import test_shard_plan as tsp  # noqa: E402


def write_shard_dir(
    base: Path,
    name: str,
    passed_tests: list[str],
    *,
    commit: str = "a" * 40,
    tree: str = "b" * 40,
    check_blob: str = "c" * 40,
    rustc: str = "rustc 1.91.0-nightly",
    lock_digest: str = "d" * 64,
    verdict: str = "pass",
    tree_stable: str = "true",
    step_status: str = "PASS",
    plan_digest: str = "",
    omit_ok_marker: bool = False,
) -> Path:
    sdir = base / name
    (sdir / "steps").mkdir(parents=True)
    manifest_lines = [
        "format_version=3",
        f"commit={commit}",
        f"tree={tree}",
        f"check_script_blob={check_blob}",
        f"tree_stable={tree_stable}",
        f"verdict={verdict}",
        f"cargo_lock_digest={lock_digest}",
    ]
    if plan_digest:
        manifest_lines.append(f"shard_plan_digest={plan_digest}")
    (sdir / "manifest.txt").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
    (sdir / "tools.txt").write_text(
        f"rustc={rustc}\ncargo_lock_digest={lock_digest}\n", encoding="utf-8"
    )
    (sdir / "step-verdicts.jsonl").write_text(
        json.dumps({"step": "test", "status": step_status, "duration_secs": 2}) + "\n",
        encoding="utf-8",
    )
    log_lines = [f"test {t} ... ok" for t in passed_tests]
    if not omit_ok_marker:
        log_lines.append(
            f"test result: ok. {len(passed_tests)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.23s"
        )
    (sdir / "steps" / "test.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    (sdir / "crate-merkle-closures.json").write_text(
        json.dumps({"crate_merkle_roots": {"fa-money": "e" * 64}}), encoding="utf-8"
    )
    return sdir


class TestShardPlanTest(unittest.TestCase):
    def test_explicit_cargo_targets_reach_every_integration_test_source(self):
        # A dropped mod declaration disappears from both Cargo's --list and
        # its execution report. Check the source side of that blind spot.
        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
        checked = set()
        for member in workspace["workspace"]["members"]:
            crate = ROOT / member
            manifest = tomllib.loads((crate / "Cargo.toml").read_text())
            if manifest["package"].get("autotests", True):
                continue
            checked.add(member)
            with self.subTest(member=member):
                reached = set()
                for target in manifest.get("test", []):
                    if target.get("test", True) and target.get("harness", True):
                        source = crate / target.get("path", f"tests/{target['name']}.rs")
                        self.assertTrue(source.is_file(), source)
                        tsp.count_test_attrs_in_file(source, reached)
                missing = sorted(str(path.relative_to(ROOT)) for path in (crate / "tests").rglob("*.rs")
                                 if path.resolve() not in reached and tsp.TEST_ATTR_RE.search(path.read_text()))
                self.assertEqual(missing, [], "register these tests or include their modules in an existing target")
        self.assertTrue(checked, "no explicit integration test targets were checked")

    def test_lpt_determinism_tie_breaking_and_graham_bound_on_skewed_workload(self) -> None:
        # Adversarial skewed distribution: 1 heavy + 20 medium + 100 small binaries.
        targets = [tsp.TestTarget("fa-journal", "lib", "fa_journal", 300, 120.0)]
        for i in range(20):
            targets.append(tsp.TestTarget(f"fa-med-{i:02d}", "test", f"med_{i:02d}", 25, 15.0))
        for i in range(100):
            targets.append(tsp.TestTarget(f"fa-sm-{i:03d}", "test", f"sm_{i:03d}", 5, 1.5))

        plan_a = tsp.schedule_lpt(targets, shard_count=4)
        plan_b = tsp.schedule_lpt(list(reversed(targets)), shard_count=4)

        # Byte-for-byte determinism regardless of input order.
        self.assertEqual(plan_a, plan_b)
        self.assertEqual(plan_a["plan_digest"], plan_b["plan_digest"])
        self.assertEqual(plan_a["total_targets"], 121)

        # Graham's LPT theorem bound: C_max / C*_max <= 4/3 - 1/(3m) = 1.25 for m=4.
        self.assertLessEqual(
            plan_a["lpt_imbalance_ratio"],
            plan_a["lpt_theoretical_ceiling"],
            f"LPT ratio {plan_a['lpt_imbalance_ratio']} exceeded Graham bound {plan_a['lpt_theoretical_ceiling']}",
        )
        # Disjoint union of shard targets equals all 121 targets.
        assigned = [t["target_id"] for s in plan_a["shards"] for t in s["targets"]]
        self.assertEqual(len(assigned), 121)
        self.assertEqual(len(set(assigned)), 121)

    def test_live_workspace_plan_and_merkle_closures(self) -> None:
        targets = tsp.parse_manifest_test_targets(ROOT)
        self.assertGreater(len(targets), 100)
        plan = tsp.schedule_lpt(targets, shard_count=4)
        self.assertLessEqual(plan["lpt_imbalance_ratio"], plan["lpt_theoretical_ceiling"])
        global_digest, merkle_roots = tsp.compute_crate_merkle_roots(
            ROOT, "rustc 1.91.0-nightly", "x86_64-unknown-linux-gnu"
        )
        self.assertEqual(len(global_digest), 64)
        self.assertIn("fa", merkle_roots)
        self.assertIn("fa-registers", merkle_roots)
        self.assertIn("fa-lantern", merkle_roots)
        # Changing rustc fingerprint must invalidate every crate Merkle root.
        _, shifted_roots = tsp.compute_crate_merkle_roots(
            ROOT, "rustc 1.92.0-nightly", "x86_64-unknown-linux-gnu"
        )
        self.assertNotEqual(merkle_roots["fa"], shifted_roots["fa"])

    def test_exact_set_cover_positive_and_planted_negative_controls(self) -> None:
        expected = [f"crate_a::t_{i}" for i in range(6)]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            s0 = write_shard_dir(base, "s0", expected[:3], plan_digest="p" * 64)
            s1 = write_shard_dir(base, "s1", expected[3:], plan_digest="p" * 64)

            # Positive control: exact disjoint cover passes with 0 deficit, 0 duplicates.
            ok = tsp.verify_shard_set_cover([s0, s1], expected, expected_plan_digest="p" * 64)
            self.assertEqual(ok["status"], "PASS", ok)
            self.assertEqual(ok["set_cover_deficit"], 0)
            self.assertEqual(ok["unexpected_duplicate_conflict"], 0)
            self.assertEqual(ok["covered_tests"], 6)
            self.assertEqual(ok["merkle_roots_recorded"], 2)

            # Negative control 1: missing 1 test fails with set_cover_deficit=1.
            s1_missing = write_shard_dir(base, "s1_missing", expected[4:], plan_digest="p" * 64)
            bad_missing = tsp.verify_shard_set_cover(
                [s0, s1_missing], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_missing["status"], "FAIL")
            self.assertEqual(bad_missing["set_cover_deficit"], 1)
            self.assertEqual(bad_missing["missing_tests"], ["crate_a::t_3"])

            # Negative control 2: duplicate test across shards fails with conflict=1.
            s1_dup = write_shard_dir(base, "s1_dup", expected[2:], plan_digest="p" * 64)
            bad_dup = tsp.verify_shard_set_cover(
                [s0, s1_dup], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_dup["status"], "FAIL")
            self.assertEqual(bad_dup["unexpected_duplicate_conflict"], 1)
            self.assertEqual(bad_dup["duplicate_conflicts"], ["crate_a::t_2"])

            # Negative control 3: cross-tree mismatch between shards fails.
            s1_drift = write_shard_dir(
                base, "s1_drift", expected[3:], tree="9" * 40, plan_digest="p" * 64
            )
            bad_tree = tsp.verify_shard_set_cover(
                [s0, s1_drift], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_tree["status"], "FAIL")
            self.assertTrue(any("disagree" in e for e in bad_tree["errors"]))

            # Negative control 4: UNRUN step in any shard fails.
            s1_unrun = write_shard_dir(
                base, "s1_unrun", expected[3:], step_status="UNRUN", plan_digest="p" * 64
            )
            bad_unrun = tsp.verify_shard_set_cover(
                [s0, s1_unrun], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_unrun["status"], "FAIL")
            self.assertTrue(any("UNRUN" in e for e in bad_unrun["errors"]))

            # Negative control 5: missing `test result: ok.` positive marker fails.
            s1_no_ok = write_shard_dir(
                base, "s1_no_ok", expected[3:], omit_ok_marker=True, plan_digest="p" * 64
            )
            bad_no_ok = tsp.verify_shard_set_cover(
                [s0, s1_no_ok], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_no_ok["status"], "FAIL")
            self.assertTrue(any("test result: ok." in e for e in bad_no_ok["errors"]))

            # End-to-end shell wrapper test: local_proof_verify.sh --verify-shards.
            import subprocess

            expected_file = base / "test-list.log"
            expected_file.write_text(
                "\n".join(f"{t}: test" for t in expected) + "\n", encoding="utf-8"
            )
            ok_proc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "local_proof_verify.sh"),
                    "--verify-shards",
                    str(expected_file),
                    str(s0),
                    str(s1),
                ],
                timeout=30,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr + ok_proc.stdout)
            self.assertEqual(json.loads(ok_proc.stdout)["status"], "PASS")

            bad_proc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "local_proof_verify.sh"),
                    "--verify-shards",
                    str(expected_file),
                    str(s0),
                    str(s1_missing),
                ],
                timeout=30,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_proc.returncode, 1)
            self.assertEqual(json.loads(bad_proc.stdout)["set_cover_deficit"], 1)

            # Negative control 6: `test result: FAILED.` in test.log fails even if ok lines exist.
            s1_failed = write_shard_dir(base, "s1_failed", expected[3:], plan_digest="p" * 64)
            with (s1_failed / "steps" / "test.log").open("a", encoding="utf-8") as fh:
                fh.write("test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n")
            bad_failed = tsp.verify_shard_set_cover(
                [s0, s1_failed], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_failed["status"], "FAIL")
            self.assertTrue(any("FAILED" in e for e in bad_failed["errors"]))

            # Negative control 7: truncated / mid-run killed binary (`running` banners > `ok.` lines).
            s1_trunc = write_shard_dir(base, "s1_trunc", expected[3:], plan_digest="p" * 64)
            (s1_trunc / "steps" / "test.log").write_text(
                "running 3 tests\n"
                + "\n".join(f"test {t} ... ok" for t in expected[3:])
                + "\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
                + "running 5 tests\n",
                encoding="utf-8",
            )
            bad_trunc = tsp.verify_shard_set_cover(
                [s0, s1_trunc], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_trunc["status"], "FAIL")
            self.assertTrue(any("mid-run" in e for e in bad_trunc["errors"]))

            # Negative control 8: corrupt JSONL in step-verdicts.jsonl fails cleanly (no crash).
            s1_corrupt = write_shard_dir(base, "s1_corrupt", expected[3:], plan_digest="p" * 64)
            (s1_corrupt / "step-verdicts.jsonl").write_text("{not valid json\n", encoding="utf-8")
            bad_corrupt = tsp.verify_shard_set_cover(
                [s0, s1_corrupt], expected, expected_plan_digest="p" * 64
            )
            self.assertEqual(bad_corrupt["status"], "FAIL")
            self.assertTrue(any("invalid JSON" in e for e in bad_corrupt["errors"]))

    def test_recursive_mod_test_counting_and_check_sh_shard_guard(self) -> None:
        import os
        import subprocess

        targets = {
            (t.package, t.target_name): t for t in tsp.parse_manifest_test_targets(ROOT)
        }
        # Split fa-cli integration binaries declare tests inside #[path = "..."] / mod submodules.
        self.assertIn(("fa-cli", "cli_lot_disposal"), targets)
        self.assertGreaterEqual(
            targets[("fa-cli", "cli_lot_disposal")].test_count,
            30,
            "recursive mod/#[path] test discovery must count tests inside split submodules",
        )

        # Nested src/lib.rs -> mod a; -> mod b; must never double-count tests across rglob.
        # Literal `include!("...")` files are followed too, while unreferenced orphans stay excluded.
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            (src / "a").mkdir(parents=True)
            (src / "lib.rs").write_text('pub mod a;\ninclude!("inc.rs");\n', encoding="utf-8")
            (src / "a.rs").write_text("pub mod b;\n", encoding="utf-8")
            (src / "a" / "b.rs").write_text("#[test]\nfn only_once() {}\n", encoding="utf-8")
            (src / "inc.rs").write_text("#[test]\nfn via_include() {}\n", encoding="utf-8")
            (src / "orphan.rs").write_text("#[test]\nfn unreferenced() {}\n", encoding="utf-8")
            reached: set[Path] = set()
            self.assertEqual(tsp.count_test_attrs_in_file(src / "lib.rs", reached), 2)
            self.assertIn((src / "inc.rs").resolve(), reached)
            self.assertNotIn((src / "orphan.rs").resolve(), reached)
            self.assertEqual(tsp.count_test_attrs(src), 3)

        # scripts/check.sh must fail closed when only one of FA_TEST_SHARD_PLAN / INDEX is set.
        env = os.environ.copy()
        env["FA_TEST_SHARD_PLAN"] = "/nonexistent/plan.json"
        env.pop("FA_TEST_SHARD_INDEX", None)
        proc = subprocess.run(
            ["bash", str(ROOT / "scripts" / "check.sh"), "--quick"],
            env=env,
            timeout=30,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("FA_TEST_SHARD_PLAN", proc.stderr + proc.stdout)

    def test_scoped_target_disambiguation_ignored_rejection_and_autotest_discovery(self) -> None:
        # Real workspace targets (e.g., fa-verify tests/cli.rs vs tests/signed_cli.rs,
        # and fa-verify vs fa-notary lib tests) share identical bare test names.
        list_output = "\n".join(
            [
                "     Running unittests src/lib.rs (target/debug/deps/fa_verify-0123456789abcdef)",
                "bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar: test",
                "     Running unittests src/lib.rs (target/debug/deps/fa_notary-fedcba9876543210)",
                "bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar: test",
                "     Running tests/cli.rs (target/debug/deps/cli-1111222233334444)",
                "tampered_truncated_and_wrong_anchor_proofs_fail_closed: test",
                "     Running tests/signed_cli.rs (target/debug/deps/signed_cli-5555666677778888)",
                "tampered_truncated_and_wrong_anchor_proofs_fail_closed: test",
            ]
        )
        expected = tsp.parse_cargo_list_inventory(list_output)
        self.assertEqual(
            expected,
            [
                "lib::fa_notary::bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar",
                "lib::fa_verify::bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar",
                "test::cli::tampered_truncated_and_wrong_anchor_proofs_fail_closed",
                "test::signed_cli::tampered_truncated_and_wrong_anchor_proofs_fail_closed",
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            s0 = write_shard_dir(base, "s0", [], plan_digest="q" * 64)
            (s0 / "steps" / "test.log").write_text(
                "\n".join(
                    [
                        "     Running unittests src/lib.rs (.rch-target-x/debug/deps/fa_verify-aaaaaaaa1111)",
                        "running 1 test",
                        "test bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar ... ok",
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s",
                        "     Running tests/cli.rs (.rch-target-x/debug/deps/cli-bbbbbbbb2222)",
                        "running 1 test",
                        "test tampered_truncated_and_wrong_anchor_proofs_fail_closed ... ok",
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            s1 = write_shard_dir(base, "s1", [], plan_digest="q" * 64)
            (s1 / "steps" / "test.log").write_text(
                "\n".join(
                    [
                        "     Running unittests src/lib.rs (.rch-target-y/debug/deps/fa_notary-cccccccc3333)",
                        "running 1 test",
                        "test bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar ... ok",
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s",
                        "     Running tests/signed_cli.rs (.rch-target-y/debug/deps/signed_cli-dddddddd4444)",
                        "running 1 test",
                        "test tampered_truncated_and_wrong_anchor_proofs_fail_closed ... ok",
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Positive: distinct targets sharing bare names pass with 0 deficit and 0 duplicates.
            ok = tsp.verify_shard_set_cover([s0, s1], expected, expected_plan_digest="q" * 64)
            self.assertEqual(ok["status"], "PASS", ok)
            self.assertEqual(ok["covered_tests"], 4)
            self.assertEqual(ok["set_cover_deficit"], 0)
            self.assertEqual(ok["unexpected_duplicate_conflict"], 0)

            # Negative 1: omitting signed_cli MUST NOT be masked by cli's same bare test name.
            s1_omitted = write_shard_dir(base, "s1_omitted", [], plan_digest="q" * 64)
            (s1_omitted / "steps" / "test.log").write_text(
                "\n".join(
                    [
                        "     Running unittests src/lib.rs (.rch-target-y/debug/deps/fa_notary-cccccccc3333)",
                        "running 1 test",
                        "test bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar ... ok",
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            bad_omit = tsp.verify_shard_set_cover(
                [s0, s1_omitted], expected, expected_plan_digest="q" * 64
            )
            self.assertEqual(bad_omit["status"], "FAIL")
            self.assertEqual(bad_omit["set_cover_deficit"], 1)
            self.assertEqual(
                bad_omit["missing_tests"],
                ["test::signed_cli::tampered_truncated_and_wrong_anchor_proofs_fail_closed"],
            )

            # Negative 2: summary declaring ignored tests without matching ignored lines fails,
            # while genuine `#[ignore = "reason"]` lines (like fa-notary's ct_harness tier-2
            # benchmark) cover inventory without inflating passed_tests, and --forbid-ignored rejects them.
            s1_ignored_mismatch = write_shard_dir(base, "s1_ignored_mismatch", [], plan_digest="q" * 64)
            (s1_ignored_mismatch / "steps" / "test.log").write_text(
                (s1 / "steps" / "test.log")
                .read_text(encoding="utf-8")
                .replace("0 ignored;", "1 ignored;", 1),
                encoding="utf-8",
            )
            bad_ign_mismatch = tsp.verify_shard_set_cover(
                [s0, s1_ignored_mismatch], expected, expected_plan_digest="q" * 64
            )
            self.assertEqual(bad_ign_mismatch["status"], "FAIL")
            self.assertTrue(any("ignored" in e for e in bad_ign_mismatch["errors"]))

            expected_with_ign = expected + ["lib::fa_notary::ct_harness::signer_timing_tier2"]
            s1_real_ign = write_shard_dir(base, "s1_real_ign", [], plan_digest="q" * 64)
            (s1_real_ign / "steps" / "test.log").write_text(
                "\n".join(
                    [
                        "     Running unittests src/lib.rs (.rch-target-y/debug/deps/fa_notary-cccccccc3333)",
                        "running 2 tests",
                        "test bundle::tests::civil_dates_are_the_proleptic_gregorian_calendar ... ok",
                        "test ct_harness::signer_timing_tier2 ... ignored, tier-2 timing artifact: release profile",
                        "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s",
                        "     Running tests/signed_cli.rs (.rch-target-y/debug/deps/signed_cli-dddddddd4444)",
                        "running 1 test",
                        "test tampered_truncated_and_wrong_anchor_proofs_fail_closed - should panic ... ok",
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            ok_real_ign = tsp.verify_shard_set_cover(
                [s0, s1_real_ign], expected_with_ign, expected_plan_digest="q" * 64
            )
            self.assertEqual(ok_real_ign["status"], "PASS", ok_real_ign)
            self.assertEqual(ok_real_ign["covered_tests"], 5)
            self.assertEqual(ok_real_ign["ignored_count"], 1)
            self.assertEqual(
                ok_real_ign["ignored_tests"],
                ["lib::fa_notary::ct_harness::signer_timing_tier2"],
            )
            self.assertEqual(ok_real_ign["shards"][1]["passed_tests"], 2)
            self.assertEqual(ok_real_ign["shards"][1]["ignored_tests"], 1)

            forbid_ign = tsp.verify_shard_set_cover(
                [s0, s1_real_ign],
                expected_with_ign,
                expected_plan_digest="q" * 64,
                forbid_ignored=True,
            )
            self.assertEqual(forbid_ign["status"], "FAIL")
            self.assertTrue(any("--forbid-ignored" in e for e in forbid_ign["errors"]))

            # Trailing comma text after `ok` (only valid on `ignored, <reason>`) must fail closed.
            s1_forged_ok = write_shard_dir(base, "s1_forged_ok", [], plan_digest="q" * 64)
            (s1_forged_ok / "steps" / "test.log").write_text(
                (s1 / "steps" / "test.log")
                .read_text(encoding="utf-8")
                .replace("... ok", "... ok, forged", 1),
                encoding="utf-8",
            )
            bad_forged_ok = tsp.verify_shard_set_cover(
                [s0, s1_forged_ok], expected, expected_plan_digest="q" * 64
            )
            self.assertEqual(bad_forged_ok["status"], "FAIL")
            self.assertEqual(bad_forged_ok["set_cover_deficit"], 1)

            # Negative 3: unscoped test lines in scoped mode fail closed.
            s1_unscoped = write_shard_dir(
                base,
                "s1_unscoped",
                ["tampered_truncated_and_wrong_anchor_proofs_fail_closed"],
                plan_digest="q" * 64,
            )
            bad_unscoped = tsp.verify_shard_set_cover(
                [s0, s1_unscoped], expected, expected_plan_digest="q" * 64
            )
            self.assertEqual(bad_unscoped["status"], "FAIL")
            self.assertTrue(any("without a preceding Cargo" in e for e in bad_unscoped["errors"]))

            # Manifest discovery: tests/*/main.rs, test=false exclusions, and qualified #[foo::test].
            repo = base / "mini_ws"
            crate = repo / "crates" / "demo"
            (crate / "src").mkdir(parents=True)
            (crate / "tests" / "nested_suite").mkdir(parents=True)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/demo"]\n', encoding="utf-8"
            )
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
                '[[test]]\nname = "disabled_suite"\ntest = false\n',
                encoding="utf-8",
            )
            (crate / "src" / "lib.rs").write_text(
                "#[asupersync::test]\nfn async_unit() {}\n", encoding="utf-8"
            )
            (crate / "tests" / "disabled_suite.rs").write_text(
                "#[test]\nfn skipped() {}\n", encoding="utf-8"
            )
            (crate / "tests" / "nested_suite" / "main.rs").write_text(
                "#[test]\nfn nested_case() {}\n", encoding="utf-8"
            )
            discovered = tsp.parse_manifest_test_targets(repo)
            ids = [t.target_id for t in discovered]
            self.assertEqual(ids, ["demo::lib::demo", "demo::test::nested_suite"])
            self.assertEqual(discovered[0].test_count, 1)

            # Flat-list compatibility: a bare test named `test::smoke` must NOT falsely trigger scoped mode.
            flat_expected = ["test::smoke", "other::case"]
            s_flat = write_shard_dir(base, "s_flat", flat_expected, plan_digest="f" * 64)
            flat_ok = tsp.verify_shard_set_cover([s_flat], flat_expected, expected_plan_digest="f" * 64)
            self.assertEqual(flat_ok["status"], "PASS", flat_ok)

            # Killed doc-test banner without completion must fail closed.
            s_killed_doc = write_shard_dir(base, "s_killed_doc", [], plan_digest="q" * 64)
            (s_killed_doc / "steps" / "test.log").write_text(
                (s1 / "steps" / "test.log").read_text(encoding="utf-8") + "   Doc-tests fa_notary\n",
                encoding="utf-8",
            )
            bad_doc = tsp.verify_shard_set_cover(
                [s0, s_killed_doc], expected, expected_plan_digest="q" * 64
            )
            self.assertEqual(bad_doc["status"], "FAIL")
            self.assertTrue(any("mid-run" in e for e in bad_doc["errors"]))


def _make_job_log(
    test_names: list[str],
    *,
    worker: str = "w1",
    failed_names: list[str] | None = None,
    exit_code: int = 0,
    include_remote_marker: bool = True,
) -> bytes:
    failed_names = failed_names or []
    lines = [f"Selected worker: {worker} at u@h", f"running {len(test_names) + len(failed_names)} tests"]
    for name in test_names:
        lines.append(f"test {name} ... ok")
    for name in failed_names:
        lines.append(f"test {name} ... FAILED")
    if failed_names:
        lines.append(
            f"test result: FAILED. {len(test_names)} passed; {len(failed_names)} failed; "
            f"0 ignored; 0 measured; 0 filtered out; finished in 0.10s"
        )
    else:
        lines.append(
            f"test result: ok. {len(test_names)} passed; 0 failed; "
            f"0 ignored; 0 measured; 0 filtered out; finished in 0.10s"
        )
    if include_remote_marker:
        lines.append(f"Remote command finished: exit={exit_code} in 100ms")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _make_inversions_log(names: list[str], failing: dict[str, list[str]] | None = None) -> bytes:
    """What scripts/lib/invert_each_test.sh prints. `failing` overrides what fails when a test
    is inverted; the name "" stands for the run without an inversion."""
    text = "Selected worker: w1 at u@h\n\n==== list begins\n"
    text += "".join(f"{name}: test\n" for name in names)
    text += f"\n{len(names)} tests, 0 benchmarks\n==== list ends (exit 0)\n"
    for inverted in ["", *names]:
        failed = (failing or {}).get(inverted, [inverted] if inverted else [])
        what = f"inverted {inverted}" if inverted else "baseline"
        text += f"\n==== {what} begins\nrunning {len(names)} tests\n"
        text += "".join(f"test {name} ... {'FAILED' if name in failed else 'ok'}\n" for name in names)
        text += (
            f"\ntest result: {'FAILED' if failed else 'ok'}. {len(names) - len(failed)} passed; "
            f"{len(failed)} failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
        text += f"==== {what} ends (exit {101 if failed else 0})\n"
    wrong = 101 if failing else 0
    return f"{text}Remote command finished: exit={wrong} in 9ms\n".encode()


def _extract_check_harness(dest: Path) -> Path:
    """Extract the real check.sh job-receipts helpers + cargo_test_jobs into a runnable shell harness."""
    source = (ROOT / "scripts" / "check.sh").read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)

    def slice_between(start_prefix: str, end_prefix: str) -> str:
        s_idx = next(i for i, l in enumerate(lines) if l.startswith(start_prefix))
        e_idx = next(i for i, l in enumerate(lines) if i > s_idx and l.startswith(end_prefix))
        return "".join(lines[s_idx:e_idx])

    body = (
        "set -u\n"
        'LOG_DIR="${CHECK_LOG_DIR:-/tmp}"\n'
        'STEP_MANIFEST="${CHECK_STEP_MANIFEST:-/dev/null}"\n'
        ': >"$STEP_MANIFEST"\n'
        'CHECK_TREE_HASH="${CHECK_TREE_HASH:-1111111111111111111111111111111111111111}"\n'
        'CHECK_COMMIT_HASH="${CHECK_COMMIT_HASH:-2222222222222222222222222222222222222222}"\n'
        'CHECK_TOOLCHAIN="${CHECK_TOOLCHAIN:-rustc 1.100.0-nightly}"\n'
        'CHECK_TARGET_TRIPLE="${CHECK_TARGET_TRIPLE:-aarch64-apple-darwin}"\n'
        'CHECK_SCRIPT_BLOB="${CHECK_SCRIPT_BLOB:-3333333333333333333333333333333333333333}"\n'
        + slice_between("hash_file() {", "gate_init ")
        + slice_between("run_step() {", "run_gate() {")
    )
    dest.write_text(body, encoding="utf-8")
    return dest


def _run_test_jobs_visit(
    work_dir: Path,
    *,
    fake_rch_body: str,
    job_list: list[tuple[str, str]],
    receipts_dir: Path,
    repo_dir: Path | None = None,
    extra_env: dict[str, str] | None = None,
    fresh: bool = False,
    no_frozen_overlay: bool = False,
    worker_map: dict[str, str] | None = None,
    rerun_killed_job: str = "",
    rerun_killed_reason: str = "",
    step: str = "cargo_test_jobs",
) -> dict[str, object]:
    work_dir.mkdir(parents=True, exist_ok=True)
    bin_dir = work_dir / "bin"
    logs_dir = work_dir / "logs"
    bin_dir.mkdir(exist_ok=True)
    logs_dir.mkdir(exist_ok=True)
    rch_path = bin_dir / "rch"
    rch_path.write_text(fake_rch_body, encoding="utf-8")
    rch_path.chmod(0o755)
    harness = _extract_check_harness(work_dir / "harness.sh")

    jobs_tsv_lines = "".join(f"printf '%s\\t%s\\n' '{lbl}' '{args}'\n" for lbl, args in job_list)
    worker_override = ""
    if worker_map:
        wlines = "".join(f"printf '%s\\t%s\\n' '{pkg}' '{w}'\n" for pkg, w in worker_map.items())
        worker_override = f"assign_test_workers() {{\n{wlines}}}\n"
    runner = work_dir / "run_visit.sh"
    runner.write_text(
        "#!/usr/bin/env bash\n"
        "set -u\n"
        f'. "{ROOT}/scripts/lib/gate_verdict.sh"\n'
        'gate_init "visit"\n'
        f'. "{harness}"\n'
        "list_test_jobs() {\n"
        f"{jobs_tsv_lines}"
        "}\n"
        f"{worker_override}"
        f"{step}\n"
        "gate_verdict\n",
        encoding="utf-8",
    )
    runner.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["ROOT"] = str(repo_dir or ROOT)
    env["SOURCE_ROOT"] = str(ROOT)
    env["CHECK_LOG_DIR"] = str(logs_dir)
    env["CHECK_STEP_MANIFEST"] = str(work_dir / "step-verdicts.jsonl")
    env["CHECK_JOB_RECEIPTS_DIR"] = str(receipts_dir)
    env["CHECK_FRESH"] = "1" if fresh else "0"
    env["CHECK_NO_FROZEN_OVERLAY"] = "1" if no_frozen_overlay else "0"
    if worker_map:
        env["CHECK_TEST_WORKERS"] = " ".join(sorted(set(worker_map.values())))
    else:
        env.pop("CHECK_TEST_WORKERS", None)
    if rerun_killed_job:
        env["CHECK_RERUN_KILLED_JOB"] = rerun_killed_job
        env["CHECK_RERUN_KILLED_REASON"] = rerun_killed_reason
    else:
        env.pop("CHECK_RERUN_KILLED_JOB", None)
        env.pop("CHECK_RERUN_KILLED_REASON", None)
    env.pop("CHECK_RESUME_FROM", None)
    if extra_env:
        env.update(extra_env)

    proc = subprocess.run(
        ["bash", str(runner)],
        env=env,
        capture_output=True,
        text=True,
        # Only ends a visit that hangs. The gate's host builds for others too,
        # and one visit took over 60 s there.
        timeout=600,
    )
    manifest_path = work_dir / "step-verdicts.jsonl"
    verdict = None
    if manifest_path.is_file() and manifest_path.read_text(encoding="utf-8").strip():
        verdict = json.loads(manifest_path.read_text(encoding="utf-8").splitlines()[-1])
    test_log = (logs_dir / "test.log").read_text(encoding="utf-8") if (logs_dir / "test.log").is_file() else ""
    return {
        "rc": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "verdict": verdict,
        "test_log": test_log,
        "logs_dir": logs_dir,
    }


class JobReceiptsTest(unittest.TestCase):
    """Acceptance tests for per-job receipts and resumable remote steps (fa-r8zg.52)."""

    TREE = "a" * 40
    COMMIT = "b" * 40
    CHECK_BLOB = "c" * 40
    TOOLCHAIN = "rustc 1.100.0-nightly (test)"
    TRIPLE = "aarch64-apple-darwin"

    def _make_receipt(
        self,
        store: Path,
        job_label: str,
        status: str,
        *,
        test_names: list[str],
        failed_names: list[str] | None = None,
        finished: str = "2026-12-22T08:00:00Z",
        started: str = "2026-12-22T07:59:50Z",
        commit: str | None = None,
        tree: str | None = None,
        toolchain: str | None = None,
        check_blob: str | None = None,
        worker: str = "w1",
        exit_code: int | None = None,
        extra_args: list[str] | None = None,
        run_id: str | None = None,
        repeats_killed: list[str] | None = None,
        rerun_reason: str | None = None,
        raw_log: bytes | None = None,
    ) -> tuple[dict[str, object], Path]:
        cmd = ["rch", "exec", "--", "cargo", "test", "-p", job_label] + (extra_args or [])
        env = {"CARGO_TERM_COLOR": "never", "RCH_QUEUE_WHEN_BUSY": "1", "RCH_REQUIRE_REMOTE": "1"}
        if exit_code is not None:
            rc = exit_code
        elif status == "PASS":
            rc = 0
        elif status == "KILLED":
            rc = 137
        else:
            rc = 101
        if raw_log is not None:
            log = raw_log
        elif status == "KILLED":
            log = (
                f"Selected worker: {worker} at u@h\n"
                f"running 1 test\n"
                f"Remote command finished: exit={rc} in 1800000ms\n"
            ).encode("utf-8")
        else:
            log = _make_job_log(
                test_names,
                worker=worker,
                failed_names=failed_names if status == "FAIL" else [],
                exit_code=rc,
            )
        rec = tsp.build_job_receipt(
            step="test",
            job_label=job_label,
            status=status,
            commit=commit or self.COMMIT,
            tree=tree or self.TREE,
            command=cmd,
            rch_env=env,
            check_script_blob=check_blob or self.CHECK_BLOB,
            toolchain=toolchain or self.TOOLCHAIN,
            target_triple=self.TRIPLE,
            started=started,
            finished=finished,
            duration_secs=10,
            exit_code=rc,
            log_bytes=log,
            worker=worker,
            run_id=run_id,
            repeats_killed=repeats_killed,
            rerun_reason=rerun_reason,
        )
        path = tsp.write_job_receipt(store, rec, log)
        return rec, path

    def test_merged_job_receipts_are_order_free_and_a_failure_wins(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-calm-") as td:
            store = Path(td) / "store"
            # Construct one receipt of each of the four kinds for the same job `beta`
            # (fresh PASS, stale PASS, KILLED, FAIL) plus a PASS repeating the KILLED receipt.
            r_pass, _ = self._make_receipt(
                store, "beta", "PASS", test_names=["beta::t1"],
                started="2026-12-22T08:01:50Z", finished="2026-12-22T08:02:00Z", worker="w1",
            )
            r_stale, _ = self._make_receipt(
                store, "beta", "PASS", test_names=["beta::t1"],
                started="2026-12-18T00:00:00Z", finished="2026-12-18T00:00:10Z", worker="w2",
            )
            r_killed, _ = self._make_receipt(
                store, "beta", "KILLED", test_names=[],
                started="2026-12-22T08:02:50Z", finished="2026-12-22T08:03:00Z", worker="w3", exit_code=137,
            )
            r_fail, _ = self._make_receipt(
                store, "beta", "FAIL", test_names=[], failed_names=["beta::t1"],
                started="2026-12-22T08:03:50Z", finished="2026-12-22T08:04:00Z", worker="w4",
            )
            r_repeat, _ = self._make_receipt(
                store, "beta", "PASS", test_names=["beta::t1"],
                started="2026-12-22T08:04:50Z", finished="2026-12-22T08:05:00Z", worker="w5",
                repeats_killed=[r_killed["receipt_digest"]],
                rerun_reason="worker disk cleared",
            )

            expected = [("beta", r_pass["command_fingerprint"])]
            logs_dir = tsp.receipts_store_root(store) / "logs"
            now = tsp.parse_utc_iso("2026-12-22T09:00:00Z")

            kinds = [r_pass, r_stale, r_killed, r_fail, r_repeat]
            # Every combination with replacement of 4 receipts across all kinds,
            # checked across all 4! = 24 permutations AND with duplicates!
            for combo in itertools.combinations_with_replacement(kinds, 4):
                combo_list = list(combo)
                baseline = tsp.merge_job_receipts(
                    combo_list,
                    logs_dir=logs_dir,
                    expected_jobs=expected,
                    expected_commit=self.COMMIT,
                    expected_tree=self.TREE,
                    expected_toolchain=self.TOOLCHAIN,
                    expected_target_triple=self.TRIPLE,
                    expected_check_blob=self.CHECK_BLOB,
                    now=now,
                )
                # Verify exact lattice semantics on every combination.
                has_fail = any(r["receipt_digest"] == r_fail["receipt_digest"] for r in combo_list)
                has_killed = any(r["receipt_digest"] == r_killed["receipt_digest"] for r in combo_list)
                has_repeat = any(r["receipt_digest"] == r_repeat["receipt_digest"] for r in combo_list)
                has_pass = any(r["receipt_digest"] == r_pass["receipt_digest"] for r in combo_list)
                if has_fail:
                    self.assertEqual(baseline["jobs"]["beta"]["status"], "FAIL")
                    self.assertEqual(baseline["status"], "FAIL")
                elif has_killed and not has_repeat:
                    self.assertEqual(baseline["jobs"]["beta"]["status"], "KILLED")
                    self.assertEqual(baseline["status"], "FAIL")
                elif has_pass or has_repeat:
                    self.assertEqual(baseline["jobs"]["beta"]["status"], "PASS")
                else:
                    self.assertEqual(baseline["jobs"]["beta"]["status"], "MISSING")

                for perm in itertools.permutations(combo_list):
                    merged = tsp.merge_job_receipts(
                        list(perm),
                        logs_dir=logs_dir,
                        expected_jobs=expected,
                        expected_commit=self.COMMIT,
                        expected_tree=self.TREE,
                        expected_toolchain=self.TOOLCHAIN,
                        expected_target_triple=self.TRIPLE,
                        expected_check_blob=self.CHECK_BLOB,
                        now=now,
                    )
                    self.assertEqual(merged, baseline)

                # Idempotence under repetition.
                dup = tsp.merge_job_receipts(
                    combo_list + list(reversed(combo_list)),
                    logs_dir=logs_dir,
                    expected_jobs=expected,
                    expected_commit=self.COMMIT,
                    expected_tree=self.TREE,
                    expected_toolchain=self.TOOLCHAIN,
                    expected_target_triple=self.TRIPLE,
                    expected_check_blob=self.CHECK_BLOB,
                    now=now,
                )
                self.assertEqual(dup, baseline)

    def test_a_refused_job_does_not_discard_finished_ones_and_the_next_visit_runs_only_what_is_missing(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-resume-") as td:
            base = Path(td)
            receipts = base / "receipts"
            state = base / "state"
            state.mkdir()
            jobs = [("alpha", "-p alpha"), ("beta", "-p beta"), ("gamma", "-p gamma")]

            fake_rch = (
                "#!/usr/bin/env bash\n"
                f'STATE="{state}"\n'
                'args="$*"\n'
                'pkg="$(printf "%s" "$args" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                'printf "%s\\n" "$pkg" >> "$STATE/submitted.log"\n'
                'visit="$(cat "$STATE/visit.txt")"\n'
                'if [ "$visit" = "1" ] && [ "$pkg" = "beta" ]; then\n'
                '  printf "[RCH] no admissible workers available; refusing local fallback\\n"\n'
                "  exit 103\n"
                "fi\n"
                'printf "Selected worker: w1 at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )

            # Visit 1: alpha PASS, beta refused (3 attempts), gamma PASS -> keeps alpha & gamma receipts, exits 2.
            (state / "visit.txt").write_text("1", encoding="utf-8")
            v1 = _run_test_jobs_visit(base / "v1", fake_rch_body=fake_rch, job_list=jobs, receipts_dir=receipts)
            self.assertEqual(v1["rc"], 2, v1["stdout"] + v1["stderr"])
            self.assertEqual(v1["verdict"]["status"], "UNRUN")
            submitted_v1 = (state / "submitted.log").read_text(encoding="utf-8").splitlines()
            self.assertEqual(submitted_v1, ["alpha", "beta", "beta", "beta", "gamma"])

            # Visit 2: runs ONLY beta (1 submission!) and reaches PASS (exit 0) covering all 3 jobs.
            (state / "visit.txt").write_text("2", encoding="utf-8")
            (state / "submitted.log").write_text("", encoding="utf-8")
            v2 = _run_test_jobs_visit(base / "v2", fake_rch_body=fake_rch, job_list=jobs, receipts_dir=receipts)
            self.assertEqual(v2["rc"], 0, v2["stdout"] + v2["stderr"])
            self.assertEqual(v2["verdict"]["status"], "PASS")
            submitted_v2 = (state / "submitted.log").read_text(encoding="utf-8").splitlines()
            self.assertEqual(submitted_v2, ["beta"])
            for name in ("alpha::t1", "beta::t1", "gamma::t1"):
                self.assertIn(f"test {name} ... ok", v2["test_log"])

    def test_a_missing_foreign_stale_or_edited_receipt_never_gives_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-neg-") as td:
            store = Path(td) / "store"
            r_alpha, p_alpha = self._make_receipt(
                store, "alpha", "PASS", test_names=["alpha::t1"], finished="2026-12-22T08:00:00Z"
            )
            r_beta, _ = self._make_receipt(
                store, "beta", "PASS", test_names=["beta::t1"], finished="2026-12-22T08:00:00Z"
            )
            expected = [
                ("alpha", r_alpha["command_fingerprint"]),
                ("beta", r_beta["command_fingerprint"]),
            ]
            logs_dir = tsp.receipts_store_root(store) / "logs"
            now = tsp.parse_utc_iso("2026-12-22T09:00:00Z")

            # Clean baseline with matching inventory is PASS.
            test_list = "alpha::t1: test\nbeta::t1: test\n"
            ok = tsp.merge_job_receipts(
                [r_alpha, r_beta],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                now=now,
                test_list_text=test_list,
            )
            self.assertEqual(ok["status"], "PASS", ok)

            # 1. Missing job -> UNRUN naming `beta`.
            missing = tsp.merge_job_receipts(
                [r_alpha],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                now=now,
                test_list_text=test_list,
            )
            self.assertEqual(missing["status"], "UNRUN")
            self.assertEqual(missing["missing_jobs"], ["beta"])

            # 2. Foreign commit receipt -> refused by name (`beta`).
            foreign_commit, _ = self._make_receipt(
                store, "beta", "PASS", test_names=["beta::t1"], commit="d" * 40
            )
            res_foreign = tsp.merge_job_receipts(
                [r_alpha, foreign_commit],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                now=now,
            )
            self.assertNotEqual(res_foreign["status"], "PASS")
            self.assertTrue(any("beta" in e and "foreign commit" in e for e in res_foreign["errors"]))

            # 3. Stale PASS receipt (>72h) -> refused naming `beta`.
            stale_now = tsp.parse_utc_iso("2026-12-25T09:00:01Z")
            res_stale = tsp.merge_job_receipts(
                [r_alpha, r_beta],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                now=stale_now,
            )
            self.assertNotEqual(res_stale["status"], "PASS")
            self.assertTrue(any("beta" in e and "expired" in e for e in res_stale["errors"]))

            # 4. Edited receipt byte -> refused naming `alpha`.
            edited_rec = dict(r_alpha)
            edited_rec["passed"] = 999
            res_edited_rec = tsp.merge_job_receipts(
                [edited_rec, r_beta],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                now=now,
            )
            self.assertNotEqual(res_edited_rec["status"], "PASS")
            self.assertTrue(any("alpha" in e and "receipt_digest" in e for e in res_edited_rec["errors"]))

            # 5. Single-byte edited log -> refused naming `alpha`.
            log_path = logs_dir / f"{r_alpha['log_digest']}.log"
            orig_bytes = log_path.read_bytes()
            try:
                log_path.write_bytes(orig_bytes + b" ")
                res_edited_log = tsp.merge_job_receipts(
                    [r_alpha, r_beta],
                    logs_dir=logs_dir,
                    expected_jobs=expected,
                    expected_commit=self.COMMIT,
                    expected_tree=self.TREE,
                    expected_toolchain=self.TOOLCHAIN,
                    expected_target_triple=self.TRIPLE,
                    expected_check_blob=self.CHECK_BLOB,
                    now=now,
                )
                self.assertNotEqual(res_edited_log["status"], "PASS")
                self.assertTrue(any("alpha" in e and "log digest" in e for e in res_edited_log["errors"]))
            finally:
                log_path.write_bytes(orig_bytes)

            # 6. PASS beside FAIL -> FAIL wins and prints both.
            r_beta_fail, _ = self._make_receipt(
                store, "beta", "FAIL", test_names=[], failed_names=["beta::t1"]
            )
            res_conflict = tsp.merge_job_receipts(
                [r_alpha, r_beta, r_beta_fail],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                now=now,
            )
            self.assertEqual(res_conflict["status"], "FAIL")
            self.assertIn("beta", res_conflict["conflicting_jobs"])
            self.assertTrue(p_alpha.is_file())

    def test_a_damaged_receipt_is_listed_apart_from_routine_mismatches(self) -> None:
        """A receipt that fails its own checks may have held a FAIL, so the merge lists it in
        `damaged_receipts` and check.sh runs nothing in its place (fa-ep5k). A receipt of
        another commit or command, and an expired PASS, are routine: only in `errors`."""
        with tempfile.TemporaryDirectory(prefix="fa-ep5k-damage-") as td:
            store = Path(td) / "store"
            r_alpha, _ = self._make_receipt(store, "alpha", "PASS", test_names=["alpha::t1"])
            r_beta, _ = self._make_receipt(store, "beta", "PASS", test_names=["beta::t1"])
            expected = [
                ("alpha", r_alpha["command_fingerprint"]),
                ("beta", r_beta["command_fingerprint"]),
            ]
            logs_dir = tsp.receipts_store_root(store) / "logs"

            def merge(receipts: list[dict[str, object]], now: str = "2026-12-22T09:00:00Z") -> dict[str, object]:
                return tsp.merge_job_receipts(
                    receipts,
                    logs_dir=logs_dir,
                    expected_jobs=expected,
                    expected_commit=self.COMMIT,
                    expected_tree=self.TREE,
                    expected_toolchain=self.TOOLCHAIN,
                    expected_target_triple=self.TRIPLE,
                    expected_check_blob=self.CHECK_BLOB,
                    now=tsp.parse_utc_iso(now),
                )

            self.assertEqual(merge([r_alpha, r_beta])["damaged_receipts"], [])

            # Routine: another commit, another command, an expired PASS. Each is an error
            # that leaves its job to run again, never damage.
            foreign_commit, _ = self._make_receipt(store, "beta", "PASS", test_names=["beta::t1"], commit="d" * 40)
            other_command, _ = self._make_receipt(
                store, "beta", "PASS", test_names=["beta::t1"], extra_args=["--release"]
            )
            for name, receipts, now in (
                ("foreign commit", [r_alpha, foreign_commit], "2026-12-22T09:00:00Z"),
                ("other command", [r_alpha, other_command], "2026-12-22T09:00:00Z"),
                ("expired PASS", [r_alpha, r_beta], "2026-12-25T09:00:01Z"),
            ):
                with self.subTest(name):
                    merged = merge(receipts, now)
                    self.assertTrue(merged["errors"], merged)
                    self.assertEqual(merged["damaged_receipts"], [], merged)

            # Damage: a file that is not JSON, an edited receipt, a kept log that differs.
            corrupt = {"_corrupt_path": str(store / "alpha.json"), "_corrupt_error": "Expecting value"}
            edited = dict(r_alpha)
            edited["passed"] = 999
            for name, receipts, want in (
                ("unparseable", [corrupt, r_beta], "corrupt receipt file"),
                ("edited", [edited, r_beta], "receipt_digest mismatch"),
            ):
                with self.subTest(name):
                    merged = merge(receipts)
                    self.assertEqual(merged["status"], "UNRUN", merged)
                    self.assertEqual(len(merged["damaged_receipts"]), 1, merged)
                    self.assertIn(want, merged["damaged_receipts"][0])
                    self.assertEqual(set(merged["damaged_receipts"]) - set(merged["errors"]), set())
            log_path = logs_dir / f"{r_alpha['log_digest']}.log"
            orig_bytes = log_path.read_bytes()
            try:
                log_path.write_bytes(orig_bytes + b" ")
                merged = merge([r_alpha, r_beta])
                self.assertEqual(len(merged["damaged_receipts"]), 1, merged)
                self.assertIn("alpha", merged["damaged_receipts"][0])
            finally:
                log_path.write_bytes(orig_bytes)

    def test_three_refused_jobs_in_a_row_end_the_visit_and_the_next_visit_starts_elsewhere(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-three-") as td:
            base = Path(td)
            # Part 1: Unassigned workers — 3 consecutive refusals stop the visit; Visit 2 starts at pkg4 (untried).
            receipts = base / "receipts"
            state = base / "state"
            state.mkdir()
            jobs = [(f"pkg{i}", f"-p pkg{i}") for i in range(1, 6)]

            fake_rch = (
                "#!/usr/bin/env bash\n"
                f'STATE="{state}"\n'
                'args="$*"\n'
                'pkg="$(printf "%s" "$args" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                'printf "%s\\n" "$pkg" >> "$STATE/submitted.log"\n'
                'visit="$(cat "$STATE/visit.txt")"\n'
                'if [ "$visit" = "1" ] && { [ "$pkg" = "pkg1" ] || [ "$pkg" = "pkg2" ] || [ "$pkg" = "pkg3" ]; }; then\n'
                '  printf "[RCH] no admissible workers available; refusing local fallback\\n"\n'
                "  exit 103\n"
                "fi\n"
                'printf "Selected worker: w1 at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )

            (state / "visit.txt").write_text("1", encoding="utf-8")
            v1 = _run_test_jobs_visit(base / "v1", fake_rch_body=fake_rch, job_list=jobs, receipts_dir=receipts)
            self.assertEqual(v1["rc"], 2, v1["stdout"] + v1["stderr"])
            sub1 = (state / "submitted.log").read_text(encoding="utf-8").splitlines()
            self.assertEqual(sub1, ["pkg1"] * 3 + ["pkg2"] * 3 + ["pkg3"] * 3)
            self.assertNotIn("pkg4", sub1)

            (state / "visit.txt").write_text("2", encoding="utf-8")
            (state / "submitted.log").write_text("", encoding="utf-8")
            v2 = _run_test_jobs_visit(base / "v2", fake_rch_body=fake_rch, job_list=jobs, receipts_dir=receipts)
            self.assertEqual(v2["rc"], 0, v2["stdout"] + v2["stderr"])
            sub2 = (state / "submitted.log").read_text(encoding="utf-8").splitlines()
            self.assertEqual(sub2, ["pkg4", "pkg5", "pkg1", "pkg2", "pkg3"])

            # Part 2: Per-worker skipping — 3 refused jobs on w_dead skips w_dead while w_live STILL runs;
            # next visit starts with the untried job (`a4`)!
            receipts_w = base / "receipts_w"
            state_w = base / "state_w"
            state_w.mkdir()
            w_jobs = [
                ("a1", "-p a1"), ("a2", "-p a2"), ("a3", "-p a3"), ("a4", "-p a4"),
                ("b1", "-p b1"), ("b2", "-p b2"),
            ]
            w_map = {"a1": "w_dead", "a2": "w_dead", "a3": "w_dead", "a4": "w_dead", "b1": "w_live", "b2": "w_live"}
            w_rch = (
                "#!/usr/bin/env bash\n"
                f'STATE="{state_w}"\n'
                'pkg="$(printf "%s" "$*" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                'printf "%s:%s\\n" "$pkg" "${RCH_WORKER:-none}" >> "$STATE/submitted.log"\n'
                'visit="$(cat "$STATE/visit.txt")"\n'
                'if [ "$visit" = "1" ] && [ "${RCH_WORKER:-}" = "w_dead" ]; then\n'
                '  printf "[RCH] no admissible workers available; refusing local fallback\\n"\n'
                "  exit 103\n"
                "fi\n"
                'printf "Selected worker: %s at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "${RCH_WORKER:-w1}" "$pkg"\n'
                "exit 0\n"
            )
            (state_w / "visit.txt").write_text("1", encoding="utf-8")
            vw1 = _run_test_jobs_visit(
                base / "vw1", fake_rch_body=w_rch, job_list=w_jobs, receipts_dir=receipts_w, worker_map=w_map
            )
            self.assertEqual(vw1["rc"], 2, vw1["stdout"] + vw1["stderr"])
            sub_w1 = (state_w / "submitted.log").read_text(encoding="utf-8").splitlines()
            # a1..a3 refused (3x each -> w_dead paused), a4 skipped, b1 & b2 on w_live STILL ran and PASSED!
            self.assertNotIn("a4:w_dead", sub_w1)
            self.assertIn("b1:w_live", sub_w1)
            self.assertIn("b2:w_live", sub_w1)

            (state_w / "visit.txt").write_text("2", encoding="utf-8")
            (state_w / "submitted.log").write_text("", encoding="utf-8")
            vw2 = _run_test_jobs_visit(
                base / "vw2", fake_rch_body=w_rch, job_list=w_jobs, receipts_dir=receipts_w, worker_map=w_map
            )
            self.assertEqual(vw2["rc"], 0, vw2["stdout"] + vw2["stderr"])
            sub_w2 = (state_w / "submitted.log").read_text(encoding="utf-8").splitlines()
            # Visit 2 starts with untried `a4`, then wraps to `a1`, `a2`, `a3`, never repeating b1/b2!
            self.assertEqual(sub_w2, ["a4:w_dead", "a1:w_dead", "a2:w_dead", "a3:w_dead"])

    def test_lanes_that_record_their_jobs_at_once_lose_none(self) -> None:
        """Without the lock in update_step_cursor, one lane writes back what another has just added to."""
        lane = (
            "import sys\n"
            "from pathlib import Path\n"
            "from scripts import test_shard_plan as tsp\n"
            "print('ready', flush=True)\n"
            "sys.stdin.readline()\n"
            "for n in range(50):\n"
            "    job = f'{sys.argv[2]}.{n}'\n"
            "    tsp.update_step_cursor(Path(sys.argv[1]), 'test', set_last=job, record_tried=job)\n"
        )
        with tempfile.TemporaryDirectory(prefix="fa-0hs42-lanes-") as td:
            frozen, plain = Path(td) / "frozen", Path(td) / "plain"
            tsp.init_or_load_run_file(
                frozen,
                commit=self.COMMIT,
                tree=self.TREE,
                check_script_blob=self.CHECK_BLOB,
                toolchain=self.TOOLCHAIN,
                target_triple=self.TRIPLE,
            )
            lanes = [
                subprocess.Popen(
                    [sys.executable, "-B", "-c", lane, str(store), name],
                    cwd=ROOT,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                )
                for store in (frozen, plain)
                for name in ("w1", "w2", "w3", "w4")
            ]
            # Start together: lanes that run one after another lose nothing without the lock either.
            self.assertEqual([one.stdout.readline() for one in lanes], ["ready\n"] * 8)
            for one in lanes:
                one.stdin.write("go\n")
                one.stdin.flush()
            for one in lanes:
                one.communicate(timeout=600)
            self.assertEqual([one.returncode for one in lanes], [0] * 8)
            for store in (frozen, plain):
                tried = tsp.update_step_cursor(store, "test")["tried_in_visit"]
                self.assertEqual(sorted(tried), sorted(f"w{w}.{n}" for w in range(1, 5) for n in range(50)))
            # The lock is taken on the folder itself: the proof lists every file in it.
            self.assertEqual([p.name for p in frozen.iterdir()], ["run.json"])

    def test_a_fresh_run_waits_for_a_lane_that_is_recording(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-0hs42-fresh-") as td:
            store = Path(td)
            tsp.init_or_load_run_file(
                store, commit=self.COMMIT, tree=self.TREE, check_script_blob=self.CHECK_BLOB,
                toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
            )

            def another_lane_first(_fd: int, _operation: int) -> None:
                tsp._update_step_cursor(
                    store, "test", bump_visit=True, set_last=None, record_tried=None, clear_tried=False
                )

            with mock.patch.object(tsp.fcntl, "flock", another_lane_first), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tsp.main(["receipt-run", "--store-dir", str(store), "--fresh"]), 0)
            run = json.loads((store / "run.json").read_text(encoding="utf-8"))
            self.assertEqual((run["steps"]["test"]["visit"], len(run["run_ids"])), (1, 2))

    def test_each_result_is_credited_to_its_own_binary(self) -> None:
        """Cargo's names (stderr) and the binaries' results (stdout) arrive separately (fa-0hs4.2)."""

        def named(target: str) -> str:
            return f"     Running tests/{target}.rs (target/debug/deps/{target}-0123456789abcdef)\n"

        def begins(target: str, root: str = "/w/") -> str:
            return f"\n==== test binary begins: {root}target/debug/deps/{target}-0123456789abcdef\n"

        def ends(target: str, code: int = 0) -> str:
            return f"\n==== test binary ends: /w/target/debug/deps/{target}-0123456789abcdef (exit {code})\n"

        def ran(passed: int, verdict: str = "ok") -> str:
            return f"\nrunning {passed} tests\ntest result: {verdict}. {passed} passed; 0 failed; 0 ignored\n"

        a = begins("a") + ran(1) + ends("a")
        b = begins("b", root="") + ran(2, "FAILED") + ends("b", 101).replace("/w/", "")
        docs, doc_result = "   Doc-tests fa_x\n", ran(3)
        ordered = (
            "Selected worker: w1\n\n" + named("a") + a[1:] + "\n" + named("b") + b[1:] + docs + doc_result
        )
        for arrived in (
            ordered,
            "Selected worker: w1\n" + a + b + doc_result + named("a") + named("b") + docs,
            "Selected worker: w1\n" + named("a") + named("b") + docs + a + b + doc_result,
            "Selected worker: w1\n" + a.replace("running", named("b") + "running") + named("a") + b + docs + doc_result,
        ):
            with self.subTest(arrived=arrived):
                self.assertEqual(tsp.order_test_log(arrived), (ordered, [], []))
        # A coloured name is still a name, and a log without test binaries stays as it is.
        colored = named("a").replace("Running", "\x1b[1m\x1b[32mRunning\x1b[0m")
        self.assertEqual(tsp.order_test_log(a + colored), ("\n" + colored + a[1:], [], []))
        self.assertEqual(tsp.order_test_log("error[E0432]: x\n"), ("error[E0432]: x\n", [], []))

        # A doc test's own binary is started by rustdoc, which gives it no name.
        doc_binary = "\n==== test binary begins: /tmp/rustdoctestX/rust_out\n"
        self.assertEqual(tsp.order_test_log(docs + a + named("a") + doc_binary + ran(1))[1:], ([], []))

        exe = "target/debug/deps/{}-0123456789abcdef"
        for text, unmatched, silent in (
            (named("a") + named("b") + a, [f"`{exe.format('b')}` was named and never began"], []),
            (a, [f"`/w/{exe.format('a')}` began and was not named"], []),
            (named("a") + begins("a") + ran(1), [f"`/w/{exe.format('a')}` began and has no end"], []),
            (named("a") + begins("a") + ends("b"), [f"`/w/{exe.format('b')}` ended inside `/w/{exe.format('a')}`"], []),
            (docs + docs.replace("fa_x", "fa_y") + ran(1), ["2 crates' doc tests in one job"], []),
            (named("a") + begins("a") + "\nrunning 2 tests\n" + ends("a"), [], [f"/w/{exe.format('a')}"]),
            (named("a") + a + docs, ["`Doc-tests fa_x` was named and has no result"], []),
            # The doc tests' name does not cover for a test binary that lost its own.
            (a + docs + ran(1), [f"`/w/{exe.format('a')}` began and was not named"], []),
        ):
            with self.subTest(text=text):
                self.assertEqual(tsp.order_test_log(text)[1:], (unmatched, silent))

        with tempfile.TemporaryDirectory(prefix="fa-0hs42-order-") as td:
            log = Path(td) / "job.log"
            for arrived, exit_code, note in (
                (b"\xff\n" + (a + named("a")).encode(), 0, b""),
                ((named("a") + begins("a") + ends("a")).encode(), 3, b"==== test binary without a result: "),
                ((named("a") + ran(1)).encode(), 4, b"==== test binary not accounted for: "),
            ):
                log.write_bytes(arrived)
                self.assertEqual(tsp.main(["order-log", "--log", str(log)]), exit_code)
                self.assertIn(note, log.read_bytes())
                self.assertEqual((Path(td) / "job.log.received").read_bytes(), arrived)

            # A receipt never records a PASS over a log that a reader would misread.
            done = "Remote command finished: exit=0 in 9ms\n"
            for step, text, why in (
                ("test", tsp.order_test_log(named("a") + a + done)[0], None),
                ("test", a + named("a") + done, "do not belong together"),
                ("test", named("a") + ran(1) + done, "do not belong together"),
                ("test", tsp.order_test_log(named("a") + a + named("b") + begins("b") + ends("b") + done)[0],
                 "without a result"),
                ("test-list", a.replace("running 1 tests", "t: test\n1 test, 0 benchmarks") + named("a") + done,
                 "do not belong together"),
            ):
                with self.subTest(step=step, text=text):
                    facts = tsp.recompute_log_facts(text.encode(), step=step, job_label="a")
                    marked, plain = (
                        tsp._check_pass_witness(
                            facts, step=step, job_label="a", exit_code=0,
                            command=["cargo", "test", *option, "-p", "a"],
                        )
                        for option in (["--config", "target.x.runner='scripts/lib/mark_test_binary.sh'"], [])
                    )
                    self.assertTrue(marked is None if why is None else why in str(marked), marked)
                    # A receipt from before the marks stays what it was.
                    self.assertIsNone(plain)

    def test_a_killed_listing_is_repeated_by_its_own_name(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-0hs42-listing-") as td:
            base = Path(td)
            store = base / "receipts"
            run = tsp.init_or_load_run_file(
                store, commit=self.COMMIT, tree=self.TREE, check_script_blob=self.CHECK_BLOB,
                toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
            )
            visit = {
                "job_list": [("alpha", "-p alpha"), ("beta", "-p beta")],
                "receipts_dir": store,
                "step": "cargo_test_lists",
                "extra_env": {
                    "CHECK_COMMIT_HASH": self.COMMIT,
                    "CHECK_TREE_HASH": self.TREE,
                    "CHECK_SCRIPT_BLOB": self.CHECK_BLOB,
                    "CHECK_TOOLCHAIN": self.TOOLCHAIN,
                    "CHECK_TARGET_TRIPLE": self.TRIPLE,
                    "CHECK_RUN_ID": run["active_run_id"],
                },
            }
            killed = (
                "#!/usr/bin/env bash\n"
                f'printf "%s\\n" "$*" >> "{base}/submitted"\n'
                'case "$*" in *"-p beta "*) echo "Remote command finished: exit=137 in 14400000ms"; exit 137 ;; esac\n'
                'printf "one: test\\nRemote command finished: exit=0 in 9ms\\n"\n'
            )
            passes = killed.replace("exit=137 in 14400000ms", "exit=0 in 9ms").replace("exit 137", "echo two: test; exit 0")
            first = _run_test_jobs_visit(base / "v1", fake_rch_body=killed, **visit)
            self.assertIn("FAIL test-list (failed: none; killed: beta;", first["stdout"], first["stderr"])
            self.assertEqual(len((base / "submitted").read_text().splitlines()), 2)
            self.assertIn(
                "FAIL test-list", _run_test_jobs_visit(base / "v2", fake_rch_body=passes, **visit)["stdout"]
            )
            wrong = _run_test_jobs_visit(
                base / "v3", fake_rch_body=passes, **visit,
                rerun_killed_job="test-list.alpha", rerun_killed_reason="not killed",
            )
            self.assertIn("job alpha has status PASS, not KILLED", wrong["stdout"])
            self.assertEqual(len((base / "submitted").read_text().splitlines()), 2)
            again = _run_test_jobs_visit(
                base / "v4", fake_rch_body=passes, **visit,
                rerun_killed_job="test-list.beta", rerun_killed_reason="the worker was full",
            )
            self.assertIn("PASS test-list (2 package listings;", again["stdout"], again["stderr"])
            self.assertEqual(len((base / "submitted").read_text().splitlines()), 3)

            # check.sh names a label that no killed job has, instead of an ordinary visit.
            for label in ("beta", "test-list.alpha", "test-list.betta"):
                with self.subTest(label=label):
                    refused = subprocess.run(
                        ["bash", str(ROOT / "scripts" / "check.sh"), "--receipts-dir", str(store),
                         "--rerun-killed", label, "--reason", "x"],
                        env={**os.environ, "CHECK_LOG_DIR": str(base / "logs"), "CHECK_REPO_ROOT": str(ROOT),
                             "CHECK_FROZEN_REEXEC": self.COMMIT},
                        capture_output=True, text=True, timeout=600,
                    )
                    self.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
                    self.assertIn(f"--rerun-killed {label}: no job of that name was killed", refused.stdout)
            self.assertEqual(
                tsp.main(["receipt-killed", "--store-dir", str(store), "--tree", self.TREE,
                          "--job-label", "test-list.beta"]), 0)

    def test_the_time_limit_is_no_part_of_a_receipts_key(self) -> None:
        command = ["rch", "exec", "--", "cargo", "test", "-p", "fa"]
        keys = {
            tsp.job_command_fingerprint("test", "fa", command, {"RCH_REQUIRE_REMOTE": "1", **limit})
            for limit in ({}, {"RCH_TEST_TIMEOUT_SEC": "7200"}, {"RCH_TEST_TIMEOUT_SEC": "14400"})
        }
        self.assertEqual(len(keys), 1)

    def test_a_moving_checkout_never_changes_the_commit_that_the_jobs_test(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-move-") as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            (repo / "tracked.txt").write_text("v1\n", encoding="utf-8")
            (repo / "scripts").mkdir()
            (repo / "scripts" / "check.sh").write_text("# v1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "c1"], cwd=repo, check=True)
            c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            t1 = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=repo, text=True).strip()
            b1 = subprocess.check_output(["git", "rev-parse", "HEAD:scripts/check.sh"], cwd=repo, text=True).strip()

            receipts = base / "receipts"
            run_data = tsp.init_or_load_run_file(
                receipts,
                commit=c1,
                tree=t1,
                check_script_blob=b1,
                toolchain=self.TOOLCHAIN,
                target_triple=self.TRIPLE,
            )
            jobs = [("j1", "-p j1"), ("j2", "-p j2"), ("j3", "-p j3")]
            argv_log = base / "argv.log"
            state = base / "state"
            state.mkdir()

            # Visit 1: during job 2 of 3, tracked.txt is edited in the checkout AND j3 is refused.
            move_during_v1_rch = (
                "#!/usr/bin/env bash\n"
                f'printf "%s\\n" "$*" >> "{argv_log}"\n'
                'pkg="$(printf "%s" "$*" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                f'visit="$(cat "{state}/visit.txt")"\n'
                f'if [ "$visit" = "1" ] && [ "$pkg" = "j2" ]; then printf "dirty\\n" >> "{repo}/tracked.txt"; fi\n'
                'if [ "$visit" = "1" ] && [ "$pkg" = "j3" ]; then\n'
                '  printf "[RCH] no admissible workers available; refusing local fallback\\n"\n'
                "  exit 103\n"
                "fi\n"
                'printf "Selected worker: w1 at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )
            (state / "visit.txt").write_text("1", encoding="utf-8")
            v1 = _run_test_jobs_visit(
                base / "v1",
                fake_rch_body=move_during_v1_rch,
                job_list=jobs,
                receipts_dir=receipts,
                repo_dir=repo,
                extra_env={
                    "CHECK_COMMIT_HASH": run_data["commit"],
                    "CHECK_TREE_HASH": run_data["tree"],
                    "CHECK_SCRIPT_BLOB": run_data["check_script_blob"],
                    "CHECK_TOOLCHAIN": self.TOOLCHAIN,
                    "CHECK_TARGET_TRIPLE": self.TRIPLE,
                    "CHECK_RUN_ID": run_data["active_run_id"],
                },
            )
            self.assertEqual(v1["rc"], 2, v1["stdout"] + v1["stderr"])

            # Between Visit 1 and Visit 2, commit a NEW commit C2 so HEAD moves away from C1!
            (repo / "tracked.txt").write_text("v2\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked.txt"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "c2"], cwd=repo, check=True)
            c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            self.assertNotEqual(c1, c2)

            # Loading run.json on Visit 2 STILL yields C1 (NEVER HEAD = C2)!
            loaded = tsp.init_or_load_run_file(
                receipts,
                commit=c2,
                tree="e" * 40,
                check_script_blob="f" * 40,
                toolchain=self.TOOLCHAIN,
                target_triple=self.TRIPLE,
            )
            self.assertEqual(loaded["commit"], c1)
            self.assertEqual(loaded["tree"], t1)

            (state / "visit.txt").write_text("2", encoding="utf-8")
            v2 = _run_test_jobs_visit(
                base / "v2",
                fake_rch_body=move_during_v1_rch,
                job_list=jobs,
                receipts_dir=receipts,
                repo_dir=repo,
                extra_env={
                    "CHECK_COMMIT_HASH": loaded["commit"],
                    "CHECK_TREE_HASH": loaded["tree"],
                    "CHECK_SCRIPT_BLOB": loaded["check_script_blob"],
                    "CHECK_TOOLCHAIN": self.TOOLCHAIN,
                    "CHECK_TARGET_TRIPLE": self.TRIPLE,
                    "CHECK_RUN_ID": loaded["active_run_id"],
                },
            )
            self.assertEqual(v2["rc"], 0, v2["stdout"] + v2["stderr"])

            # Every single remote command ran `--base <c1> --clean-overlay --no-overlay`, and every receipt names C1!
            argv_lines = argv_log.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(argv_lines), 3)
            for line in argv_lines:
                self.assertIn(f"--base {c1} --clean-overlay --no-overlay", line)
                self.assertNotIn(c2, line)
            kept = tsp.load_receipts_from_dir(receipts / "receipts" / "test")
            self.assertEqual(sorted(r["job_label"] for r in kept), ["j1", "j2", "j3"])
            for r in kept:
                self.assertEqual(r["commit"], c1)
                self.assertEqual(r["tree"], t1)

            # Non-overlay fallback mode: moving checkout mid-job j2 leaves NO receipt for j2 and ends visit.
            receipts_no_ov = base / "receipts_no_ov"
            no_ov_rch = (
                "#!/usr/bin/env bash\n"
                'pkg="$(printf "%s" "$*" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                f'if [ "$pkg" = "j2" ]; then printf "mutated\\n" >> "{repo}/tracked.txt"; fi\n'
                'printf "Selected worker: w1 at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )
            vm = _run_test_jobs_visit(
                base / "vm",
                fake_rch_body=no_ov_rch,
                job_list=jobs,
                receipts_dir=receipts_no_ov,
                repo_dir=repo,
                no_frozen_overlay=True,
                extra_env={"CHECK_COMMIT_HASH": c2, "CHECK_TREE_HASH": t1},
            )
            self.assertEqual(vm["rc"], 2, vm["stdout"] + vm["stderr"])
            kept_no_ov = tsp.load_receipts_from_dir(receipts_no_ov / "receipts" / "test")
            self.assertEqual([r["job_label"] for r in kept_no_ov], ["j1"])

    def test_a_failure_survives_time_and_a_fresh_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-fail-sticky-") as td:
            base = Path(td)
            store = base / "store"
            old_started = "2026-12-19T00:00:00Z"
            old_finished = "2026-12-19T00:00:10Z"
            r_pass, _ = self._make_receipt(
                store, "alpha", "PASS", test_names=["alpha::t1"],
                started=old_started, finished=old_finished, run_id="run-old",
            )
            r_fail, _ = self._make_receipt(
                store, "beta", "FAIL", test_names=[], failed_names=["beta::t1"],
                started=old_started, finished=old_finished, run_id="run-old",
            )
            r_killed, _ = self._make_receipt(
                store, "gamma", "KILLED", test_names=[],
                started=old_started, finished=old_finished, exit_code=137, run_id="run-old",
            )
            expected = [
                ("alpha", r_pass["command_fingerprint"]),
                ("beta", r_fail["command_fingerprint"]),
                ("gamma", r_killed["command_fingerprint"]),
            ]
            logs_dir = tsp.receipts_store_root(store) / "logs"

            # 1. 73 hours later: PASS expired, FAIL NEVER expires -> verdict stays FAIL!
            later_73h = tsp.parse_utc_iso("2026-12-22T01:01:00Z")
            merged_73h = tsp.merge_job_receipts(
                [r_pass, r_fail, r_killed],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                now=later_73h,
            )
            self.assertEqual(merged_73h["status"], "FAIL")
            self.assertEqual(merged_73h["failed_jobs"], ["beta"])
            self.assertEqual(merged_73h["killed_jobs"], ["gamma"])
            self.assertIn("alpha", merged_73h["stale_jobs"])

            # 2. FAIL beside a `--rerun-killed` PASS of ANOTHER job (`gamma`) -> verdict STILL FAIL!
            r_gamma_repeat, _ = self._make_receipt(
                store, "gamma", "PASS", test_names=["gamma::t1"],
                started="2026-12-22T00:50:00Z", finished="2026-12-22T00:55:00Z",
                run_id="run-new",
                repeats_killed=[r_killed["receipt_digest"]],
                rerun_reason="worker disk cleared",
            )
            r_alpha_new, _ = self._make_receipt(
                store, "alpha", "PASS", test_names=["alpha::t1"],
                started="2026-12-22T00:50:00Z", finished="2026-12-22T00:55:00Z",
                run_id="run-new",
            )
            merged_beside_rerun = tsp.merge_job_receipts(
                [r_alpha_new, r_fail, r_killed, r_gamma_repeat],
                logs_dir=logs_dir,
                expected_jobs=expected,
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                active_run_id="run-new",
                now=later_73h,
            )
            self.assertEqual(merged_beside_rerun["status"], "FAIL")
            self.assertEqual(merged_beside_rerun["failed_jobs"], ["beta"])
            self.assertEqual(merged_beside_rerun["killed_jobs"], [])

            # 3. End-to-end `--fresh` run (new run_id): ignores old PASS (re-runs alpha), keeps old FAIL
            #    without repeating beta, and stays FAIL (exit 1)!
            receipts = base / "e2e_receipts"
            run1 = tsp.init_or_load_run_file(
                receipts, commit=self.COMMIT, tree=self.TREE, check_script_blob=self.CHECK_BLOB,
                toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
            )
            jobs = [("alpha", "-p alpha"), ("beta", "-p beta")]
            submitted_log = base / "fresh_submitted.log"
            fail_once_rch = (
                "#!/usr/bin/env bash\n"
                'pkg="$(printf "%s" "$*" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                f'printf "%s\\n" "$pkg" >> "{submitted_log}"\n'
                'if [ "$pkg" = "beta" ]; then\n'
                '  printf "Selected worker: w1 at u@h\\nrunning 1 test\\ntest beta::t1 ... FAILED\\n\\n'
                'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=101 in 9ms\\n"\n'
                "  exit 101\n"
                "fi\n"
                'printf "Selected worker: w1 at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )
            v_fail = _run_test_jobs_visit(
                base / "v_fail", fake_rch_body=fail_once_rch, job_list=jobs, receipts_dir=receipts,
                extra_env={
                    "CHECK_COMMIT_HASH": self.COMMIT, "CHECK_TREE_HASH": self.TREE,
                    "CHECK_SCRIPT_BLOB": self.CHECK_BLOB, "CHECK_TOOLCHAIN": self.TOOLCHAIN,
                    "CHECK_TARGET_TRIPLE": self.TRIPLE, "CHECK_RUN_ID": run1["active_run_id"],
                },
            )
            self.assertEqual(v_fail["rc"], 1)

            run2 = tsp.init_or_load_run_file(
                receipts, commit=self.COMMIT, tree=self.TREE, check_script_blob=self.CHECK_BLOB,
                toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE, fresh=True,
            )
            self.assertNotEqual(run1["active_run_id"], run2["active_run_id"])
            submitted_log.write_text("", encoding="utf-8")

            all_pass_rch = (
                "#!/usr/bin/env bash\n"
                'pkg="$(printf "%s" "$*" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                f'printf "%s\\n" "$pkg" >> "{submitted_log}"\n'
                'printf "Selected worker: w2 at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )
            v_fresh = _run_test_jobs_visit(
                base / "v_fresh",
                fake_rch_body=all_pass_rch,
                job_list=jobs,
                receipts_dir=receipts,
                fresh=True,
                extra_env={
                    "CHECK_COMMIT_HASH": self.COMMIT, "CHECK_TREE_HASH": self.TREE,
                    "CHECK_SCRIPT_BLOB": self.CHECK_BLOB, "CHECK_TOOLCHAIN": self.TOOLCHAIN,
                    "CHECK_TARGET_TRIPLE": self.TRIPLE, "CHECK_RUN_ID": run2["active_run_id"],
                },
            )
            self.assertEqual(v_fresh["rc"], 1, v_fresh["stdout"] + v_fresh["stderr"])
            self.assertEqual(v_fresh["verdict"]["status"], "FAIL")
            self.assertIn("jobs failed: beta", v_fresh["stdout"])
            # `--fresh` ignored alpha's old PASS and re-ran alpha, while keeping beta's FAIL without retrying beta.
            self.assertEqual(submitted_log.read_text(encoding="utf-8").splitlines(), ["alpha"])

    def test_a_killed_job_passes_only_after_a_named_repeat_with_a_reason(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-killed-") as td:
            base = Path(td)
            receipts = base / "receipts"
            run = tsp.init_or_load_run_file(
                receipts, commit=self.COMMIT, tree=self.TREE, check_script_blob=self.CHECK_BLOB,
                toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
            )
            common_env = {
                "CHECK_COMMIT_HASH": self.COMMIT,
                "CHECK_TREE_HASH": self.TREE,
                "CHECK_SCRIPT_BLOB": self.CHECK_BLOB,
                "CHECK_TOOLCHAIN": self.TOOLCHAIN,
                "CHECK_TARGET_TRIPLE": self.TRIPLE,
                "CHECK_RUN_ID": run["active_run_id"],
            }
            jobs = [("alpha", "-p alpha"), ("beta", "-p beta"), ("gamma", "-p gamma")]

            # Visit 1: alpha PASS, beta KILLED (exit 137 cap kill), gamma KILLED ("No space left on device").
            state = base / "state"
            state.mkdir()
            kill_rch = (
                "#!/usr/bin/env bash\n"
                f'STATE="{state}"\n'
                'pkg="$(printf "%s" "$*" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                'printf "%s\\n" "$pkg" >> "$STATE/submitted.log"\n'
                'mode="$(cat "$STATE/mode.txt")"\n'
                'if [ "$mode" = "kill" ] && [ "$pkg" = "beta" ]; then\n'
                '  printf "Selected worker: w1 at u@h\\nrunning 1 test\\nRemote command finished: exit=137 in 1800000ms\\n"\n'
                "  exit 137\n"
                "fi\n"
                'if [ "$mode" = "kill" ] && [ "$pkg" = "gamma" ]; then\n'
                '  printf "Selected worker: w2 at u@h\\nerror: No space left on device (os error 28)\\nRemote command finished: exit=101 in 5000ms\\n"\n'
                "  exit 101\n"
                "fi\n"
                'printf "Selected worker: w3 at u@h\\nrunning 1 test\\ntest %s::t1 ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )
            (state / "mode.txt").write_text("kill", encoding="utf-8")
            v1 = _run_test_jobs_visit(
                base / "v1", fake_rch_body=kill_rch, job_list=jobs, receipts_dir=receipts, extra_env=common_env
            )
            self.assertEqual(v1["rc"], 1, v1["stdout"] + v1["stderr"])
            self.assertEqual(v1["verdict"]["status"], "FAIL")
            self.assertIn("killed=2", v1["test_log"])

            # Visit 2 without --rerun-killed: KILLED jobs are NEVER repeated automatically; verdict stays FAIL!
            (state / "mode.txt").write_text("pass", encoding="utf-8")
            (state / "submitted.log").write_text("", encoding="utf-8")
            v2 = _run_test_jobs_visit(
                base / "v2", fake_rch_body=kill_rch, job_list=jobs, receipts_dir=receipts, extra_env=common_env
            )
            self.assertEqual(v2["rc"], 1)
            self.assertEqual((state / "submitted.log").read_text(encoding="utf-8").splitlines(), [])

            # Repeating beta with a named reason clears beta, but gamma is still KILLED -> verdict STILL FAIL!
            v3 = _run_test_jobs_visit(
                base / "v3",
                fake_rch_body=kill_rch,
                job_list=jobs,
                receipts_dir=receipts,
                extra_env=common_env,
                rerun_killed_job="beta",
                rerun_killed_reason="worker cap kill was transient load",
            )
            self.assertEqual(v3["rc"], 1, v3["stdout"] + v3["stderr"])
            self.assertEqual((state / "submitted.log").read_text(encoding="utf-8").splitlines(), ["beta"])

            # Repeating gamma with a named reason clears gamma -> NOW verdict is PASS!
            (state / "submitted.log").write_text("", encoding="utf-8")
            v4 = _run_test_jobs_visit(
                base / "v4",
                fake_rch_body=kill_rch,
                job_list=jobs,
                receipts_dir=receipts,
                extra_env=common_env,
                rerun_killed_job="gamma",
                rerun_killed_reason="worker w2 disk freed after cleanup",
            )
            self.assertEqual(v4["rc"], 0, v4["stdout"] + v4["stderr"])
            self.assertEqual(v4["verdict"]["status"], "PASS")
            self.assertEqual((state / "submitted.log").read_text(encoding="utf-8").splitlines(), ["gamma"])

            # Verify independent directory check prints BOTH old KILLED and new PASS receipts + reasons!
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(ROOT / "scripts" / "test_shard_plan.py"),
                    "receipt-verify-dir",
                    "--receipts-root", str(receipts),
                    "--commit", self.COMMIT,
                    "--tree", self.TREE,
                    "--toolchain", self.TOOLCHAIN,
                    "--target-triple", self.TRIPLE,
                    "--check-script-blob", self.CHECK_BLOB,
                ],
                capture_output=True, text=True, check=True,
            )
            verified = json.loads(proc.stdout)
            self.assertEqual(verified["status"], "PASS", verified)
            rep_by_job = {item["job_label"]: item for item in verified["repeated_killed"]}
            self.assertEqual(set(rep_by_job), {"beta", "gamma"})
            self.assertEqual(rep_by_job["beta"]["reason"], "worker cap kill was transient load")
            self.assertEqual(rep_by_job["gamma"]["reason"], "worker w2 disk freed after cleanup")
            self.assertNotEqual(rep_by_job["beta"]["killed_receipt"], rep_by_job["beta"]["pass_receipt"])

            # Refusal check: building a PASS receipt with repeats_killed but empty reason must raise!
            with self.assertRaises(ValueError):
                self._make_receipt(
                    receipts, "beta", "PASS", test_names=["beta::t1"],
                    repeats_killed=[rep_by_job["beta"]["killed_receipt"]],
                    rerun_reason="   ",
                )

            # Job killed TWICE passes after ONE repeat naming BOTH kills, and `--fresh` afterwards
            # runs it again WITHOUT bringing the kills back!
            store2 = base / "store_double_kill"
            k1, _ = self._make_receipt(
                store2, "delta", "KILLED", test_names=[], worker="w1",
                started="2026-12-22T08:00:00Z", finished="2026-12-22T08:01:00Z",
                exit_code=137, run_id="run-1",
            )
            k2, _ = self._make_receipt(
                store2, "delta", "KILLED", test_names=[], worker="w2",
                started="2026-12-22T08:02:00Z", finished="2026-12-22T08:03:00Z",
                exit_code=137, run_id="run-1",
            )
            p_repeat_both, _ = self._make_receipt(
                store2, "delta", "PASS", test_names=["delta::t1"], worker="w3",
                started="2026-12-22T08:04:00Z", finished="2026-12-22T08:05:00Z",
                run_id="run-1",
                repeats_killed=[k1["receipt_digest"], k2["receipt_digest"]],
                rerun_reason="both workers recovered",
            )
            logs2 = tsp.receipts_store_root(store2) / "logs"
            exp2 = [("delta", p_repeat_both["command_fingerprint"])]
            now2 = tsp.parse_utc_iso("2026-12-22T09:00:00Z")

            # After one repeat naming both kills -> PASS, printing BOTH kills in repeated_killed.
            ok_double = tsp.merge_job_receipts(
                [k1, k2, p_repeat_both],
                logs_dir=logs2, expected_jobs=exp2,
                expected_commit=self.COMMIT, expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN, expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB, active_run_id="run-1", now=now2,
            )
            self.assertEqual(ok_double["status"], "PASS", ok_double)
            self.assertEqual(
                {item["killed_receipt"] for item in ok_double["repeated_killed"]},
                {k1["receipt_digest"], k2["receipt_digest"]},
            )

            # `--fresh` (run-2) ignores run-1's PASS as a pass of run-2 (so delta is MISSING -> re-runs),
            # while STILL honoring run-1's repeat so the two kills do NOT come back!
            after_fresh = tsp.merge_job_receipts(
                [k1, k2, p_repeat_both],
                logs_dir=logs2, expected_jobs=exp2,
                expected_commit=self.COMMIT, expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN, expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB, active_run_id="run-2", now=now2,
            )
            self.assertEqual(after_fresh["status"], "UNRUN", after_fresh)
            self.assertEqual(after_fresh["killed_jobs"], [])
            self.assertEqual(after_fresh["missing_jobs"], ["delta"])

    def test_a_seen_failure_is_kept_when_the_wrapper_is_unsettled_or_the_settings_change(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-edge-") as td:
            base = Path(td)
            store = base / "store"
            logs_dir = tsp.receipts_store_root(store) / "logs"
            now = tsp.parse_utc_iso("2026-12-22T09:00:00Z")

            # 1. Unsettled wrapper with finished failure leaves a FAIL receipt (KILLED for 137);
            #    unsettled without a finished exit leaves none; unsettled PASS leaves none.
            unsettled_fail_log = (
                "Selected worker: w1 at u@h\n"
                "running 1 test\n"
                "test alpha::t1 ... FAILED\n"
                "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
                "Remote command finished: exit=101 in 9ms\n"
                "RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held\n"
            ).encode("utf-8")
            rec_uf, _ = self._make_receipt(
                store, "alpha", "FAIL", test_names=[], exit_code=101, raw_log=unsettled_fail_log,
            )
            res_uf = tsp.merge_job_receipts(
                [rec_uf], logs_dir=logs_dir, expected_jobs=[("alpha", rec_uf["command_fingerprint"])],
                expected_commit=self.COMMIT, expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN, expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB, now=now,
            )
            self.assertEqual(res_uf["status"], "FAIL")
            self.assertEqual(res_uf["failed_jobs"], ["alpha"])

            unsettled_no_exit = (
                "Selected worker: w1 at u@h\n"
                "RCH_SCOPED_COMPLETION_UNCONFIRMED\n"
            ).encode("utf-8")
            with self.assertRaises(ValueError):
                self._make_receipt(
                    store, "alpha", "FAIL", test_names=[], exit_code=1, raw_log=unsettled_no_exit,
                )

            # 2. Inverted runs that are as expected leave NO receipt with an unsettled wrapper
            #    (neither PASS nor FAIL); a wrong one leaves FAIL.
            unsettled = b"RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held\n"
            for status in ("PASS", "FAIL"):
                with self.assertRaises(ValueError):
                    self._inversions_receipt(status, _make_inversions_log(["case_x", "case_y"]) + unsettled)
            wrong = _make_inversions_log(["case_x", "case_y"], failing={"case_x": ["case_y"]})
            self.assertEqual(
                self._inversions_receipt("FAIL", wrong + unsettled, exit_code=101)["status"], "FAIL"
            )

            # 3. A `.doc` job with 0 tests passes, and a `test` step with 0 passed tests in all does NOT!
            zero_doc_log = (
                "Selected worker: w1 at u@h\n"
                "running 0 tests\n"
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
                "Remote command finished: exit=0 in 5ms\n"
            ).encode("utf-8")
            r_doc, _ = self._make_receipt(
                store, "fa-cli.doc", "PASS", test_names=[], exit_code=0, raw_log=zero_doc_log,
            )
            r_lib, _ = self._make_receipt(
                store, "fa-cli.lib", "PASS", test_names=["fa_cli::smoke"], exit_code=0,
            )
            # Only 0-test `.doc` job in the whole step -> UNRUN (step needs >0 total passed tests!).
            only_zero = tsp.merge_job_receipts(
                [r_doc], logs_dir=logs_dir, expected_jobs=[("fa-cli.doc", r_doc["command_fingerprint"])],
                expected_commit=self.COMMIT, expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN, expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB, now=now,
            )
            self.assertEqual(only_zero["status"], "UNRUN")
            self.assertTrue(any("0 passed tests" in e for e in only_zero["errors"]))
            # Combined with a positive-count job -> PASS (the 0-test `.doc` job passes cleanly!).
            with_lib = tsp.merge_job_receipts(
                [r_doc, r_lib], logs_dir=logs_dir,
                expected_jobs=[
                    ("fa-cli.doc", r_doc["command_fingerprint"]),
                    ("fa-cli.lib", r_lib["command_fingerprint"]),
                ],
                expected_commit=self.COMMIT, expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN, expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB, now=now,
            )
            self.assertEqual(with_lib["status"], "PASS", with_lib)

            # 4. A visit 73 hours after the first visit refuses and says to start a new run.
            run_dir = base / "run_73h"
            t0 = tsp.parse_utc_iso("2026-12-19T00:00:00Z")
            tsp.init_or_load_run_file(
                run_dir, commit=self.COMMIT, tree=self.TREE, check_script_blob=self.CHECK_BLOB,
                toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE, now=t0,
            )
            with self.assertRaises(ValueError) as ctx:
                tsp.init_or_load_run_file(
                    run_dir, commit=self.COMMIT, tree=self.TREE, check_script_blob=self.CHECK_BLOB,
                    toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
                    now=tsp.parse_utc_iso("2026-12-22T01:01:00Z"),
                )
            self.assertIn("start a new run", str(ctx.exception))

            # 5. A failed test that prints "No space left on device" in test stdout is FAIL, NOT KILLED;
            #    worker/compiler "No space left on device" outside test output IS KILLED.
            enospc_in_test = (
                "Selected worker: w1 at u@h\n"
                "running 1 test\n"
                "test storage::enospc_handles_full_disk ... FAILED\n"
                "failures:\n"
                "---- storage::enospc_handles_full_disk stdout ----\n"
                "simulated error: No space left on device (os error 28)\n"
                "failures:\n"
                "    storage::enospc_handles_full_disk\n"
                "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
                "Remote command finished: exit=101 in 9ms\n"
            ).encode("utf-8")
            self.assertFalse(tsp.is_killed_run(101, enospc_in_test))
            with self.assertRaises(ValueError):
                self._make_receipt(
                    store, "storage_test", "KILLED", test_names=[], exit_code=101, raw_log=enospc_in_test,
                )
            enospc_worker = (
                "Selected worker: w1 at u@h\n"
                "error: failed to write `/tmp/target/debug/lib.rlib`: No space left on device (os error 28)\n"
                "Remote command finished: exit=101 in 9ms\n"
            ).encode("utf-8")
            self.assertTrue(tsp.is_killed_run(101, enospc_worker))

            # 6. A failure recorded with another CHECK_JOBS value, or another day for `reachability`,
            #    STILL counts as FAIL; and worker / reachability date changes do not invalidate PASS!
            cmd_j1 = ["rch", "exec", "--", "cargo", "test", "-j", "1", "-p", "zeta"]
            cmd_j4 = ["rch", "exec", "--", "cargo", "test", "-j", "4", "-p", "zeta"]
            env_w1 = {"CARGO_TERM_COLOR": "never", "RCH_WORKER": "w1"}
            env_w2 = {"CARGO_TERM_COLOR": "never", "RCH_WORKER": "w2"}
            # Worker is NOT in the PASS key!
            self.assertEqual(
                tsp.job_command_fingerprint("test", "zeta", cmd_j1, env_w1),
                tsp.job_command_fingerprint("test", "zeta", cmd_j1, env_w2),
            )
            fail_j1_log = _make_job_log([], failed_names=["zeta::boom"], worker="w1", exit_code=101)
            rec_fail_j1 = tsp.build_job_receipt(
                step="test", job_label="zeta", status="FAIL",
                commit=self.COMMIT, tree=self.TREE, command=cmd_j1, rch_env=env_w1,
                check_script_blob=self.CHECK_BLOB, toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
                started="2026-12-22T08:00:00Z", finished="2026-12-22T08:00:10Z",
                duration_secs=10, exit_code=101, log_bytes=fail_j1_log, worker="w1",
            )
            tsp.write_job_receipt(store, rec_fail_j1, fail_j1_log)
            # Expected job now runs with -j 4 on w2, yet the -j 1 FAIL STILL counts!
            fp_j4 = tsp.job_command_fingerprint("test", "zeta", cmd_j4, env_w2)
            merged_j4 = tsp.merge_job_receipts(
                [rec_fail_j1], logs_dir=logs_dir, expected_jobs=[("zeta", fp_j4)],
                expected_commit=self.COMMIT, expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN, expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB, now=now,
            )
            self.assertEqual(merged_j4["status"], "FAIL")
            self.assertEqual(merged_j4["failed_jobs"], ["zeta"])

            # Reachability `--today` date is excluded from the key AND failure on another day still counts!
            reach_day1 = ["rch", "exec", "--", "cargo", "run", "-p", "xtask", "--", "reachability", "--today", "2026-12-21"]
            reach_day2 = ["rch", "exec", "--", "cargo", "run", "-p", "xtask", "--", "reachability", "--today", "2026-12-22"]
            self.assertEqual(
                tsp.job_command_fingerprint("reachability", "reachability", reach_day1, env_w1),
                tsp.job_command_fingerprint("reachability", "reachability", reach_day2, env_w2),
            )
            reach_fail_log = b"Selected worker: w1 at u@h\nFAIL unwired row expired\nRemote command finished: exit=1 in 9ms\n"
            rec_reach_fail = tsp.build_job_receipt(
                step="reachability", job_label="reachability", status="FAIL",
                commit=self.COMMIT, tree=self.TREE, command=reach_day1, rch_env=env_w1,
                check_script_blob=self.CHECK_BLOB, toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
                started="2026-12-21T23:59:00Z", finished="2026-12-21T23:59:10Z",
                duration_secs=10, exit_code=1, log_bytes=reach_fail_log, worker="w1",
            )
            tsp.write_job_receipt(store, rec_reach_fail, reach_fail_log)
            merged_reach = tsp.merge_job_receipts(
                [rec_reach_fail], logs_dir=logs_dir,
                expected_jobs=[("reachability", tsp.job_command_fingerprint("reachability", "reachability", reach_day2, env_w2))],
                expected_commit=self.COMMIT, expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN, expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB, step="reachability", now=now,
            )
            self.assertEqual(merged_reach["status"], "FAIL")
            self.assertEqual(merged_reach["failed_jobs"], ["reachability"])

    def test_every_order_of_receipt_events_keeps_the_verdict_rules(self) -> None:
        """Exhaustive small-model check of all orders of up to 7 receipt events across 2 directories.

        Events: pass, fail, kill, unsettled_fail, repeat_kill, advance_73h, fresh, merge.
        Proves all 3 properties on the clean ruleset AND proves 7 planted faults are each caught.
        """
        from collections import deque

        def evaluate_dir(dir_state: tuple[int, int, int, int, int, int], *, fault: str | None = None) -> str:
            # Tuple: (has_fail, fail_age_old, open_kills_mask, repeated_kills_mask, pass_mask, cur_run)
            # open_kills_mask: bitmask of kill ids (up to 2 kills: 0b01, 0b10)
            # repeated_kills_mask: bitmask of kill ids answered by a named repeat PASS
            # pass_mask: bitmask of runs with a non-expired PASS (bit 0 = run 0, bit 1 = run 1)
            has_fail, fail_old, kills, rep_kills, pass_runs, cur_run = dir_state
            effective_fail = has_fail and not (fault == "fail_expires_73h" and fail_old)
            if effective_fail:
                return "FAIL"
            open_kills = kills & ~rep_kills
            if open_kills:
                if fault == "kill_passes_without_repeat" and (pass_runs & (1 << cur_run)):
                    return "PASS"
                return "KILLED"
            if pass_runs & (1 << cur_run):
                return "PASS"
            return "UNRUN"

        def apply_event(
            state: tuple[tuple[int, int, int, int, int, int], tuple[int, int, int, int, int, int], int],
            event: str,
            *,
            fault: str | None = None,
        ) -> tuple[tuple[int, int, int, int, int, int], tuple[int, int, int, int, int, int], int]:
            d0, d1, seen_fail = state

            def on_dir(d: tuple[int, int, int, int, int, int], ev: str) -> tuple[int, int, int, int, int, int]:
                has_fail, fail_old, kills, rep_kills, pass_runs, cur_run = d
                if ev == "pass":
                    pass_runs |= 1 << cur_run
                elif ev == "fail":
                    has_fail = 1
                    fail_old = 0
                elif ev == "unsettled_fail":
                    if fault != "unsettled_fail_dropped":
                        has_fail = 1
                        fail_old = 0
                elif ev == "kill":
                    if not (kills & 1):
                        kills |= 1
                    elif not (kills & 2):
                        kills |= 2
                elif ev == "repeat_kill":
                    open_k = kills & ~rep_kills
                    if fault == "fail_overridden_by_repeat" and has_fail:
                        has_fail = 0
                        pass_runs |= 1 << cur_run
                    elif open_k:
                        if fault == "repeat_only_first_kill":
                            lowest = open_k & -open_k
                            rep_kills |= lowest
                        else:
                            rep_kills |= open_k
                        pass_runs |= 1 << cur_run
                elif ev == "advance_73h":
                    pass_runs = 0
                    if has_fail:
                        fail_old = 1
                elif ev == "fresh":
                    cur_run = 1
                    if fault == "fresh_clears_fail":
                        has_fail = 0
                    if fault == "fresh_revives_kill":
                        rep_kills = 0
                return (has_fail, fail_old, kills, rep_kills, pass_runs, cur_run)

            if event == "merge":
                m_fail = d0[0] | d1[0]
                m_fail_old = (d0[1] & d1[1]) if (d0[0] and d1[0]) else (d0[1] if d0[0] else d1[1])
                m_kills = d0[2] | d1[2]
                m_rep = d0[3] | d1[3]
                m_pass = d0[4] | d1[4]
                m_run = max(d0[5], d1[5])
                merged = (m_fail, m_fail_old, m_kills, m_rep, m_pass, m_run)
                return (merged, merged, seen_fail)

            target_idx = 0 if event.startswith("a:") else 1
            ev = event[2:]
            new_seen_fail = seen_fail | (1 if ev in ("fail", "unsettled_fail") else 0)
            if target_idx == 0:
                return (on_dir(d0, ev), d1, new_seen_fail)
            return (d0, on_dir(d1, ev), new_seen_fail)

        def run_model(*, fault: str | None = None, max_depth: int = 7) -> tuple[int, list[str]]:
            events = [
                "a:pass", "a:fail", "a:kill", "a:unsettled_fail", "a:repeat_kill", "a:advance_73h", "a:fresh",
                "b:pass", "b:kill", "b:repeat_kill",
                "merge",
            ]
            empty_dir = (0, 0, 0, 0, 0, 0)
            init = (empty_dir, empty_dir, 0)
            visited: dict[tuple, int] = {init: 0}
            queue = deque([(init, 0)])
            violations: list[str] = []

            while queue:
                st, depth = queue.popleft()
                d0, d1, seen_fail = st
                # Check properties after merging both directories (a verdict note is made from one merged dir).
                merged_st = apply_event(st, "merge", fault=fault)
                m = merged_st[0]
                verdict = evaluate_dir(m, fault=fault)

                # Property 1: Once merged, a seen failure NEVER ends as PASS.
                if seen_fail and verdict == "PASS":
                    violations.append(f"seen_fail_became_PASS: state={st} merged={m}")
                    break

                # Property 2: A KILLED never passes without a named repeat covering every open kill.
                if (m[2] & ~m[3]) and verdict == "PASS":
                    violations.append(f"unrepeated_kill_became_PASS: state={st} merged={m}")
                    break

                # Property 3: Without a seen failure, PASS is reachable from the merged state via
                # at most ONE repeat_kill (if killed) + pass (if needed), and fresh does not revive kills.
                if not seen_fail:
                    after_recover = merged_st
                    if m[2] & ~m[3]:
                        after_recover = apply_event(after_recover, "a:repeat_kill", fault=fault)
                    if evaluate_dir(after_recover[0], fault=fault) != "PASS":
                        after_recover = apply_event(after_recover, "a:pass", fault=fault)
                    if evaluate_dir(after_recover[0], fault=fault) != "PASS":
                        violations.append(f"no_fail_cannot_reach_PASS: state={st} merged={m}")
                        break
                    # If all kills were already answered (open_kills == 0), --fresh must yield UNRUN, NOT KILLED!
                    if m[2] and not (m[2] & ~m[3]):
                        after_fresh = apply_event(merged_st, "a:fresh", fault=fault)
                        if evaluate_dir(after_fresh[0], fault=fault) == "KILLED":
                            violations.append(f"fresh_revived_answered_kill: state={st} merged={m}")
                            break

                if depth < max_depth:
                    for ev in events:
                        nxt = apply_event(st, ev, fault=fault)
                        if nxt not in visited:
                            visited[nxt] = depth + 1
                            queue.append((nxt, depth + 1))

            return len(visited), violations

        clean_states, clean_violations = run_model(fault=None, max_depth=7)
        self.assertGreater(clean_states, 500)
        self.assertEqual(clean_violations, [], f"clean model violated invariant: {clean_violations}")

        # Every single one of the 7 planted faults MUST be caught by the model!
        planted_faults = [
            "fail_expires_73h",
            "fresh_clears_fail",
            "unsettled_fail_dropped",
            "kill_passes_without_repeat",
            "repeat_only_first_kill",
            "fresh_revives_kill",
            "fail_overridden_by_repeat",
        ]
        for fault in planted_faults:
            _, viols = run_model(fault=fault, max_depth=7)
            self.assertTrue(viols, f"planted fault `{fault}` escaped the receipt event model!")

    INVERSIONS_COMMAND = [
        "rch", "exec", "--base", COMMIT, "--clean-overlay", "--no-overlay", "--", "cargo", "test", "-j", "2",
        "--config", "target.x86_64-unknown-linux-gnu.runner='scripts/lib/invert_each_test.sh'",
        "--locked", "-p", "fa-conformance", "--test", "substrate", "--no-fail-fast",
    ]

    def _inversions_receipt(self, status: str, log: bytes, exit_code: int = 0) -> dict:
        return tsp.build_job_receipt(
            step="conformance-mutation", job_label="inversions", status=status,
            commit=self.COMMIT, tree=self.TREE, command=self.INVERSIONS_COMMAND, rch_env={},
            check_script_blob=self.CHECK_BLOB, toolchain=self.TOOLCHAIN, target_triple=self.TRIPLE,
            started="2026-12-22T08:00:00Z", finished="2026-12-22T08:00:10Z",
            duration_secs=10, exit_code=exit_code, log_bytes=log, worker="w1",
        )

    def test_the_one_receipt_of_the_inversions_needs_every_run_complete_and_right(self) -> None:
        names = ["alpha", "nested::beta", "nested::gamma"]
        good = _make_inversions_log(names)
        with tempfile.TemporaryDirectory(prefix="fa-yuc4-") as td:
            store = Path(td) / "store"
            receipt = self._inversions_receipt("PASS", good)
            tsp.write_job_receipt(store, receipt, good)
            merged = tsp.merge_job_receipts(
                [receipt],
                logs_dir=tsp.receipts_store_root(store) / "logs",
                expected_jobs=[("inversions", receipt["command_fingerprint"])],
                expected_commit=self.COMMIT,
                expected_tree=self.TREE,
                expected_toolchain=self.TOOLCHAIN,
                expected_target_triple=self.TRIPLE,
                expected_check_blob=self.CHECK_BLOB,
                step="conformance-mutation",
                now=tsp.parse_utc_iso("2026-12-22T08:30:00Z"),
            )
            self.assertEqual(merged["status"], "PASS", merged)

        # Not one line of the log can go missing, or come twice, without the PASS going too.
        lines = good.decode().splitlines(keepends=True)
        for at, line in enumerate(lines):
            if line.startswith(("Selected worker", "running ")) or not line.strip():
                continue
            for changed in (lines[:at] + lines[at + 1:], lines[:at] + [line] + lines[at:]):
                with self.subTest(line=line, copies=len(changed) - len(lines)), self.assertRaises(ValueError):
                    self._inversions_receipt("PASS", "".join(changed).encode())

        for wrong in (
            {"alpha": []},  # the inverted test still passes
            {"alpha": ["nested::beta"]},  # another one fails in its place
            {"alpha": ["alpha", "nested::beta"]},  # or beside it
            {"": ["nested::beta"]},  # the suite is not green as it is
        ):
            log = _make_inversions_log(names, failing=wrong)
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self._inversions_receipt("PASS", log)
            verdicts = {subject: verdict for verdict, subject, _ in tsp.judge_inversions(log.decode())}
            self.assertEqual([s for s, v in verdicts.items() if v == "FAIL"], [next(iter(wrong)) or "baseline"])
        with self.assertRaises(ValueError):
            self._inversions_receipt("PASS", good.replace(b"finished: exit=0", b"finished: exit=101"), 101)
        with self.assertRaises(ValueError):
            self._inversions_receipt("PASS", _make_job_log(names))  # started without the runner

    def test_the_conformance_step_keeps_reuses_and_repeats_its_receipt_by_the_rules(self) -> None:
        good = _make_inversions_log(["alpha", "beta"])
        wrong = _make_inversions_log(["alpha", "beta"], failing={"alpha": []})
        with tempfile.TemporaryDirectory(prefix="fa-yuc4-step-") as td:
            base = Path(td)
            repo, answers = base / "repo", base / "answers"
            for rel in ("conformance_mutation.sh", "test_shard_plan.py", "lib/gate_verdict.sh"):
                (repo / "scripts" / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / "scripts" / rel).write_bytes((ROOT / "scripts" / rel).read_bytes())
            (repo / "crates/fa-conformance/tests").mkdir(parents=True)
            (repo / "crates/fa-conformance/tests/substrate.rs").write_text("// read by the stand-in only\n")
            for command in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
                subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *command],
                    cwd=repo, check=True, capture_output=True,
                )
            (base / "bin").mkdir()
            rch = base / "bin/rch"
            rch.write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> "{base}/calls"\n'
                # A path named in `block` turns into a folder while the job runs.
                f'[ ! -f "{answers}/block" ] || mkdir -p "$(cat "{answers}/block")"\n'
                f'cat "{answers}/log"; exit "$(cat "{answers}/exit")"\n'
            )
            rch.chmod(0o755)
            answers.mkdir()

            def visit(store: str, log: bytes, exit_code: int, want: tuple[int, int], **env: str) -> str:
                """One gate visit; `want` is the step's exit code and how often it asks rch."""
                (answers / "log").write_bytes(log)
                (answers / "exit").write_text(str(exit_code))
                (base / "calls").write_text("")
                done = subprocess.run(
                    ["bash", str(repo / "scripts/conformance_mutation.sh")],
                    cwd=repo, capture_output=True, text=True,
                    env=dict(
                        {k: v for k, v in os.environ.items() if not k.startswith(("CHECK_", "RCH_"))},
                        PATH=f"{base / 'bin'}:{os.environ['PATH']}", CHECK_JOB_RECEIPTS_DIR=str(base / store),
                        CHECK_TOOLCHAIN=self.TOOLCHAIN, CHECK_TARGET_TRIPLE=self.TRIPLE,
                        CHECK_SCRIPT_BLOB=self.CHECK_BLOB, **env,
                    ),
                )
                asked = len((base / "calls").read_text().splitlines())
                self.assertEqual((done.returncode, asked), want, done.stdout + done.stderr)
                return done.stdout

            # A judge that crashes exits 1, like one that found a kept failure. It is no verdict.
            said = visit("a", good, 0, (2, 0))
            self.assertIn("the kept receipts could not be read", said)
            (repo / "scripts/crate_verdicts.py").write_bytes((ROOT / "scripts/crate_verdicts.py").read_bytes())

            # A refusal is asked again, three times. A pass is kept.
            visit("a", b"[RCH] remote required; refusing local fallback\n", 103, (2, 3))
            visit("a", good, 0, (0, 1))
            self.assertIn("--clean-overlay --no-overlay -- cargo test", (base / "calls").read_text())
            said = visit("a", wrong, 101, (0, 0))
            self.assertIn("PASS beta — inverted, and exactly it failed; all other tests passed (reused job receipt)", said)

            # A failure is never repeated, not even by name.
            repeat = {"CHECK_RERUN_KILLED_JOB": "inversions", "CHECK_RERUN_KILLED_REASON": "the worker was restarted"}
            visit("b", wrong, 101, (1, 1))
            visit("b", good, 0, (1, 0))
            visit("b", good, 0, (1, 0), **repeat)

            # A kill is repeated only by name, and the repeat answers it.
            visit("c", good, 137, (1, 1))
            visit("c", good, 0, (1, 0))
            visit("c", good, 0, (0, 1), **repeat)
            visit("c", wrong, 101, (0, 0))

            # So is the kill of one of its runs, after which the others went on. Beside a
            # failure, or after a wrong result of its own, it is not: the job has failed.
            def kill(log: bytes, what: str, seen: str = "") -> bytes:
                start = log.index(f"==== {what} begins\n".encode()) + len(f"==== {what} begins\n")
                end = log.index(f"==== {what} ends (exit ".encode())
                log = log[:start] + seen.encode() + log[end:].replace(b"(exit 101)", b"(exit 137)", 1)
                log = log.replace(f"==== {what} ends (exit 0)".encode(), f"==== {what} ends (exit 137)".encode())
                return log.replace(b"finished: exit=0", b"finished: exit=101")

            for number, (what, seen) in enumerate((
                ("inverted beta", ""), ("inverted beta", "test alpha ... ok\ntest beta ... FAILED\n"),
                ("baseline", "test alpha ... ok\n"), ("list", "alpha: test\n"),
            )):
                store = f"e{number}"
                said = visit(store, kill(good, what, seen), 101, (1, 1))
                self.assertIn("repeat only via --rerun-killed inversions", said)
                visit(store, good, 0, (1, 0))
                visit(store, good, 0, (0, 1), **repeat)
            for number, log in enumerate((
                kill(wrong, "inverted beta"),
                kill(good, "inverted beta", "test beta ... ok\n"),
                kill(good, "inverted beta", "test alpha ... FAILED\n"),
                kill(good, "baseline", "test alpha ... FAILED\n"),
                good.replace(b"inverted beta ends (exit 101)", b"inverted beta ends (exit 137)")
                .replace(b"finished: exit=0", b"finished: exit=101"),
            )):
                store = f"f{number}"
                said = visit(store, log, 101, (1, 1))
                self.assertNotIn("--rerun-killed", said)
                visit(store, good, 0, (1, 0), **repeat)

            # Nothing passes before rch confirms the completion, but a failure counts at once.
            unsettled = b"RCH_SCOPED_COMPLETION_UNCONFIRMED\n"
            visit("d", good + unsettled, 0, (2, 1))
            visit("d", wrong + unsettled, 101, (1, 1))
            visit("d", good, 0, (1, 0))

            # A FAIL or KILLED receipt that cannot be kept stops every later visit of the
            # folder, --fresh and --rerun-killed too: run again, the job could pass (fa-ep5k).
            # The step's receipt folder is a file while the job's visit runs, so the writer
            # cannot make it; for the next visit it is a folder again.
            def block_writes(store: str) -> Path:
                step_dir = base / store / "receipts" / "conformance-mutation"
                step_dir.parent.mkdir(parents=True)
                step_dir.write_text("not a folder\n")
                return step_dir

            def unblock(step_dir: Path) -> None:
                step_dir.unlink()
                step_dir.mkdir()

            for store, log, code, status, later in (
                ("g0", wrong, 101, "FAIL", {}),
                ("g1", good, 137, "KILLED", repeat),
            ):
                record = base / store / "lost-receipts.txt"
                step_dir = block_writes(store)
                said = visit(store, log, code, (1, 1))
                self.assertIn(f"FAIL inversions — the {status} receipt of inversions was not kept (", said)
                self.assertIn(f"the loss is recorded in {record}", said)
                unblock(step_dir)
                for env in (later, {"CHECK_FRESH": "1"}):
                    said = visit(store, good, 0, (2, 0), **env)
                    self.assertIn(
                        f"UNRUN conformance-mutation — the {status} receipt of inversions was not kept "
                        "on an earlier visit (", said,
                    )
                    self.assertIn(f"1 in all, listed in {record}): no later visit can see what it showed", said)
                    self.assertIn("start over with a new --receipts-dir", said)
            # A lost PASS is only run again.
            step_dir = block_writes("g2")
            visit("g2", good, 0, (0, 1))
            self.assertFalse((base / "g2" / "lost-receipts.txt").exists())
            unblock(step_dir)
            visit("g2", good, 0, (0, 1))
            visit("g2", wrong, 101, (0, 0))
            # When the loss cannot be recorded either, the visit says so, and the next one
            # counts the record as unread.
            step_dir = block_writes("g3")
            (answers / "block").write_text(str(base / "g3" / "lost-receipts.txt"))
            said = visit("g3", wrong, 101, (1, 1))
            (answers / "block").unlink()
            self.assertIn("so do not use this receipts folder again", said)
            unblock(step_dir)
            said = visit("g3", good, 0, (2, 0))
            self.assertIn(
                "UNRUN conformance-mutation — the record of lost FAIL and KILLED receipts in this receipts "
                f"folder could not be read (it is no readable file; {base / 'g3' / 'lost-receipts.txt'})", said,
            )

            # A damaged receipt may have held a FAIL: no job is run in its place.
            (base / "h/receipts/conformance-mutation").mkdir(parents=True)
            (base / "h/receipts/conformance-mutation/inversions.0123456789abcdef.json").write_text("{ cut\n")
            said = visit("h", good, 0, (2, 0))
            self.assertIn("UNRUN conformance-mutation — a kept job receipt is damaged (1 of them; first: ", said)
            self.assertIn("start over with a new --receipts-dir", said)

    def test_a_conformance_log_cut_off_after_a_wrong_result_names_it(self) -> None:
        """fa-eudr: the whole job is killed (exit 137) inside inverted run 3, after inverted run 2
        came back wrong. The job stays KILLED and may be repeated; but its FAIL line, the notice
        of --rerun-killed before the job runs again, and the verdict note of the run that
        repeated it name that run. A kill after right results names none."""
        names = ["alpha", "beta", "gamma"]

        def cut(log: bytes) -> bytes:
            mark = b"==== inverted gamma begins\n"
            at = log.index(mark) + len(mark)
            return log[:at] + b"running 3 tests\ntest alpha ... ok\nRemote command finished: exit=137 in 9ms\n"

        wrong = cut(_make_inversions_log(names, failing={"beta": []}))
        right = cut(_make_inversions_log(names))
        good = _make_inversions_log(names)
        self.assertEqual(tsp.failures_a_kill_hid("conformance-mutation", wrong), ["inverted beta"])
        self.assertEqual(tsp.failures_a_kill_hid("conformance-mutation", right), [])
        # Every inverted run is meant to fail its own test: those are no failures to name.
        self.assertIn(b"test alpha ... FAILED", right)
        # Read as the log of a test job, the same bytes would name the FAILED line of inverted
        # alpha, which is the result that run was meant to have.
        self.assertEqual(tsp.failures_a_kill_hid("test", wrong), ["alpha"])
        # Killed after its last run came back right, with no remote exit or another one: nothing
        # to name, and no exit of the job's own is read from such a log.
        unfinished = good.replace(b"Remote command finished: exit=0 in 9ms\n", b"")
        self.assertNotIn(b"Remote command finished", unfinished)
        self.assertEqual(tsp.failures_a_kill_hid("conformance-mutation", unfinished), [])
        self.assertEqual(
            tsp.failures_a_kill_hid("conformance-mutation", unfinished + b"Remote command finished: exit=137 in 9ms\n"),
            [],
        )
        with tempfile.TemporaryDirectory(prefix="fa-eudr-step-") as td:
            base = Path(td)
            repo, answers, said_file = base / "repo", base / "answers", base / "said.log"
            for rel in ("conformance_mutation.sh", "test_shard_plan.py", "lib/gate_verdict.sh", "crate_verdicts.py"):
                (repo / "scripts" / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / "scripts" / rel).write_bytes((ROOT / "scripts" / rel).read_bytes())
            (repo / "crates/fa-conformance/tests").mkdir(parents=True)
            (repo / "crates/fa-conformance/tests/substrate.rs").write_text("// read by the stand-in only\n")
            for command in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
                subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *command],
                    cwd=repo, check=True, capture_output=True,
                )
            tree = subprocess.run(
                ["git", "rev-parse", "HEAD^{tree}"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            (base / "bin").mkdir()
            rch = base / "bin/rch"
            # Whether the notice was in the transcript when the job was submitted again.
            rch.write_text(
                "#!/bin/sh\n"
                f'echo "$*" >> "{base}/calls"\n'
                f'grep -q "repeats a killed job" "{said_file}" && echo yes >> "{base}/notice-first"\n'
                f'cat "{answers}/log"; exit "$(cat "{answers}/exit")"\n'
            )
            rch.chmod(0o755)
            answers.mkdir()
            repeat = {"CHECK_RERUN_KILLED_JOB": "inversions", "CHECK_RERUN_KILLED_REASON": "the worker ran out of memory"}

            def visit(store: str, log: bytes, exit_code: int, want: int, **env: str) -> str:
                (answers / "log").write_bytes(log)
                (answers / "exit").write_text(str(exit_code))
                for name in ("calls", "notice-first"):
                    (base / name).write_text("")
                with said_file.open("w", encoding="utf-8") as said:
                    done = subprocess.run(
                        ["bash", str(repo / "scripts/conformance_mutation.sh")],
                        cwd=repo, stdout=said, stderr=subprocess.PIPE, text=True,
                        env=dict(
                            {k: v for k, v in os.environ.items() if not k.startswith(("CHECK_", "RCH_"))},
                            PATH=f"{base / 'bin'}:{os.environ['PATH']}", CHECK_JOB_RECEIPTS_DIR=str(base / store),
                            CHECK_TOOLCHAIN=self.TOOLCHAIN, CHECK_TARGET_TRIPLE=self.TRIPLE,
                            CHECK_SCRIPT_BLOB=self.CHECK_BLOB, **env,
                        ),
                    )
                text = said_file.read_text(encoding="utf-8")
                self.assertEqual(done.returncode, want, text + done.stderr)
                self.assertEqual(len((base / "calls").read_text().splitlines()), 1, text)
                return text

            def note_lines(store: str) -> list[str]:
                verified = base / f"verified-{store}.json"
                with verified.open("w", encoding="utf-8") as out:
                    subprocess.run(
                        [sys.executable, "-B", str(ROOT / "scripts/test_shard_plan.py"), "receipt-verify-dir",
                         "--receipts-root", str(tsp.receipts_store_root(base / store, tree)), "--tree", tree,
                         "--toolchain", self.TOOLCHAIN, "--target-triple", self.TRIPLE,
                         "--check-script-blob", self.CHECK_BLOB],
                        stdout=out, check=False,
                    )
                return subprocess.run(
                    [sys.executable, "-B", str(ROOT / "scripts/test_shard_plan.py"), "note-rerun-lines",
                     "--verify-json", str(verified)],
                    capture_output=True, text=True, check=True,
                ).stdout.splitlines()

            hex64 = "[0-9a-f]{64}"
            said = visit("w", wrong, 137, 1)
            self.assertRegex(
                said,
                r"(?m)^FAIL conformance-mutation — stopped \(exit 137\) or out of disk space; its log shows a "
                r"wrong result in inverted beta; repeat only via --rerun-killed inversions",
            )
            said = visit("w", good, 0, 0, **repeat)
            self.assertIn(
                "==== --rerun-killed inversions repeats a killed job: its log shows a wrong result in inverted "
                "beta (a verdict note over this run names them beside the reason)\n",
                said,
            )
            self.assertEqual((base / "notice-first").read_text(), "yes\n")
            [line] = note_lines("w")
            self.assertRegex(
                line,
                rf"^rerun_killed=conformance-mutation:inversions old={hex64} new={hex64} "
                r'killed_run_showed=\["inverted beta"\] reason=the worker ran out of memory$',
            )

            # The control: killed after right results, it names nothing, now or later.
            said = visit("r", right, 137, 1)
            self.assertRegex(
                said,
                r"(?m)^FAIL conformance-mutation — stopped \(exit 137\) or out of disk space; repeat only via",
            )
            self.assertNotIn("its log shows", said)
            said = visit("r", good, 0, 0, **repeat)
            self.assertNotIn("repeats a killed job", said)
            [line] = note_lines("r")
            self.assertRegex(
                line,
                rf"^rerun_killed=conformance-mutation:inversions old={hex64} new={hex64} "
                r"reason=the worker ran out of memory$",
            )

    def test_a_run_over_several_visits_agrees_with_a_cold_run_job_by_job(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-r8zg52-spells-") as td:
            base = Path(td)
            receipts_multi = base / "receipts_multi"
            receipts_cold = base / "receipts_cold"
            state = base / "state"
            state.mkdir()
            jobs = [(f"crate{i}", f"-p crate{i}") for i in range(1, 7)]

            spell_rch = (
                "#!/usr/bin/env bash\n"
                f'STATE="{state}"\n'
                'pkg="$(printf "%s" "$*" | sed -n "s/.*-p \\([^ ]*\\).*/\\1/p")"\n'
                'visit="$(cat "$STATE/visit.txt")"\n'
                'if [ "$visit" = "1" ] && { [ "$pkg" = "crate2" ] || [ "$pkg" = "crate3" ] || [ "$pkg" = "crate4" ]; }; then\n'
                '  printf "[RCH] no admissible workers available; refusing local fallback\\n"\n'
                "  exit 103\n"
                "fi\n"
                'if [ "$visit" = "2" ] && { [ "$pkg" = "crate3" ] || [ "$pkg" = "crate4" ]; }; then\n'
                '  printf "[RCH] no admissible workers available; refusing local fallback\\n"\n'
                "  exit 103\n"
                "fi\n"
                'printf "Selected worker: w1 at u@h\\nrunning 1 test\\ntest %s::ok_case ... ok\\n\\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\\n'
                'Remote command finished: exit=0 in 9ms\\n" "$pkg"\n'
                "exit 0\n"
            )

            (state / "visit.txt").write_text("1", encoding="utf-8")
            m1 = _run_test_jobs_visit(base / "m1", fake_rch_body=spell_rch, job_list=jobs, receipts_dir=receipts_multi)
            self.assertEqual(m1["rc"], 2, m1["stdout"] + m1["stderr"])

            (state / "visit.txt").write_text("2", encoding="utf-8")
            m2 = _run_test_jobs_visit(base / "m2", fake_rch_body=spell_rch, job_list=jobs, receipts_dir=receipts_multi)
            self.assertEqual(m2["rc"], 2, m2["stdout"] + m2["stderr"])

            (state / "visit.txt").write_text("3", encoding="utf-8")
            m3 = _run_test_jobs_visit(base / "m3", fake_rch_body=spell_rch, job_list=jobs, receipts_dir=receipts_multi)
            self.assertEqual(m3["rc"], 0, m3["stdout"] + m3["stderr"])
            self.assertEqual(m3["verdict"]["status"], "PASS")

            # Cold --fresh run in one clean visit.
            (state / "visit.txt").write_text("99", encoding="utf-8")
            cold = _run_test_jobs_visit(
                base / "cold",
                fake_rch_body=spell_rch,
                job_list=jobs,
                receipts_dir=receipts_cold,
                fresh=True,
            )
            self.assertEqual(cold["rc"], 0, cold["stdout"] + cold["stderr"])
            self.assertEqual(cold["verdict"]["status"], "PASS")

            # Compare job-by-job status, passed/failed/ignored counts, and executed test inventory.
            multi_status = json.loads((m3["logs_dir"] / "test-jobs" / "receipt-status.json").read_text(encoding="utf-8"))
            cold_status = json.loads((cold["logs_dir"] / "test-jobs" / "receipt-status.json").read_text(encoding="utf-8"))
            self.assertEqual(multi_status["passed_jobs"], cold_status["passed_jobs"])
            self.assertEqual(multi_status["failed_jobs"], cold_status["failed_jobs"])
            for lbl, _ in jobs:
                mj = multi_status["jobs"][lbl]
                cj = cold_status["jobs"][lbl]
                self.assertEqual(
                    (mj["status"], mj["exit_code"], mj["passed"], mj["failed"], mj["ignored"]),
                    (cj["status"], cj["exit_code"], cj["passed"], cj["failed"], cj["ignored"]),
                    f"job {lbl} disagreed between multi-visit and cold run",
                )
            multi_exec = tsp.LOCAL_PROOF_EXECUTED_RE.findall(m3["test_log"])
            cold_exec = tsp.LOCAL_PROOF_EXECUTED_RE.findall(cold["test_log"])
            self.assertEqual(multi_exec, cold_exec)


if __name__ == "__main__":
    unittest.main()
