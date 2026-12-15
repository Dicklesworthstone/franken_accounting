"""Unit and planted-negative-control tests for scripts/test_shard_plan.py (fa-r8zg.6)."""

import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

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
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            (src / "a").mkdir(parents=True)
            (src / "lib.rs").write_text("pub mod a;\n", encoding="utf-8")
            (src / "a.rs").write_text("pub mod b;\n", encoding="utf-8")
            (src / "a" / "b.rs").write_text("#[test]\nfn only_once() {}\n", encoding="utf-8")
            self.assertEqual(tsp.count_test_attrs(src), 1)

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


if __name__ == "__main__":
    unittest.main()
