#!/usr/bin/env python3
"""Acceptance tests for DSR artifact qualification & reproducibility (fa-q5kx, G4-05).

Emits the named acceptance predicates implemented in this unit/integration suite for bead fa-q5kx:
  - release_verify::receipt_comparison_accepts_matching_receipts_and_rejects_changed_bytes
  - release_verify::controlled_build_perturbation_is_detected
  - release_verify::linkage_matches_the_target_claim
  - release_verify::fresh_offline_install_executes_all_required_goldens
  - release_verify::a_release_with_other_changes_after_the_candidate_is_refused
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import release_verify as rv  # noqa: E402


class ReleaseVerifyAcceptanceTests(unittest.TestCase):
    _base_tmp: tempfile.TemporaryDirectory[str]
    _repro_work: Path
    _repro_proc: subprocess.CompletedProcess[str]
    _receipt: dict[str, object]
    _fa_verify_bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._base_tmp = tempfile.TemporaryDirectory(prefix="fa-release-verify-")
        cls._repro_work = Path(cls._base_tmp.name) / "repro-run"
        env = os.environ.copy()
        env["FA_VERIFY_REPRO_WORKDIR"] = str(cls._repro_work)
        env["FA_BUILDER_ID"] = "builder-alpha-host"
        cls._repro_proc = subprocess.run(
            ["bash", str(ROOT / "scripts" / "check_reproducible_verify.sh")],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if cls._repro_proc.returncode != 0:
            raise RuntimeError(
                f"check_reproducible_verify.sh failed (rc={cls._repro_proc.returncode}):\n"
                f"STDOUT:\n{cls._repro_proc.stdout}\nSTDERR:\n{cls._repro_proc.stderr}"
            )
        cls._receipt = json.loads((cls._repro_work / "receipt.json").read_text(encoding="utf-8"))
        cls._fa_verify_bin = cls._repro_work / "build-a" / "out" / "fa-verify"

    @classmethod
    def tearDownClass(cls) -> None:
        cls._base_tmp.cleanup()

    def test_receipt_comparison_accepts_matching_receipts_and_rejects_changed_bytes(self) -> None:
        # Real receipt from builder-alpha-host paired with an independent builder-beta-host
        # receipt over the same target/toolchain/source closure must PASS.
        ra = copy.deepcopy(self._receipt)
        rb = copy.deepcopy(self._receipt)
        rb["builder_id"] = "builder-beta-host"

        ok_res = rv.compare_distinct_builder_receipts(ra, rb)
        self.assertTrue(ok_res.ok, f"expected distinct builders to pass: {ok_res.errors}")
        self.assertEqual(ok_res.details["reproducibility_scope"], "distinct_builders")

        # Negative 1: same builder_id masquerading as distinct builders MUST FAIL.
        same_host = rv.compare_distinct_builder_receipts(ra, copy.deepcopy(ra))
        self.assertFalse(same_host.ok)
        self.assertTrue(any("distinct builders required" in e for e in same_host.errors), same_host.errors)

        # Negative 2: different source_closure_sha256 MUST FAIL.
        diff_src = copy.deepcopy(rb)
        diff_src["source_closure_sha256"] = "0" * 64
        r_src = rv.compare_distinct_builder_receipts(ra, diff_src)
        self.assertFalse(r_src.ok)
        self.assertTrue(any("source_closure_sha256 mismatch" in e for e in r_src.errors), r_src.errors)

        # Negative 3: different target_triple MUST FAIL.
        diff_tgt = copy.deepcopy(rb)
        diff_tgt["target_triple"] = "x86_64-unknown-linux-musl" if ra["target_triple"] != "x86_64-unknown-linux-musl" else "aarch64-apple-darwin"
        r_tgt = rv.compare_distinct_builder_receipts(ra, diff_tgt)
        self.assertFalse(r_tgt.ok)
        self.assertTrue(any("target_triple mismatch" in e for e in r_tgt.errors), r_tgt.errors)

        # Negative 4: different binary_sha256 MUST FAIL.
        diff_bin = copy.deepcopy(rb)
        diff_bin["binary_sha256"] = "f" * 64
        diff_bin["build_a_sha256"] = "f" * 64
        diff_bin["build_b_sha256"] = "f" * 64
        r_bin = rv.compare_distinct_builder_receipts(ra, diff_bin)
        self.assertFalse(r_bin.ok)
        self.assertTrue(any("binary digest mismatch" in e for e in r_bin.errors), r_bin.errors)

        # Negative 5: receipt from check_reproducible_verify.sh MUST explicitly label
        # single-host execution as same_host, never distinct_builders.
        self.assertEqual(ra["reproducibility_scope"], "same_host")

    def test_controlled_build_perturbation_is_detected(self) -> None:
        # 1. check_reproducible_verify.sh MUST retain artifacts without deletion traps.
        self.assertTrue(self._repro_work.is_dir())
        self.assertTrue((self._repro_work / "build-a" / "out" / "fa-verify").is_file())
        self.assertTrue((self._repro_work / "build-b" / "out" / "fa-verify").is_file())
        self.assertTrue((self._repro_work / "build-perturbed" / "out" / "fa-verify").is_file())
        self.assertTrue((self._repro_work / "receipt.json").is_file())
        script_code = "\n".join(
            ln
            for ln in (ROOT / "scripts" / "check_reproducible_verify.sh").read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")
        )
        self.assertNotIn("rm -rf", script_code)
        self.assertNotIn("trap cleanup", script_code)

        # 2. Same-host build-a == build-b AND controlled perturbation != build-a.
        sha_a = rv.sha256_file(self._repro_work / "build-a" / "out" / "fa-verify")
        sha_b = rv.sha256_file(self._repro_work / "build-b" / "out" / "fa-verify")
        sha_p = rv.sha256_file(self._repro_work / "build-perturbed" / "out" / "fa-verify")
        self.assertEqual(sha_a, sha_b)
        self.assertNotEqual(sha_a, sha_p)
        self.assertTrue(rv.verify_perturbation_receipt(self._receipt).ok)

        # 3. Negative: identical perturbed digest or missing perturbation_detected MUST FAIL.
        bad_pert = copy.deepcopy(self._receipt)
        bad_pert["perturbed_sha256"] = bad_pert["binary_sha256"]
        r_bad = rv.verify_perturbation_receipt(bad_pert)
        self.assertFalse(r_bad.ok)
        self.assertTrue(any("identical digest" in e for e in r_bad.errors), r_bad.errors)

        bad_flag = copy.deepcopy(self._receipt)
        bad_flag["perturbation_detected"] = False
        self.assertFalse(rv.verify_perturbation_receipt(bad_flag).ok)

    def test_linkage_matches_the_target_claim(self) -> None:
        # 1. Inspect the REAL compiled fa-verify binary on this host.
        target = str(self._receipt["target_triple"])
        info = rv.inspect_binary_linkage(self._fa_verify_bin, target)
        self.assertIn(info["kind"], ("static", "dynamic"), info)

        # Honest claim matches actual observed linkage.
        good = rv.verify_linkage_claim(
            target, info["tool"], info["raw_detail"], info["file_output"], info["kind"]
        )
        self.assertTrue(good.ok, good.errors)

        # Opposite claim MUST FAIL (specifically catching Darwin false "static" claims!).
        opposite = "static" if info["kind"] == "dynamic" else "dynamic"
        bad = rv.verify_linkage_claim(
            target, info["tool"], info["raw_detail"], info["file_output"], opposite
        )
        self.assertFalse(bad.ok)
        self.assertTrue(any("linkage claim mismatch" in e for e in bad.errors), bad.errors)

        # 2. Linux ELF linkage cases: static musl (no NEEDED/INTERP) vs dynamic glibc (NEEDED libc.so.6).
        linux_static_readelf = (
            "There is no dynamic section in this file.\n"
            "Program Headers:\n"
            "  LOAD 0x000000 0x0000000000400000\n"
        )
        self.assertTrue(
            rv.verify_linkage_claim(
                "x86_64-unknown-linux-musl",
                "readelf -d -l",
                linux_static_readelf,
                "ELF 64-bit LSB executable, statically linked",
                "static",
            ).ok
        )
        linux_dynamic_readelf = (
            "Dynamic section at offset 0x1000:\n"
            " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"
            "  INTERP 0x000318\n"
            "      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
        )
        dyn_claimed_static = rv.verify_linkage_claim(
            "x86_64-unknown-linux-gnu",
            "readelf -d -l",
            linux_dynamic_readelf,
            "ELF 64-bit LSB pie executable, dynamically linked",
            "static",
        )
        self.assertFalse(dyn_claimed_static.ok)
        self.assertTrue(any("libc.so.6" in e for e in dyn_claimed_static.errors), dyn_claimed_static.errors)

        # 3. DSR target matrix: missing targets are UNRUN (never PASS) and inactive SLOs never PASS.
        ra = copy.deepcopy(self._receipt)
        rb = copy.deepcopy(self._receipt)
        rb["builder_id"] = "builder-beta-host"
        dsr_key = "darwin/arm64" if "aarch64-apple-darwin" in target else "linux/amd64"
        matrix = rv.verify_target_matrix(
            ROOT / ".dsr" / "repos.yaml",
            {dsr_key: (ra, rb)},
            ROOT / "registries" / "slo.toml",
        )
        self.assertEqual(matrix.status, "UNRUN")
        self.assertFalse(matrix.ok)
        self.assertTrue(matrix.details["inactive_slos_cannot_pass"])
        self.assertEqual(matrix.details["targets"]["windows/amd64"]["status"], "UNRUN")

    def test_fresh_offline_install_executes_all_required_goldens(self) -> None:
        base = Path(self._base_tmp.name) / "offline-install"
        base.mkdir()

        # Part A: fresh offline --artifact-dir install with REAL compiled fa-verify + SHA256SUMS.
        art_dir = base / "artifacts"
        dest_dir = base / "dest"
        art_dir.mkdir()
        shutil.copy2(self._fa_verify_bin, art_dir / "fa-verify")
        for companion in ("fa", "fad", "fa-mcp"):
            p = art_dir / companion
            p.write_text(
                f"#!/usr/bin/env bash\nif [ \"${{1:-}}\" = \"--version\" ]; then echo \"{companion} 0.0.1-test\"; exit 0; fi\nexit 2\n",
                encoding="utf-8",
            )
            p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        sums_lines = [
            f"{rv.sha256_file(art_dir / b)}  {b}"
            for b in ("fa", "fad", "fa-mcp", "fa-verify")
        ]
        (art_dir / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

        install_proc = subprocess.run(
            [
                "bash",
                str(ROOT / "install.sh"),
                "--offline",
                "--artifact-dir",
                str(art_dir),
                "--dest",
                str(dest_dir),
                "--verify",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            install_proc.returncode,
            0,
            f"offline install failed:\nSTDOUT:{install_proc.stdout}\nSTDERR:{install_proc.stderr}",
        )
        installed_verify = dest_dir / "fa-verify"
        self.assertEqual(rv.sha256_file(installed_verify), rv.sha256_file(self._fa_verify_bin))

        # Execute ALL offline goldens (positive + tampered + wrong-key) on the freshly installed binary!
        goldens = rv.verify_offline_goldens(
            installed_verify,
            ROOT / "crates" / "fa-verify" / "tests" / "fixtures",
            base / "goldens-run",
        )
        self.assertTrue(goldens.ok, f"offline goldens failed: {goldens.errors}")

        # Planted negative A1: tampered SHA256SUMS MUST refuse installation.
        bad_art = base / "artifacts-bad-sum"
        shutil.copytree(art_dir, bad_art)
        (bad_art / "SHA256SUMS").write_text(
            (bad_art / "SHA256SUMS").read_text(encoding="utf-8").replace(
                rv.sha256_file(self._fa_verify_bin), "0" * 64
            ),
            encoding="utf-8",
        )
        bad_dest = base / "dest-bad-sum"
        bad_proc = subprocess.run(
            ["bash", str(ROOT / "install.sh"), "--offline", "--artifact-dir", str(bad_art), "--dest", str(bad_dest)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_proc.returncode, 0)
        self.assertIn("SHA-256 mismatch", bad_proc.stderr)
        self.assertFalse((bad_dest / "fa-verify").exists())

        # Planted negative A2: absent SHA256SUMS manifest MUST refuse installation.
        no_sum_art = base / "artifacts-no-sum"
        shutil.copytree(art_dir, no_sum_art)
        (no_sum_art / "SHA256SUMS").unlink()
        no_sum_proc = subprocess.run(
            ["bash", str(ROOT / "install.sh"), "--offline", "--artifact-dir", str(no_sum_art), "--dest", str(base / "dest-no-sum")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(no_sum_proc.returncode, 0)
        self.assertIn("missing readable SHA256SUMS", no_sum_proc.stderr)

        # Planted negative A3: omitted binary MUST refuse installation.
        missing_art = base / "artifacts-missing-bin"
        shutil.copytree(art_dir, missing_art)
        (missing_art / "fad").unlink()
        missing_proc = subprocess.run(
            ["bash", str(ROOT / "install.sh"), "--offline", "--artifact-dir", str(missing_art), "--dest", str(base / "dest-missing")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing_proc.returncode, 0)
        self.assertIn("missing regular executable", missing_proc.stderr)

        # Part B (Refinement 3 — source-artifact independence):
        # Qualify REAL `install.sh --from-source --offline` with an inherited non-default
        # CARGO_TARGET_DIR and intentionally planted STALE binaries under ROOT/target/release.
        # Installed bytes MUST match Cargo-reported current binaries in CARGO_TARGET_DIR,
        # NEVER the stale ROOT/target/release fixtures!
        src_root = base / "source-tree"
        src_root.mkdir()
        shutil.copy2(ROOT / "install.sh", src_root / "install.sh")
        stale_dir = src_root / "target" / "release"
        stale_dir.mkdir(parents=True)
        custom_target = base / "custom-cargo-target"
        fresh_dir = custom_target / "release"
        fresh_dir.mkdir(parents=True)

        for b in ("fa", "fad", "fa-mcp", "fa-verify"):
            stale = stale_dir / b
            stale.write_text(f"#!/usr/bin/env bash\necho \"STALE-{b}\"\n", encoding="utf-8")
            stale.chmod(0o755)
            fresh = fresh_dir / b
            if b == "fa-verify":
                shutil.copy2(self._fa_verify_bin, fresh)
            else:
                fresh.write_text(f"#!/usr/bin/env bash\necho \"FRESH-{b} 0.0.1\"\n", encoding="utf-8")
                fresh.chmod(0o755)

        fake_bin = base / "fake-cargo-bin"
        fake_bin.mkdir()
        pkg_map = {"fa": "fa-cli", "fad": "fad", "fa-mcp": "fa-mcp", "fa-verify": "fa-verify"}
        msgs = []
        for bin_name, pkg_name in pkg_map.items():
            msgs.append(
                json.dumps(
                    {
                        "reason": "compiler-artifact",
                        "package_id": f"path+file://{src_root}/crates/{pkg_name}#0.0.1",
                        "manifest_path": str(src_root / "crates" / pkg_name / "Cargo.toml"),
                        "target": {"kind": ["bin"], "name": bin_name},
                        "profile": {"test": False, "opt_level": "3"},
                        "executable": str(fresh_dir / bin_name),
                    }
                )
            )
        msgs.append(json.dumps({"reason": "build-finished", "success": True}))
        (fake_bin / "cargo-messages.jsonl").write_text("\n".join(msgs) + "\n", encoding="utf-8")
        fake_cargo = fake_bin / "cargo"
        fake_cargo.write_text(
            f"#!/usr/bin/env bash\ncat \"{fake_bin / 'cargo-messages.jsonl'}\"\n",
            encoding="utf-8",
        )
        fake_cargo.chmod(0o755)

        from_src_dest = base / "dest-from-source"
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(custom_target)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        src_proc = subprocess.run(
            ["bash", str(src_root / "install.sh"), "--from-source", "--offline", "--dest", str(from_src_dest), "--verify"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            src_proc.returncode,
            0,
            f"--from-source failed:\nSTDOUT:{src_proc.stdout}\nSTDERR:{src_proc.stderr}",
        )
        for b in ("fa", "fad", "fa-mcp", "fa-verify"):
            installed_sha = rv.sha256_file(from_src_dest / b)
            fresh_sha = rv.sha256_file(fresh_dir / b)
            stale_sha = rv.sha256_file(stale_dir / b)
            self.assertEqual(installed_sha, fresh_sha, f"{b}: did not install Cargo-reported fresh binary")
            self.assertNotEqual(installed_sha, stale_sha, f"{b}: installed planted STALE ROOT/target/release binary!")

    def test_a_release_with_other_changes_after_the_candidate_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-release-window-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()

            def git(*args: str) -> str:
                proc = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                return proc.stdout.strip()

            git("init", "-b", "main")
            git("config", "user.name", "Release Guard Test")
            git("config", "user.email", "release-guard@example.test")

            (repo / "crates" / "fa-verify").mkdir(parents=True)
            (repo / "crates" / "fa-verify" / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")
            (repo / "scripts" / "tests").mkdir(parents=True)
            (repo / "scripts" / "tests" / "test_release_verify.py").write_text("# v1\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "candidate")
            candidate_sha = git("rev-parse", "HEAD")

            # Follow-up commit touching ONLY evidence/ and .beads/ MUST PASS.
            (repo / "evidence" / "releases" / "v1.0.0").mkdir(parents=True)
            cand_file = repo / "evidence" / "releases" / "v1.0.0" / "candidate_commit.txt"
            cand_file.write_text(candidate_sha + "\n", encoding="utf-8")
            (repo / "evidence" / "releases" / "v1.0.0" / "receipt_a.json").write_text("{}\n", encoding="utf-8")
            (repo / ".beads").mkdir(parents=True)
            (repo / ".beads" / "issues.jsonl").write_text("{}\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "record candidate receipts and bead update")
            evidence_only_sha = git("rev-parse", "HEAD")

            ok_res = rv.verify_release_commit_window(repo, candidate_sha, evidence_only_sha)
            self.assertTrue(ok_res.ok, ok_res.errors)

            cli_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "scripts" / "release_verify.py"),
                    "verify-release-window",
                    "--repo",
                    str(repo),
                    "--candidate-file",
                    str(cand_file),
                    "--release-commit",
                    evidence_only_sha,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stdout + cli_ok.stderr)

            # Follow-up commit touching scripts/tests/ MUST BE REFUSED.
            git("checkout", "-b", "with-test-edit", evidence_only_sha)
            (repo / "scripts" / "tests" / "test_release_verify.py").write_text("# v2\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "add test alongside evidence")
            with_test_sha = git("rev-parse", "HEAD")
            refused_test = rv.verify_release_commit_window(repo, candidate_sha, with_test_sha)
            self.assertFalse(refused_test.ok)
            self.assertIn("scripts/tests/test_release_verify.py", refused_test.details["disallowed_paths"])

            # Follow-up commit touching product code MUST BE REFUSED via CLI too.
            git("checkout", "main")
            (repo / "crates" / "fa-verify" / "lib.rs").write_text("pub fn v() -> u32 { 2 }\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "code change after candidate")
            code_after_sha = git("rev-parse", "HEAD")
            cli_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "scripts" / "release_verify.py"),
                    "verify-release-window",
                    "--repo",
                    str(repo),
                    "--candidate-file",
                    str(cand_file),
                    "--release-commit",
                    code_after_sha,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_bad.returncode, 1, cli_bad.stdout + cli_bad.stderr)
            self.assertIn("crates/fa-verify/lib.rs", cli_bad.stdout)

            # Non-ancestor candidate commit MUST BE REFUSED.
            git("checkout", "--orphan", "unrelated")
            (repo / "README.md").write_text("unrelated\n", encoding="utf-8")
            git("add", "README.md")
            git("commit", "-m", "unrelated history")
            unrelated_sha = git("rev-parse", "HEAD")
            non_anc = rv.verify_release_commit_window(repo, candidate_sha, unrelated_sha)
            self.assertFalse(non_anc.ok)
            self.assertTrue(any("not an ancestor" in e for e in non_anc.errors), non_anc.errors)


if __name__ == "__main__":
    unittest.main(verbosity=2)
