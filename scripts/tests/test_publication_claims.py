#!/usr/bin/env python3
"""Acceptance tests for §16.10 planned technical reports & claims-lint validation (fa-rdid).

Emits the exact named acceptance predicates required by bead fa-rdid:
  - publication_claims::all_four_planned_reports_have_traceable_scope
  - publication_claims::stale_artifact_or_stronger_claim_is_refused
"""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import publication_claims as pc  # noqa: E402


def _make_isolated_repo_copy(tmp: Path) -> Path:
    """Copy the registries, evidence manifests, reports, and minimal cited paths."""
    dst = tmp / "repo"
    dst.mkdir(parents=True)
    for rel_dir in ("registries", "evidence", "docs/reports"):
        shutil.copytree(ROOT / rel_dir, dst / rel_dir)

    # Copy or materialize only the exact cited source files referenced by the four reports
    # so missing-file checks remain live and genuine without duplicating target/ or .git/.
    ctx = pc.load_registries(ROOT)
    cited_files: set[str] = {"docs/NEGATIVE_EVIDENCE.md", "docs/FORENSIC_CASE_STUDIES_PLAN.md"}
    for _, rel_report, _ in pc.PLANNED_REPORTS:
        text = (ROOT / rel_report).read_text(encoding="utf-8")
        for row in pc._parse_ledger_rows(text):
            for sp in pc._strip_ticks(row.get("Source Paths", "")):
                cited_files.add(sp)
    for rel in cited_files:
        src = ROOT / rel
        out = dst / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        if src.is_file() and not out.exists():
            shutil.copy2(src, out)
    assert ctx.artifacts, "expected registered artifacts"
    return dst


class PublicationClaimsAcceptanceTests(unittest.TestCase):
    def test_all_four_planned_reports_have_traceable_scope(self) -> None:
        # 1. Verify our pure-Python BLAKE3 implementation matches every registered artifact manifest on disk.
        ctx = pc.load_registries(ROOT)
        for art_id, art in ctx.artifacts.items():
            manifest = ROOT / art["manifest_path"]
            self.assertTrue(manifest.is_file(), f"missing manifest for {art_id}")
            self.assertEqual(
                pc.blake3_hex(manifest.read_bytes()),
                art["manifest_blake3"],
                f"pure-Python BLAKE3 mismatch for {art_id}",
            )

        # 2. Run validator directly and via real CLI subprocess against the live repository.
        res = pc.validate_publications(ROOT)
        self.assertTrue(res.ok, f"live reports failed publication_claims: {res.errors}")
        self.assertEqual(res.reports_checked, 4)
        self.assertGreaterEqual(res.claims_checked, 25)
        self.assertGreaterEqual(res.artifacts_verified, 6)

        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts" / "publication_claims.py"), "--root", str(ROOT), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"CLI failed: {proc.stderr}\n{proc.stdout}")
        print("PASS publication_claims::all_four_planned_reports_have_traceable_scope")

    def test_stale_artifact_or_stronger_claim_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fa-pub-claims-") as td:
            base = Path(td)

            # Control: clean isolated copy must pass.
            clean = _make_isolated_repo_copy(base / "clean")
            self.assertTrue(pc.validate_publications(clean).ok)

            ctx = pc.load_registries(ROOT)
            lean_blake3 = ctx.artifacts["FA-ART-LEAN-01"]["manifest_blake3"]
            lean_commit = ctx.artifacts["FA-ART-LEAN-01"]["git_commit"]

            # Negative 1: stale/tampered BLAKE3 hash in report ledger is refused.
            neg1 = _make_isolated_repo_copy(base / "neg_stale_blake3")
            p1 = neg1 / "docs/reports/palimpsest-ledger.md"
            p1_orig = p1.read_text(encoding="utf-8")
            self.assertIn(lean_blake3, p1_orig)
            p1.write_text(
                p1_orig.replace(
                    lean_blake3,
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    1,
                ),
                encoding="utf-8",
            )
            r1 = pc.validate_publications(neg1)
            self.assertFalse(r1.ok)
            self.assertTrue(any("stale or mismatched BLAKE3" in e for e in r1.errors), r1.errors)

            # Negative 2: stale git commit cut in report ledger is refused.
            neg2 = _make_isolated_repo_copy(base / "neg_stale_commit")
            p2 = neg2 / "docs/reports/balance-equals-fold.md"
            p2_orig = p2.read_text(encoding="utf-8")
            self.assertIn(lean_commit, p2_orig)
            p2.write_text(
                p2_orig.replace(
                    lean_commit,
                    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                    1,
                ),
                encoding="utf-8",
            )
            r2 = pc.validate_publications(neg2)
            self.assertFalse(r2.ok)
            self.assertTrue(any("stale or mismatched git commit" in e for e in r2.errors), r2.errors)

            # Negative 3: a dormant TLA+ lane FA-MODEL-01 claimed `live` in a report is refused.
            neg3 = _make_isolated_repo_copy(base / "neg_dormant_model")
            lanes3 = neg3 / "registries/proof_lanes.toml"
            lanes3_text = lanes3.read_text(encoding="utf-8")
            planted_lane = (
                'id = "FA-MODEL-01"\n'
                'engine = "tlaplus"\n'
                'claim_class = "bounded_model"\n'
                'subject = "CloseRun DAG execution and crash recovery"\n'
                'invariant_clauses = ["FA-INV-03.nominal-zero"]\n'
                'artifact_path = "formal/tla/CloseDagUnderCrashes.tla"\n'
                'owning_bead = "fa-dj6j"\n'
                'status = "live"\n'
                'artifact = "FA-ART-TLC-01"\n'
            )
            self.assertIn(planted_lane, lanes3_text)
            lanes3.write_text(
                lanes3_text.replace(
                    planted_lane,
                    planted_lane.replace('status = "live"\nartifact = "FA-ART-TLC-01"\n', 'status = "dormant"\n'),
                    1,
                ),
                encoding="utf-8",
            )
            r3 = pc.validate_publications(neg3)
            self.assertFalse(r3.ok)
            self.assertTrue(any("dormant lane `FA-MODEL-01` cannot be claimed `live`" in e for e in r3.errors), r3.errors)

            # Negative 4: unactivated SLO FA-BENCH-01 claimed `live` is refused.
            neg4 = _make_isolated_repo_copy(base / "neg_unactivated_slo")
            p4 = neg4 / "docs/reports/balance-equals-fold.md"
            p4.write_text(
                p4.read_text(encoding="utf-8").replace(
                    "| `BF-C08` | Stated-scale register fold and cold CLI throughput/latency SLOs (`FA-BENCH-01`..`FA-BENCH-20`) | `benchmark` | `unactivated` |",
                    "| `BF-C08` | Stated-scale register fold and cold CLI throughput/latency SLOs (`FA-BENCH-01`..`FA-BENCH-20`) | `benchmark` | `live` |",
                ),
                encoding="utf-8",
            )
            r4 = pc.validate_publications(neg4)
            self.assertFalse(r4.ok)
            self.assertTrue(any("unactivated SLO `FA-BENCH-01` cannot be claimed `live`" in e for e in r4.errors), r4.errors)

            # Negative 5: statistical calibration artifact FA-ART-CAL-01 inflated to `invariant` is refused.
            neg5 = _make_isolated_repo_copy(base / "neg_stat_inflation")
            p5 = neg5 / "docs/reports/tracing-as-code.md"
            p5.write_text(
                p5.read_text(encoding="utf-8").replace(
                    "| `TC-C01` | Twelve labeled Lantern procedures achieve exact recorded confusion matrices across 210 synthetic `fa-gen` corpora (`seeds 1..=30`) | `statistical` | `live` |",
                    "| `TC-C01` | Twelve labeled Lantern procedures achieve exact recorded confusion matrices across 210 synthetic `fa-gen` corpora (`seeds 1..=30`) | `invariant` | `live` |",
                ),
                encoding="utf-8",
            )
            r5 = pc.validate_publications(neg5)
            self.assertFalse(r5.ok)
            self.assertTrue(any("statistical calibration artifact `FA-ART-CAL-01` cannot be inflated" in e for e in r5.errors), r5.errors)

            # Negative 6: forbidden overstrong claims (witnessed roots prevent alteration; solvency is fair value; 1.0 release authorized).
            neg6 = _make_isolated_repo_copy(base / "neg_overstrong")
            p6 = neg6 / "docs/reports/tracing-as-code.md"
            p6.write_text(
                p6.read_text(encoding="utf-8")
                + "\nThe solvency screen is a fair-value determination, and witnessed cryptographic roots prevent insider alteration.\n",
                encoding="utf-8",
            )
            r6 = pc.validate_publications(neg6)
            self.assertFalse(r6.ok)
            self.assertTrue(any("solvency_is_fair_value" in e for e in r6.errors), r6.errors)
            self.assertTrue(any("witnessed_roots_prevent_alteration" in e for e in r6.errors), r6.errors)

            # Negative 7: unregistered FA-INV-99 marker and unbacked prose "measured" trigger are refused.
            neg7 = _make_isolated_repo_copy(base / "neg_unregistered_and_unbacked")
            p7 = neg7 / "docs/reports/agent-operated-books.md"
            p7.write_text(
                p7.read_text(encoding="utf-8")
                + "\nWe measured 50M posts per second under FA-INV-99.\n",
                encoding="utf-8",
            )
            r7 = pc.validate_publications(neg7)
            self.assertFalse(r7.ok)
            self.assertTrue(any("unregistered marker `FA-INV-99`" in e for e in r7.errors), r7.errors)
            self.assertTrue(any("asserts `measured` without a live" in e for e in r7.errors), r7.errors)

            # Negative 8: tampered on-disk evidence manifest fails live BLAKE3 verification.
            neg8 = _make_isolated_repo_copy(base / "neg_tampered_manifest")
            m8 = neg8 / "evidence/lean/franken_accounting_v1.toml"
            m8.write_text(m8.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
            r8 = pc.validate_publications(neg8)
            self.assertFalse(r8.ok)
            self.assertTrue(any("on-disk manifest" in e and "BLAKE3" in e for e in r8.errors), r8.errors)

            # Negative 9: duplicate versioned report file (e.g. palimpsest-ledger_v2.md) is refused.
            neg9 = _make_isolated_repo_copy(base / "neg_duplicate_versioned")
            shutil.copy2(
                neg9 / "docs/reports/palimpsest-ledger.md",
                neg9 / "docs/reports/palimpsest-ledger_v2.md",
            )
            r9 = pc.validate_publications(neg9)
            self.assertFalse(r9.ok)
            self.assertTrue(any("unexpected extra or versioned report file" in e for e in r9.errors), r9.errors)

            # Negative 10: stale Foundation-Cut pin is refused.
            neg10 = _make_isolated_repo_copy(base / "neg_stale_foundation")
            p10 = neg10 / "docs/reports/palimpsest-ledger.md"
            p10.write_text(
                p10.read_text(encoding="utf-8").replace(
                    "frankengraphdb@1f854205dae212914a8a41ef53053b8b4d8e201a",
                    "frankengraphdb@b323bd1700000000000000000000000000000000",
                ),
                encoding="utf-8",
            )
            r10 = pc.validate_publications(neg10)
            self.assertFalse(r10.ok)
            self.assertTrue(any("stale or missing Foundation-Cut pin for `frankengraphdb`" in e for e in r10.errors), r10.errors)

        print("PASS publication_claims::stale_artifact_or_stronger_claim_is_refused")


if __name__ == "__main__":
    unittest.main(verbosity=2)
