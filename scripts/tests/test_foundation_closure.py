"""Unit tests and planted negative controls for foundation_closure_check.py (fa-r8zg.4)."""

import copy
import importlib.util
import json
import pathlib
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "foundation_closure_check", ROOT / "scripts" / "foundation_closure_check.py"
)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)

MANIFEST = """
[workspace.dependencies]
asupersync = { git = "https://github.com/Dicklesworthstone/asupersync", rev = "78b64636e99fea4ea2d868096576021dd3b8e519" }
fgdb-types = { git = "https://github.com/Dicklesworthstone/frankengraphdb", rev = "1f854205dae212914a8a41ef53053b8b4d8e201a" }
fnx-classes = { rev = '9d710b1c33e99412c94de7fa4de2f7ce4954110f', git = 'https://github.com/Dicklesworthstone/franken_networkx.git' }
[patch.crates-io.asupersync]
rev = "78b64636e99fea4ea2d868096576021dd3b8e519"
git = "https://github.com/Dicklesworthstone/asupersync"
"""
REGISTRY = {
    "revisions": {
        "asupersync": "78b64636e99fea4ea2d868096576021dd3b8e519",
        "frankengraphdb": "1f854205dae212914a8a41ef53053b8b4d8e201a",
        "franken_networkx": "9d710b1c33e99412c94de7fa4de2f7ce4954110f",
    },
    "capability": [{"row": "R-API", "foundation": "frankengraphdb"}],
}
SUMMARY = {
    "type": "summary",
    "fields": {group: {"errors": 0} for group in ("advisories", "bans", "licenses", "sources")},
}
CLEAN = json.dumps(SUMMARY)


def _synthetic_clean_inputs():
    policy = {
        "production_gate": {
            "postures": ["fa", "fa-cli", "fad", "fa-mcp"],
            "required_singletons": ["asupersync", "fgdb-types", "fnx-classes"],
            "forbidden_packages": ["fgdb-sim"],
        },
        "foundation": [
            {
                "name": "asupersync",
                "package_patterns": ["asupersync"],
                "production_postures": ["fa", "fa-cli", "fad", "fa-mcp"],
                "production_features": [],
                "source": "git+https://github.com/Dicklesworthstone/asupersync",
                "rev": "78b64636e99fea4ea2d868096576021dd3b8e519",
                "version": "0.5.0",
            },
            {
                "name": "frankengraphdb",
                "package_patterns": ["fgdb-types"],
                "production_postures": ["fa", "fa-cli", "fad", "fa-mcp"],
                "production_features": [],
                "source": "git+https://github.com/Dicklesworthstone/frankengraphdb",
                "rev": "1f854205dae212914a8a41ef53053b8b4d8e201a",
                "version": "0.0.1",
            },
            {
                "name": "franken_networkx",
                "package_patterns": ["fnx-classes"],
                "production_postures": ["fa", "fa-cli", "fad", "fa-mcp"],
                "production_features": [],
                "source": "git+https://github.com/Dicklesworthstone/franken_networkx",
                "rev": "9d710b1c33e99412c94de7fa4de2f7ce4954110f",
                "version": "0.2.0",
            },
        ],
    }

    members = ["fa", "fa-cli", "fad", "fa-mcp"]
    member_pkgs = [
        {
            "id": f"path+file:///repo/crates/{m}#{m}@0.0.1",
            "name": m,
            "version": "0.0.1",
            "source": None,
            "manifest_path": f"/repo/crates/{m}/Cargo.toml",
            "targets": [{"kind": ["lib"]}],
        }
        for m in members
    ]
    found_pkgs = [
        {
            "id": "git+https://github.com/Dicklesworthstone/asupersync?rev=78b64636e99fea4ea2d868096576021dd3b8e519#asupersync@0.5.0",
            "name": "asupersync",
            "version": "0.5.0",
            "source": "git+https://github.com/Dicklesworthstone/asupersync?rev=78b64636e99fea4ea2d868096576021dd3b8e519#78b64636e99fea4ea2d868096576021dd3b8e519",
            "manifest_path": "/cargo/asupersync/Cargo.toml",
            "targets": [{"kind": ["lib"]}],
        },
        {
            "id": "git+https://github.com/Dicklesworthstone/frankengraphdb?rev=1f854205dae212914a8a41ef53053b8b4d8e201a#fgdb-types@0.0.1",
            "name": "fgdb-types",
            "version": "0.0.1",
            "source": "git+https://github.com/Dicklesworthstone/frankengraphdb?rev=1f854205dae212914a8a41ef53053b8b4d8e201a#1f854205dae212914a8a41ef53053b8b4d8e201a",
            "manifest_path": "/cargo/fgdb-types/Cargo.toml",
            "targets": [{"kind": ["lib"]}],
        },
        {
            "id": "git+https://github.com/Dicklesworthstone/franken_networkx?rev=9d710b1c33e99412c94de7fa4de2f7ce4954110f#fnx-classes@0.2.0",
            "name": "fnx-classes",
            "version": "0.2.0",
            "source": "git+https://github.com/Dicklesworthstone/franken_networkx?rev=9d710b1c33e99412c94de7fa4de2f7ce4954110f#9d710b1c33e99412c94de7fa4de2f7ce4954110f",
            "manifest_path": "/cargo/fnx-classes/Cargo.toml",
            "targets": [{"kind": ["lib"]}],
        },
    ]
    all_pkgs = member_pkgs + found_pkgs
    metadata = {
        "packages": all_pkgs,
        "workspace_members": [p["id"] for p in member_pkgs],
        "resolve": {
            "nodes": [{"id": p["id"], "deps": [], "features": []} for p in all_pkgs]
        },
    }
    cargo_lock = {
        "package": [
            {
                "name": "asupersync",
                "version": "0.5.0",
                "source": found_pkgs[0]["source"],
                "dependencies": ["serde"],
            },
            {
                "name": "fgdb-types",
                "version": "0.0.1",
                "source": found_pkgs[1]["source"],
                "dependencies": [],
            },
            {
                "name": "fnx-classes",
                "version": "0.2.0",
                "source": found_pkgs[2]["source"],
                "dependencies": [],
            },
            {
                "name": "serde",
                "version": "1.0.229",
                "source": "registry+https://github.com/rust-lang/crates.io-index",
                "dependencies": [],
            },
        ]
    }
    license_policy = {
        "licenses": {
            "clarify": [
                {"crate": f"{m}@0.0.1", "expression": "LicenseRef-MIT-OpenAI-Anthropic-Rider"}
                for m in members
            ],
            "exceptions": [
                {"crate": f"{m}@0.0.1", "allow": ["LicenseRef-MIT-OpenAI-Anthropic-Rider"]}
                for m in members
            ],
        }
    }
    fc = MOD._load_foundation_check()
    trees = {}
    for mp in member_pkgs:
        lines = [fc.display(mp) + "|"] + [fc.display(fp) + "|" for fp in found_pkgs]
        trees[mp["name"]] = "\n".join(lines) + "\n"
    return policy, metadata, cargo_lock, trees, license_policy


class FoundationClosureTest(unittest.TestCase):
    def evaluate(self, inputs, deny=CLEAN, manifest=MANIFEST, registry=REGISTRY, rc=0):
        policy, metadata, locked, trees, licenses = inputs
        return MOD.evaluate_closure(
            policy, metadata, locked, b"lock-bytes", trees, licenses, deny,
            cargo_toml_text=manifest, registry=registry, deny_exit_code=rc,
        )

    def test_foundation_closure_single_cx_and_yanked_controls(self) -> None:
        policy, metadata, cargo_lock, trees, license_policy = _synthetic_clean_inputs()

        # Positive control: clean single-Cx closure with 0 advisories and 0 yanked crates -> PASS.
        inputs = policy, metadata, cargo_lock, trees, license_policy
        ok = self.evaluate(inputs)
        self.assertEqual(ok["status"], "PASS", ok)
        self.assertEqual(len(ok["asupersync_ids"]), 1)
        self.assertEqual(ok["advisory_count"], 0)
        self.assertEqual(ok["yanked_count"], 0)
        self.assertTrue(ok["stack_lock_match"])

        # Planted negative control 1: yanked crate (serde 1.0.229) using real cargo-deny JSON shape -> FAIL.
        yanked_ndjson = json.dumps(
            {
                "type": "diagnostic",
                "fields": {
                    "severity": "error",
                    "code": "yanked",
                    "message": "detected yanked crate (try `cargo update -p serde`)",
                    "graphs": [{"Krate": {"name": "serde", "version": "1.0.229"}}],
                },
            }
        )
        summary = copy.deepcopy(SUMMARY)
        summary["fields"]["advisories"]["errors"] = 1
        res_yanked = self.evaluate(inputs, yanked_ndjson + "\n" + json.dumps(summary), rc=1)
        self.assertEqual(res_yanked["status"], "FAIL")
        self.assertEqual(res_yanked["yanked_count"], 1)
        self.assertEqual(res_yanked["yanked_crates"][0]["crate"], "serde")
        self.assertEqual(res_yanked["yanked_crates"][0]["version"], "1.0.229")
        self.assertIn("asupersync", res_yanked["yanked_crates"][0]["foundation_owners"])

        # Planted negative control 1b: fail-closed when cargo-deny exits non-zero without structured output.
        res_fail_closed = self.evaluate(inputs, "error: unexpected argument", rc=2)
        self.assertEqual(res_fail_closed["status"], "FAIL")
        self.assertTrue(
            any("fail-closed" in f for f in res_fail_closed["failures"]),
            res_fail_closed["failures"],
        )

        # Planted negative control 2: dual asupersync package IDs (dual-Cx split) -> FAIL emitting both IDs.
        meta_dual = copy.deepcopy(metadata)
        dup = copy.deepcopy(next(p for p in meta_dual["packages"] if p["name"] == "asupersync"))
        dup["version"] = "0.7.0"
        dup["source"] = "registry+https://github.com/rust-lang/crates.io-index"
        dup["id"] = "registry+https://github.com/rust-lang/crates.io-index#asupersync@0.7.0"
        meta_dual["packages"].append(dup)
        meta_dual["resolve"]["nodes"].append({"id": dup["id"], "deps": [], "features": []})
        res_dual = self.evaluate((policy, meta_dual, cargo_lock, trees, license_policy))
        self.assertEqual(res_dual["status"], "FAIL")
        self.assertEqual(len(res_dual["asupersync_ids"]), 2)
        self.assertTrue(any("single-Cx violation" in f for f in res_dual["failures"]), res_dual["failures"])

        # Planted negative control 3: Cargo.lock git rev drift vs franken-stack.lock -> FAIL naming crate and both SHAs.
        lock_drift = copy.deepcopy(cargo_lock)
        lock_drift["package"][1]["source"] = (
            "git+https://github.com/Dicklesworthstone/frankengraphdb?rev=b323bd17ceaf81e97ce89e43d8d9f6d5151695cf#b323bd17ceaf81e97ce89e43d8d9f6d5151695cf"
        )
        res_drift = self.evaluate((policy, metadata, lock_drift, trees, license_policy))
        self.assertEqual(res_drift["status"], "FAIL")
        self.assertFalse(res_drift["stack_lock_match"])
        self.assertTrue(
            any("fgdb-types" in f and "b323bd17" in f and "1f854205" in f for f in res_drift["failures"]),
            res_drift["failures"],
        )

    def test_incomplete_or_contradictory_deny_receipts_never_pass(self):
        inputs = _synthetic_clean_inputs()
        partial = copy.deepcopy(SUMMARY)
        del partial["fields"]["licenses"]
        failed = copy.deepcopy(SUMMARY)
        failed["fields"]["bans"]["errors"] = 1
        diagnostic = json.dumps({"type": "diagnostic", "fields": {
            "severity": "error", "code": "banned", "message": "disallowed dependency",
        }})
        for receipt in ("", "{", CLEAN + "\n{", CLEAN + "\n" + CLEAN,
                        json.dumps(partial), json.dumps(failed), diagnostic + "\n" + CLEAN):
            with self.subTest(receipt=receipt):
                self.assertEqual(self.evaluate(inputs, receipt)["status"], "FAIL")
        self.assertEqual(self.evaluate(inputs, rc=1)["status"], "FAIL")
        self.assertIn("disallowed dependency", str(self.evaluate(inputs, diagnostic)["failures"]))

    def test_manifest_requires_workspace_and_patch_pins_even_when_reordered(self):
        inputs = _synthetic_clean_inputs()
        workspace, patch = MANIFEST.split("[patch.crates-io.asupersync]")
        for bad in (workspace, MANIFEST.replace("9d710b1c", "00000000"),
                    MANIFEST.replace("78b64636", "bad", 1),
                    workspace + "[patch.crates-io.asupersync]" + patch.replace("rev =", "branch ="),
                    MANIFEST.replace("/frankengraphdb", "/different-repository"),
                    "# " + MANIFEST.strip().splitlines()[1]):
            with self.subTest(manifest=bad):
                report = self.evaluate(inputs, manifest=bad)
                self.assertFalse(report["stack_lock_match"])
                self.assertEqual(report["status"], "FAIL")

    def test_capability_registry_requires_the_whole_revision_set(self):
        inputs = _synthetic_clean_inputs()
        for mutation in ("extra", "missing", "stale", "unregistered"):
            ledger = copy.deepcopy(REGISTRY)
            if mutation == "extra":
                ledger["revisions"]["other"] = "b" * 40
            elif mutation == "missing":
                del ledger["revisions"]["frankengraphdb"]
            elif mutation == "stale":
                ledger["revisions"]["frankengraphdb"] = "b" * 40
            else:
                ledger["capability"][0]["foundation"] = "other"
            with self.subTest(mutation=mutation):
                report = self.evaluate(inputs, registry=ledger)
                self.assertFalse(report["stack_lock_match"])
                self.assertIn("foundation_dependencies.toml", str(report["failures"]))

    def test_lock_source_and_rev_query_are_checked_even_with_the_correct_fragment(self):
        for old, new in (("/asupersync?", "/other?"), ("rev=78b64636", "rev=11111111")):
            inputs = _synthetic_clean_inputs()
            runtime = inputs[2]["package"][0]
            runtime["source"] = runtime["source"].replace(old, new)
            self.assertFalse(self.evaluate(inputs)["stack_lock_match"])

    def test_real_registry_and_workspace_sources_match_both_locks(self):
        def read(name):
            return (ROOT / name).read_text(encoding="utf-8")

        errors = MOD.check_stack_lock_parity(
            tomllib.loads(read("franken-stack.lock")), tomllib.loads(read("Cargo.lock")),
            read("Cargo.toml"), tomllib.loads(read("registries/foundation_dependencies.toml")),
        )
        self.assertEqual(errors, [])

    def test_rustsec_diagnostics_survive_other_failing_groups(self):
        inputs = _synthetic_clean_inputs()
        summary = copy.deepcopy(SUMMARY)
        summary["fields"]["advisories"]["errors"] = 1
        summary["fields"]["sources"]["errors"] = 1
        diagnostic = {"type": "diagnostic", "fields": {
            "severity": "error", "code": "vulnerability",
            "advisory": {"id": "RUSTSEC-2026-0659", "package": "serde_json"},
            "graphs": [{"Krate": {"name": "serde_json", "version": "1.0.151"}}],
        }}
        report = self.evaluate(inputs, json.dumps(diagnostic) + "\n" + json.dumps(summary), rc=1)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["advisory_count"], 1)
        self.assertEqual(report["advisories"][0]["id"], "RUSTSEC-2026-0659")
        self.assertIn("sources reported 1", str(report["failures"]))


if __name__ == "__main__":
    unittest.main()
