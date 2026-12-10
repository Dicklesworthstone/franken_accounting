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
    def test_foundation_closure_single_cx_and_yanked_controls(self) -> None:
        policy, metadata, cargo_lock, trees, license_policy = _synthetic_clean_inputs()

        # Positive control: clean single-Cx closure with 0 advisories and 0 yanked crates -> PASS.
        ok = MOD.evaluate_closure(
            policy, metadata, cargo_lock, b"lock-bytes", trees, license_policy, ""
        )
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
        res_yanked = MOD.evaluate_closure(
            policy,
            metadata,
            cargo_lock,
            b"lock-bytes",
            trees,
            license_policy,
            yanked_ndjson,
            deny_exit_code=1,
        )
        self.assertEqual(res_yanked["status"], "FAIL")
        self.assertEqual(res_yanked["yanked_count"], 1)
        self.assertEqual(res_yanked["yanked_crates"][0]["crate"], "serde")
        self.assertEqual(res_yanked["yanked_crates"][0]["version"], "1.0.229")
        self.assertIn("asupersync", res_yanked["yanked_crates"][0]["foundation_owners"])

        # Planted negative control 1b: fail-closed when cargo-deny exits non-zero without structured output.
        res_fail_closed = MOD.evaluate_closure(
            policy,
            metadata,
            cargo_lock,
            b"lock-bytes",
            trees,
            license_policy,
            "error: unexpected argument",
            deny_exit_code=2,
        )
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
        res_dual = MOD.evaluate_closure(
            policy, meta_dual, cargo_lock, b"lock-bytes", trees, license_policy, ""
        )
        self.assertEqual(res_dual["status"], "FAIL")
        self.assertEqual(len(res_dual["asupersync_ids"]), 2)
        self.assertTrue(any("single-Cx violation" in f for f in res_dual["failures"]), res_dual["failures"])

        # Planted negative control 3: Cargo.lock git rev drift vs franken-stack.lock -> FAIL naming crate and both SHAs.
        lock_drift = copy.deepcopy(cargo_lock)
        lock_drift["package"][1]["source"] = (
            "git+https://github.com/Dicklesworthstone/frankengraphdb?rev=b323bd17ceaf81e97ce89e43d8d9f6d5151695cf#b323bd17ceaf81e97ce89e43d8d9f6d5151695cf"
        )
        res_drift = MOD.evaluate_closure(
            policy, metadata, lock_drift, b"lock-bytes", trees, license_policy, ""
        )
        self.assertEqual(res_drift["status"], "FAIL")
        self.assertFalse(res_drift["stack_lock_match"])
        self.assertTrue(
            any("fgdb-types" in f and "b323bd17" in f and "1f854205" in f for f in res_drift["failures"]),
            res_drift["failures"],
        )


if __name__ == "__main__":
    unittest.main()
