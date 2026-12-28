"""Composed candidate integration tests joining discovery, topology, release
work-graph/claims, and step-verdict provenance/UNRUN/expected-refusal boundaries
(bead fa-xlfb)."""

import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSED_SCRIPT = REPO_ROOT / "scripts/composed_candidate_check.py"
TOPOLOGY_SCRIPT = REPO_ROOT / "scripts/topology_check.sh"
GATE_VERDICT_LIB = REPO_ROOT / "scripts/lib/gate_verdict.sh"
RWG_SCRIPT = REPO_ROOT / "scripts/release_work_graph.py"

OWNERS = {
    "G1-04": "fa-nl7",
    "G1-05": "fa-2ihd",
    "G2-07": "fa-0x0",
    "G3-03": "fa-651f",
    "GOV-02": "fa-ygj2",
    "GOV-03": "fa-0hs4.3",
}
LIMIT_CELL_TEST = (
    "concurrent_posts_on_a_limited_account_conflict_through_the_limit_cell_cas_in_both_orders"
)


class ComposedCandidateTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="fa-composed-test-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)
        self.work = Path(tempfile.mkdtemp(prefix="fa-composed-work-"))
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)

        self.git("init", "-q")
        self.git("config", "user.name", "Composed candidate fixture")
        self.git("config", "user.email", "composed@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", "/dev/null")

        for rel in (
            ".beads",
            "registries/robot_schema",
            "crates/fa-conformance/tests",
            "crates/fa-money",
            "crates/fa/src",
            "crates/fa-cli",
            "scripts/lib",
        ):
            (self.repo / rel).mkdir(parents=True, exist_ok=True)

        # Copy the real production scripts byte-for-byte into the isolated fixture repo
        # so topology_check.sh scans ONLY the bounded fixture crates.
        shutil.copy2(TOPOLOGY_SCRIPT, self.repo / "scripts/topology_check.sh")
        shutil.copy2(GATE_VERDICT_LIB, self.repo / "scripts/lib/gate_verdict.sh")
        shutil.copy2(RWG_SCRIPT, self.repo / "scripts/release_work_graph.py")
        shutil.copy2(REPO_ROOT / "scripts/acceptance_tests.py", self.repo / "scripts/acceptance_tests.py")

        (self.repo / "crates/fa-money/Cargo.toml").write_text(
            '[package]\nname = "fa-money"\nversion = "0.0.1"\n', encoding="utf-8"
        )
        (self.repo / "crates/fa/Cargo.toml").write_text(
            '[package]\nname = "fa"\nversion = "0.0.1"\n', encoding="utf-8"
        )
        (self.repo / "crates/fa/src/book.rs").write_text(
            "pub fn read_document_for(capability: &Capability) -> Document { body() }\n",
            encoding="utf-8",
        )
        (self.repo / "crates/fa/src/async_book.rs").write_text(
            "pub async fn read_document_async(capability: &Capability) -> DocumentRead { body() }\n",
            encoding="utf-8",
        )
        (self.repo / "crates/fa-cli/Cargo.toml").write_text(
            '[package]\nname = "fa-cli"\nversion = "0.0.1"\n', encoding="utf-8"
        )
        (self.repo / "crates/fa-conformance/Cargo.toml").write_text(
            '[package]\nname = "fa-conformance"\nversion = "0.0.1"\n', encoding="utf-8"
        )
        self.write_check_script("#!/usr/bin/env bash\n# candidate check v1\n")
        self.write_topology()
        self.write_verbs_and_schema()
        self.write_stack_lock()
        self.write_evidence_artifacts()
        self.write_conformance()
        self.write_foundations()
        self.write_invariants()
        self.write_scoreboard()
        self.write_graph()

    def git(self, *args):
        return subprocess.run(
            ["git", *args],
            cwd=self.repo,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def write_check_script(self, content):
        (self.repo / "scripts/check.sh").write_text(content, encoding="utf-8")

    def write_topology(self):
        (self.repo / "registries/workspace_topology.toml").write_text(
            'schema_version = 1\n'
            'layers = ["foundation", "surface", "verification"]\n\n'
            '[[crate]]\nname = "fa-money"\nlayer = "foundation"\nplanned = false\n\n'
            '[[crate]]\nname = "fa"\nlayer = "surface"\nplanned = false\n\n'
            '[[crate]]\nname = "fa-cli"\nlayer = "surface"\nplanned = false\n\n'
            '[[crate]]\nname = "fa-conformance"\nlayer = "verification"\nplanned = false\n',
            encoding="utf-8",
        )

    def write_cargo_metadata(self, path, include_final_edge=True, illegal_upward_edge=False):
        cli_deps = [{"name": "fa-money", "path": "/crates/fa-money", "kind": None}] if include_final_edge else []
        money_deps = [{"name": "fa-cli", "path": "/crates/fa-cli", "kind": None}] if illegal_upward_edge else []
        meta = {
            "workspace_members": ["fa-money 0.0.1", "fa 0.0.1", "fa-conformance 0.0.1", "fa-cli 0.0.1"],
            "packages": [
                {"id": "fa-money 0.0.1", "name": "fa-money", "dependencies": money_deps},
                {
                    "id": "fa 0.0.1",
                    "name": "fa",
                    "dependencies": [{"name": "fa-money", "path": "/crates/fa-money", "kind": None}],
                },
                {
                    "id": "fa-conformance 0.0.1",
                    "name": "fa-conformance",
                    "dependencies": [{"name": "fa-money", "path": "/crates/fa-money", "kind": None}],
                },
                {"id": "fa-cli 0.0.1", "name": "fa-cli", "dependencies": cli_deps},
            ],
        }
        path.write_text(json.dumps(meta), encoding="utf-8")
        return path

    def write_verbs_and_schema(
        self,
        legacy_322_schema=False,
        drop_nested_shape=False,
        drop_close_emitter=False,
    ):
        verbs_toml = """schema_version = 1

[[verb]]
name = "post"
events = ["entry_posted"]

[[verb]]
name = "statement"
events = ["statement", "custom_statement", "functional_custom_statement"]

[[verb]]
name = "close"
events = ["statement", "custom_statement", "functional_custom_statement", "completed_close_statements"]

[[verb]]
name = "acquisition"
events = ["acquisition_allocation_recorded", "acquisition_allocations"]

[[verb]]
name = "query"
events = ["statement"]

[[verb]]
name = "verify"
events = ["entry_posted"]

[[event]]
name = "entry_posted"
book = true
doc = "Posted entry."
fields = ["entry_id:hex"]

[[event]]
name = "statement"
book = true
doc = "Certified statement."
fields = ["statement_id:hex", "total_minor:i128"]

[[event]]
name = "custom_statement"
book = true
doc = "Custom statement."
fields = ["statement_id:hex"]

[[event]]
name = "functional_custom_statement"
book = true
doc = "Functional custom statement."
fields = ["statement_id:hex"]

[[event]]
name = "completed_close_statements"
book = true
doc = "Statements generated during close."
fields = ["close_id:hex", "statements:[completed_close_statement]"]

[[event]]
name = "acquisition_allocation_recorded"
book = true
doc = "Recorded acquisition allocation."
fields = ["allocation:acquisition_allocation_summary"]

[[event]]
name = "acquisition_allocations"
book = true
doc = "Listed acquisition allocations."
fields = ["allocations:[acquisition_allocation_summary]"]

[[shape]]
name = "completed_close_statement"
doc = "Completed close statement summary."
fields = ["statement_id:hex", "kind:string"]

[[shape]]
name = "acquisition_allocation_summary"
doc = "Acquisition allocation summary."
fields = ["allocation_id:hex", "fair_value_minor:i128"]
"""
        (self.repo / "registries/verbs.toml").write_text(verbs_toml, encoding="utf-8")

        events = [
            {"name": "entry_posted", "book": True, "doc": "Posted entry.",
             "fields": [{"name": "entry_id", "type": "hex"}], "verbs": ["post", "verify"]},
            {"name": "statement", "book": True, "doc": "Certified statement.",
             "fields": [{"name": "statement_id", "type": "hex"}, {"name": "total_minor", "type": "i128"}],
             "verbs": ["query", "statement"] if (legacy_322_schema or drop_close_emitter) else ["close", "query", "statement"]},
            {"name": "custom_statement", "book": True, "doc": "Custom statement.",
             "fields": [{"name": "statement_id", "type": "hex"}],
             "verbs": ["statement"] if legacy_322_schema else ["close", "statement"]},
            {"name": "functional_custom_statement", "book": True, "doc": "Functional custom statement.",
             "fields": [{"name": "statement_id", "type": "hex"}],
             "verbs": ["statement"] if legacy_322_schema else ["close", "statement"]},
        ]
        if not legacy_322_schema:
            events.extend([
                {"name": "completed_close_statements", "book": True, "doc": "Statements generated during close.",
                 "fields": [{"name": "close_id", "type": "hex"}, {"name": "statements", "type": "[completed_close_statement]"}],
                 "verbs": ["close"]},
                {"name": "acquisition_allocation_recorded", "book": True, "doc": "Recorded acquisition allocation.",
                 "fields": [{"name": "allocation", "type": "acquisition_allocation_summary"}],
                 "verbs": ["acquisition"]},
                {"name": "acquisition_allocations", "book": True, "doc": "Listed acquisition allocations.",
                 "fields": [{"name": "allocations", "type": "[acquisition_allocation_summary]"}],
                 "verbs": ["acquisition"]},
            ])
        shapes = []
        if not legacy_322_schema:
            shapes.append({
                "name": "completed_close_statement",
                "doc": "Completed close statement summary.",
                "fields": [{"name": "statement_id", "type": "hex"}, {"name": "kind", "type": "string"}],
            })
            if not drop_nested_shape:
                shapes.append({
                    "name": "acquisition_allocation_summary",
                    "doc": "Acquisition allocation summary.",
                    "fields": [{"name": "allocation_id", "type": "hex"}, {"name": "fair_value_minor", "type": "i128"}],
                })

        envelope = {
            "v": 1,
            "event": "robot_schema",
            "book": None,
            "coordinate": None,
            "authority": None,
            "certificate": None,
            "warnings": [],
            "next_actions": [],
            "data": {"envelope": {}, "events": events, "shapes": shapes},
        }
        (self.repo / "registries/robot_schema/1.jsonl").write_text(
            json.dumps(envelope, separators=(",", ":")) + "\n", encoding="utf-8"
        )

    def write_stack_lock(self):
        (self.repo / "franken-stack.lock").write_text(
            'schema_version = 1\n\n[[foundation]]\nname = "frankengraphdb"\n'
            'rev = "1f854205dae212914a8a41ef53053b8b4d8e201a"\n',
            encoding="utf-8",
        )

    def write_evidence_artifacts(self):
        (self.repo / "registries/evidence_artifacts.toml").write_text(
            'schema_version = 1\n\n[[artifact]]\nid = "FA-ART-LAB-01"\nkind = "lab-campaign"\n',
            encoding="utf-8",
        )

    def write_conformance(self):
        (self.repo / "crates/fa-conformance/tests/substrate.rs").write_text(
            f"#[test]\nfn {LIMIT_CELL_TEST}() {{}}\n", encoding="utf-8"
        )

    def write_foundations(self, esc_upstream="planned", esc_fa_status="interim"):
        (self.repo / "registries/foundation_dependencies.toml").write_text(
            'schema_version = 1\n\n'
            '[[capability]]\nrow = "R-ESC"\nfoundation = "frankengraphdb"\n'
            f'upstream = "{esc_upstream}"\nfa_status = "{esc_fa_status}"\n'
            'posture = "per-limited-account `LimitCell` reservation cells updated by CAS"\n'
            'switch_over = "Switch only through a registered decision card when CAS abort rate passes gate."\n'
            'tracking = "fa-s30"\n'
            f'conformance_tests = ["{LIMIT_CELL_TEST}"]\n\n'
            '[[capability]]\nrow = "R-ERASE"\nfoundation = "frankengraphdb"\n'
            'upstream = "planned"\nfa_status = "interim"\n'
            'posture = "crypto-erasure tombstones"\nswitch_over = "switch when upstream lands"\n'
            'tracking = "fa-v74"\n\n'
            '[[capability]]\nrow = "R-WARDEN"\nfoundation = "frankengraphdb"\n'
            'upstream = "planned"\nfa_status = "interim"\n'
            'posture = "explicit capability checks"\nswitch_over = "switch when upstream lands"\n'
            'tracking = "fa-llx"\n',
            encoding="utf-8",
        )

    def write_invariants(self):
        (self.repo / "registries/invariants.toml").write_text(
            'schema_version = 1\n\n'
            '[[invariant]]\nid = "FA-INV-01"\n\n[[invariant]]\nid = "FA-INV-05"\n\n'
            '[[invariant]]\nid = "FA-INV-09"\n\n[[invariant]]\nid = "FA-INV-10"\n\n'
            '[[invariant]]\nid = "FA-INV-11"\n\n[[invariant]]\nid = "FA-INV-13"\n\n'
            '[[invariant]]\nid = "FA-INV-14"\n\n[[invariant]]\nid = "FA-INV-15"\n\n'
            '[[clause]]\ninvariant = "FA-INV-01"\nid = "balance"\nfirst_gate = "G1"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c1"]\nnegatives = ["n1"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-05"\nid = "evidence-minimum"\nfirst_gate = "G1"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c2"]\nnegatives = ["n2"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-05"\nid = "by-reference-downgrade"\nfirst_gate = "G3"\nstatus = "dormant"\n'
            'activating = ["fa-oimc"]\nwaiver = "forbidden"\n\n'
            '[[clause]]\ninvariant = "FA-INV-09"\nid = "core"\nfirst_gate = "G1"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c3"]\nnegatives = ["n3"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-09"\nid = "intent-outcome"\nfirst_gate = "G2"\nstatus = "dormant"\n'
            'activating = ["fa-nl7"]\nwaiver = "forbidden"\n\n'
            '[[clause]]\ninvariant = "FA-INV-10"\nid = "core"\nfirst_gate = "G1"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c4"]\nnegatives = ["n4"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-10"\nid = "whole-entry"\nfirst_gate = "G3"\nstatus = "dormant"\n'
            'activating = ["fa-5c1"]\nwaiver = "forbidden"\n\n'
            '[[clause]]\ninvariant = "FA-INV-10"\nid = "access-log"\nfirst_gate = "G3"\nstatus = "dormant"\n'
            'activating = ["fa-7dw"]\nwaiver = "forbidden"\n\n'
            '[[clause]]\ninvariant = "FA-INV-11"\nid = "core"\nfirst_gate = "G1"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c5"]\nnegatives = ["n5"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-11"\nid = "report-replay"\nfirst_gate = "G3"\nstatus = "dormant"\n'
            'activating = ["fa-oimc", "fa-v74"]\nwaiver = "forbidden"\n\n'
            '[[clause]]\ninvariant = "FA-INV-13"\nid = "core"\nfirst_gate = "G2"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c6"]\nnegatives = ["n6"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-13"\nid = "declared-pairs"\nfirst_gate = "G3"\nstatus = "dormant"\n'
            'activating = ["fa-76hy"]\nwaiver = "forbidden"\n\n'
            '[[clause]]\ninvariant = "FA-INV-14"\nid = "leaf-envelope"\nfirst_gate = "G1"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c7"]\nnegatives = ["n7"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-14"\nid = "consistency"\nfirst_gate = "G2"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c8"]\nnegatives = ["n8"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-14"\nid = "erasure"\nfirst_gate = "G3"\nstatus = "dormant"\n'
            'activating = ["fa-v74"]\nwaiver = "forbidden"\n\n'
            '[[clause]]\ninvariant = "FA-INV-15"\nid = "core"\nfirst_gate = "G1"\nstatus = "live"\n'
            'owner = "fa-2ihd"\nwaiver = "forbidden"\ncheckers = ["c9"]\nnegatives = ["n9"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-15"\nid = "limits"\nfirst_gate = "G2"\nstatus = "live"\n'
            'owner = "fa-s30"\nwaiver = "forbidden"\ncheckers = ["c10"]\nnegatives = ["n10"]\n\n'
            '[[clause]]\ninvariant = "FA-INV-15"\nid = "escrow"\nfirst_gate = "G4"\nstatus = "dormant"\n'
            'activating = ["fa-0mft"]\nwaiver = "forbidden"\n\n'
            '[gate_g1]\nclauses = ["FA-INV-01.balance", "FA-INV-05.evidence-minimum", "FA-INV-09.core", '
            '"FA-INV-10.core", "FA-INV-11.core", "FA-INV-14.leaf-envelope", "FA-INV-15.core"]\n\n'
            '[shipped_capabilities]\n'
            'post = ["FA-INV-01.balance"]\n'
            'statement = ["FA-INV-11.core"]\n'
            'close = ["FA-INV-01.balance"]\n'
            'acquisition = ["FA-INV-01.balance"]\n'
            'query = ["FA-INV-10.core"]\n'
            'verify = ["FA-INV-14.leaf-envelope"]\n',
            encoding="utf-8",
        )

    def write_scoreboard(self):
        parts = [
            'verdict_producer = "fa-0hs4.2"\n',
            "\n".join(
                f'[[{"governance_row" if c.startswith("GOV-") else "gate_criterion"}]]\n'
                f'id = "{c}"\nexpected = "absent"\nbead = "{o}"\n'
                for c, o in OWNERS.items()
            ),
        ]
        for idx in range(1, 41):
            gid = f"V{idx:02d}"
            if gid == "V03":
                row = dict(
                    id=gid, plan_ref="§§5,17", name="incremental reads", severity="major",
                    scope="release_scoped", criteria=["G1-05"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="measurement", required_owners=["fa-2ihd"],
                    conditional_owners=["fa-0hs4.6"],
                    switch_condition="100k-entry cold/warm measurements with live incumbent.",
                    present_alternative="Resident fold reuse without stated-scale claims.",
                )
            elif gid == "V12":
                row = dict(
                    id=gid, plan_ref="§6", name="exact units and FX", severity="critical",
                    scope="release_mandatory", criteria=["G1-05"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="differential", required_owners=["fa-pvt7"],
                )
            elif gid == "V15":
                row = dict(
                    id=gid, plan_ref="§§5,9", name="reconciliation", severity="critical",
                    scope="release_mandatory", criteria=["G1-05"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="cli", required_owners=["fa-nwgf"],
                )
            elif gid == "V18":
                row = dict(
                    id=gid, plan_ref="§§8,9", name="privacy", severity="critical",
                    scope="release_mandatory", criteria=["G3-03"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="differential", required_owners=["fa-v74"],
                )
            elif gid == "V25":
                row = dict(
                    id=gid, plan_ref="§15.5", name="query", severity="critical",
                    scope="release_mandatory", criteria=["G3-03"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="differential", required_owners=["fa-5c1"],
                )
            elif gid == "V38":
                row = dict(
                    id=gid, plan_ref="§17", name="operability", severity="major",
                    scope="conditional", criteria=["G1-05"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="measurement", required_owners=[],
                    conditional_owners=["fa-0hs4.6"],
                    switch_condition="100k-entry cold CLI and warm fad operability measurements.",
                    present_alternative="Bounded synthetic-book checks with no 100k claim.",
                )
            elif gid == "V39":
                row = dict(
                    id=gid, plan_ref="cases §§6-12", name="public-record forensic cases", severity="major",
                    scope="release_scoped", criteria=["G3-03"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="differential", required_owners=["fa-wwip"],
                    deferred_owners=["fa-yugf"], deferred_owner="fa-yugf",
                    exclusion_scope="Public-record case studies remain outside core 1.0 release blocking.",
                )
            else:
                row = dict(
                    id=gid, plan_ref="§5", name=f"obligation {gid}", severity="critical",
                    scope="release_mandatory", criteria=["G1-05"],
                    implementation=["crates/fa-conformance/tests/substrate.rs"],
                    evidence_class="differential", required_owners=["fa-2ihd"],
                )
            lines = ["[[vision_claim]]"] + [f"{k} = {json.dumps(v)}" for k, v in row.items()]
            parts.append("\n".join(lines) + "\n")

        parts.append(
            '[[downstream_exclusion]]\n'
            'id = "DOWNSTREAM-WASTE"\n'
            'name = "FrankenWaste downstream domain extension (WM-01..WM-18)"\n'
            'owner = "fa-r8zg.12"\n'
            'groups = ["WM-01/02/03/08/12:physical-dimension-estimate-schedule-valuation"]\n'
            'exclusion_scope = "Independent downstream acceptance outside core 1.0 release closure."\n'
        )
        (self.repo / "registries/scoreboard.toml").write_text("\n".join(parts), encoding="utf-8")

    def write_graph(self, downgraded_owner=None):
        """Build a coherent blocking graph; optionally downgrade ONE named owner's edge to `related`."""
        def dep(src, dst, rel="blocks"):
            return {"issue_id": src, "depends_on_id": dst, "type": rel}

        edge_type = lambda owner: "related" if downgraded_owner == owner else "blocks"
        issues = [
            {"id": "fa-nfq2", "status": "open", "dependencies": [
                dep("fa-nfq2", "fa-wwip"),
                dep("fa-nfq2", "fa-nl7"),
                dep("fa-nfq2", "fa-2ihd"),
                dep("fa-nfq2", "fa-0x0"),
                dep("fa-nfq2", "fa-651f"),
                dep("fa-nfq2", "fa-ygj2"),
                dep("fa-nfq2", "fa-0hs4.3"),
                dep("fa-nfq2", "fa-7dw"),
                dep("fa-nfq2", "fa-76hy"),
            ]},
            {"id": "fa-wwip", "status": "open", "dependencies": [
                dep("fa-wwip", "fa-ubl0.3"),
                dep("fa-wwip", "fa-0hs4.2"),
                dep("fa-wwip", "fa-oimc"),
                dep("fa-wwip", "fa-5c1", edge_type("fa-5c1")),
                dep("fa-wwip", "fa-v74", edge_type("fa-v74")),
                dep("fa-wwip", "fa-pvt7", edge_type("fa-pvt7")),
                dep("fa-wwip", "fa-nwgf", edge_type("fa-nwgf")),
            ]},
            {"id": "fa-5c1", "status": "in_progress", "dependencies": [dep("fa-5c1", "fa-llx")]},
            {"id": "fa-7dw", "status": "open", "dependencies": [dep("fa-7dw", "fa-0x0")]},
            {"id": "fa-0mft", "status": "open", "title": "Repin fgdb to d189445f", "dependencies": []},
        ]
        for bid in (
            "fa-ubl0.3", "fa-0hs4.2", "fa-nl7", "fa-2ihd", "fa-0x0", "fa-651f",
            "fa-ygj2", "fa-0hs4.3", "fa-oimc", "fa-v74", "fa-76hy", "fa-llx",
            "fa-s30", "fa-pvt7", "fa-nwgf", "fa-0hs4.6", "fa-yugf", "fa-r8zg.12",
        ):
            issues.append({"id": bid, "status": "open", "dependencies": []})

        (self.repo / ".beads/issues.jsonl").write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in issues),
            encoding="utf-8",
        )

    def run_composed(self, revision, meta_path, expected_rc, extra_args=()):
        cmd = [
            sys.executable, "-B", str(COMPOSED_SCRIPT),
            revision,
            "--repo", str(self.repo),
            "--cargo-metadata", str(meta_path),
            # On a busy machine only a hang may reach a limit; a case about the
            # watchdog names its own in extra_args, and the last one counts.
            "--watchdog-secs", "600",
            *extra_args,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        self.assertEqual(
            proc.returncode, expected_rc,
            f"expected exit {expected_rc}, got {proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )
        return json.loads(proc.stdout)

    def write_observed_responses(self, path, branch="trunk"):
        records = [
            {
                "v": 1, "event": "completed_close_statements",
                "book": "book-alpha",
                "coordinate": {"branch": branch, "period": "2026-01"},
                "data": {
                    "close_id": "aa11",
                    "statements": [{"statement_id": "bb22", "kind": "balance_sheet"}],
                },
            },
            {
                "v": 1, "event": "acquisition_allocation_recorded",
                "book": "book-alpha",
                "coordinate": {"branch": branch, "period": "2026-01"},
                "data": {"allocation": {"allocation_id": "cc33", "fair_value_minor": 125000}},
            },
            {
                "v": 1, "event": "acquisition_allocations",
                "book": "book-alpha",
                "coordinate": {"branch": branch, "period": "2026-01"},
                "data": {"allocations": [{"allocation_id": "cc33", "fair_value_minor": 125000}]},
            },
        ]
        path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        return path

    def test_composed_candidate_rejects_mixed_contracts_and_evidence(self):
        commit_a = self.commit("Coherent candidate Tree A with full contracts and narrower R-ESC interim")
        tree_a = self.git("rev-parse", f"{commit_a}^{{tree}}")
        check_blob_a = self.git("rev-parse", f"{commit_a}:scripts/check.sh")
        inv_blob_a = self.git("rev-parse", f"{commit_a}:registries/invariants.toml")
        fnd_blob_a = self.git("rev-parse", f"{commit_a}:registries/foundation_dependencies.toml")

        meta_ok = self.write_cargo_metadata(self.work / "meta-ok.json")
        obs_ok = self.write_observed_responses(self.work / "obs-ok.jsonl", branch="trunk")
        tx_ok = self.work / "step1.log"
        tx_ok.write_text("PASS step1\n", encoding="utf-8")
        steps_ok = self.work / "steps-ok.jsonl"
        steps_ok.write_text(
            json.dumps({
                "step": "robot-schema", "status": "PASS",
                "tree_hash": tree_a, "check_script_blob": check_blob_a,
                "transcript_path": str(tx_ok),
            }) + "\n",
            encoding="utf-8",
        )
        binding = json.dumps({"book": "book-alpha", "branch": "trunk", "period": "2026-01"})

        # 0. Positive coherent candidate with legitimate narrower R-ESC interim & scoped V03/V38/V39 -> PASS.
        ok = self.run_composed(
            commit_a, meta_ok, 0,
            extra_args=(
                "--expect-tree", tree_a,
                "--expect-blob", f"registries/invariants.toml={inv_blob_a}",
                "--expect-final-edge", "fa-cli->fa-money",
                "--observed-responses", str(obs_ok),
                "--expect-request-binding", binding,
                "--step-verdicts", str(steps_ok),
                "--claimed-aggregate", "PASS",
                "--require-positive-coverage",
            ),
        )
        self.assertEqual(ok["result"], "PASS")
        self.assertEqual(ok["platform_completion"], "complete")
        self.assertEqual(ok["product_correctness"], "PASS")
        self.assertEqual(ok["release_qualification"]["status"], "unqualified")
        self.assertFalse(ok["mutates_notes"])
        self.assertTrue(ok["planes"]["topology"]["expected_final_edge_seen"])
        self.assertEqual(ok["planes"]["release_work_graph"]["conditional_escrow"]["result"], "verified_interim")

        # 1. Replay legacy 322-event pin against 325-event verbs -> FAIL (robot_schema_drift).
        self.write_verbs_and_schema(legacy_322_schema=True)
        c_322 = self.commit("Legacy 322-event robot_schema against 325-event verbs")
        r_322 = self.run_composed(c_322, meta_ok, 1)
        self.assertEqual(r_322["reason"], "robot_schema_drift")
        self.assertIn("acquisition_allocation_recorded", r_322["planes"]["discovery"]["missing_events"])
        self.assertIn("completed_close_statements", r_322["planes"]["discovery"]["missing_events"])
        self.assertIn("acquisition_allocation_summary", r_322["planes"]["discovery"]["missing_shapes"])

        # 2. Drop nested shape acquisition_allocation_summary -> FAIL (missing_nested_shape).
        self.write_verbs_and_schema(drop_nested_shape=True)
        c_shape = self.commit("Drop nested acquisition_allocation_summary shape")
        r_shape = self.run_composed(c_shape, meta_ok, 1)
        self.assertEqual(r_shape["reason"], "missing_nested_shape")

        # 3. Drop close emitter on statement -> FAIL (missing_emitting_verb).
        self.write_verbs_and_schema(drop_close_emitter=True)
        c_emit = self.commit("Drop close emitter on statement")
        r_emit = self.run_composed(c_emit, meta_ok, 1)
        self.assertEqual(r_emit["reason"], "missing_emitting_verb")

        # Restore coherent verbs/schema.
        self.write_verbs_and_schema()

        # 4. Omit final topology edge -> FAIL (missing_final_edge); illegal upward edge -> FAIL (topology_violation).
        c_clean = self.commit("Restore coherent schema")
        meta_no_last = self.write_cargo_metadata(self.work / "meta-no-last.json", include_final_edge=False)
        r_no_last = self.run_composed(c_clean, meta_no_last, 1, extra_args=("--expect-final-edge", "fa-cli->fa-money"))
        self.assertEqual(r_no_last["reason"], "missing_final_edge")

        meta_up = self.write_cargo_metadata(self.work / "meta-upward.json", illegal_upward_edge=True)
        r_up = self.run_composed(c_clean, meta_up, 1)
        self.assertEqual(r_up["reason"], "topology_violation")

        # 5. Replace blocks with related on EACH of fa-5c1, fa-v74, fa-pvt7, fa-nwgf in isolation -> FAIL.
        isolated_results = {}
        for owner in ("fa-5c1", "fa-v74", "fa-pvt7", "fa-nwgf"):
            self.write_graph(downgraded_owner=owner)
            c_rel = self.commit(f"Downgrade {owner} from blocks to related")
            r_rel = self.run_composed(c_rel, meta_ok, 1)
            isolated_results[owner] = r_rel["reason"]
            self.assertIn(r_rel["reason"], ("unreachable_invariant_activator", "unreachable_vision_claim_owner"))
        self.write_graph()

        # 6. Demand native escrow from interim planned foundation -> FAIL.
        self.write_foundations(esc_upstream="planned", esc_fa_status="live")
        c_esc = self.commit("Inflate R-ESC live while upstream planned")
        r_esc = self.run_composed(c_esc, meta_ok, 1)
        self.assertIn(r_esc["reason"], ("inflated_foundation_status", "unverified_escrow_live_switch"))
        self.write_foundations()

        # 7. Sibling tree B replaying consistent pair of Tree A blob hashes -> FAIL.
        self.write_check_script("#!/usr/bin/env bash\n# candidate check v2 (changed script)\n")
        c_b = self.commit("Tree B changes scripts/check.sh")
        tree_b = self.git("rev-parse", f"{c_b}^{{tree}}")
        # Also test stale blob pair by altering foundations slightly in Tree C.
        (self.repo / "registries/foundation_dependencies.toml").write_text(
            (self.repo / "registries/foundation_dependencies.toml").read_text(encoding="utf-8") + "\n# sibling\n",
            encoding="utf-8",
        )
        c_c = self.commit("Tree C sibling foundations")
        r_sib = self.run_composed(
            c_c, meta_ok, 1,
            extra_args=(
                "--expect-blob", f"registries/invariants.toml={inv_blob_a}",
                "--expect-blob", f"registries/foundation_dependencies.toml={fnd_blob_a}",
            ),
        )
        self.assertEqual(r_sib["reason"], "stale_or_mismatched_blob")

        # 8. Genuine prior passing step whose check_script_blob came from Tree A against changed Tree B -> FAIL.
        steps_stale_script = self.work / "steps-stale-script.jsonl"
        steps_stale_script.write_text(
            json.dumps({
                "step": "robot-schema", "status": "PASS",
                "tree_hash": tree_b, "check_script_blob": check_blob_a,
                "transcript_path": str(tx_ok),
            }) + "\n",
            encoding="utf-8",
        )
        r_stale_script = self.run_composed(c_b, meta_ok, 1, extra_args=("--step-verdicts", str(steps_stale_script)))
        self.assertEqual(r_stale_script["reason"], "stale_step_provenance")

        # 9. Internally consistent payload/totals with changed branch vs independently expected binding -> FAIL.
        obs_estate = self.write_observed_responses(self.work / "obs-estate.jsonl", branch="estate")
        r_branch = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=("--observed-responses", str(obs_estate), "--expect-request-binding", binding),
        )
        self.assertEqual(r_branch["reason"], "request_binding_mismatch")

        # 9b. Required field set to null or list-typed field passed as bare object -> FAIL.
        obs_bad_shape = self.work / "obs-bad-shape.jsonl"
        obs_bad_shape.write_text(
            json.dumps({
                "v": 1, "event": "completed_close_statements",
                "book": "book-alpha",
                "coordinate": {"branch": "trunk", "period": "2026-01"},
                "data": {"close_id": None, "statements": {"statement_id": "bb22", "kind": "balance_sheet"}},
            }) + "\n",
            encoding="utf-8",
        )
        r_bad_shape = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=("--observed-responses", str(obs_bad_shape)),
        )
        self.assertEqual(r_bad_shape["reason"], "observed_response_schema_mismatch")

        # 9c. Wrong envelope version on observed response -> FAIL (invalid_observed_response).
        obs_bad_ver = self.work / "obs-bad-ver.jsonl"
        obs_bad_ver.write_text(
            json.dumps({
                "v": 2, "event": "completed_close_statements",
                "book": "book-alpha",
                "coordinate": {"branch": "trunk", "period": "2026-01"},
                "data": {"close_id": "aa11", "statements": [{"statement_id": "bb22", "kind": "balance_sheet"}]},
            }) + "\n",
            encoding="utf-8",
        )
        r_bad_ver = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=("--observed-responses", str(obs_bad_ver)),
        )
        self.assertEqual(r_bad_ver["reason"], "invalid_observed_response")

        # 10. Negative runs never write git verdict notes.
        notes = self.git("notes", "--ref=fa-verdict", "list")
        self.assertEqual(notes, "")

        print(json.dumps({
            "event": "xlfb_split_log",
            "case": "composed_candidate_rejects_mixed_contracts_and_evidence",
            "os": ok["os"],
            "shell": ok["shell"],
            "candidate": commit_a,
            "tree": tree_a,
            "manifest_digest": ok["manifest_digest"],
            "accepted": [{"case": "coherent_narrower_interim", "exit": 0, "elapsed_ms": ok["elapsed_ms"]}],
            "rejected": [
                {"case": "legacy_322_vs_325", "reason": r_322["reason"], "exit": 1},
                {"case": "dropped_nested_shape", "reason": r_shape["reason"], "exit": 1},
                {"case": "dropped_close_emitter", "reason": r_emit["reason"], "exit": 1},
                {"case": "omitted_final_edge", "reason": r_no_last["reason"], "exit": 1},
                {"case": "illegal_upward_edge", "reason": r_up["reason"], "exit": 1},
                {"case": "isolated_related_downgrades", "reasons": isolated_results, "exit": 1},
                {"case": "inflated_escrow_live", "reason": r_esc["reason"], "exit": 1},
                {"case": "sibling_tree_blobs", "reason": r_sib["reason"], "exit": 1},
                {"case": "stale_check_script_step", "reason": r_stale_script["reason"], "exit": 1},
                {"case": "changed_branch_binding", "reason": r_branch["reason"], "exit": 1},
            ],
        }, sort_keys=True))

    def test_composed_candidate_distinguishes_unrun_and_expected_refusal(self):
        commit_a = self.commit("Candidate for UNRUN, watchdog, truncated-prefix, and expected-refusal controls")
        tree_a = self.git("rev-parse", f"{commit_a}^{{tree}}")
        check_blob_a = self.git("rev-parse", f"{commit_a}:scripts/check.sh")
        meta_ok = self.write_cargo_metadata(self.work / "meta-ok.json")
        tx_pass = self.work / "pass.log"
        tx_pass.write_text("PASS case1\n", encoding="utf-8")

        # 1. Watchdog timeout -> UNRUN (exit 2), NEVER PASS or mistaken FAIL.
        slow_topo = self.work / "slow_topology.sh"
        slow_topo.write_text("#!/usr/bin/env bash\nsleep 5\n", encoding="utf-8")
        slow_topo.chmod(slow_topo.stat().st_mode | stat.S_IXUSR)
        r_timeout = self.run_composed(
            commit_a, meta_ok, 2,
            extra_args=("--topology-script", str(slow_topo), "--watchdog-secs", "1"),
        )
        self.assertEqual(r_timeout["result"], "UNRUN")
        self.assertEqual(r_timeout["reason"], "topology_watchdog_timeout")
        self.assertTrue(r_timeout["planes"]["topology"]["timed_out"])
        self.assertEqual(r_timeout["platform_completion"], "incomplete")

        # 2a. Truncated prefix: passing case 1 followed by timeout (UNRUN) -> UNRUN (exit 2).
        steps_trunc_timeout = self.work / "steps-trunc-timeout.jsonl"
        steps_trunc_timeout.write_text(
            json.dumps({"step": "case1_pass", "status": "PASS", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "transcript_path": str(tx_pass)}) + "\n" +
            json.dumps({"step": "case2_timeout", "status": "UNRUN", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "reason": "watchdog_timeout"}) + "\n",
            encoding="utf-8",
        )
        r_trunc_to = self.run_composed(commit_a, meta_ok, 2, extra_args=("--step-verdicts", str(steps_trunc_timeout)))
        self.assertEqual(r_trunc_to["result"], "UNRUN")
        self.assertIn("case2_timeout", r_trunc_to["unrun_steps"])

        # 2b. Truncated prefix: passing case 1 followed by missing transcript -> UNRUN (exit 2).
        steps_missing_tx = self.work / "steps-missing-tx.jsonl"
        steps_missing_tx.write_text(
            json.dumps({"step": "case1_pass", "status": "PASS", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "transcript_path": str(tx_pass)}) + "\n" +
            json.dumps({"step": "case2_no_tx", "status": "PASS", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "transcript_path": str(self.work / "absent.log")}) + "\n",
            encoding="utf-8",
        )
        r_no_tx = self.run_composed(commit_a, meta_ok, 2, extra_args=("--step-verdicts", str(steps_missing_tx)))
        self.assertEqual(r_no_tx["result"], "UNRUN")
        self.assertEqual(r_no_tx["reason"], "missing_transcript")
        self.assertIn("case2_no_tx", r_no_tx["unrun_steps"])

        # 2c. Truncated prefix: passing case 1 followed by bad last record (FAIL) -> FAIL (exit 1).
        steps_bad_last = self.work / "steps-bad-last.jsonl"
        steps_bad_last.write_text(
            json.dumps({"step": "case1_pass", "status": "PASS", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "transcript_path": str(tx_pass)}) + "\n" +
            json.dumps({"step": "case2_bad_last", "status": "FAIL", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "reason": "last_record_mismatch"}) + "\n",
            encoding="utf-8",
        )
        r_bad_last = self.run_composed(commit_a, meta_ok, 1, extra_args=("--step-verdicts", str(steps_bad_last)))
        self.assertEqual(r_bad_last["result"], "FAIL")
        self.assertIn("case2_bad_last", r_bad_last["failed_steps"])

        # 3. Forged aggregate PASS over UNRUN step -> FAIL (forged_aggregate_verdict, exit 1).
        r_forged = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=("--step-verdicts", str(steps_trunc_timeout), "--claimed-aggregate", "PASS"),
        )
        self.assertEqual(r_forged["result"], "FAIL")
        self.assertEqual(r_forged["reason"], "forged_aggregate_verdict")

        # 3b. Forged aggregate PASS without step verdicts when positive coverage required,
        #     or with missing candidate binary -> FAIL (forged_aggregate_verdict, exit 1).
        r_forged_nopos = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=("--claimed-aggregate", "PASS", "--require-positive-coverage"),
        )
        self.assertEqual(r_forged_nopos["reason"], "forged_aggregate_verdict")

        r_forged_bin = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=("--binary", str(self.work / "missing-fa"), "--claimed-aggregate", "PASS"),
        )
        self.assertEqual(r_forged_bin["reason"], "forged_aggregate_verdict")

        # 3c. Explicit null or omitted transcript_path on PASS -> UNRUN; duplicate step verdict -> FAIL; watchdog<=0 -> UNRUN;
        #     request binding without observed responses -> UNRUN.
        steps_null_tx = self.work / "steps-null-tx.jsonl"
        steps_null_tx.write_text(
            json.dumps({"step": "case_null_tx", "status": "PASS", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "transcript_path": None}) + "\n",
            encoding="utf-8",
        )
        r_null_tx = self.run_composed(commit_a, meta_ok, 2, extra_args=("--step-verdicts", str(steps_null_tx)))
        self.assertEqual(r_null_tx["reason"], "missing_transcript")

        steps_omit_tx = self.work / "steps-omit-tx.jsonl"
        steps_omit_tx.write_text(
            json.dumps({"step": "case_omit_tx", "status": "PASS", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a}) + "\n",
            encoding="utf-8",
        )
        r_omit_tx = self.run_composed(commit_a, meta_ok, 2, extra_args=("--step-verdicts", str(steps_omit_tx)))
        self.assertEqual(r_omit_tx["reason"], "missing_transcript")

        r_bind_no_obs = self.run_composed(
            commit_a, meta_ok, 2,
            extra_args=("--expect-request-binding", json.dumps({"book": "book-alpha", "branch": "trunk"})),
        )
        self.assertEqual(r_bind_no_obs["reason"], "missing_observed_responses")

        steps_dup = self.work / "steps-dup.jsonl"
        steps_dup.write_text(
            json.dumps({"step": "dup_step", "status": "FAIL", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a}) + "\n" +
            json.dumps({"step": "dup_step", "status": "PASS", "tree_hash": tree_a,
                        "check_script_blob": check_blob_a, "transcript_path": str(tx_pass)}) + "\n",
            encoding="utf-8",
        )
        r_dup = self.run_composed(commit_a, meta_ok, 1, extra_args=("--step-verdicts", str(steps_dup)))
        self.assertIn("dup_step", r_dup["failed_steps"])

        r_bad_wd = self.run_composed(commit_a, meta_ok, 2, extra_args=("--watchdog-secs", "0"))
        self.assertEqual(r_bad_wd["result"], "UNRUN")

        # 4. Missing dependency (absent metadata or absent candidate binary) -> UNRUN (exit 2).
        r_no_meta = self.run_composed(commit_a, self.work / "nonexistent-meta.json", 2)
        self.assertEqual(r_no_meta["result"], "UNRUN")
        self.assertEqual(r_no_meta["reason"], "missing_cargo_metadata")

        r_no_bin = self.run_composed(commit_a, meta_ok, 2, extra_args=("--binary", str(self.work / "missing-fa")))
        self.assertEqual(r_no_bin["result"], "UNRUN")
        self.assertEqual(r_no_bin["reason"], "missing_candidate_binary")

        # 5. Documented EXPECTED_REFUSAL stays separate from passed_steps and NEVER earns positive credit.
        steps_refusal = self.work / "steps-expected-refusal.jsonl"
        steps_refusal.write_text(
            json.dumps({
                "step": "unsupported_op_probe", "status": "EXPECTED_REFUSAL",
                "tree_hash": tree_a, "check_script_blob": check_blob_a,
                "expected_refusal_code": "FA-REF-001",
            }) + "\n",
            encoding="utf-8",
        )
        r_ref_only = self.run_composed(commit_a, meta_ok, 0, extra_args=("--step-verdicts", str(steps_refusal)))
        sv = r_ref_only["planes"]["step_verdicts"]
        self.assertEqual(r_ref_only["product_correctness"], "EXPECTED_REFUSAL_ONLY")
        self.assertEqual(sv["passed_steps"], [])
        self.assertEqual(len(sv["expected_refusals"]), 1)
        self.assertFalse(sv["positive_coverage_earned"])
        self.assertEqual(r_ref_only["release_qualification"]["status"], "unqualified")

        # Claiming aggregate PASS with positive coverage required from refusal-only -> forged FAIL (exit 1).
        r_ref_forged = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=(
                "--step-verdicts", str(steps_refusal),
                "--claimed-aggregate", "PASS",
                "--require-positive-coverage",
            ),
        )
        self.assertEqual(r_ref_forged["reason"], "forged_aggregate_verdict")

        # Requiring positive coverage WITHOUT --claimed-aggregate PASS still refuses refusal-only (exit 1)
        # and returns UNRUN (exit 2) when step verdicts were omitted altogether.
        r_ref_req_pos = self.run_composed(
            commit_a, meta_ok, 1,
            extra_args=("--step-verdicts", str(steps_refusal), "--require-positive-coverage"),
        )
        self.assertEqual(r_ref_req_pos["reason"], "missing_positive_coverage")

        r_omitted_req_pos = self.run_composed(
            commit_a, meta_ok, 2,
            extra_args=("--require-positive-coverage",),
        )
        self.assertEqual(r_omitted_req_pos["reason"], "missing_positive_coverage")

        # Undocumented EXPECTED_REFUSAL (missing code) -> FAIL (exit 1).
        steps_bad_ref = self.work / "steps-undoc-refusal.jsonl"
        steps_bad_ref.write_text(
            json.dumps({
                "step": "mystery_refusal", "status": "EXPECTED_REFUSAL",
                "tree_hash": tree_a, "check_script_blob": check_blob_a,
            }) + "\n",
            encoding="utf-8",
        )
        r_bad_ref = self.run_composed(commit_a, meta_ok, 1, extra_args=("--step-verdicts", str(steps_bad_ref)))
        self.assertEqual(r_bad_ref["reason"], "undocumented_refusal")

        print(json.dumps({
            "event": "xlfb_split_log",
            "case": "composed_candidate_distinguishes_unrun_and_expected_refusal",
            "os": r_ref_only["os"],
            "shell": r_ref_only["shell"],
            "candidate": commit_a,
            "tree": tree_a,
            "unrun_cases": [
                {"case": "watchdog_timeout", "reason": r_timeout["reason"], "exit": 2},
                {"case": "truncated_pass_then_timeout", "unrun": r_trunc_to["unrun_steps"], "exit": 2},
                {"case": "truncated_pass_then_missing_tx", "reason": r_no_tx["reason"], "exit": 2},
                {"case": "missing_metadata", "reason": r_no_meta["reason"], "exit": 2},
                {"case": "missing_binary", "reason": r_no_bin["reason"], "exit": 2},
            ],
            "fail_cases": [
                {"case": "truncated_pass_then_bad_last", "failed": r_bad_last["failed_steps"], "exit": 1},
                {"case": "forged_pass_over_unrun", "reason": r_forged["reason"], "exit": 1},
                {"case": "forged_positive_from_refusal_only", "reason": r_ref_forged["reason"], "exit": 1},
                {"case": "undocumented_refusal", "reason": r_bad_ref["reason"], "exit": 1},
            ],
            "expected_refusal_case": {
                "product_correctness": r_ref_only["product_correctness"],
                "positive_coverage_earned": sv["positive_coverage_earned"],
                "expected_refusals": sv["expected_refusals"],
                "exit": 0,
            },
        }, sort_keys=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
