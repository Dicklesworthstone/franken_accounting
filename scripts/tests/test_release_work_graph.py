"""Pin the release graph audit's failure, invariant-activation, conditional-foundation,
single-tree provenance, and V01-V40 release-claim boundaries (beads fa-nfq2.2, fa-kal6, fa-ynu3)."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve().parents[1] / "release_work_graph.py"
OWNERS = {
    "G1-04": "fa-nl7",
    "G1-05": "fa-2ihd",
    "G2-07": "fa-0x0",
    "G3-03": "fa-651f",
    "GOV-02": "fa-ygj2",
    "GOV-03": "fa-0hs4.3",
}
LIMIT_CELL_TEST = "concurrent_posts_on_a_limited_account_conflict_through_the_limit_cell_cas_in_both_orders"


class ReleaseWorkGraphTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="fa-release-graph-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)
        self.git("init", "-q")
        self.git("config", "user.name", "Release graph fixture")
        self.git("config", "user.email", "release-graph@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", "/dev/null")
        self.graph = self.repo / ".beads/issues.jsonl"
        self.graph.parent.mkdir(parents=True, exist_ok=True)
        (self.repo / "registries").mkdir(parents=True, exist_ok=True)
        (self.repo / "crates/fa-conformance/tests").mkdir(parents=True, exist_ok=True)
        self.write_scoreboard()
        self.write_verbs()
        self.write_stack_lock()
        self.write_evidence_artifacts()
        self.write_conformance()
        self.write_foundations()
        self.write_invariants()

    def git(self, *args, cwd=None):
        return subprocess.run(
            ["git", *args],
            cwd=cwd or self.repo,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()

    def write_scoreboard(
        self,
        include_vision_claims=True,
        suppress_goals=(),
        duplicate_goal=None,
        goal_overrides=None,
        include_downstream=True,
        verdict_producer="fa-0hs4.2",
        closure_decisions=(),
    ):
        scoreboard = self.repo / "registries/scoreboard.toml"
        parts = []
        if verdict_producer is not None:
            parts.append(f"verdict_producer = {json.dumps(verdict_producer)}\n")
        parts.append(
            "\n".join(
                f'[[{"governance_row" if criterion.startswith("GOV-") else "gate_criterion"}]]\n'
                f'id = "{criterion}"\nexpected = "absent"\nbead = "{owner}"\n'
                for criterion, owner in OWNERS.items()
            )
        )
        if include_vision_claims:
            overrides = goal_overrides or {}
            suppressed = set(suppress_goals)
            for idx in range(1, 41):
                gid = f"V{idx:02d}"
                if gid in suppressed:
                    continue
                if gid == "V04":
                    row = dict(
                        id=gid,
                        plan_ref="§7",
                        name="period law",
                        severity="critical",
                        scope="release_mandatory",
                        criteria=["G1-05"],
                        implementation=["crates/fa-conformance/tests/substrate.rs"],
                        evidence_class="lab-campaign",
                        required_owners=["fa-94qd", "fa-0fl"],
                    )
                elif gid == "V03":
                    row = dict(
                        id=gid,
                        plan_ref="§§5,17",
                        name="incremental reads",
                        severity="major",
                        scope="release_scoped",
                        criteria=["G1-05"],
                        implementation=["crates/fa-conformance/tests/substrate.rs"],
                        evidence_class="measurement",
                        required_owners=["fa-2ihd"],
                        conditional_owners=["fa-0hs4.6"],
                        switch_condition="100k-entry cold/warm measurements with live incumbent.",
                        present_alternative="Resident incremental fold reuse without stated-scale claims.",
                    )
                elif gid == "V38":
                    row = dict(
                        id=gid,
                        plan_ref="§17",
                        name="operability",
                        severity="major",
                        scope="conditional",
                        criteria=["G1-05"],
                        implementation=["crates/fa-conformance/tests/substrate.rs"],
                        evidence_class="measurement",
                        required_owners=[],
                        conditional_owners=["fa-0hs4.6"],
                        switch_condition="100k-entry cold CLI and warm fad operability measurements.",
                        present_alternative="Bounded synthetic-book checks with no 100k latency claim.",
                    )
                elif gid == "V39":
                    row = dict(
                        id=gid,
                        plan_ref="cases §§6-12",
                        name="public-record forensic cases",
                        severity="major",
                        scope="release_scoped",
                        criteria=["G3-03"],
                        implementation=["crates/fa-conformance/tests/substrate.rs"],
                        evidence_class="differential",
                        required_owners=["fa-wwip"],
                        deferred_owners=["fa-yugf"],
                        deferred_owner="fa-yugf",
                        exclusion_scope="Public-record case studies W/E/L/M/X/C remain outside core 1.0 release blocking.",
                    )
                else:
                    row = dict(
                        id=gid,
                        plan_ref="§5",
                        name=f"obligation {gid}",
                        severity="critical",
                        scope="release_mandatory",
                        criteria=["G1-05"],
                        implementation=["crates/fa-conformance/tests/substrate.rs"],
                        evidence_class="differential",
                        required_owners=["fa-2ihd"],
                    )
                if gid in overrides:
                    row.update(overrides[gid])
                def render_row(r):
                    lines = ["[[vision_claim]]"]
                    for k, v in r.items():
                        if v is None:
                            continue
                        lines.append(f"{k} = {json.dumps(v)}")
                    return "\n".join(lines) + "\n"
                parts.append(render_row(row))
                if duplicate_goal == gid:
                    parts.append(render_row(row))
        if include_downstream:
            parts.append(
                '[[downstream_exclusion]]\n'
                'id = "DOWNSTREAM-WASTE"\n'
                'name = "FrankenWaste downstream domain extension (WM-01..WM-18)"\n'
                'owner = "fa-r8zg.12"\n'
                'groups = ["WM-01/02/03/08/12:physical-dimension-estimate-schedule-valuation"]\n'
                'exclusion_scope = "Independent downstream FrankenWaste acceptance outside core 1.0 release closure."\n'
            )
        for bead, decision in closure_decisions:
            parts.append(
                "[[closure_decision]]\n"
                f"bead = {json.dumps(bead)}\n"
                f"decision = {json.dumps(decision)}\n"
            )
        scoreboard.write_text("\n".join(parts), encoding="utf-8")

    def write_verbs(self, verbs=("post", "query", "verify")):
        lines = ["schema_version = 1\n"]
        for name in verbs:
            lines.append(f'[[verb]]\nname = "{name}"\n')
        (self.repo / "registries/verbs.toml").write_text("\n".join(lines), encoding="utf-8")

    def write_stack_lock(self, fgdb_rev="1f854205dae212914a8a41ef53053b8b4d8e201a"):
        (self.repo / "franken-stack.lock").write_text(
            f'schema_version = 1\n\n[[foundation]]\nname = "frankengraphdb"\nrev = "{fgdb_rev}"\n',
            encoding="utf-8",
        )

    def write_evidence_artifacts(self, extra_artifacts=""):
        (self.repo / "registries/evidence_artifacts.toml").write_text(
            "schema_version = 1\n" + extra_artifacts,
            encoding="utf-8",
        )

    def write_conformance(self, test_names=(LIMIT_CELL_TEST,)):
        body = "\n".join(f"#[test]\nfn {name}() {{}}\n" for name in test_names)
        (self.repo / "crates/fa-conformance/tests/substrate.rs").write_text(
            body, encoding="utf-8"
        )

    def write_foundations(
        self,
        esc_upstream="planned",
        esc_fa_status="interim",
        esc_posture="per-limited-account `LimitCell` reservation cells updated by CAS (§5.5, §0.4 decision 7)",
        esc_switch_over="registered decision row; abort-rate gate reported in both",
        esc_tracking="fa-s30",
        esc_tests=(LIMIT_CELL_TEST,),
    ):
        tests_toml = json.dumps(list(esc_tests))
        content = f"""schema_version = 1

[[capability]]
row = "R-WARDEN"
capability = "Macaroon caveats"
status = "Partial"
posture = "Steward pre-observation refusal"
switch_over = "adopt compiled caveats"
foundation = "frankengraphdb"
upstream = "partial"
fa_status = "interim"
tracking = "fa-llx"

[[capability]]
row = "R-ERASE"
capability = "ErasureCutSpec and typed tombstones"
status = "Planned"
posture = "ErasureCut refused FA-REF-088"
switch_over = "enable the intent; FA-INV-14 erasure clauses go live"
foundation = "frankengraphdb"
upstream = "planned"
fa_status = "interim"
tracking = "fa-v74"

[[capability]]
row = "R-KEY"
capability = "Per-party subject key lifecycle"
status = "Planned"
posture = "three-line book keys"
switch_over = "adopt subject key lifecycle"
foundation = "frankengraphdb"
upstream = "planned"
fa_status = "interim"
tracking = "fa-v74"

[[capability]]
row = "R-ESC"
capability = "Escrow domains (balance limits without hot locks)"
status = "Planned"
posture = "{esc_posture}"
switch_over = "{esc_switch_over}"
foundation = "frankengraphdb"
upstream = "{esc_upstream}"
fa_status = "{esc_fa_status}"
tracking = "{esc_tracking}"
conformance_tests = {tests_toml}
"""
        (self.repo / "registries/foundation_dependencies.toml").write_text(
            content, encoding="utf-8"
        )

    def write_invariants(
        self,
        whole_entry_act=("fa-5c1",),
        access_log_act=("fa-7dw",),
        erasure_act=("fa-v74",),
        by_ref_act=("fa-oimc",),
        report_replay_act=("fa-oimc", "fa-v74"),
        intent_outcome_act=("fa-nl7",),
        escrow_status="dormant",
        escrow_owner="fa-0mft",
        escrow_checkers=(),
        escrow_negatives=(),
        escrow_artifact=None,
        escrow_activating=("fa-0mft",),
        include_whole_entry=True,
        duplicate_whole_entry=False,
        shipped_query_clauses=("FA-INV-10.core",),
        waiver_value="forbidden",
    ):
        escrow_lines = [
            '[[clause]]',
            'invariant = "FA-INV-15"',
            'id = "escrow"',
            f'status = "{escrow_status}"',
            'first_gate = "G3"',
            f'waiver = "{waiver_value}"',
        ]
        if escrow_status == "live":
            if escrow_owner:
                escrow_lines.append(f'owner = "{escrow_owner}"')
            if escrow_checkers:
                escrow_lines.append(f"checkers = {json.dumps(list(escrow_checkers))}")
            if escrow_negatives:
                escrow_lines.append(f"negatives = {json.dumps(list(escrow_negatives))}")
            if escrow_artifact:
                escrow_lines.append(f'artifact = "{escrow_artifact}"')
        else:
            escrow_lines.append(f"activating = {json.dumps(list(escrow_activating))}")
        escrow_block = "\n".join(escrow_lines)

        whole_entry_block = ""
        if include_whole_entry:
            single = (
                '[[clause]]\n'
                'invariant = "FA-INV-10"\n'
                'id = "whole-entry"\n'
                'status = "dormant"\n'
                'first_gate = "G3"\n'
                f"activating = {json.dumps(list(whole_entry_act))}\n"
                'waiver = "forbidden"\n'
            )
            whole_entry_block = single + (("\n" + single) if duplicate_whole_entry else "")

        content = f"""schema_version = 1

[gate_g1]
clauses = ["FA-INV-05.evidence-minimum", "FA-INV-09.core", "FA-INV-10.core", "FA-INV-11.core", "FA-INV-14.leaf-envelope", "FA-INV-14.consistency", "FA-INV-15.core"]

[shipped_capabilities]
post = ["FA-INV-05.evidence-minimum", "FA-INV-09.core", "FA-INV-10.core", "FA-INV-15.core"]
query = {json.dumps(list(shipped_query_clauses))}
verify = ["FA-INV-11.core", "FA-INV-14.leaf-envelope", "FA-INV-14.consistency"]

[[invariant]]
id = "FA-INV-05"
[[invariant]]
id = "FA-INV-09"
[[invariant]]
id = "FA-INV-10"
[[invariant]]
id = "FA-INV-11"
[[invariant]]
id = "FA-INV-14"
[[invariant]]
id = "FA-INV-15"

[[clause]]
invariant = "FA-INV-05"
id = "evidence-minimum"
status = "live"
first_gate = "G1"
owner = "fa-lp6"
checkers = ["c1"]
negatives = ["n1"]
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-05"
id = "by-reference-downgrade"
status = "dormant"
first_gate = "G3"
activating = {json.dumps(list(by_ref_act))}
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-09"
id = "core"
status = "live"
first_gate = "G1"
owner = "fa-op5"
checkers = ["c2"]
negatives = ["n2"]
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-09"
id = "intent-outcome"
status = "dormant"
first_gate = "G2"
activating = {json.dumps(list(intent_outcome_act))}
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-10"
id = "core"
status = "live"
first_gate = "G1"
owner = "fa-llx"
checkers = ["c3"]
negatives = ["n3"]
waiver = "forbidden"

{whole_entry_block}

[[clause]]
invariant = "FA-INV-10"
id = "access-log"
status = "dormant"
first_gate = "G3"
activating = {json.dumps(list(access_log_act))}
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-11"
id = "core"
status = "live"
first_gate = "G1"
owner = "fa-we7"
checkers = ["c4"]
negatives = ["n4"]
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-11"
id = "report-replay"
status = "dormant"
first_gate = "G3"
activating = {json.dumps(list(report_replay_act))}
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-14"
id = "leaf-envelope"
status = "live"
first_gate = "G1"
owner = "fa-l3c"
checkers = ["c5"]
negatives = ["n5"]
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-14"
id = "consistency"
status = "live"
first_gate = "G1"
owner = "fa-l3c"
checkers = ["c6"]
negatives = ["n6"]
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-14"
id = "erasure"
status = "dormant"
first_gate = "G3"
activating = {json.dumps(list(erasure_act))}
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-15"
id = "core"
status = "live"
first_gate = "G1"
owner = "fa-rqe"
checkers = ["c7"]
negatives = ["n7"]
waiver = "forbidden"

[[clause]]
invariant = "FA-INV-15"
id = "limits"
status = "live"
first_gate = "G2"
owner = "fa-rqe"
checkers = ["c8"]
negatives = ["n8"]
waiver = "forbidden"

{escrow_block}
"""
        (self.repo / "registries/invariants.toml").write_text(content, encoding="utf-8")

    def write_graph(
        self,
        relation="blocks",
        cycle=False,
        scoped_edge="blocks",
        erasure_edge="blocks",
        alt_scoped_edge=None,
        escrow_edge=None,
        v04_second_owner_edge="blocks",
        closed_ids=("fa-2ihd", "fa-s30"),
        in_progress_ids=("fa-5c1", "fa-v74", "fa-94qd"),
        repin_title="Re-pin FrankenGraphDB (351 commits behind b323bd17)",
        extra_issues=(),
        extra_edges=None,
        descriptions=None,
        issue_types=None,
        closed_at=None,
    ):
        edges = {
            "fa-nfq2": [("blocks", "fa-wwip"), ("blocks", "fa-0hs4.3"), ("blocks", "fa-ygj2")],
            "fa-wwip": [
                ("blocks", "fa-bridge"),
                ("blocks", "fa-0hs4.2"),
                ("blocks", "fa-nl7"),
                ("blocks", "fa-7dw"),
                ("blocks", "fa-oimc"),
                ("blocks", "fa-y6eu"),
                ("blocks", "fa-0fl"),
            ],
            "fa-bridge": [("blocks", "fa-ubl0.3")],
            "fa-y6eu": [("blocks", "fa-91gh")],
            "fa-91gh": [("blocks", "fa-newk")],
            "fa-7dw": [("blocks", "fa-0x0")],
            "fa-5c1": [("blocks", "fa-llx")],
            "fa-s30": [("blocks", "fa-llx")],
            "fa-newk": [],
        }
        if v04_second_owner_edge is not None:
            edges["fa-bridge"].append((v04_second_owner_edge, "fa-94qd"))
        if relation is not None:
            edges["fa-bridge"].extend((relation, target) for target in ("fa-2ihd", "fa-651f"))
        if scoped_edge is not None:
            edges["fa-91gh"].append((scoped_edge, "fa-5c1"))
        if erasure_edge is not None:
            edges["fa-newk"].append((erasure_edge, "fa-v74"))
        if alt_scoped_edge is not None:
            edges["fa-nfq2"].append(("blocks", "fa-alt-reader"))
            edges["fa-alt-reader"] = [(alt_scoped_edge, "fa-5c1")]
        if escrow_edge is not None:
            edges["fa-nfq2"].append((escrow_edge, "fa-0mft"))
        if cycle:
            edges["fa-ubl0.3"] = [("blocks", "fa-nfq2")]
        for src, added in (extra_edges or {}).items():
            edges.setdefault(src, []).extend(added)

        ids = (
            set(edges)
            | set(OWNERS.values())
            | set(extra_issues)
            | {
                "fa-0hs4.2",
                "fa-0hs4.6",
                "fa-ubl0.3",
                "fa-lp6",
                "fa-op5",
                "fa-llx",
                "fa-we7",
                "fa-l3c",
                "fa-rqe",
                "fa-5c1",
                "fa-7dw",
                "fa-oimc",
                "fa-v74",
                "fa-0mft",
                "fa-s30",
                "fa-94qd",
                "fa-0fl",
                "fa-yugf",
                "fa-r8zg.12",
            }
        )
        for edge_list in edges.values():
            for _, target in edge_list:
                ids.add(target)
        closed_set = set(closed_ids)
        in_prog_set = set(in_progress_ids)
        desc_map = descriptions or {}
        type_map = issue_types or {}
        closed_at_map = closed_at or {}
        rows = []
        for issue in sorted(ids):
            st = "closed" if issue in closed_set else "in_progress" if issue in in_prog_set else "open"
            row = dict(
                id=issue,
                status=st,
                dependencies=[
                    dict(issue_id=issue, depends_on_id=target, type=kind)
                    for kind, target in edges.get(issue, ())
                ],
            )
            if issue in type_map:
                row["issue_type"] = type_map[issue]
            if issue in closed_at_map:
                row["closed_at"] = closed_at_map[issue]
            if issue == "fa-0mft":
                row["title"] = repin_title
                row["description"] = "Historical pin b323bd17 behind upstream c6b17db3."
            if issue == "fa-alt-reader":
                row["description"] = "```acceptance-tests\nnone: synthetic alternate path fixture\n```\n"
            if issue in desc_map:
                row["description"] = desc_map[issue]
            rows.append(row)
        self.graph.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def commit(self, message, add_all=True):
        if add_all:
            self.git(
                "add",
                ".beads/issues.jsonl",
                "registries/scoreboard.toml",
                "registries/invariants.toml",
                "registries/verbs.toml",
                "registries/foundation_dependencies.toml",
                "registries/evidence_artifacts.toml",
                "franken-stack.lock",
                "crates/fa-conformance/tests/substrate.rs",
            )
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def audit(self, revision, expected_status, extra_args=(), cwd=None):
        result = subprocess.run(
            [sys.executable, "-B", SCRIPT, revision, *extra_args],
            cwd=cwd or self.repo,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, expected_status, result.stdout + result.stderr)
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"Invalid graph receipt: {exc}\n{result.stdout}\n{result.stderr}")

    # ------------------------------------------------------------------
    # Preserved fa-nfq2.2 acceptance tests
    # ------------------------------------------------------------------

    def test_release_work_graph_rejects_missing_mandatory_blocking_path(self):
        self.write_graph(relation=None)
        self.commit("Acyclic graph with missing release prerequisites")
        receipt = self.audit("HEAD", 1)
        self.assertEqual(receipt["missing"], ["G1-05", "G3-03"])
        self.assertNotIn("cycle", receipt)
        self.write_graph(cycle=True)
        self.commit("All prerequisites present in a blocking cycle")
        receipt = self.audit("HEAD", 1)
        self.assertEqual(receipt["reason"], "blocking_cycle")
        self.assertIn("fa-ubl0.3", receipt["cycle"])

    def test_release_work_graph_rejects_informational_edges_and_wrong_snapshot(self):
        self.git(
            "add",
            "registries/scoreboard.toml",
            "registries/invariants.toml",
            "registries/verbs.toml",
            "registries/foundation_dependencies.toml",
            "registries/evidence_artifacts.toml",
            "franken-stack.lock",
            "crates/fa-conformance/tests/substrate.rs",
        )
        self.commit("Release registry before the graph was tracked", add_all=False)
        self.assertEqual(self.audit("HEAD", 2)["result"], "UNRUN")
        self.write_graph(relation="parent-child")
        historical = self.commit("Earlier graph reaches two owners only by informational edges")
        for relation in ("related", "discovered-from"):
            self.write_graph(relation=relation)
            self.commit(f"Replace with {relation}")
            self.assertEqual(self.audit("HEAD", 1)["missing"], ["G1-05", "G3-03"])
        self.write_graph()
        self.assertEqual(self.audit("HEAD", 1)["missing"], ["G1-05", "G3-03"])
        self.commit("Record repaired blocker links")
        receipt = self.audit(historical, 1)
        self.assertEqual(receipt["commit"], historical)
        self.assertEqual(receipt["beads_blob"], self.git("rev-parse", f"{historical}:.beads/issues.jsonl"))
        self.assertEqual(receipt["missing"], ["G1-05", "G3-03"])
        self.assertEqual(self.audit("nonexistent-candidate", 2)["result"], "UNRUN")
        with self.graph.open("a", encoding="utf-8") as graph:
            graph.write('{"id":"fa-2ihd","status":"open"}\n')
        self.commit("Ambiguous duplicate issue")
        receipt = self.audit("HEAD", 2)
        self.assertIn("duplicate issue fa-2ihd", receipt["reason"])

    def test_release_work_graph_keeps_transitive_prerequisites_and_execution_separate(self):
        self.write_graph()
        commit = self.commit("Candidate with complete registered release prerequisites")
        receipt = self.audit("HEAD", 0)
        self.assertEqual(receipt["commit"], commit)
        self.assertEqual(receipt["tree"], self.git("rev-parse", "HEAD^{tree}"))
        self.assertEqual(receipt["result"], "PASS")
        self.assertEqual(receipt["execution"], "unqualified")
        checks = {check["criterion"]: check for check in receipt["checks"]}
        self.assertEqual(checks["G1-05"]["blocking_path"], ["fa-nfq2", "fa-wwip", "fa-bridge", "fa-2ihd"])
        self.assertEqual(checks["G1-05"]["owner_status"], "closed")
        self.assertEqual(checks["GENESIS-OBSERVED"]["blocking_path"], ["fa-wwip", "fa-bridge", "fa-ubl0.3"])
        self.assertEqual(checks["TIER-1"]["blocking_path"], ["fa-wwip", "fa-0hs4.2"])

    # ------------------------------------------------------------------
    # fa-kal6 acceptance tests
    # ------------------------------------------------------------------

    def test_release_rejects_unreachable_required_invariant_activators(self):
        # 1. Reproduce the old green 25-check graph where fa-5c1 and fa-v74 are unreachable.
        self.write_graph(scoped_edge=None, erasure_edge=None)
        self.commit("Old green graph missing fa-5c1 and fa-v74 blocking paths")
        old_green = self.audit("HEAD", 1)
        self.assertTrue(old_green["graph_coverage"]["legacy_25_passed"])
        self.assertEqual(old_green["reason"], "unreachable_invariant_activator")
        missing_pairs = {(m["clause"], m["owner"]) for m in old_green["missing_invariant_activators"]}
        self.assertEqual(
            missing_pairs,
            {
                ("FA-INV-10.whole-entry", "fa-5c1"),
                ("FA-INV-11.report-replay", "fa-v74"),
                ("FA-INV-14.erasure", "fa-v74"),
            },
        )

        # 2. Add the required reader blocking paths: graph passes while qualification stays unqualified.
        self.write_graph(scoped_edge="blocks", erasure_edge="blocks")
        self.commit("Add required reader paths to fa-5c1 and fa-v74")
        repaired = self.audit("HEAD", 0)
        self.assertEqual(repaired["graph_coverage"]["status"], "PASS")
        self.assertEqual(repaired["activation"]["status"], "incomplete")
        self.assertEqual(repaired["observed_verdicts"]["status"], "unobserved")
        self.assertEqual(repaired["release_qualification"]["status"], "unqualified")
        inv_map = {c["clause"]: c for c in repaired["invariant_checks"]}
        replay_acts = {a["owner"]: a["blocking_path"] for a in inv_map["FA-INV-11.report-replay"]["activators"]}
        self.assertEqual(replay_acts["fa-oimc"], ["fa-nfq2", "fa-wwip", "fa-oimc"])
        self.assertEqual(replay_acts["fa-v74"], ["fa-nfq2", "fa-wwip", "fa-y6eu", "fa-91gh", "fa-newk", "fa-v74"])

        # 3. Downgrade only fa-91gh -> fa-5c1 to related: old 25 checks pass, new audit fails.
        self.write_graph(scoped_edge="related", erasure_edge="blocks")
        self.commit("Downgrade scoped-read edge to related")
        rel_scoped = self.audit("HEAD", 1)
        self.assertTrue(rel_scoped["graph_coverage"]["legacy_25_passed"])
        self.assertEqual(rel_scoped["reason"], "unreachable_invariant_activator")
        self.assertEqual(
            [(m["clause"], m["owner"], m["result"]) for m in rel_scoped["missing_invariant_activators"]],
            [("FA-INV-10.whole-entry", "fa-5c1", "informational_edge_only")],
        )

        # 4. Downgrade only fa-newk -> fa-v74 to related: multi-activator FA-INV-11.report-replay + FA-INV-14.erasure fail.
        self.write_graph(scoped_edge="blocks", erasure_edge="related")
        self.commit("Downgrade erasure edge to related")
        rel_erase = self.audit("HEAD", 1)
        self.assertTrue(rel_erase["graph_coverage"]["legacy_25_passed"])
        self.assertEqual(
            {(m["clause"], m["owner"], m["result"]) for m in rel_erase["missing_invariant_activators"]},
            {
                ("FA-INV-11.report-replay", "fa-v74", "informational_edge_only"),
                ("FA-INV-14.erasure", "fa-v74", "informational_edge_only"),
            },
        )

        # 5. Alternate valid blocking path control: downgrade primary route while alternate route stays blocks -> PASS,
        #    then downgrade the final alternate route -> FAIL.
        self.write_graph(scoped_edge="related", erasure_edge="blocks", alt_scoped_edge="blocks")
        self.commit("Alternate blocking path witnesses fa-5c1 after primary edge downgraded")
        alt_pass = self.audit("HEAD", 0)
        alt_whole = {c["clause"]: c for c in alt_pass["invariant_checks"]}["FA-INV-10.whole-entry"]
        self.assertEqual(alt_whole["activators"][0]["blocking_path"], ["fa-nfq2", "fa-alt-reader", "fa-5c1"])
        self.write_graph(scoped_edge="related", erasure_edge="blocks", alt_scoped_edge="related")
        self.commit("Downgrade final alternate blocking path to related")
        alt_fail = self.audit("HEAD", 1)
        self.assertEqual(alt_fail["reason"], "unreachable_invariant_activator")

        # 6. Swap two activating owners while preserving count: reject mutation.
        self.write_graph(scoped_edge="blocks", erasure_edge="blocks")
        self.write_invariants(whole_entry_act=("fa-v74",), erasure_act=("fa-5c1",))
        self.commit("Swap fa-5c1 and fa-v74 activating owners while preserving reachable count")
        swapped = self.audit("HEAD", 1)
        self.assertEqual(swapped["reason"], "activating_owner_mismatch")

        # 7. Inject a duplicate clause ID: reject mutation.
        self.write_invariants(duplicate_whole_entry=True)
        self.commit("Inject duplicate FA-INV-10.whole-entry clause")
        dup = self.audit("HEAD", 1)
        self.assertEqual(dup["reason"], "duplicate_clause_id")

        # 8. Silent removal of mandatory clause: reject mutation.
        self.write_invariants(include_whole_entry=False)
        self.commit("Silently delete FA-INV-10.whole-entry")
        removed = self.audit("HEAD", 1)
        self.assertEqual(removed["reason"], "missing_mandatory_clause")

        # 9. Shipped capability depends on a dormant clause EVEN AFTER its activating bead closes.
        self.write_invariants(shipped_query_clauses=("FA-INV-10.core", "FA-INV-10.whole-entry"))
        self.write_graph(closed_ids=("fa-2ihd", "fa-s30", "fa-5c1"))
        self.commit("Shipped query depends on dormant whole-entry after fa-5c1 closes")
        shipped_dormant = self.audit("HEAD", 1)
        self.assertEqual(shipped_dormant["reason"], "shipped_capability_depends_on_dormant_clause")
        self.assertEqual(shipped_dormant["activation"]["shipped_dormant_violations"][0]["activating_statuses"]["fa-5c1"], "closed")

        # 10. Dangling activator ID must fail.
        self.write_invariants(whole_entry_act=("fa-ghost",))
        self.write_graph()
        self.commit("Dangling activator ID fa-ghost")
        dangling = self.audit("HEAD", 1)
        self.assertEqual(dangling["reason"], "unreachable_invariant_activator")
        self.assertEqual(dangling["missing_invariant_activators"][0]["result"], "missing_owner")

        print(json.dumps({
            "event": "kal6_split_log",
            "case": "release_rejects_unreachable_required_invariant_activators",
            "accepted": [
                {"case": "repaired_reader_paths", "exit": 0, "tree": repaired["tree"],
                 "manifest_digest": repaired["manifest_digest"], "paths": replay_acts},
                {"case": "alternate_blocking_route", "exit": 0, "tree": alt_pass["tree"],
                 "path": alt_whole["activators"][0]["blocking_path"]},
            ],
            "rejected": [
                {"case": "old_green_missing_paths", "exit": 1, "reason": old_green["reason"], "tree": old_green["tree"]},
                {"case": "downgrade_fa_5c1_related", "exit": 1, "reason": rel_scoped["reason"], "tree": rel_scoped["tree"]},
                {"case": "downgrade_fa_v74_related", "exit": 1, "reason": rel_erase["reason"], "tree": rel_erase["tree"]},
                {"case": "downgrade_final_alt_route", "exit": 1, "reason": alt_fail["reason"], "tree": alt_fail["tree"]},
                {"case": "swapped_activating_owners", "exit": 1, "reason": swapped["reason"], "tree": swapped["tree"]},
                {"case": "duplicate_clause_id", "exit": 1, "reason": dup["reason"], "tree": dup["tree"]},
                {"case": "silent_removal_mandatory_clause", "exit": 1, "reason": removed["reason"], "tree": removed["tree"]},
                {"case": "shipped_dormant_after_close", "exit": 1, "reason": shipped_dormant["reason"], "tree": shipped_dormant["tree"]},
                {"case": "dangling_activator_id", "exit": 1, "reason": dangling["reason"], "tree": dangling["tree"]},
            ],
        }, sort_keys=True))

        # 11. Live repository historical counterexample at c0f0907e (if present in enclosing checkout).
        if (REPO_ROOT / ".git").exists():
            c0 = subprocess.run(
                ["git", "rev-parse", "--verify", "c0f0907ee3507aa941ca96dfc6e7e3a9022cbd44^{commit}"],
                cwd=REPO_ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            if c0.returncode == 0:
                hist = self.audit("c0f0907ee3507aa941ca96dfc6e7e3a9022cbd44", 1, cwd=REPO_ROOT)
                self.assertTrue(hist["graph_coverage"]["legacy_25_passed"])
                hist_missing = {(m["clause"], m["owner"]) for m in hist["missing_invariant_activators"]}
                self.assertIn(("FA-INV-10.whole-entry", "fa-5c1"), hist_missing)
                self.assertIn(("FA-INV-14.erasure", "fa-v74"), hist_missing)
                self.assertIn(("FA-INV-11.report-replay", "fa-v74"), hist_missing)
                self.assertEqual(hist["conditional_escrow"]["result"], "verified_interim")

    def test_release_does_not_inflate_conditional_escrow_status(self):
        # 1. Legitimate verified interim case: R-ESC planned/interim, LimitCell CAS conformance present,
        #    fa-s30 tracking closed, fa-0mft NOT forced onto fa-nfq2 blocking path and pin reconciled.
        self.write_graph(escrow_edge=None)
        self.commit("Verified interim R-ESC with LimitCell CAS conformance")
        interim = self.audit("HEAD", 0)
        esc = interim["conditional_escrow"]
        self.assertEqual(esc["result"], "verified_interim")
        self.assertEqual(esc["applicable_posture"], "conditional_interim")
        self.assertFalse(esc["promotes_to_live"])
        self.assertEqual(esc["waiver"], "none")
        self.assertEqual(esc["interim_tracking"], "fa-s30")
        self.assertEqual(esc["repin_reconciliation"][0]["status"], "superseded_pin_description")
        self.assertEqual(interim["release_qualification"]["status"], "unqualified")

        # 2. Flip R-ESC to live while upstream is still planned -> reject inflation.
        self.write_foundations(esc_upstream="planned", esc_fa_status="live")
        self.commit("Inflate R-ESC fa_status=live while upstream=planned")
        inflated = self.audit("HEAD", 1)
        self.assertIn(inflated["reason"], ("inflated_foundation_status", "unverified_escrow_live_switch"))
        self.assertEqual(inflated["conditional_escrow"]["result"], "rejected_unverified_live_switch")

        # 3. Flip both R-ESC and FA-INV-15.escrow to live with no live owner/checkers/conflict/abort-rate evidence -> reject.
        self.write_foundations(esc_upstream="live", esc_fa_status="live")
        self.write_invariants(
            escrow_status="live",
            escrow_owner="fa-0mft",
            escrow_checkers=("fa-conformance::tests/substrate.rs::escrow_live",),
            escrow_negatives=("fa-conformance::tests/substrate.rs::escrow_conflict",),
            escrow_artifact=None,
        )
        self.commit("Flip R-ESC live without blocking owner or abort-rate evidence")
        no_ev = self.audit("HEAD", 1)
        self.assertEqual(no_ev["reason"], "unverified_escrow_live_switch")
        self.assertFalse(no_ev["conditional_escrow"]["promotes_to_live"])

        # 4. Missing conformance test in crates/fa-conformance/tests/substrate.rs -> reject interim.
        self.write_foundations(esc_upstream="planned", esc_fa_status="interim")
        self.write_invariants(escrow_status="dormant")
        self.write_conformance(test_names=())
        self.commit("Remove LimitCell CAS conformance test")
        no_ct = self.audit("HEAD", 1)
        self.assertEqual(no_ct["reason"], "missing_conformance_test")

        # 5. Unknown applicability value -> reject.
        self.write_conformance(test_names=(LIMIT_CELL_TEST,))
        self.write_foundations(esc_upstream="experimental", esc_fa_status="interim")
        self.commit("Unknown upstream applicability on R-ESC")
        bad_app = self.audit("HEAD", 1)
        self.assertEqual(bad_app["reason"], "unknown_applicability")

        # 6. Waiver attempt on FA-INV-15.escrow -> reject.
        self.write_foundations(esc_upstream="planned", esc_fa_status="interim")
        self.write_invariants(escrow_status="dormant", waiver_value="allowed")
        self.commit("Attempt waiver on FA-INV-15.escrow")
        waived = self.audit("HEAD", 1)
        self.assertEqual(waived["reason"], "waiver_forbidden")

        # 7. Complete legitimate live escrow switch control: live upstream, reachable owner,
        #    checkers, conflict negatives, live conformance test, and abort-rate artifact -> PASS.
        self.write_foundations(esc_upstream="live", esc_fa_status="live")
        self.write_evidence_artifacts(
            '\n[[artifact]]\nid = "FA-ART-BENCH-ESC-01"\nkind = "benchmark"\n'
        )
        self.write_invariants(
            escrow_status="live",
            escrow_owner="fa-0mft",
            escrow_checkers=("fa-conformance::tests/substrate.rs::escrow_live",),
            escrow_negatives=("fa-conformance::tests/substrate.rs::escrow_conflict",),
            escrow_artifact="FA-ART-BENCH-ESC-01",
            waiver_value="forbidden",
        )
        self.write_graph(escrow_edge="blocks")
        self.commit("Complete verified live escrow switch")
        live_ok = self.audit("HEAD", 0)
        self.assertEqual(live_ok["conditional_escrow"]["result"], "verified_live")
        self.assertTrue(live_ok["conditional_escrow"]["promotes_to_live"])

        print(json.dumps({
            "event": "kal6_split_log",
            "case": "release_does_not_inflate_conditional_escrow_status",
            "accepted": [
                {"case": "verified_interim_limit_cell_cas", "exit": 0, "tree": interim["tree"],
                 "witness": esc["result"], "conformance_tests": esc["conformance_tests"]},
                {"case": "complete_live_escrow_switch", "exit": 0, "tree": live_ok["tree"],
                 "witness": live_ok["conditional_escrow"]["result"]},
            ],
            "rejected": [
                {"case": "planned_inflated_to_live", "exit": 1, "reason": inflated["reason"], "tree": inflated["tree"]},
                {"case": "live_missing_evidence", "exit": 1, "reason": no_ev["reason"], "tree": no_ev["tree"]},
                {"case": "missing_conformance_test", "exit": 1, "reason": no_ct["reason"], "tree": no_ct["tree"]},
                {"case": "unknown_applicability", "exit": 1, "reason": bad_app["reason"], "tree": bad_app["tree"]},
                {"case": "waiver_attempt", "exit": 1, "reason": waived["reason"], "tree": waived["tree"]},
            ],
        }, sort_keys=True))

    def test_release_binds_all_registries_and_evidence_to_one_tree(self):
        self.write_graph()
        commit_a = self.commit("Tree A with coherent registries and conformance")
        receipt_a = self.audit("HEAD", 0)
        tree_a = receipt_a["tree"]
        inv_blob_a = receipt_a["invariants_blob"]
        fnd_blob_a = receipt_a["foundations_blob"]
        conf_blob_a = receipt_a["conformance_blob"]
        self.assertEqual(len(receipt_a["inputs"]), 8)
        self.assertEqual(len(receipt_a["manifest_digest"]), 64)

        # Positive control: exact single-tree binding passes.
        bound_ok = self.audit(
            commit_a,
            0,
            extra_args=(
                "--expect-tree",
                tree_a,
                "--expect-blob",
                f"registries/invariants.toml={inv_blob_a}",
                "--expect-blob",
                f"registries/foundation_dependencies.toml={fnd_blob_a}",
                "--expect-blob",
                f"crates/fa-conformance/tests/substrate.rs={conf_blob_a}",
            ),
        )
        self.assertEqual(bound_ok["manifest_digest"], receipt_a["manifest_digest"])

        # Dirty working tree mutations cannot alter the immutable commit audit.
        (self.repo / "registries/invariants.toml").write_text("broken = [\n", encoding="utf-8")
        immutable_ok = self.audit(commit_a, 0)
        self.assertEqual(immutable_ok["invariants_blob"], inv_blob_a)

        # Commit B updates foundations posture comment; passing Tree A's stale blob or stale tree MUST fail.
        self.write_invariants()
        self.write_foundations(
            esc_posture="per-limited-account `LimitCell` reservation cells updated by CAS (re-pinned)"
        )
        commit_b = self.commit("Tree B updates foundation_dependencies.toml")
        stale_blob = self.audit(
            commit_b,
            1,
            extra_args=("--expect-blob", f"registries/foundation_dependencies.toml={fnd_blob_a}"),
        )
        self.assertEqual(stale_blob["reason"], "stale_or_mismatched_blob")
        self.assertEqual(stale_blob["blob_mismatches"][0]["path"], "registries/foundation_dependencies.toml")
        self.assertEqual(stale_blob["blob_mismatches"][0]["expected"], fnd_blob_a)
        self.assertNotEqual(stale_blob["blob_mismatches"][0]["actual"], fnd_blob_a)

        stale_tree = self.audit(
            commit_b,
            1,
            extra_args=(
                "--expect-tree",
                tree_a,
                "--expect-blob",
                f"registries/foundation_dependencies.toml={fnd_blob_a}",
            ),
        )
        self.assertEqual(stale_tree["reason"], "stale_or_mismatched_tree")
        self.assertEqual(stale_tree["release_qualification"]["status"], "unqualified")
        self.assertEqual(len(stale_tree["blob_mismatches"]), 1)

        # Malformed --expect-blob -> UNRUN (exit 2).
        bad_arg = self.audit(commit_b, 2, extra_args=("--expect-blob", "not-a-valid-spec"))
        self.assertEqual(bad_arg["result"], "UNRUN")

        # Missing required registry file in a commit -> UNRUN (exit 2).
        self.git("rm", "-q", "registries/foundation_dependencies.toml")
        self.commit("Commit omitting foundation_dependencies.toml", add_all=False)
        missing_reg = self.audit("HEAD", 2)
        self.assertEqual(missing_reg["result"], "UNRUN")

        print(json.dumps({
            "event": "kal6_split_log",
            "case": "release_binds_all_registries_and_evidence_to_one_tree",
            "accepted": [
                {"case": "single_tree_exact_binding", "exit": 0, "tree": tree_a,
                 "manifest_digest": bound_ok["manifest_digest"], "inputs": bound_ok["inputs"]},
                {"case": "dirty_worktree_ignored", "exit": 0, "tree": immutable_ok["tree"],
                 "invariants_blob": immutable_ok["invariants_blob"]},
            ],
            "rejected": [
                {"case": "stale_blob_from_tree_a", "exit": 1, "reason": stale_blob["reason"],
                 "mismatches": stale_blob["blob_mismatches"]},
                {"case": "stale_tree_a_against_b", "exit": 1, "reason": stale_tree["reason"],
                 "tree": stale_tree["tree"]},
                {"case": "malformed_expect_blob", "exit": 2, "result": bad_arg["result"]},
                {"case": "missing_required_registry", "exit": 2, "result": missing_reg["result"]},
            ],
        }, sort_keys=True))

    # ------------------------------------------------------------------
    # fa-ynu3 acceptance tests (V01-V40 release claims vs sampled paths)
    # ------------------------------------------------------------------

    def test_vision_claims_require_every_mandatory_acceptance_path(self):
        # 1. Valid transitive route + explicit scoped/conditional/downstream limits PASS
        #    while keeping execution, external_evidence, distribution, and qualification separate.
        self.write_scoreboard()
        self.write_graph(v04_second_owner_edge="blocks")
        commit_ok = self.commit("Complete V01-V40 release claim graph with transitive V04 path")
        ok_receipt = self.audit("HEAD", 0)
        vc = ok_receipt["vision_claims"]
        self.assertEqual(vc["status"], "PASS")
        self.assertEqual(vc["expected_goals_total"], 40)
        self.assertEqual(vc["present_goals"], 40)
        self.assertEqual(vc["covered_release_claims"], 37)
        self.assertEqual(vc["scoped_limited_claims"], 2)  # V03, V39
        self.assertEqual(vc["conditional_unqualified_claims"], 1)  # V38
        self.assertEqual(vc["any_owner_reachable_goals"], 39)
        self.assertEqual(vc["all_listed_owners_reachable_goals"], 37)
        # Denominator MUST include open and in_progress work.
        self.assertGreater(vc["denominator"]["open_or_in_progress_listed_owners"], 0)
        self.assertEqual(ok_receipt["observed_verdicts"]["status"], "unobserved")
        self.assertEqual(ok_receipt["external_evidence"]["status"], "unverified_by_work_graph")
        self.assertEqual(ok_receipt["distribution"]["status"], "unqualified_local_tree_only")
        self.assertEqual(ok_receipt["release_qualification"]["status"], "unqualified")
        v04 = {g["goal"]: g for g in vc["per_goal"]}["V04"]
        self.assertEqual(v04["expected_evidence_class"], "lab-campaign")
        self.assertEqual(v04["actual_evidence_class"], "work_graph_only")
        v04_paths = {o["owner"]: o["blocking_path"] for o in v04["required_owners"]}
        self.assertEqual(v04_paths["fa-94qd"], ["fa-nfq2", "fa-wwip", "fa-bridge", "fa-94qd"])
        self.assertEqual(v04_paths["fa-0fl"], ["fa-nfq2", "fa-wwip", "fa-0fl"])

        # 2. Remove ONE necessary prerequisite (fa-94qd) from two-owner V04 while fa-0fl stays reachable -> FAIL.
        self.write_graph(v04_second_owner_edge=None)
        self.commit("Drop second required owner fa-94qd from V04")
        dropped = self.audit("HEAD", 1)
        self.assertEqual(dropped["reason"], "unreachable_vision_claim_owner")
        self.assertEqual(dropped["vision_claims"]["failed_claims"][0]["goal"], "V04")
        self.assertEqual(dropped["vision_claims"]["failed_claims"][0]["owner"], "fa-94qd")
        self.assertEqual(dropped["vision_claims"]["failed_claims"][0]["result"], "missing_path")

        # 3. Keep fa-94qd visible ONLY via a related edge -> FAIL (informational_edge_only).
        self.write_graph(v04_second_owner_edge="related")
        self.commit("Keep fa-94qd visible only via related edge on V04")
        rel_only = self.audit("HEAD", 1)
        self.assertEqual(rel_only["reason"], "unreachable_vision_claim_owner")
        fail_rec = rel_only["vision_claims"]["failed_claims"][0]
        self.assertEqual(fail_rec["goal"], "V04")
        self.assertEqual(fail_rec["owner"], "fa-94qd")
        self.assertEqual(fail_rec["result"], "informational_edge_only")
        self.assertEqual(fail_rec["informational_edges"][0]["type"], "related")

        # 4. Replay a valid receipt/blob expectation from a sibling tree against a different commit -> FAIL.
        self.write_graph(v04_second_owner_edge="blocks")
        self.write_scoreboard(goal_overrides={"V01": {"name": "atomic journal sibling"}})
        commit_sib = self.commit("Sibling tree with altered scoreboard")
        replay_fail = self.audit(
            commit_sib,
            1,
            extra_args=("--expect-blob", f"registries/scoreboard.toml={ok_receipt['scoreboard_blob']}"),
        )
        self.assertEqual(replay_fail["reason"], "stale_or_mismatched_blob")

        print(json.dumps({
            "event": "ynu3_split_log",
            "case": "vision_claims_require_every_mandatory_acceptance_path",
            "candidate": commit_ok,
            "tree": ok_receipt["tree"],
            "scoreboard_blob": ok_receipt["scoreboard_blob"],
            "beads_blob": ok_receipt["beads_blob"],
            "denominator": vc["denominator"],
            "accepted": [
                {"goal": "V04", "expected_evidence_class": v04["expected_evidence_class"],
                 "actual_evidence_class": v04["actual_evidence_class"], "paths": v04_paths, "exit": 0},
            ],
            "rejected": [
                {"goal": "V04", "cause": dropped["reason"], "result": dropped["vision_claims"]["failed_claims"][0]["result"], "exit": 1},
                {"goal": "V04", "cause": rel_only["reason"], "result": fail_rec["result"], "exit": 1},
                {"goal": "sibling_tree_replay", "cause": replay_fail["reason"], "exit": 1},
            ],
        }, sort_keys=True))

    def test_vision_coverage_rejects_disappearing_or_unscoped_claims(self):
        self.write_graph(v04_second_owner_edge="blocks")

        # 1. Suppress a whole goal (V38) -> FAIL (missing_vision_goal).
        self.write_scoreboard(suppress_goals=("V38",))
        self.commit("Suppress whole goal V38")
        suppressed = self.audit("HEAD", 1)
        self.assertEqual(suppressed["reason"], "missing_vision_goal")
        self.assertEqual(suppressed["vision_claims"]["missing_goals"], ["V38"])

        # 2. Suppress all vision_claim rows -> FAIL (missing_vision_claims_registry).
        self.write_scoreboard(include_vision_claims=False)
        self.commit("Suppress all vision_claim rows")
        no_table = self.audit("HEAD", 1)
        self.assertEqual(no_table["reason"], "missing_vision_claims_registry")

        # 3. Unscoped claim: release_mandatory hiding a scoped_owners entry -> FAIL.
        self.write_scoreboard(goal_overrides={"V01": {"scoped_owners": ["fa-0hs4.6"]}})
        self.commit("Hide unblocked scoped owner inside release_mandatory V01")
        hidden_scoped = self.audit("HEAD", 1)
        self.assertEqual(hidden_scoped["reason"], "unscoped_vision_claim")

        # 4. Conditional row (V38) omitting switch_condition -> FAIL.
        self.write_scoreboard(goal_overrides={"V38": {"switch_condition": ""}})
        self.commit("Omit switch_condition on conditional V38")
        no_switch = self.audit("HEAD", 1)
        self.assertEqual(no_switch["reason"], "unscoped_vision_claim")

        # 5. Deferred/scoped row (V39) omitting exclusion_scope -> FAIL.
        self.write_scoreboard(goal_overrides={"V39": {"exclusion_scope": ""}})
        self.commit("Omit exclusion_scope on deferred V39")
        no_excl = self.audit("HEAD", 1)
        self.assertEqual(no_excl["reason"], "unscoped_vision_claim")

        # 6. Duplicate goal ID (V04 duplicated) -> FAIL.
        self.write_scoreboard(duplicate_goal="V04")
        self.commit("Duplicate goal V04")
        dup_goal = self.audit("HEAD", 1)
        self.assertEqual(dup_goal["reason"], "duplicate_vision_goal")

        # 7. Missing implementation path absent from the immutable tree -> FAIL.
        self.write_scoreboard(goal_overrides={"V01": {"implementation": ["crates/does_not_exist.rs"]}})
        self.commit("Stale implementation path on V01")
        bad_impl = self.audit("HEAD", 1)
        self.assertEqual(bad_impl["reason"], "missing_implementation_path")

        # 7b. Dangling owner in scoped_owners MUST mark goal claim_status="failed" and populate failed_claims.
        self.write_scoreboard(goal_overrides={
            "V02": {
                "scope": "release_scoped",
                "required_owners": ["fa-2ihd"],
                "scoped_owners": ["fa-ghost99"],
                "exclusion_scope": "Scoped exclusion with dangling owner",
            }
        })
        self.commit("Dangling scoped_owners bead on V02")
        bad_scoped = self.audit("HEAD", 1)
        self.assertEqual(bad_scoped["reason"], "missing_or_stale_reference")
        v02_bad = {g["goal"]: g for g in bad_scoped["vision_claims"]["per_goal"]}["V02"]
        self.assertEqual(v02_bad["claim_status"], "failed")
        self.assertTrue(any(f.get("goal") == "V02" and f.get("owner") == "fa-ghost99"
                            for f in bad_scoped["vision_claims"]["failed_claims"]))

        # 7c. Missing required_owner emits ONE clean unreachable_vision_claim_owner (result=missing_owner).
        self.write_scoreboard(goal_overrides={"V01": {"required_owners": ["fa-ghostreq"]}})
        self.commit("Dangling required_owners bead on V01")
        bad_req = self.audit("HEAD", 1)
        self.assertEqual(bad_req["reason"], "unreachable_vision_claim_owner")
        v01_fails = [f for f in bad_req["vision_claims"]["failed_claims"] if f.get("goal") == "V01"]
        self.assertEqual(len(v01_fails), 1)
        self.assertEqual(v01_fails[0]["result"], "missing_owner")

        # 7d. reconciled_owners requires reconciliation_note; valid directory impl path passes.
        self.write_scoreboard(goal_overrides={
            "V01": {"reconciled_owners": ["fa-0hs4.6"]},
        })
        self.commit("reconciled_owners without reconciliation_note on V01")
        no_rec_note = self.audit("HEAD", 1)
        self.assertEqual(no_rec_note["reason"], "unscoped_vision_claim")

        # 8. Positive limited-scope control: explicit scoped V03/V39 + conditional V38 +
        #    reconciled_owners with note + directory impl path + downstream exclusion
        #    DOWNSTREAM-WASTE (fa-r8zg.12) PASS without inflating to covered.
        self.write_scoreboard(goal_overrides={
            "V01": {
                "implementation": ["crates/fa-conformance/tests"],
                "reconciled_owners": ["fa-0hs4.6"],
                "reconciliation_note": "Superseded historical scale task tracked under V38 conditional scope.",
            }
        })
        commit_lim = self.commit("Explicit limited-scope V01-V40 claims with downstream exclusion")
        lim_ok = self.audit("HEAD", 0)
        by_goal = {g["goal"]: g for g in lim_ok["vision_claims"]["per_goal"]}
        self.assertEqual(by_goal["V01"]["claim_status"], "covered_release_claim")
        self.assertEqual(by_goal["V01"]["reconciled_owners"][0]["owner"], "fa-0hs4.6")
        self.assertEqual(by_goal["V03"]["claim_status"], "scoped_limited_claim")
        self.assertEqual(by_goal["V38"]["claim_status"], "conditional_unqualified")
        self.assertEqual(by_goal["V39"]["claim_status"], "scoped_limited_claim")
        self.assertEqual(lim_ok["graph_coverage"]["vision_deferred_excluded_claims"], 0)
        self.assertEqual(lim_ok["vision_claims"]["downstream_exclusions"][0]["id"], "DOWNSTREAM-WASTE")
        self.assertEqual(lim_ok["vision_claims"]["downstream_exclusions"][0]["owner"], "fa-r8zg.12")
        self.assertFalse(lim_ok["vision_claims"]["downstream_exclusions"][0]["reachable_from_release"])

        print(json.dumps({
            "event": "ynu3_split_log",
            "case": "vision_coverage_rejects_disappearing_or_unscoped_claims",
            "candidate": commit_lim,
            "tree": lim_ok["tree"],
            "denominator": lim_ok["vision_claims"]["denominator"],
            "accepted": [
                {"goal": "V38", "scope": "conditional", "claim_status": by_goal["V38"]["claim_status"], "exit": 0},
                {"goal": "V39", "scope": "release_scoped", "claim_status": by_goal["V39"]["claim_status"], "exit": 0},
                {"downstream": "DOWNSTREAM-WASTE", "owner": "fa-r8zg.12", "exit": 0},
            ],
            "rejected": [
                {"case": "suppress_V38", "cause": suppressed["reason"], "exit": 1},
                {"case": "suppress_all_vision_claims", "cause": no_table["reason"], "exit": 1},
                {"case": "hidden_scoped_in_mandatory", "cause": hidden_scoped["reason"], "exit": 1},
                {"case": "conditional_without_switch", "cause": no_switch["reason"], "exit": 1},
                {"case": "deferred_without_exclusion", "cause": no_excl["reason"], "exit": 1},
                {"case": "duplicate_goal_V04", "cause": dup_goal["reason"], "exit": 1},
                {"case": "missing_impl_path", "cause": bad_impl["reason"], "exit": 1},
            ],
        }, sort_keys=True))

    # ------------------------------------------------------------------
    # fa-r8zg.17 acceptance tests: evidence cycles, closure health & guard
    # ------------------------------------------------------------------

    def test_evidence_cycle_through_the_verdict_producer_is_reported(self):
        at_block = lambda name: f"```acceptance-tests\nfa-cli::tests::{name}\n```\n"
        none_block = "```acceptance-tests\nnone: coordination step\n```\n"

        # 1. Clean graph (including verdict_producer itself naming acceptance-tests
        #    and children joined by parent-child + related edges) -> PASS.
        self.write_graph(
            extra_issues=("fa-0hs4.2.1", "fa-code1"),
            extra_edges={
                "fa-wwip": [("blocks", "fa-code1")],
                "fa-0hs4.2": [("related", "fa-0hs4.2.1"), ("related", "fa-code1")],
                "fa-0hs4.2.1": [("parent-child", "fa-0hs4.2")],
            },
            descriptions={
                "fa-0hs4.2": at_block("verdict_producer_self"),
                "fa-0hs4.2.1": at_block("verdict_child_check"),
                "fa-code1": at_block("code_feature_check"),
            },
        )
        self.commit("Clean graph with parent-child verdict child and related code bead")
        clean = self.audit("HEAD", 0, extra_args=("--baseline", "none"))
        self.assertEqual(clean["evidence_graph"]["verdict_producer"], "fa-0hs4.2")
        self.assertEqual(clean["evidence_graph"]["shortest_cycle"], [])
        self.assertEqual(clean["evidence_graph"]["implicit_edges_count"], 2)
        self.assertIn("fa-code1", clean["evidence_graph"]["implicit_edge_sources"])
        self.assertIn("fa-0hs4.2.1", clean["evidence_graph"]["implicit_edge_sources"])
        self.assertNotIn("fa-0hs4.2", clean["evidence_graph"]["implicit_edge_sources"])

        # 2. Two-bead evidence cycle: fa-0hs4.2 --blocks--> fa-code1 (which needs verdict).
        self.write_graph(
            extra_issues=("fa-code1",),
            extra_edges={"fa-0hs4.2": [("blocks", "fa-code1")]},
            descriptions={"fa-code1": at_block("code_feature_check")},
        )
        self.commit("Two-bead evidence cycle through fa-0hs4.2")
        two = self.audit("HEAD", 1, extra_args=("--baseline", "none"))
        self.assertEqual(two["reason"], "evidence_cycle")
        self.assertEqual(two["cycle"], ["fa-0hs4.2", "fa-code1", "fa-0hs4.2"])
        self.assertEqual(two["evidence_graph"]["shortest_cycle"], ["fa-0hs4.2", "fa-code1", "fa-0hs4.2"])

        # 3. Blocking on a verdict child that names acceptance-tests also cycles.
        self.write_graph(
            extra_issues=("fa-0hs4.2.1",),
            extra_edges={
                "fa-0hs4.2": [("blocks", "fa-0hs4.2.1")],
                "fa-0hs4.2.1": [("parent-child", "fa-0hs4.2")],
            },
            descriptions={"fa-0hs4.2.1": at_block("verdict_child_check")},
        )
        self.commit("Verdict producer blocking on its own child that needs verdict")
        child_cyc = self.audit("HEAD", 1, extra_args=("--baseline", "none"))
        self.assertEqual(child_cyc["reason"], "evidence_cycle")
        self.assertEqual(child_cyc["cycle"], ["fa-0hs4.2", "fa-0hs4.2.1", "fa-0hs4.2"])

        # 4. Three-bead evidence cycle: fa-0hs4.2 --blocks--> fa-mid (none:) --blocks--> fa-leaf (tests).
        self.write_graph(
            extra_issues=("fa-mid", "fa-leaf"),
            extra_edges={
                "fa-0hs4.2": [("blocks", "fa-mid")],
                "fa-mid": [("blocks", "fa-leaf")],
            },
            descriptions={
                "fa-mid": none_block,
                "fa-leaf": at_block("leaf_code_check"),
            },
        )
        self.commit("Three-bead evidence cycle through intermediary none bead")
        three = self.audit("HEAD", 1, extra_args=("--baseline", "none"))
        self.assertEqual(three["reason"], "evidence_cycle")
        self.assertEqual(three["cycle"], ["fa-0hs4.2", "fa-mid", "fa-leaf", "fa-0hs4.2"])

        # 5. Planted negative: the actual bead graph committed at ad471fce MUST be
        #    reported as an evidence cycle once verdict_producer = "fa-0hs4.2" is registered.
        ad_cycle = None
        if (REPO_ROOT / ".git").exists():
            ad = subprocess.run(
                ["git", "rev-parse", "--verify", "ad471fce^{commit}"],
                cwd=REPO_ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            if ad.returncode == 0:
                ad_repo = Path(tempfile.mkdtemp(prefix="fa-r8zg17-ad471fce-"))
                self.addCleanup(shutil.rmtree, ad_repo, ignore_errors=True)
                self.git("init", "-q", cwd=ad_repo)
                self.git("config", "user.name", "Planted ad471fce", cwd=ad_repo)
                self.git("config", "user.email", "planted@example.invalid", cwd=ad_repo)
                self.git("config", "commit.gpgsign", "false", cwd=ad_repo)
                self.git("config", "core.hooksPath", "/dev/null", cwd=ad_repo)
                for rel in (
                    ".beads/issues.jsonl",
                    "registries/scoreboard.toml",
                    "registries/invariants.toml",
                    "registries/verbs.toml",
                    "registries/foundation_dependencies.toml",
                    "registries/evidence_artifacts.toml",
                    "franken-stack.lock",
                    "crates/fa-conformance/tests/substrate.rs",
                ):
                    dst = ad_repo / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    content = subprocess.check_output(
                        ["git", "show", f"ad471fce:{rel}"],
                        cwd=REPO_ROOT,
                        text=True,
                    )
                    if rel == "registries/scoreboard.toml" and "verdict_producer" not in content:
                        content = 'verdict_producer = "fa-0hs4.2"\n' + content
                    dst.write_text(content, encoding="utf-8")
                self.git("add", "-A", cwd=ad_repo)
                self.git("commit", "-qm", "Planted negative: ad471fce bead graph", cwd=ad_repo)
                ad_res = self.audit("HEAD", 1, extra_args=("--baseline", "none"), cwd=ad_repo)
                self.assertEqual(ad_res["reason"], "evidence_cycle")
                self.assertEqual(ad_res["cycle"][0], "fa-0hs4.2")
                self.assertEqual(ad_res["cycle"][-1], "fa-0hs4.2")
                self.assertEqual(len(ad_res["cycle"]), 3)
                ad_cycle = ad_res["cycle"]

        print(json.dumps({
            "event": "r8zg17_evidence_cycle_log",
            "producer_id": clean["evidence_graph"]["verdict_producer"],
            "implicit_edges_clean": clean["evidence_graph"]["implicit_edges_count"],
            "two_bead_cycle": two["cycle"],
            "three_bead_cycle": three["cycle"],
            "planted_ad471fce_cycle": ad_cycle,
            "closure_size_after": clean["release_closure_guard"]["closure_size_after"],
            "exit_codes": {"clean": 0, "two_bead": 1, "child_block": 1, "three_bead": 1, "ad471fce": 1},
        }, sort_keys=True))

    def test_none_beads_add_no_implicit_edge(self):
        self.write_graph(
            extra_issues=("fa-docs-only",),
            extra_edges={"fa-0hs4.2": [("blocks", "fa-docs-only")]},
            descriptions={
                "fa-docs-only": "```acceptance-tests\nnone: pure registry documentation update\n```\n",
            },
        )
        self.commit("Verdict producer blocks on a none: bead (no implicit edge)")
        res = self.audit("HEAD", 0, extra_args=("--baseline", "none"))
        self.assertEqual(res["evidence_graph"]["verdict_producer"], "fa-0hs4.2")
        self.assertNotIn("fa-docs-only", res["evidence_graph"]["implicit_edge_sources"])
        self.assertEqual(res["evidence_graph"]["none_beads_count"], 1)
        self.assertEqual(res["evidence_graph"]["shortest_cycle"], [])
        print(json.dumps({
            "event": "r8zg17_none_bead_log",
            "producer_id": res["evidence_graph"]["verdict_producer"],
            "implicit_edges": res["evidence_graph"]["implicit_edges_count"],
            "none_beads": res["evidence_graph"]["none_beads_count"],
            "shortest_cycle": res["evidence_graph"]["shortest_cycle"],
            "exit_code": 0,
        }, sort_keys=True))

    def test_missing_verdict_producer_registration_fails_closed(self):
        self.write_graph()
        for label, vp in (
            ("omitted", None),
            ("empty", ""),
            ("unknown", "fa-ghostvp"),
        ):
            self.write_scoreboard(verdict_producer=vp)
            self.commit(f"verdict_producer {label}")
            res = self.audit("HEAD", 1, extra_args=("--baseline", "none"))
            self.assertEqual(res["reason"], "missing_verdict_producer", f"{label}: {res}")
            self.assertIsNone(res["evidence_graph"]["verdict_producer"])
        print(json.dumps({
            "event": "r8zg17_missing_producer_log",
            "cases": ["omitted", "empty", "unknown"],
            "exit_code": 1,
        }, sort_keys=True))

    def test_silent_release_closure_shrinkage_is_refused(self):
        at_desc = "```acceptance-tests\nfa-cli::tests::guarded_feature\n```\n"
        self.write_graph(
            extra_issues=("fa-guarded1",),
            extra_edges={"fa-wwip": [("blocks", "fa-guarded1")]},
            descriptions={"fa-guarded1": at_desc},
        )
        base = self.commit("Baseline release closure includes fa-guarded1")
        ok_base = self.audit(base, 0, extra_args=("--baseline", "none"))
        size_before = ok_base["release_closure_guard"]["closure_size_after"]

        # 1. Silently drop fa-guarded1 by downgrading to `related` -> FAIL.
        self.write_graph(
            extra_issues=("fa-guarded1",),
            extra_edges={"fa-wwip": [("related", "fa-guarded1")]},
            descriptions={"fa-guarded1": at_desc},
        )
        self.commit("Silently relax fa-guarded1 out of release closure")
        shrunk = self.audit("HEAD", 1, extra_args=("--baseline", base))
        self.assertEqual(shrunk["reason"], "release_closure_shrinkage")
        self.assertEqual(shrunk["release_closure_guard"]["dropped_beads"], ["fa-guarded1"])
        self.assertEqual(shrunk["release_closure_guard"]["closure_size_before"], size_before)
        self.assertEqual(shrunk["release_closure_guard"]["closure_size_after"], size_before - 1)

        # 2. Removing a closed bead from the blocking closure is authorized -> PASS.
        self.write_graph(
            extra_issues=("fa-guarded1",),
            extra_edges={"fa-wwip": [("related", "fa-guarded1")]},
            closed_ids=("fa-2ihd", "fa-s30", "fa-guarded1"),
            descriptions={"fa-guarded1": at_desc},
        )
        self.commit("Close fa-guarded1 and relax its blocking edge")
        closed_ok = self.audit("HEAD", 0, extra_args=("--baseline", base))
        self.assertEqual(closed_ok["release_closure_guard"]["dropped_beads"], [])
        self.assertEqual(
            closed_ok["release_closure_guard"]["authorized_removals"],
            [{"bead": "fa-guarded1", "reason": "closed"}],
        )

        # 3. Recording an explicit owner decision in scoreboard.toml authorizes removal -> PASS.
        self.write_graph(
            extra_issues=("fa-guarded1",),
            extra_edges={"fa-wwip": [("related", "fa-guarded1")]},
            descriptions={"fa-guarded1": at_desc},
        )
        self.write_scoreboard(
            closure_decisions=[("fa-guarded1", "Owner deferred fa-guarded1 to post-1.0 on 2026-12-21")]
        )
        self.commit("Record owner decision removing fa-guarded1 from release closure")
        decided_ok = self.audit("HEAD", 0, extra_args=("--baseline", base))
        self.assertEqual(decided_ok["release_closure_guard"]["dropped_beads"], [])
        self.assertEqual(decided_ok["release_closure_guard"]["authorized_removals"][0]["reason"], "owner_decision")

        print(json.dumps({
            "event": "r8zg17_closure_shrinkage_log",
            "closure_size_before": size_before,
            "closure_size_after_silent_drop": shrunk["release_closure_guard"]["closure_size_after"],
            "dropped_beads": shrunk["release_closure_guard"]["dropped_beads"],
            "exit_codes": {"baseline": 0, "silent_drop": 1, "closed_drop": 0, "owner_decision": 0},
        }, sort_keys=True))

    def test_live_code_beads_without_acceptance_tests_are_reported(self):
        at_desc = "```acceptance-tests\nfa-cli::tests::present_check\n```\n"
        # 1. Baseline has one legacy live code bead without acceptance-tests and one with it.
        self.write_graph(
            extra_issues=("fa-legacy-no-at", "fa-has-at"),
            extra_edges={"fa-wwip": [("blocks", "fa-has-at")]},
            descriptions={"fa-has-at": at_desc},
            issue_types={"fa-legacy-no-at": "task", "fa-has-at": "bug"},
            closed_at={"fa-2ihd": "2026-10-26T05:47:43Z"},
        )
        base = self.commit("Baseline reporting legacy live code bead without acceptance-tests")
        rep = self.audit(base, 0, extra_args=("--baseline", "none"))
        ch = rep["closure_health"]
        self.assertIn("fa-legacy-no-at", ch["live_missing_acceptance_tests"])
        self.assertNotIn("fa-has-at", ch["live_missing_acceptance_tests"])
        self.assertEqual(ch["last_closed_utc"], "2026-10-26T05:47:43Z")
        self.assertIsNotNone(ch["days_since_last_closure"])

        # 2. Adding a brand-new live code bead WITHOUT acceptance-tests MUST be refused.
        self.write_graph(
            extra_issues=("fa-legacy-no-at", "fa-has-at", "fa-new-no-at"),
            extra_edges={"fa-wwip": [("blocks", "fa-has-at")]},
            descriptions={"fa-has-at": at_desc, "fa-new-no-at": "New feature with no test block."},
            issue_types={"fa-legacy-no-at": "task", "fa-has-at": "bug", "fa-new-no-at": "feature"},
            closed_at={"fa-2ihd": "2026-10-26T05:47:43Z"},
        )
        self.commit("Introduce new live code bead missing acceptance-tests")
        refused = self.audit("HEAD", 1, extra_args=("--baseline", base))
        self.assertEqual(refused["reason"], "new_code_bead_missing_acceptance_tests")
        self.assertEqual(refused["closure_health"]["new_missing_acceptance_tests"], ["fa-new-no-at"])

        # 3. Giving the new bead a valid acceptance-tests block admits it cleanly.
        self.write_graph(
            extra_issues=("fa-legacy-no-at", "fa-has-at", "fa-new-no-at"),
            extra_edges={"fa-wwip": [("blocks", "fa-has-at")]},
            descriptions={
                "fa-has-at": at_desc,
                "fa-new-no-at": "```acceptance-tests\nfa-cli::tests::new_feature_check\n```\n",
            },
            issue_types={"fa-legacy-no-at": "task", "fa-has-at": "bug", "fa-new-no-at": "feature"},
            closed_at={"fa-2ihd": "2026-10-26T05:47:43Z"},
        )
        self.commit("Add acceptance-tests block to new code bead")
        admitted = self.audit("HEAD", 0, extra_args=("--baseline", base))
        self.assertEqual(admitted["closure_health"]["new_missing_acceptance_tests"], [])
        self.assertNotIn("fa-new-no-at", admitted["closure_health"]["live_missing_acceptance_tests"])
        print(json.dumps({
            "event": "r8zg17_missing_at_log",
            "days_since_last_closure": ch["days_since_last_closure"],
            "missing_count_baseline": ch["live_missing_acceptance_tests_count"],
            "refused_new": refused["closure_health"]["new_missing_acceptance_tests"],
            "exit_codes": {"baseline": 0, "new_missing": 1, "fixed": 0},
        }, sort_keys=True))


class GateResult(unittest.TextTestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        case = test.id().rsplit(".", 1)[-1].removeprefix("test_")
        print(f"PASS gate_evidence_negative::{case}")


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=GateResult, verbosity=2))
