"""Pin the release graph audit's failure and provenance boundaries."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "release_work_graph.py"
OWNERS = {"G1-05": "fa-2ihd", "G3-03": "fa-651f", "GOV-02": "fa-ygj2", "GOV-03": "fa-0hs4.3"}


class ReleaseWorkGraphTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="fa-release-graph-"))
        self.git("init", "-q")
        self.git("config", "user.name", "Release graph fixture")
        self.git("config", "user.email", "release-graph@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", "/dev/null")
        self.graph = self.repo / ".beads/issues.jsonl"
        self.graph.parent.mkdir()
        scoreboard = self.repo / "registries/scoreboard.toml"
        scoreboard.parent.mkdir()
        scoreboard.write_text("\n".join(
            f'[[{"governance_row" if criterion.startswith("GOV-") else "gate_criterion"}]]\n'
            f'id = "{criterion}"\nexpected = "absent"\nbead = "{owner}"\n'
            for criterion, owner in OWNERS.items()
        ), encoding="utf-8")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, check=True,
                              capture_output=True, text=True, timeout=30).stdout.strip()

    def write_graph(self, relation="blocks", cycle=False):
        edges = {
            "fa-nfq2": [("blocks", "fa-wwip"), ("blocks", "fa-0hs4.3"), ("blocks", "fa-ygj2")],
            "fa-wwip": [("blocks", "fa-bridge"), ("blocks", "fa-0hs4.2")],
            "fa-bridge": [("blocks", "fa-ubl0.3")],
        }
        if relation is not None:
            edges["fa-bridge"].extend((relation, target) for target in ("fa-2ihd", "fa-651f"))
        if cycle:
            edges["fa-ubl0.3"] = [("blocks", "fa-nfq2")]
        ids = set(edges) | set(OWNERS.values()) | {"fa-0hs4.2", "fa-ubl0.3"}
        rows = [dict(id=issue, status="closed" if issue == "fa-2ihd" else "open",
                     dependencies=[dict(issue_id=issue, depends_on_id=target, type=kind)
                                   for kind, target in edges.get(issue, ())])
                for issue in sorted(ids)]
        self.graph.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def commit(self, message):
        self.git("add", ".beads/issues.jsonl", "registries/scoreboard.toml")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def audit(self, revision, expected_status):
        result = subprocess.run([sys.executable, "-B", SCRIPT, revision], cwd=self.repo,
                                check=False, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, expected_status, result.stdout + result.stderr)
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"Invalid graph receipt: {exc}\n{result.stdout}\n{result.stderr}")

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
        self.git("add", "registries/scoreboard.toml")
        self.git("commit", "-qm", "Release registry before the graph was tracked")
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


class GateResult(unittest.TextTestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        case = test.id().rsplit(".", 1)[-1].removeprefix("test_")
        print(f"PASS gate_evidence_negative::{case}")


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=GateResult, verbosity=2))
