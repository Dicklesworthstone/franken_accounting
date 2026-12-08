#!/usr/bin/env python3
"""Check §19 work ownership against the release candidate's tracked Beads graph."""

import argparse
from collections import deque
from graphlib import CycleError, TopologicalSorter
import json
import re
import subprocess
import tomllib


RELEASE = "fa-nfq2"
READER_WORKFLOWS = "fa-wwip"
SCOREBOARD = "registries/scoreboard.toml"
BEADS = ".beads/issues.jsonl"


def git(*args):
    return subprocess.run(
        ["git", "--no-replace-objects", *args], check=True,
        capture_output=True, encoding="utf-8", timeout=30,
    ).stdout


def read_snapshot(commit, path):
    blob = git("rev-parse", "--verify", f"{commit}:{path}").strip()
    return blob, git("cat-file", "blob", blob)


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON field {key!r}")
        obj[key] = value
    return obj


def bead_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"fa-[a-z0-9][a-z0-9.-]*", value):
        raise ValueError(f"invalid Bead ID {value!r}")
    return value


def read_graph(text):
    status = {}
    blocks = {}
    for line_number, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            issue = json.loads(line, object_pairs_hook=unique_object)
            issue_id = bead_id(issue["id"])
            if issue_id in status:
                raise ValueError(f"duplicate issue {issue_id}")
            if not isinstance(issue["status"], str) or not issue["status"]:
                raise ValueError(f"invalid status for {issue_id}")
            status[issue_id] = issue["status"]
            edges = issue.get("dependencies", [])
            if not isinstance(edges, list):
                raise ValueError(f"dependencies for {issue_id} must be an array")
            seen = set()
            for edge in edges:
                target = bead_id(edge["depends_on_id"])
                relation = edge["type"]
                if edge["issue_id"] != issue_id or not isinstance(relation, str) or not relation:
                    raise ValueError(f"invalid dependency for {issue_id} to {target}")
                if (relation, target) in seen:
                    raise ValueError(f"duplicate {relation} dependency for {issue_id} to {target}")
                seen.add((relation, target))
            blocks[issue_id] = sorted(target for relation, target in seen if relation == "blocks")
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{BEADS}:{line_number}: {exc}") from exc
    if not status:
        raise ValueError(f"{BEADS} contains no issues")
    for source, targets in blocks.items():
        missing = set(targets) - status.keys()
        if missing:
            raise ValueError(f"{source} has unresolved blocking dependencies: {', '.join(sorted(missing))}")
    return status, blocks


def required_owners(text):
    registry = tomllib.loads(text)
    owners = {}
    seen = set()
    for key in ("gate_criterion", "governance_row"):
        rows = registry[key]
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"{SCOREBOARD} has no {key} rows")
        for row in rows:
            criterion = row["id"]
            if not isinstance(criterion, str) or not criterion or criterion in seen:
                raise ValueError(f"invalid or duplicate criterion {criterion!r}")
            seen.add(criterion)
            expected = row["expected"]
            if expected not in ("works", "refused", "absent"):
                raise ValueError(f"{criterion} has unknown expectation {expected!r}")
            if "bead" in row or expected == "absent":
                owners[criterion] = bead_id(row.get("bead"))
    return owners, len(seen)


def prerequisites(blocks, root):
    parent = {root: None} if root in blocks else {}
    queue = deque(parent)
    while queue:
        source = queue.popleft()
        for target in blocks[source]:
            if target not in parent:
                parent[target] = source
                queue.append(target)
    return parent


def coverage(scoreboard, graph, receipt):
    owners, row_count = required_owners(scoreboard)
    status, blocks = read_graph(graph)
    receipt.update(issues=len(status), scoreboard_rows=row_count, rows_with_owner=len(owners))
    try:
        TopologicalSorter(blocks).prepare()
    except CycleError as exc:
        receipt.update(result="FAIL", reason="blocking_cycle", cycle=list(reversed(exc.args[1])))
        return 1

    release = prerequisites(blocks, RELEASE)
    readers = prerequisites(blocks, READER_WORKFLOWS)
    requirements = [(criterion, RELEASE, owner) for criterion, owner in owners.items()]
    requirements.extend([
        ("READER-WORKFLOWS", RELEASE, READER_WORKFLOWS),
        ("GENESIS-OBSERVED", READER_WORKFLOWS, "fa-ubl0.3"),
        ("TIER-1", READER_WORKFLOWS, "fa-0hs4.2"),
    ])
    checks = []
    for criterion, root, owner in requirements:
        parents = release if root == RELEASE else readers
        path = []
        if owner in parents:
            node = owner
            while node is not None:
                path.append(node)
                node = parents[node]
            path.reverse()
        state = "reachable" if path else "missing_path" if owner in status else "missing_owner"
        checks.append(dict(criterion=criterion, root=root, owner=owner, owner_status=status.get(owner),
                           result=state, blocking_path=path))
    missing = [check["criterion"] for check in checks if not check["blocking_path"]]
    receipt.update(checks=checks, missing=missing)
    if missing:
        receipt.update(result="FAIL", reason="missing_prerequisite")
        return 1
    receipt.update(result="PASS")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default="HEAD")
    args = parser.parse_args()
    receipt = dict(release=RELEASE, evidence="work_graph", execution="unqualified")
    try:
        commit = git("rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}").strip()
        receipt.update(commit=commit, tree=git("rev-parse", f"{commit}^{{tree}}").strip())
        receipt["scoreboard_blob"], scoreboard = read_snapshot(commit, SCOREBOARD)
        receipt["beads_blob"], graph = read_snapshot(commit, BEADS)
        rc = coverage(scoreboard, graph, receipt)
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as exc:
        error = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        receipt.update(result="UNRUN", reason=error)
        rc = 2
    print(json.dumps(receipt, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
