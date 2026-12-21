#!/usr/bin/env python3
"""Check §19 work ownership, invariant activation, and conditional foundation contracts
against the release candidate's immutable tracked Git tree."""

import argparse
from collections import deque
import datetime
from graphlib import CycleError, TopologicalSorter
import hashlib
import json
import re
import subprocess
import tomllib


RELEASE = "fa-nfq2"
READER_WORKFLOWS = "fa-wwip"
SCOREBOARD = "registries/scoreboard.toml"
BEADS = ".beads/issues.jsonl"
INVARIANTS = "registries/invariants.toml"
VERBS = "registries/verbs.toml"
FOUNDATIONS = "registries/foundation_dependencies.toml"
STACK_LOCK = "franken-stack.lock"
EVIDENCE_ARTIFACTS = "registries/evidence_artifacts.toml"
CONFORMANCE = "crates/fa-conformance/tests/substrate.rs"

VALID_GATES = frozenset({"G0", "Genesis", "G1", "G2", "G3", "G4"})
VALID_CLAUSE_STATUS = frozenset({"live", "dormant"})
VALID_UPSTREAM = frozenset({"live", "partial", "planned", "absent"})
VALID_FA_STATUS = frozenset({"live", "interim", "unconsumed"})
VALID_LIVE_ESCROW_ARTIFACT_KINDS = frozenset({"benchmark", "lab-campaign"})
VALID_VISION_SCOPES = frozenset({"release_mandatory", "release_scoped", "conditional", "deferred"})
VALID_VISION_SEVERITIES = frozenset({"critical", "major"})
VALID_EVIDENCE_CLASSES = frozenset({
    "cli",
    "registry",
    "lab-campaign",
    "differential",
    "external-oracle",
    "measurement",
    "model",
    "proof",
    "agent-campaign",
})
EXPECTED_VISION_GOALS = tuple(f"V{i:02d}" for i in range(1, 41))

# Mandatory clauses bound by Appendix F / §19 whenever their parent invariant
# is declared in registries/invariants.toml; silently deleting any of these
# clauses fails the audit.
MANDATORY_CLAUSES_BY_INVARIANT = {
    "FA-INV-05": ("evidence-minimum", "by-reference-downgrade"),
    "FA-INV-09": ("core", "intent-outcome"),
    "FA-INV-10": ("core", "whole-entry", "access-log"),
    "FA-INV-11": ("core", "report-replay"),
    "FA-INV-13": ("core", "declared-pairs"),
    "FA-INV-14": ("leaf-envelope", "consistency", "erasure"),
    "FA-INV-15": ("core", "limits", "escrow"),
}

# Distinct single-purpose dormant clauses whose activating owners represent
# disjoint workstreams and therefore must never alias one another.
DISJOINT_SINGLE_ACTIVATOR_CLAUSES = (
    "FA-INV-05.by-reference-downgrade",
    "FA-INV-09.intent-outcome",
    "FA-INV-10.whole-entry",
    "FA-INV-10.access-log",
    "FA-INV-13.declared-pairs",
    "FA-INV-14.erasure",
)

HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PIN_REF_RE = re.compile(r"\b([0-9a-f]{8,40})\b")


def git(*args):
    return subprocess.run(
        ["git", "--no-replace-objects", *args], check=True,
        capture_output=True, encoding="utf-8", timeout=30,
    ).stdout


def opt_str(mapping, key):
    val = mapping.get(key)
    return val.strip() if isinstance(val, str) else ""


def opt_list(mapping, key):
    val = mapping.get(key)
    return list(val) if isinstance(val, list) else []


def load_commit_paths(commit):
    """Load all file and ancestor-directory paths from an immutable commit tree in one Git call."""
    listing = git("ls-tree", "-r", "--name-only", commit)
    files = set()
    dirs = set()
    for line in listing.splitlines():
        if not line:
            continue
        files.add(line)
        parts = line.split("/")
        for idx in range(1, len(parts)):
            dirs.add("/".join(parts[:idx]))
    return files, dirs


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
    informational = {}
    issues = {}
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
            issues[issue_id] = issue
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
            informational[issue_id] = sorted(
                (relation, target) for relation, target in seen if relation != "blocks"
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{BEADS}:{line_number}: {exc}") from exc
    if not status:
        raise ValueError(f"{BEADS} contains no issues")
    for source, targets in blocks.items():
        missing = set(targets) - status.keys()
        if missing:
            raise ValueError(f"{source} has unresolved blocking dependencies: {', '.join(sorted(missing))}")
    return status, blocks, informational, issues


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
    vision_claims = registry.get("vision_claim")
    downstream_exclusions = registry.get("downstream_exclusion", [])
    verdict_producer = registry.get("verdict_producer")
    closure_decisions = registry.get("closure_decision", [])
    return (
        owners,
        len(seen),
        seen,
        vision_claims,
        downstream_exclusions,
        verdict_producer,
        closure_decisions,
    )


def parse_acceptance_block(text):
    """Mirror scripts/close_bead.sh acceptance-tests fenced block parsing."""
    if not isinstance(text, str) or not text:
        return ("missing", [])
    in_block = False
    block_count = 0
    collected = []
    for line in text.splitlines():
        stripped = line.strip()
        if not in_block:
            if re.match(r"^`{3,}acceptance-tests\s*$", stripped):
                in_block = True
                block_count += 1
                if block_count > 1:
                    return ("malformed", ["multiple acceptance-tests blocks found"])
        else:
            if re.match(r"^`{3,}\s*$", stripped):
                in_block = False
                continue
            collected.append(stripped)
    if in_block:
        return ("malformed", ["unclosed acceptance-tests fenced block"])
    if block_count == 0:
        return ("missing", [])
    entries = [raw for raw in collected if raw and not raw.startswith("#")]
    if not entries:
        return ("malformed", ["acceptance-tests block is empty"])
    if len(entries) == 1 and entries[0].startswith("none:"):
        reason = entries[0][5:].strip()
        if not reason:
            return ("malformed", ["none: requires a non-empty reason"])
        return ("none", [reason])
    seen = set()
    for item in entries:
        if item.startswith("none:"):
            return ("malformed", ["none: cannot be combined with test names"])
        if "::" not in item or any(ch.isspace() for ch in item):
            return ("malformed", [f"invalid acceptance test identifier {item!r}"])
        if item in seen:
            return ("malformed", [f"duplicate acceptance test {item!r}"])
        seen.add(item)
    return ("tests", entries)


def find_shortest_evidence_cycle(blocks, verdict_producer, implicit_sources):
    """Find the shortest directed cycle passing through verdict_producer in
    blocks U {(u, verdict_producer) : u in implicit_sources}."""
    if not verdict_producer or verdict_producer not in blocks:
        return []
    parent = {}
    queue = deque()
    for nxt in sorted(blocks.get(verdict_producer, ())):
        if nxt == verdict_producer:
            return [verdict_producer, verdict_producer]
        if nxt not in parent:
            parent[nxt] = verdict_producer
            queue.append(nxt)
    while queue:
        curr = queue.popleft()
        if curr in implicit_sources or verdict_producer in blocks.get(curr, ()):
            path = [curr]
            node = curr
            while node != verdict_producer:
                node = parent[node]
                path.append(node)
            path.reverse()
            path.append(verdict_producer)
            return path
        for nxt in sorted(blocks.get(curr, ())):
            if nxt == verdict_producer:
                path = [curr]
                node = curr
                while node != verdict_producer:
                    node = parent[node]
                    path.append(node)
                path.reverse()
                path.append(verdict_producer)
                return path
            if nxt not in parent:
                parent[nxt] = curr
                queue.append(nxt)
    return []


def live_missing_acceptance_tests(status, issues):
    missing = []
    for bid in sorted(status):
        if status[bid] == "closed":
            continue
        issue = issues.get(bid, {})
        if issue.get("issue_type") == "epic":
            continue
        kind, _ = parse_acceptance_block(issue.get("description") or "")
        if kind in ("missing", "malformed"):
            missing.append(bid)
    return missing


def load_baseline_graph(commit, baseline_arg):
    if baseline_arg == "none":
        return None, None, None, None
    target = baseline_arg if baseline_arg else f"{commit}^1"
    try:
        base_commit = git("rev-parse", "--verify", "--end-of-options", f"{target}^{{commit}}").strip()
        _, prev_text = read_snapshot(base_commit, BEADS)
    except subprocess.CalledProcessError:
        if baseline_arg:
            raise
        return None, None, None, None
    prev_status, prev_blocks, _, prev_issues = read_graph(prev_text)
    return base_commit, prev_status, prev_blocks, prev_issues


def commit_iso_date(commit):
    try:
        day = git("show", "-s", "--format=%cs", commit).strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
            return datetime.date.fromisoformat(day)
    except (subprocess.CalledProcessError, ValueError):
        pass
    return None


def parse_closure_decisions(raw_decisions):
    decisions = {}
    errors = []
    if raw_decisions is None:
        return decisions, errors
    if not isinstance(raw_decisions, list):
        errors.append(dict(
            code="invalid_closure_decision",
            detail=f"{SCOREBOARD}: closure_decision must be a list of tables",
        ))
        return decisions, errors
    for row in raw_decisions:
        if not isinstance(row, dict):
            errors.append(dict(
                code="invalid_closure_decision",
                detail=f"{SCOREBOARD}: closure_decision entry must be a table",
            ))
            continue
        raw_bid = row.get("bead")
        decision = opt_str(row, "decision")
        try:
            bid = bead_id(raw_bid)
        except ValueError as exc:
            errors.append(dict(code="invalid_closure_decision", detail=str(exc)))
            continue
        if not decision:
            errors.append(dict(
                code="invalid_closure_decision",
                bead=bid,
                detail=f"{SCOREBOARD}: closure_decision for {bid} requires a non-empty decision",
            ))
            continue
        if bid in decisions:
            errors.append(dict(
                code="invalid_closure_decision",
                bead=bid,
                detail=f"{SCOREBOARD}: duplicate closure_decision for {bid}",
            ))
            continue
        decisions[bid] = decision
    return decisions, errors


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


def reconstruct_path(parents, node):
    if node not in parents:
        return []
    path = []
    while node is not None:
        path.append(node)
        node = parents[node]
    path.reverse()
    return path


def parse_invariants(text):
    doc = tomllib.loads(text)
    errors = []

    raw_invariants = doc.get("invariant")
    if not isinstance(raw_invariants, list) or not raw_invariants:
        raise ValueError(f"{INVARIANTS} has no [[invariant]] rows")
    invariants = {}
    for row in raw_invariants:
        if not isinstance(row, dict):
            raise ValueError(f"{INVARIANTS}: invariant row must be a table")
        inv_id = row.get("id")
        if not isinstance(inv_id, str) or not inv_id:
            raise ValueError(f"{INVARIANTS}: invariant row missing valid id")
        if inv_id in invariants:
            errors.append(dict(code="duplicate_invariant_id", invariant=inv_id,
                               detail=f"duplicate invariant id {inv_id}"))
            continue
        invariants[inv_id] = row

    raw_clauses = doc.get("clause")
    if not isinstance(raw_clauses, list) or not raw_clauses:
        raise ValueError(f"{INVARIANTS} has no [[clause]] rows")
    clauses = {}
    clauses_by_invariant = {inv_id: [] for inv_id in invariants}
    for row in raw_clauses:
        if not isinstance(row, dict):
            raise ValueError(f"{INVARIANTS}: clause row must be a table")
        inv_id = row.get("invariant")
        sub_id = row.get("id")
        if not isinstance(inv_id, str) or not inv_id or not isinstance(sub_id, str) or not sub_id:
            raise ValueError(f"{INVARIANTS}: clause row missing valid invariant/id")
        full_id = f"{inv_id}.{sub_id}"
        if full_id in clauses:
            errors.append(dict(code="duplicate_clause_id", clause=full_id,
                               detail=f"duplicate clause id {full_id}"))
            continue
        if inv_id not in invariants:
            errors.append(dict(code="missing_or_stale_reference", clause=full_id,
                               detail=f"clause {full_id} references undeclared invariant {inv_id}"))
        else:
            clauses_by_invariant[inv_id].append(full_id)

        clause_status = row.get("status")
        if clause_status not in VALID_CLAUSE_STATUS:
            errors.append(dict(code="unknown_applicability", clause=full_id,
                               detail=f"clause {full_id} has unknown status {clause_status!r}"))
        first_gate = row.get("first_gate")
        if first_gate not in VALID_GATES:
            errors.append(dict(code="unknown_applicability", clause=full_id,
                               detail=f"clause {full_id} has unknown first_gate {first_gate!r}"))
        waiver = row.get("waiver")
        if waiver != "forbidden":
            errors.append(dict(code="waiver_forbidden", clause=full_id,
                               detail=f"clause {full_id} must declare waiver = 'forbidden', got {waiver!r}"))

        if clause_status == "live":
            owner = row.get("owner")
            try:
                bead_id(owner)
            except ValueError as exc:
                errors.append(dict(code="invalid_live_clause", clause=full_id, detail=str(exc)))
            checkers = row.get("checkers")
            negatives = row.get("negatives")
            if not isinstance(checkers, list) or not checkers:
                errors.append(dict(code="invalid_live_clause", clause=full_id,
                                   detail=f"live clause {full_id} must declare non-empty checkers"))
            if not isinstance(negatives, list) or not negatives:
                errors.append(dict(code="invalid_live_clause", clause=full_id,
                                   detail=f"live clause {full_id} must declare non-empty negatives"))
        elif clause_status == "dormant":
            activating = row.get("activating")
            if not isinstance(activating, list) or not activating:
                errors.append(dict(code="invalid_dormant_clause", clause=full_id,
                                   detail=f"dormant clause {full_id} must declare non-empty activating beads"))
            else:
                seen_act = set()
                for act in activating:
                    try:
                        bead_id(act)
                    except ValueError as exc:
                        errors.append(dict(code="invalid_dormant_clause", clause=full_id, detail=str(exc)))
                        continue
                    if act in seen_act:
                        errors.append(dict(code="duplicate_activator", clause=full_id, owner=act,
                                           detail=f"dormant clause {full_id} lists activator {act} twice"))
                    seen_act.add(act)
            if row.get("checkers"):
                errors.append(dict(code="invalid_dormant_clause", clause=full_id,
                                   detail=f"dormant clause {full_id} must not declare live checkers"))

        clauses[full_id] = row

    for inv_id, inv_clauses in clauses_by_invariant.items():
        if not inv_clauses:
            errors.append(dict(code="missing_mandatory_clause", invariant=inv_id,
                               detail=f"invariant {inv_id} has zero registered clauses"))
        for required_sub in MANDATORY_CLAUSES_BY_INVARIANT.get(inv_id, ()):
            req_full = f"{inv_id}.{required_sub}"
            if req_full not in clauses:
                errors.append(dict(code="missing_mandatory_clause", clause=req_full, invariant=inv_id,
                                   detail=f"mandatory clause {req_full} was silently removed from {INVARIANTS}"))

    for full_id, row in clauses.items():
        raw_deps = row.get("depends", [])
        if not isinstance(raw_deps, list):
            errors.append(dict(code="missing_or_stale_reference", clause=full_id,
                               detail=f"clause {full_id} depends must be a list of clause IDs"))
            continue
        for dep in raw_deps:
            if not isinstance(dep, str) or dep not in clauses:
                errors.append(dict(code="missing_or_stale_reference", clause=full_id,
                                   detail=f"clause {full_id} depends on unknown clause {dep!r}"))

    gate_g1_tbl = doc.get("gate_g1")
    gate_g1 = gate_g1_tbl.get("clauses") if isinstance(gate_g1_tbl, dict) else None
    if not isinstance(gate_g1, list) or not gate_g1:
        errors.append(dict(code="invalid_g1_clauses", detail=f"{INVARIANTS} missing [gate_g1].clauses"))
    else:
        seen_g1 = set()
        for cid in gate_g1:
            if not isinstance(cid, str):
                errors.append(dict(code="invalid_g1_clauses",
                                   detail=f"[gate_g1] contains non-string clause {cid!r}"))
                continue
            if cid in seen_g1:
                errors.append(dict(code="invalid_g1_clauses", clause=cid,
                                   detail=f"[gate_g1] lists {cid} twice"))
            seen_g1.add(cid)
            if cid not in clauses:
                errors.append(dict(code="missing_or_stale_reference", clause=cid,
                                   detail=f"[gate_g1] references unknown clause {cid}"))
        for full_id, row in clauses.items():
            if row.get("first_gate") == "G1" and full_id not in seen_g1:
                errors.append(dict(code="invalid_g1_clauses", clause=full_id,
                                   detail=f"G1 clause {full_id} omitted from [gate_g1].clauses"))

    shipped = doc.get("shipped_capabilities")
    if not isinstance(shipped, dict) or not shipped:
        errors.append(dict(code="missing_or_stale_reference",
                           detail=f"{INVARIANTS} missing [shipped_capabilities]"))
        shipped = {}
    else:
        for cap, cap_clauses in shipped.items():
            if not isinstance(cap_clauses, list) or not cap_clauses:
                errors.append(dict(code="missing_or_stale_reference", capability=cap,
                                   detail=f"shipped capability {cap} must name at least one clause"))
                continue
            for cid in cap_clauses:
                if not isinstance(cid, str) or cid not in clauses:
                    errors.append(dict(code="missing_or_stale_reference", capability=cap, clause=cid,
                                       detail=f"shipped capability {cap} references unknown clause {cid!r}"))

    return invariants, clauses, shipped, errors


def check_capability_map(verbs_text, clauses, shipped, status):
    doc = tomllib.loads(verbs_text)
    raw_verbs = doc.get("verb")
    if not isinstance(raw_verbs, list) or not raw_verbs:
        raise ValueError(f"{VERBS} has no [[verb]] rows")

    verb_names = set()
    verb_norm = set()
    errors = []
    for v in raw_verbs:
        if not isinstance(v, dict):
            raise ValueError(f"{VERBS}: verb row must be a table")
        name = v.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError(f"{VERBS}: verb row missing valid name")
        if name in verb_names:
            errors.append(dict(code="duplicate_verb", capability=name,
                               detail=f"duplicate verb {name} in {VERBS}"))
        verb_names.add(name)
        verb_norm.add(name.replace("-", "_"))

    unmapped = sorted(
        name for name in verb_names
        if name not in shipped and name.replace("-", "_") not in shipped
    )
    if unmapped:
        errors.append(dict(code="unmapped_shipped_verb", capabilities=unmapped,
                           detail=f"verbs missing from [shipped_capabilities]: {', '.join(unmapped)}"))

    unknown_caps = sorted(
        cap for cap in shipped
        if cap not in verb_names and cap not in verb_norm
    )
    if unknown_caps:
        errors.append(dict(code="stale_shipped_capability", capabilities=unknown_caps,
                           detail=f"[shipped_capabilities] keys absent from {VERBS}: {', '.join(unknown_caps)}"))

    seen_norm = {}
    for cap in sorted(shipped):
        norm = cap.replace("-", "_")
        if norm in seen_norm:
            errors.append(dict(code="duplicate_capability_key", capability=cap,
                               detail=f"duplicate normalized capability key {cap} vs {seen_norm[norm]}"))
        seen_norm[norm] = cap

    shipped_dormant_violations = []
    for cap in sorted(shipped):
        cap_clauses = shipped[cap]
        if not isinstance(cap_clauses, list):
            continue
        for cid in cap_clauses:
            if not isinstance(cid, str):
                continue
            clause = clauses.get(cid)
            if clause is not None and clause.get("status") != "live":
                activators = [a for a in opt_list(clause, "activating") if isinstance(a, str)]
                act_statuses = {act: status.get(act) for act in activators}
                violation = dict(
                    code="shipped_capability_depends_on_dormant_clause",
                    capability=cap,
                    clause=cid,
                    clause_status=clause.get("status"),
                    activating=activators,
                    activating_statuses=act_statuses,
                    detail=(
                        f"shipped capability {cap!r} depends on dormant clause {cid} "
                        f"(activating statuses: {act_statuses}); closing a bead does not activate a dormant clause"
                    ),
                )
                shipped_dormant_violations.append(violation)
                errors.append(violation)

    return len(verb_names), shipped_dormant_violations, errors


def parse_stack_lock(text):
    doc = tomllib.loads(text)
    rows = doc.get("foundation")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{STACK_LOCK} has no [[foundation]] rows")
    foundations = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{STACK_LOCK}: foundation row must be a table")
        name = row.get("name")
        rev = row.get("rev")
        if not isinstance(name, str) or not name or not isinstance(rev, str) or not rev:
            raise ValueError(f"{STACK_LOCK}: foundation row missing valid name/rev")
        foundations[name] = row
    return foundations


def parse_evidence_artifacts(text):
    doc = tomllib.loads(text)
    rows = doc.get("artifact", [])
    if not isinstance(rows, list):
        raise ValueError(f"{EVIDENCE_ARTIFACTS}: artifact must be a list")
    artifacts = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{EVIDENCE_ARTIFACTS}: artifact row must be a table")
        art_id = row.get("id")
        if not isinstance(art_id, str) or not art_id:
            raise ValueError(f"{EVIDENCE_ARTIFACTS}: artifact row missing valid id")
        artifacts[art_id] = row
    return artifacts


def reconcile_repin_bead(bead_obj, current_rev):
    if bead_obj is None:
        return dict(status="missing_bead", current_pin=current_rev)
    text = f"{bead_obj.get('title', '')}\n{bead_obj.get('description', '')}"
    cited = []
    for match in PIN_REF_RE.findall(text):
        if match not in cited and not match.isdigit() and (not match.isalpha() or len(match) == 40):
            cited.append(match)
    if not cited:
        return dict(bead=bead_obj["id"], status="no_pin_cited", current_pin=current_rev,
                    matches_current_pin=False)
    matches = any(current_rev.startswith(pin) or pin.startswith(current_rev) for pin in cited)
    return dict(
        bead=bead_obj["id"],
        bead_status=bead_obj.get("status"),
        cited_pins=cited,
        current_pin=current_rev,
        matches_current_pin=matches,
        status="matches_current_pin" if matches else "superseded_pin_description",
        note=(
            "bead pin matches franken-stack.lock"
            if matches else
            f"{bead_obj['id']} cites superseded pin(s) {cited}; franken-stack.lock pins {current_rev} — "
            "do not infer current pin suitability from an old bead title"
        ),
    )


def evaluate_foundations(foundations_text, stack_lock_text, evidence_artifacts_text,
                         conformance_text, clauses, status, issues, release_parents):
    lock_foundations = parse_stack_lock(stack_lock_text)
    artifacts = parse_evidence_artifacts(evidence_artifacts_text)
    doc = tomllib.loads(foundations_text)
    raw_caps = doc.get("capability")
    if not isinstance(raw_caps, list) or not raw_caps:
        raise ValueError(f"{FOUNDATIONS} has no [[capability]] rows")

    rows = {}
    errors = []
    for cap in raw_caps:
        if not isinstance(cap, dict):
            raise ValueError(f"{FOUNDATIONS}: capability row must be a table")
        row_id = cap.get("row")
        if not isinstance(row_id, str) or not row_id:
            raise ValueError(f"{FOUNDATIONS}: capability row missing valid row id")
        if row_id in rows:
            errors.append(dict(code="duplicate_foundation_row", row=row_id,
                               detail=f"duplicate foundation row {row_id}"))
            continue
        rows[row_id] = cap

        upstream = cap.get("upstream")
        fa_status = cap.get("fa_status")
        if upstream not in VALID_UPSTREAM:
            errors.append(dict(code="unknown_applicability", row=row_id,
                               detail=f"{row_id}: unknown upstream applicability {upstream!r}"))
        if fa_status not in VALID_FA_STATUS:
            errors.append(dict(code="unknown_applicability", row=row_id,
                               detail=f"{row_id}: unknown fa_status {fa_status!r}"))

        foundation_name = cap.get("foundation")
        if not isinstance(foundation_name, str) or foundation_name not in lock_foundations:
            errors.append(dict(code="missing_or_stale_reference", row=row_id,
                               detail=f"{row_id}: foundation {foundation_name!r} absent from {STACK_LOCK}"))

        if upstream in ("planned", "absent") and fa_status == "live":
            errors.append(dict(code="inflated_foundation_status", row=row_id,
                               detail=f"{row_id}: fa_status='live' is forbidden while upstream={upstream!r}"))

        if fa_status == "interim":
            posture = opt_str(cap, "posture")
            switch_over = opt_str(cap, "switch_over")
            if not posture or posture == "—":
                errors.append(dict(code="missing_interim_posture", row=row_id,
                                   detail=f"{row_id}: interim row must declare a non-empty posture"))
            if not switch_over or switch_over == "—":
                errors.append(dict(code="missing_interim_switch_over", row=row_id,
                                   detail=f"{row_id}: interim row must declare a non-empty switch_over rule"))

        if "tracking" in cap:
            tracking = cap["tracking"]
            try:
                bead_id(tracking)
            except ValueError as exc:
                errors.append(dict(code="missing_or_stale_reference", row=row_id, detail=str(exc)))
            else:
                if tracking not in status:
                    errors.append(dict(code="missing_or_stale_reference", row=row_id, owner=tracking,
                                       detail=f"{row_id}: tracking bead {tracking} absent from {BEADS}"))

        raw_ct = cap.get("conformance_tests", [])
        if not isinstance(raw_ct, list):
            errors.append(dict(code="missing_conformance_test", row=row_id,
                               detail=f"{row_id}: conformance_tests must be a list"))
        else:
            for test_name in raw_ct:
                if not isinstance(test_name, str) or not test_name:
                    errors.append(dict(code="missing_conformance_test", row=row_id,
                                       detail=f"{row_id}: invalid conformance test name {test_name!r}"))
                    continue
                if not re.search(rf"\bfn\s+{re.escape(test_name)}\s*\(", conformance_text):
                    errors.append(dict(code="missing_conformance_test", row=row_id, test=test_name,
                                       detail=f"{row_id}: conformance test {test_name!r} not found in {CONFORMANCE}"))

    conditional_escrow = evaluate_conditional_escrow(
        rows, lock_foundations, artifacts, conformance_text, clauses, status, issues, release_parents, errors
    )
    return rows, conditional_escrow, errors


def evaluate_conditional_escrow(rows, lock_foundations, artifacts, conformance_text,
                                clauses, status, issues, release_parents, errors):
    r_esc = rows.get("R-ESC")
    escrow_clause = clauses.get("FA-INV-15.escrow")
    limits_clause = clauses.get("FA-INV-15.limits")
    if r_esc is None and escrow_clause is None:
        return dict(status="not_declared")
    if r_esc is None:
        errors.append(dict(code="invalid_conditional_escrow_contract", clause="FA-INV-15.escrow",
                           detail="FA-INV-15.escrow declared without R-ESC row in foundation_dependencies.toml"))
        return dict(clause="FA-INV-15.escrow", result="missing_foundation_row")
    if escrow_clause is None:
        errors.append(dict(code="missing_mandatory_clause", row="R-ESC", clause="FA-INV-15.escrow",
                           detail="R-ESC declared without FA-INV-15.escrow in invariants.toml"))
        return dict(row="R-ESC", result="missing_clause")

    upstream = r_esc.get("upstream")
    fa_status = r_esc.get("fa_status")
    clause_status = escrow_clause.get("status")
    posture = opt_str(r_esc, "posture")
    switch_over = opt_str(r_esc, "switch_over")
    tracking = r_esc.get("tracking")
    conformance_tests = [t for t in opt_list(r_esc, "conformance_tests") if isinstance(t, str) and t]
    fgdb_rev = lock_foundations.get("frankengraphdb", {}).get("rev", "")

    repin_reconciliations = []
    for act in opt_list(escrow_clause, "activating"):
        if isinstance(act, str):
            repin_reconciliations.append(reconcile_repin_bead(issues.get(act), fgdb_rev))

    summary = dict(
        row="R-ESC",
        clause="FA-INV-15.escrow",
        upstream=upstream,
        fa_status=fa_status,
        clause_status=clause_status,
        posture=posture,
        switch_over=switch_over,
        interim_tracking=tracking,
        interim_tracking_status=status.get(tracking) if isinstance(tracking, str) else None,
        conformance_tests=conformance_tests,
        present_mechanism_clause="FA-INV-15.limits",
        present_mechanism_status=limits_clause.get("status") if limits_clause else None,
        repin_reconciliation=repin_reconciliations,
        waiver="none",
        promotes_to_live=False,
    )

    # Case 1: Live switch-over attempted on either R-ESC or FA-INV-15.escrow.
    if fa_status == "live" or clause_status == "live":
        live_errors = []
        if upstream != "live":
            live_errors.append(f"R-ESC cannot be live while upstream is {upstream!r}")
        if fa_status != "live" or clause_status != "live":
            live_errors.append(
                f"R-ESC fa_status ({fa_status!r}) and FA-INV-15.escrow status ({clause_status!r}) "
                "must both be 'live' for an upstream escrow switch"
            )
        owner = escrow_clause.get("owner")
        owner_path = reconstruct_path(release_parents, owner) if isinstance(owner, str) else []
        if not isinstance(owner, str) or owner not in status:
            live_errors.append("live FA-INV-15.escrow requires a valid Beads owner")
        elif not owner_path:
            live_errors.append(f"live FA-INV-15.escrow owner {owner} is not reachable via blocks from {RELEASE}")
        if not escrow_clause.get("checkers"):
            live_errors.append("live FA-INV-15.escrow requires live checker entrypoints")
        if not escrow_clause.get("negatives"):
            live_errors.append("live FA-INV-15.escrow requires conflict negative evidence")
        if not conformance_tests or any(
            not re.search(rf"\bfn\s+{re.escape(t)}\s*\(", conformance_text) for t in conformance_tests
        ):
            live_errors.append("live R-ESC requires live conformance tests in crates/fa-conformance/tests/substrate.rs")
        artifact_id = escrow_clause.get("artifact")
        art = artifacts.get(artifact_id) if isinstance(artifact_id, str) else None
        if not art or art.get("kind") not in VALID_LIVE_ESCROW_ARTIFACT_KINDS:
            live_errors.append(
                "live R-ESC switch requires registered abort-rate evidence artifact "
                f"(benchmark/lab-campaign in {EVIDENCE_ARTIFACTS})"
            )
        summary["live_owner"] = owner
        summary["live_owner_blocking_path"] = owner_path
        summary["abort_rate_artifact"] = artifact_id
        if live_errors:
            summary["applicable_posture"] = "invalid_live_escrow_claim"
            summary["result"] = "rejected_unverified_live_switch"
            summary["errors"] = live_errors
            errors.append(dict(
                code="unverified_escrow_live_switch",
                row="R-ESC",
                clause="FA-INV-15.escrow",
                detail="; ".join(live_errors),
                missing_requirements=live_errors,
            ))
        else:
            summary["applicable_posture"] = "live_escrow"
            summary["result"] = "verified_live"
            summary["promotes_to_live"] = True
        return summary

    # Case 2: Legitimate conditional interim posture (R-ESC planned/absent/partial, interim).
    if fa_status == "interim" and clause_status == "dormant":
        interim_errors = []
        if upstream not in ("planned", "absent", "partial"):
            interim_errors.append(f"unexpected upstream applicability {upstream!r} for interim R-ESC")
        if limits_clause is None or limits_clause.get("status") != "live":
            interim_errors.append("interim R-ESC requires FA-INV-15.limits (LimitCell) to be live")
        elif not limits_clause.get("checkers") or not limits_clause.get("negatives"):
            interim_errors.append("interim R-ESC requires live checkers and negatives on FA-INV-15.limits")
        lower_posture = posture.lower()
        if "limitcell" not in lower_posture or "cas" not in lower_posture:
            interim_errors.append("interim R-ESC posture must name LimitCell CAS reservation cells")
        lower_switch = switch_over.lower()
        if "abort" not in lower_switch or ("decision" not in lower_switch and "gate" not in lower_switch):
            interim_errors.append("interim R-ESC switch_over must specify the registered decision and abort-rate gate")
        if not isinstance(tracking, str) or tracking not in status:
            interim_errors.append("interim R-ESC requires a valid tracking bead (e.g. fa-s30)")
        if not conformance_tests:
            interim_errors.append("interim R-ESC requires current LimitCell CAS conformance_tests evidence")
        else:
            missing_ct = [
                t for t in conformance_tests
                if not re.search(rf"\bfn\s+{re.escape(t)}\s*\(", conformance_text)
            ]
            if missing_ct:
                interim_errors.append(f"missing R-ESC conformance test(s) in {CONFORMANCE}: {', '.join(missing_ct)}")
        for act in opt_list(escrow_clause, "activating"):
            if not isinstance(act, str) or act not in status:
                interim_errors.append(f"FA-INV-15.escrow activating bead {act!r} absent from {BEADS}")

        if interim_errors:
            summary["applicable_posture"] = "invalid_interim_escrow"
            summary["result"] = "rejected_incomplete_interim"
            summary["errors"] = interim_errors
            errors.append(dict(
                code="invalid_conditional_escrow_contract",
                row="R-ESC",
                clause="FA-INV-15.escrow",
                detail="; ".join(interim_errors),
                missing_requirements=interim_errors,
            ))
        else:
            summary["applicable_posture"] = "conditional_interim"
            summary["result"] = "verified_interim"
        return summary

    summary["applicable_posture"] = "invalid_escrow_state"
    summary["result"] = "rejected_invalid_state"
    errors.append(dict(
        code="invalid_conditional_escrow_contract",
        row="R-ESC",
        clause="FA-INV-15.escrow",
        detail=f"unsupported R-ESC/FA-INV-15.escrow state: upstream={upstream!r}, fa_status={fa_status!r}, clause_status={clause_status!r}",
    ))
    return summary


def find_informational_edges(informational, reachable_nodes, target):
    found = []
    for src in sorted(reachable_nodes):
        for relation, dst in informational.get(src, ()):
            if dst == target:
                found.append({"from": src, "type": relation, "to": dst})
    return found


def check_owner_role_bindings(clauses, foundations, scoreboard_owners, blocks, status):
    """Verify cross-registry clause-to-activator ownership so swapping activating
    owners while preserving reachable-owner counts is caught structurally."""
    errors = []

    def check_contains(clause_id, expected_owner, source_desc):
        clause = clauses.get(clause_id)
        if clause is None:
            return
        if clause.get("status") == "dormant":
            acts = opt_list(clause, "activating")
            if expected_owner not in acts:
                errors.append(dict(
                    code="activating_owner_mismatch",
                    clause=clause_id,
                    expected_owner=expected_owner,
                    observed_activators=acts,
                    detail=(
                        f"{clause_id} activating owners {acts} omit {expected_owner} "
                        f"required by {source_desc}"
                    ),
                ))

    r_erase = foundations.get("R-ERASE")
    r_key = foundations.get("R-KEY")
    erasure_owners = set()
    if r_erase and isinstance(r_erase.get("tracking"), str):
        erasure_owners.add(r_erase["tracking"])
        check_contains("FA-INV-14.erasure", r_erase["tracking"], "foundation_dependencies.toml[R-ERASE].tracking")
        check_contains("FA-INV-11.report-replay", r_erase["tracking"], "foundation_dependencies.toml[R-ERASE].tracking")
    if r_key and isinstance(r_key.get("tracking"), str):
        erasure_owners.add(r_key["tracking"])
        check_contains("FA-INV-14.erasure", r_key["tracking"], "foundation_dependencies.toml[R-KEY].tracking")

    g1_04 = scoreboard_owners.get("G1-04")
    if g1_04:
        check_contains("FA-INV-09.intent-outcome", g1_04, "scoreboard.toml[G1-04].bead")

    # FA-INV-11.report-replay requires both by-reference-downgrade and erasure activators when dormant.
    by_ref = clauses.get("FA-INV-05.by-reference-downgrade")
    erasure_clause = clauses.get("FA-INV-14.erasure")
    report_replay = clauses.get("FA-INV-11.report-replay")
    if report_replay and report_replay.get("status") == "dormant":
        if by_ref and by_ref.get("status") == "dormant":
            for act in opt_list(by_ref, "activating"):
                if isinstance(act, str):
                    check_contains("FA-INV-11.report-replay", act, "FA-INV-05.by-reference-downgrade")
        if erasure_clause and erasure_clause.get("status") == "dormant":
            for act in opt_list(erasure_clause, "activating"):
                if isinstance(act, str):
                    check_contains("FA-INV-11.report-replay", act, "FA-INV-14.erasure")

    # FA-INV-10.access-log activator must depend on G2-07 (fa-0x0) when G2-07 is declared.
    g2_07 = scoreboard_owners.get("G2-07")
    access_log = clauses.get("FA-INV-10.access-log")
    if g2_07 and access_log and access_log.get("status") == "dormant" and g2_07 in status:
        for act in opt_list(access_log, "activating"):
            if isinstance(act, str) and act in blocks and g2_07 not in prerequisites(blocks, act):
                errors.append(dict(
                    code="activating_owner_mismatch",
                    clause="FA-INV-10.access-log",
                    owner=act,
                    expected_dependency=g2_07,
                    detail=(
                        f"FA-INV-10.access-log activator {act} does not block on "
                        f"G2-07 owner {g2_07}"
                    ),
                ))

    # Whole-entry visibility activator must depend on R-WARDEN.tracking (fa-llx)
    # when declared, without aliasing G2-07 access-log, G1-04, or R-ERASE.
    r_warden = foundations.get("R-WARDEN")
    warden_tracking = r_warden.get("tracking") if r_warden and isinstance(r_warden.get("tracking"), str) else None

    # Disjoint single-purpose dormant clauses must not share activating owners.
    seen_disjoint = {}
    for cid in DISJOINT_SINGLE_ACTIVATOR_CLAUSES:
        clause = clauses.get(cid)
        if clause and clause.get("status") == "dormant":
            for act in opt_list(clause, "activating"):
                if not isinstance(act, str):
                    continue
                if act in seen_disjoint:
                    errors.append(dict(
                        code="activating_owner_mismatch",
                        clause=cid,
                        owner=act,
                        conflicting_clause=seen_disjoint[act],
                        detail=(
                            f"disjoint dormant clauses {seen_disjoint[act]} and {cid} "
                            f"share activating owner {act}"
                        ),
                    ))
                else:
                    seen_disjoint[act] = cid

    whole_entry = clauses.get("FA-INV-10.whole-entry")
    if whole_entry and whole_entry.get("status") == "dormant":
        for act in opt_list(whole_entry, "activating"):
            if not isinstance(act, str):
                continue
            if act in erasure_owners:
                errors.append(dict(
                    code="activating_owner_mismatch",
                    clause="FA-INV-10.whole-entry",
                    owner=act,
                    detail=f"FA-INV-10.whole-entry cannot be assigned erasure owner {act}",
                ))
            if g1_04 and act == g1_04:
                errors.append(dict(
                    code="activating_owner_mismatch",
                    clause="FA-INV-10.whole-entry",
                    owner=act,
                    detail=f"FA-INV-10.whole-entry cannot be assigned G1-04 owner {act}",
                ))
            if act in blocks:
                act_deps = prerequisites(blocks, act)
                if warden_tracking and warden_tracking in status and warden_tracking not in act_deps:
                    errors.append(dict(
                        code="activating_owner_mismatch",
                        clause="FA-INV-10.whole-entry",
                        owner=act,
                        expected_dependency=warden_tracking,
                        detail=(
                            f"FA-INV-10.whole-entry activator {act} does not block on "
                            f"R-WARDEN tracking owner {warden_tracking}"
                        ),
                    ))
                if g2_07 and g2_07 in act_deps:
                    if access_log and access_log.get("status") == "dormant":
                        errors.append(dict(
                            code="activating_owner_mismatch",
                            clause="FA-INV-10.whole-entry",
                            owner=act,
                            detail=(
                                f"FA-INV-10.whole-entry activator {act} appears swapped "
                                f"with access-log dependency {g2_07}"
                            ),
                        ))

    return errors


def evaluate_invariants(clauses, foundations, scoreboard_owners, conditional_escrow,
                        status, blocks, informational, release_parents):
    clause_checks = []
    missing_activators = []
    dangling_owners = []
    dormant_clause_ids = []
    conditional_interim_clauses = []
    live_count = 0

    role_errors = check_owner_role_bindings(clauses, foundations, scoreboard_owners, blocks, status)

    for full_id in sorted(clauses):
        row = clauses[full_id]
        inv_id = row.get("invariant")
        first_gate = row.get("first_gate")
        clause_status = row.get("status")

        if clause_status == "live":
            live_count += 1
            owner = row.get("owner")
            owner_st = status.get(owner) if isinstance(owner, str) else None
            if isinstance(owner, str) and owner not in status:
                dangling_owners.append(dict(
                    code="missing_or_stale_reference",
                    clause=full_id,
                    owner=owner,
                    detail=f"live clause {full_id} owner {owner} absent from {BEADS}",
                ))
            clause_checks.append(dict(
                clause=full_id,
                invariant=inv_id,
                first_gate=first_gate,
                status="live",
                applicable_posture="live",
                owner=owner,
                owner_status=owner_st,
                result="live_owner_present" if owner_st is not None else "missing_owner",
            ))
            continue

        if clause_status != "dormant":
            clause_checks.append(dict(
                clause=full_id,
                invariant=inv_id,
                first_gate=first_gate,
                status=clause_status,
                applicable_posture="invalid",
                result="invalid_status",
            ))
            continue

        # Dormant clause.
        dormant_clause_ids.append(full_id)
        activators = [a for a in opt_list(row, "activating") if isinstance(a, str)]

        if full_id == "FA-INV-15.escrow" and conditional_escrow.get("result") == "verified_interim":
            conditional_interim_clauses.append(full_id)
            act_entries = [
                dict(
                    owner=act,
                    owner_status=status.get(act),
                    blocking_path=reconstruct_path(release_parents, act),
                    result="conditional_interim",
                )
                for act in activators
            ]
            clause_checks.append(dict(
                clause=full_id,
                invariant=inv_id,
                first_gate=first_gate,
                status="dormant",
                applicable_posture="conditional_interim",
                conditional_contract="R-ESC",
                interim_tracking=conditional_escrow.get("interim_tracking"),
                required_activators=activators,
                activators=act_entries,
                result="verified_interim",
            ))
            continue

        act_entries = []
        clause_reachable = bool(activators)
        for act in activators:
            path = reconstruct_path(release_parents, act)
            if path:
                act_state = "reachable"
                info_edges = []
            elif act not in status:
                act_state = "missing_owner"
                info_edges = []
                clause_reachable = False
            else:
                info_edges = find_informational_edges(informational, release_parents, act)
                act_state = "informational_edge_only" if info_edges else "missing_path"
                clause_reachable = False

            entry = dict(
                owner=act,
                owner_status=status.get(act),
                result=act_state,
                blocking_path=path,
            )
            if info_edges:
                entry["informational_edges"] = info_edges
            act_entries.append(entry)

            if not path:
                missing_activators.append(dict(
                    clause=full_id,
                    first_gate=first_gate,
                    owner=act,
                    owner_status=status.get(act),
                    result=act_state,
                    informational_edges=info_edges,
                ))

        clause_checks.append(dict(
            clause=full_id,
            invariant=inv_id,
            first_gate=first_gate,
            status="dormant",
            applicable_posture="required_dormant",
            required_activators=activators,
            activators=act_entries,
            result="reachable" if clause_reachable else "unreachable",
        ))

    return (
        clause_checks,
        live_count,
        dormant_clause_ids,
        conditional_interim_clauses,
        missing_activators,
        dangling_owners,
        role_errors,
    )


def evaluate_vision_claims(
    raw_claims,
    raw_downstream,
    all_criteria,
    status,
    informational,
    release_parents,
    commit,
):
    errors = []
    if not isinstance(raw_claims, list) or not raw_claims:
        errors.append(dict(
            code="missing_vision_claims_registry",
            detail=f"{SCOREBOARD} omits [[vision_claim]] rows covering V01..V40",
        ))
        summary = dict(
            status="FAIL",
            expected_goals_total=len(EXPECTED_VISION_GOALS),
            present_goals=0,
            missing_goals=list(EXPECTED_VISION_GOALS),
            covered_release_claims=0,
            covered_release_claim_ids=[],
            scoped_limited_claims=0,
            scoped_limited_claim_ids=[],
            conditional_unqualified_claims=0,
            conditional_unqualified_claim_ids=[],
            deferred_excluded_claims=0,
            deferred_excluded_claim_ids=[],
            any_owner_reachable_goals=0,
            all_listed_owners_reachable_goals=0,
            denominator=dict(
                total_owner_references=0,
                distinct_listed_owners=0,
                reachable_listed_owners=0,
                open_or_in_progress_listed_owners=0,
                closed_listed_owners=0,
                required_owner_references=0,
                required_owners_reachable=0,
            ),
            failed_claims=list(errors),
            downstream_exclusions=[],
            per_goal=[],
        )
        return summary, errors

    tree_files, tree_dirs = load_commit_paths(commit)

    def path_exists(rel_path):
        if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or ".." in rel_path.split("/"):
            return False
        norm = rel_path.rstrip("/")
        if not norm:
            return False
        return norm in tree_files or norm in tree_dirs

    def parse_owner_list(row, field, goal_id, goal_errors, check_exists=True):
        val = row.get(field, [])
        if val is None:
            return []
        if not isinstance(val, list):
            goal_errors.append(dict(
                code="unscoped_vision_claim",
                goal=goal_id,
                field=field,
                detail=f"{goal_id}: {field} must be a list of Bead IDs",
            ))
            return []
        out = []
        for item in val:
            try:
                bid = bead_id(item)
            except ValueError as exc:
                goal_errors.append(dict(code="missing_or_stale_reference", goal=goal_id, field=field, detail=str(exc)))
                continue
            if check_exists and bid not in status:
                goal_errors.append(dict(
                    code="missing_or_stale_reference",
                    goal=goal_id,
                    field=field,
                    owner=bid,
                    detail=f"{goal_id}: {field} cites unknown Bead {bid} absent from {BEADS}",
                ))
            out.append(bid)
        return out

    seen_goals = {}
    per_goal = []
    failed_claims = []
    covered_ids = []
    scoped_ids = []
    conditional_ids = []
    deferred_ids = []
    any_owner_reachable = 0
    all_listed_reachable = 0

    total_owner_refs = 0
    distinct_owners = set()
    req_owner_refs = 0
    req_owners_reachable = 0

    for row in raw_claims:
        if not isinstance(row, dict):
            err = dict(code="unscoped_vision_claim", detail="vision_claim row must be a table")
            errors.append(err)
            failed_claims.append(err)
            continue
        goal_id = row.get("id")
        if not isinstance(goal_id, str) or not goal_id:
            err = dict(code="unscoped_vision_claim", detail="vision_claim row missing valid id")
            errors.append(err)
            failed_claims.append(err)
            continue
        if goal_id in seen_goals:
            err = dict(code="duplicate_vision_goal", goal=goal_id,
                       detail=f"duplicate vision_claim id {goal_id} in {SCOREBOARD}")
            errors.append(err)
            failed_claims.append(err)
            continue
        seen_goals[goal_id] = row

        plan_ref = opt_str(row, "plan_ref")
        name = opt_str(row, "name")
        severity = row.get("severity")
        scope = row.get("scope")
        ev_class = row.get("evidence_class")
        criteria = row.get("criteria")
        implementation = row.get("implementation")

        goal_errors = []
        if goal_id not in EXPECTED_VISION_GOALS:
            goal_errors.append(dict(code="unknown_vision_goal", goal=goal_id,
                                    detail=f"unknown vision_claim id {goal_id} (expected V01..V40)"))
        if not plan_ref or not name:
            goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                    detail=f"{goal_id}: plan_ref and name must be non-empty"))
        if severity not in VALID_VISION_SEVERITIES:
            goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                    detail=f"{goal_id}: invalid severity {severity!r}"))
        if scope not in VALID_VISION_SCOPES:
            goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                    detail=f"{goal_id}: invalid or missing scope {scope!r}"))
        if ev_class not in VALID_EVIDENCE_CLASSES:
            goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                    detail=f"{goal_id}: invalid evidence_class {ev_class!r}"))

        if not isinstance(criteria, list) or not criteria:
            goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                    detail=f"{goal_id}: criteria must be a non-empty list"))
            criteria = []
        else:
            for cid in criteria:
                if not isinstance(cid, str) or cid not in all_criteria:
                    goal_errors.append(dict(
                        code="missing_or_stale_reference",
                        goal=goal_id,
                        criterion=cid,
                        detail=f"{goal_id}: criterion {cid!r} not declared in {SCOREBOARD}",
                    ))

        if not isinstance(implementation, list) or not implementation:
            goal_errors.append(dict(code="missing_implementation_path", goal=goal_id,
                                    detail=f"{goal_id}: implementation must list at least one path"))
            implementation = []
        else:
            for impl_path in implementation:
                if not path_exists(impl_path):
                    goal_errors.append(dict(
                        code="missing_implementation_path",
                        goal=goal_id,
                        path=impl_path,
                        detail=f"{goal_id}: implementation path {impl_path!r} absent from commit {commit}",
                    ))

        req_owners = parse_owner_list(row, "required_owners", goal_id, goal_errors, check_exists=False)
        scoped_owners = parse_owner_list(row, "scoped_owners", goal_id, goal_errors)
        cond_owners = parse_owner_list(row, "conditional_owners", goal_id, goal_errors)
        def_owners = parse_owner_list(row, "deferred_owners", goal_id, goal_errors)
        rec_owners = parse_owner_list(row, "reconciled_owners", goal_id, goal_errors)

        all_listed = req_owners + scoped_owners + cond_owners + def_owners + rec_owners
        if len(set(all_listed)) != len(all_listed):
            goal_errors.append(dict(
                code="unscoped_vision_claim",
                goal=goal_id,
                detail=f"{goal_id}: duplicate Bead owner across owner lists",
            ))

        exclusion_scope = opt_str(row, "exclusion_scope")
        switch_condition = opt_str(row, "switch_condition")
        present_alternative = opt_str(row, "present_alternative")
        reconciliation_note = opt_str(row, "reconciliation_note")
        deferred_owner = row.get("deferred_owner")

        if scope == "release_mandatory":
            if not req_owners:
                goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                        detail=f"{goal_id}: release_mandatory requires non-empty required_owners"))
            if scoped_owners or cond_owners or def_owners:
                goal_errors.append(dict(
                    code="unscoped_vision_claim",
                    goal=goal_id,
                    detail=f"{goal_id}: release_mandatory cannot hide scoped/conditional/deferred owners",
                ))
        elif scope == "release_scoped":
            if not req_owners:
                goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                        detail=f"{goal_id}: release_scoped requires non-empty required_owners"))
            if not (scoped_owners or cond_owners or def_owners):
                goal_errors.append(dict(
                    code="unscoped_vision_claim",
                    goal=goal_id,
                    detail=f"{goal_id}: release_scoped must name at least one scoped, conditional, or deferred owner",
                ))
        elif scope == "conditional":
            if not cond_owners:
                goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                        detail=f"{goal_id}: conditional claim requires non-empty conditional_owners"))
        elif scope == "deferred":
            if not def_owners:
                goal_errors.append(dict(code="unscoped_vision_claim", goal=goal_id,
                                        detail=f"{goal_id}: deferred claim requires non-empty deferred_owners"))

        if scoped_owners and not exclusion_scope:
            goal_errors.append(dict(
                code="unscoped_vision_claim",
                goal=goal_id,
                detail=f"{goal_id}: scoped_owners requires non-empty exclusion_scope",
            ))
        if cond_owners and (not switch_condition or not present_alternative):
            goal_errors.append(dict(
                code="unscoped_vision_claim",
                goal=goal_id,
                detail=f"{goal_id}: conditional_owners requires both switch_condition and present_alternative",
            ))
        if def_owners:
            if not exclusion_scope:
                goal_errors.append(dict(
                    code="unscoped_vision_claim",
                    goal=goal_id,
                    detail=f"{goal_id}: deferred_owners requires non-empty exclusion_scope",
                ))
            try:
                def_owner_id = bead_id(deferred_owner)
            except ValueError:
                def_owner_id = None
            if not def_owner_id or def_owner_id not in status:
                goal_errors.append(dict(
                    code="unscoped_vision_claim",
                    goal=goal_id,
                    detail=f"{goal_id}: deferred_owners requires a valid deferred_owner present in {BEADS}",
                ))
        if rec_owners and not reconciliation_note:
            goal_errors.append(dict(
                code="unscoped_vision_claim",
                goal=goal_id,
                detail=f"{goal_id}: reconciled_owners requires non-empty reconciliation_note",
            ))

        # Evaluate blocking reachability for every required owner.
        req_entries = []
        req_all_ok = True
        for owner in req_owners:
            req_owner_refs += 1
            path = reconstruct_path(release_parents, owner)
            if path:
                req_owners_reachable += 1
                req_entries.append(dict(
                    owner=owner,
                    owner_status=status.get(owner),
                    result="reachable",
                    blocking_path=path,
                ))
            elif owner not in status:
                req_all_ok = False
                entry = dict(owner=owner, owner_status=None, result="missing_owner", blocking_path=[])
                req_entries.append(entry)
                goal_errors.append(dict(
                    code="unreachable_vision_claim_owner",
                    goal=goal_id,
                    owner=owner,
                    owner_status=None,
                    expected_evidence_class=ev_class,
                    actual_evidence_class="work_graph_only",
                    result="missing_owner",
                    informational_edges=[],
                    detail=f"{goal_id}: required owner {owner} missing from {BEADS}",
                ))
            else:
                req_all_ok = False
                info_edges = find_informational_edges(informational, release_parents, owner)
                state = "informational_edge_only" if info_edges else "missing_path"
                entry = dict(
                    owner=owner,
                    owner_status=status.get(owner),
                    result=state,
                    blocking_path=[],
                    informational_edges=info_edges,
                )
                req_entries.append(entry)
                goal_errors.append(dict(
                    code="unreachable_vision_claim_owner",
                    goal=goal_id,
                    owner=owner,
                    owner_status=status.get(owner),
                    expected_evidence_class=ev_class,
                    actual_evidence_class="work_graph_only",
                    result=state,
                    informational_edges=info_edges,
                    detail=f"{goal_id}: required owner {owner} is not reachable via blocks from {RELEASE} ({state})",
                ))

        # Full denominator accounting across all listed owners (including open/in_progress).
        listed_non_rec = req_owners + scoped_owners + cond_owners + def_owners
        total_owner_refs += len(listed_non_rec)
        distinct_owners.update(listed_non_rec)
        listed_reach = [o for o in listed_non_rec if o in release_parents]
        if listed_reach:
            any_owner_reachable += 1
        if listed_non_rec and len(listed_reach) == len(listed_non_rec):
            all_listed_reachable += 1

        if goal_errors:
            claim_status = "failed"
            errors.extend(goal_errors)
            failed_claims.extend(goal_errors)
        elif scope == "release_mandatory" and req_all_ok:
            claim_status = "covered_release_claim"
            covered_ids.append(goal_id)
        elif scope == "release_scoped" and req_all_ok:
            claim_status = "scoped_limited_claim"
            scoped_ids.append(goal_id)
        elif scope == "conditional":
            claim_status = "conditional_unqualified"
            conditional_ids.append(goal_id)
        else:
            claim_status = "deferred_excluded"
            deferred_ids.append(goal_id)

        goal_record = dict(
            goal=goal_id,
            plan_ref=plan_ref,
            name=name,
            severity=severity,
            scope=scope,
            criteria=criteria,
            implementation=implementation,
            expected_evidence_class=ev_class,
            actual_evidence_class="work_graph_only",
            claim_status=claim_status,
            qualification="unqualified",
            required_owners=req_entries,
            scoped_owners=[dict(owner=o, owner_status=status.get(o), reachable=(o in release_parents)) for o in scoped_owners],
            conditional_owners=[dict(owner=o, owner_status=status.get(o), reachable=(o in release_parents)) for o in cond_owners],
            deferred_owners=[dict(owner=o, owner_status=status.get(o), reachable=(o in release_parents)) for o in def_owners],
            reconciled_owners=[dict(owner=o, owner_status=status.get(o), reachable=(o in release_parents)) for o in rec_owners],
        )
        if exclusion_scope:
            goal_record["exclusion_scope"] = exclusion_scope
        if switch_condition:
            goal_record["switch_condition"] = switch_condition
        if present_alternative:
            goal_record["present_alternative"] = present_alternative
        if deferred_owner:
            goal_record["deferred_owner"] = deferred_owner
        if reconciliation_note:
            goal_record["reconciliation_note"] = reconciliation_note
        per_goal.append(goal_record)

    missing_goals = [g for g in EXPECTED_VISION_GOALS if g not in seen_goals]
    if missing_goals:
        err = dict(
            code="missing_vision_goal",
            missing_goals=missing_goals,
            detail=f"vision goals suppressed/missing from {SCOREBOARD}: {', '.join(missing_goals)}",
        )
        errors.append(err)
        failed_claims.append(err)

    downstream_records = []
    if raw_downstream is not None:
        if not isinstance(raw_downstream, list):
            err = dict(code="unscoped_vision_claim",
                       detail=f"{SCOREBOARD}: downstream_exclusion must be an array")
            errors.append(err)
            failed_claims.append(err)
        else:
            seen_down = set()
            for item in raw_downstream:
                if not isinstance(item, dict):
                    err = dict(code="unscoped_vision_claim",
                               detail=f"{SCOREBOARD}: downstream_exclusion entry must be a table")
                    errors.append(err)
                    failed_claims.append(err)
                    continue
                did = item.get("id")
                owner = item.get("owner")
                dname = opt_str(item, "name")
                excl = opt_str(item, "exclusion_scope")
                raw_groups = item.get("groups", [])
                if not isinstance(did, str) or not did or did in seen_down:
                    err = dict(code="unscoped_vision_claim",
                               detail=f"invalid or duplicate downstream_exclusion id {did!r}")
                    errors.append(err)
                    failed_claims.append(err)
                    continue
                seen_down.add(did)
                try:
                    bead_id(owner)
                except ValueError as exc:
                    err = dict(code="missing_or_stale_reference", downstream=did, detail=str(exc))
                    errors.append(err)
                    failed_claims.append(err)
                    continue
                if owner not in status:
                    err = dict(code="missing_or_stale_reference", downstream=did, owner=owner,
                               detail=f"downstream_exclusion {did} owner {owner} absent from {BEADS}")
                    errors.append(err)
                    failed_claims.append(err)
                if not excl:
                    err = dict(code="unscoped_vision_claim", downstream=did,
                               detail=f"downstream_exclusion {did} requires non-empty exclusion_scope")
                    errors.append(err)
                    failed_claims.append(err)
                if not isinstance(raw_groups, list) or any(not isinstance(g, str) or not g for g in raw_groups):
                    err = dict(code="unscoped_vision_claim", downstream=did,
                               detail=f"downstream_exclusion {did} groups must be a list of non-empty strings")
                    errors.append(err)
                    failed_claims.append(err)
                    groups = []
                else:
                    groups = list(raw_groups)
                downstream_records.append(dict(
                    id=did,
                    name=dname,
                    owner=owner,
                    owner_status=status.get(owner),
                    groups=groups,
                    exclusion_scope=excl,
                    reachable_from_release=(owner in release_parents),
                    posture="downstream_excluded",
                ))

    reachable_distinct = sum(1 for o in distinct_owners if o in release_parents)
    open_or_in_prog = sum(1 for o in distinct_owners if status.get(o) in ("open", "in_progress"))
    closed_cnt = sum(1 for o in distinct_owners if status.get(o) == "closed")

    summary = dict(
        status="PASS" if not errors else "FAIL",
        expected_goals_total=len(EXPECTED_VISION_GOALS),
        present_goals=len(EXPECTED_VISION_GOALS) - len(missing_goals),
        missing_goals=missing_goals,
        covered_release_claims=len(covered_ids),
        covered_release_claim_ids=sorted(covered_ids),
        scoped_limited_claims=len(scoped_ids),
        scoped_limited_claim_ids=sorted(scoped_ids),
        conditional_unqualified_claims=len(conditional_ids),
        conditional_unqualified_claim_ids=sorted(conditional_ids),
        deferred_excluded_claims=len(deferred_ids),
        deferred_excluded_claim_ids=sorted(deferred_ids),
        any_owner_reachable_goals=any_owner_reachable,
        all_listed_owners_reachable_goals=all_listed_reachable,
        denominator=dict(
            total_owner_references=total_owner_refs,
            distinct_listed_owners=len(distinct_owners),
            reachable_listed_owners=reachable_distinct,
            open_or_in_progress_listed_owners=open_or_in_prog,
            closed_listed_owners=closed_cnt,
            required_owner_references=req_owner_refs,
            required_owners_reachable=req_owners_reachable,
        ),
        failed_claims=failed_claims,
        downstream_exclusions=downstream_records,
        per_goal=per_goal,
    )
    return summary, errors


def coverage(scoreboard, graph, invariants_text, verbs_text, foundations_text,
             stack_lock_text, evidence_artifacts_text, conformance_text, receipt, commit,
             baseline_arg=None):
    (
        owners,
        row_count,
        all_criteria,
        raw_vision_claims,
        raw_downstream,
        verdict_producer_raw,
        raw_closure_decisions,
    ) = required_owners(scoreboard)
    status, blocks, informational, issues = read_graph(graph)
    receipt.update(issues=len(status), scoreboard_rows=row_count, rows_with_owner=len(owners))

    try:
        TopologicalSorter(blocks).prepare()
    except CycleError as exc:
        receipt.update(
            result="FAIL",
            reason="blocking_cycle",
            cycle=list(reversed(exc.args[1])),
            observed_verdicts=dict(
                status="unobserved",
                note="work-graph and contract audit never executes tests or substitutes for observed Tier-1/conformance verdicts",
            ),
            release_qualification=dict(status="unqualified", blocking_reasons=["blocking_cycle"]),
        )
        return 1

    # Validate verdict_producer registration (fail-closed if absent/invalid/unknown).
    vp_errors = []
    verdict_producer = None
    if not isinstance(verdict_producer_raw, str) or not verdict_producer_raw.strip():
        vp_errors.append(dict(
            code="missing_verdict_producer",
            detail=f"{SCOREBOARD} must register top-level verdict_producer = \"fa-...\" naming the full-scope verdict bead",
        ))
    else:
        try:
            cand_vp = bead_id(verdict_producer_raw.strip())
            if cand_vp not in status:
                vp_errors.append(dict(
                    code="missing_verdict_producer",
                    verdict_producer=cand_vp,
                    detail=f"registered verdict_producer {cand_vp} is absent from {BEADS}",
                ))
            else:
                verdict_producer = cand_vp
        except ValueError as exc:
            vp_errors.append(dict(
                code="missing_verdict_producer",
                detail=f"{SCOREBOARD} has invalid verdict_producer: {exc}",
            ))

    # Build implicit verdict-dependency edges: every live bead (other than the
    # verdict producer itself) whose acceptance-tests block names real tests
    # cannot close until verdict_producer produces a verified full-scope verdict.
    # `none:` beads, closed beads, and parent-child edges add no implicit edge.
    implicit_sources = set()
    none_beads = []
    live_total = 0
    for bid in sorted(status):
        if status[bid] == "closed":
            continue
        live_total += 1
        kind, _ = parse_acceptance_block((issues.get(bid) or {}).get("description") or "")
        if kind == "none":
            none_beads.append(bid)
        elif kind == "tests" and verdict_producer and bid != verdict_producer:
            implicit_sources.add(bid)

    shortest_evidence_cycle = (
        find_shortest_evidence_cycle(blocks, verdict_producer, implicit_sources)
        if verdict_producer
        else []
    )
    evidence_graph = dict(
        verdict_producer=verdict_producer,
        implicit_edges_count=len(implicit_sources),
        implicit_edge_sources=sorted(implicit_sources),
        none_beads_count=len(none_beads),
        shortest_cycle=shortest_evidence_cycle,
    )

    # Closure-health & release-closure shrinkage guard (fa-r8zg.17).
    missing_at = live_missing_acceptance_tests(status, issues)
    closed_stamps = [
        (issues[bid].get("closed_at") or issues[bid].get("updated_at") or "")
        for bid in status
        if status[bid] == "closed"
    ]
    closed_stamps = [ts for ts in closed_stamps if isinstance(ts, str) and len(ts) >= 10]
    last_closed_utc = max(closed_stamps) if closed_stamps else None
    ref_day = commit_iso_date(commit)
    days_since_last_closure = None
    if last_closed_utc and ref_day is not None:
        try:
            closed_day = datetime.date.fromisoformat(last_closed_utc[:10])
            days_since_last_closure = max(0, (ref_day - closed_day).days)
        except ValueError:
            days_since_last_closure = None

    release = prerequisites(blocks, RELEASE)
    curr_closure = set(release)
    closure_decisions, closure_decision_errors = parse_closure_decisions(raw_closure_decisions)
    base_commit, prev_status, prev_blocks, prev_issues = load_baseline_graph(commit, baseline_arg)
    dropped_beads = []
    authorized_removals = []
    new_missing_at = []
    closure_size_before = None
    if base_commit is not None and prev_blocks is not None:
        prev_closure = set(prerequisites(prev_blocks, RELEASE))
        closure_size_before = len(prev_closure)
        for bid in sorted(prev_closure - curr_closure):
            if status.get(bid) == "closed":
                authorized_removals.append(dict(bead=bid, reason="closed"))
            elif bid in closure_decisions:
                authorized_removals.append(dict(
                    bead=bid,
                    reason="owner_decision",
                    decision=closure_decisions[bid],
                ))
            else:
                dropped_beads.append(bid)
        prev_missing_at = set(live_missing_acceptance_tests(prev_status, prev_issues))
        new_missing_at = sorted(set(missing_at) - prev_missing_at)

    closure_health = dict(
        last_closed_utc=last_closed_utc,
        days_since_last_closure=days_since_last_closure,
        live_beads_total=live_total,
        live_waiting_on_verdict=len(implicit_sources),
        live_missing_acceptance_tests_count=len(missing_at),
        live_missing_acceptance_tests=missing_at,
        new_missing_acceptance_tests=new_missing_at,
    )
    release_closure_guard = dict(
        baseline_commit=base_commit,
        closure_size_before=closure_size_before,
        closure_size_after=len(curr_closure),
        dropped_beads=dropped_beads,
        authorized_removals=authorized_removals,
        status=(
            "initial"
            if base_commit is None
            else ("FAIL" if dropped_beads else "PASS")
        ),
    )

    if shortest_evidence_cycle:
        receipt.update(
            result="FAIL",
            reason="evidence_cycle",
            cycle=shortest_evidence_cycle,
            evidence_graph=evidence_graph,
            closure_health=closure_health,
            release_closure_guard=release_closure_guard,
            observed_verdicts=dict(
                status="unobserved",
                note="work-graph and contract audit never executes tests or substitutes for observed Tier-1/conformance verdicts",
            ),
            release_qualification=dict(status="unqualified", blocking_reasons=["evidence_cycle"]),
        )
        return 1

    readers = prerequisites(blocks, READER_WORKFLOWS)
    requirements = [(criterion, RELEASE, owner) for criterion, owner in owners.items()]
    requirements.extend([
        ("READER-WORKFLOWS", RELEASE, READER_WORKFLOWS),
        ("GENESIS-OBSERVED", READER_WORKFLOWS, "fa-ubl0.3"),
        ("TIER-1", READER_WORKFLOWS, verdict_producer or "fa-0hs4.2"),
    ])
    checks = []
    for criterion, root, owner in requirements:
        parents = release if root == RELEASE else readers
        path = reconstruct_path(parents, owner)
        state = "reachable" if path else "missing_path" if owner in status else "missing_owner"
        checks.append(dict(criterion=criterion, root=root, owner=owner, owner_status=status.get(owner),
                           result=state, blocking_path=path))
    missing = [check["criterion"] for check in checks if not check["blocking_path"]]
    receipt.update(checks=checks, missing=missing, reachable_from_release=len(release))

    # Invariant spine, capability map, and conditional foundation contract checks.
    invariants, clauses, shipped, invariant_errors = parse_invariants(invariants_text)
    verb_count, shipped_dormant_violations, capability_errors = check_capability_map(
        verbs_text, clauses, shipped, status
    )
    foundations, conditional_escrow, foundation_errors = evaluate_foundations(
        foundations_text, stack_lock_text, evidence_artifacts_text, conformance_text,
        clauses, status, issues, release,
    )
    (
        clause_checks,
        live_count,
        dormant_clause_ids,
        conditional_interim_clauses,
        missing_activators,
        dangling_owners,
        role_errors,
    ) = evaluate_invariants(
        clauses, foundations, owners, conditional_escrow, status, blocks, informational, release
    )

    vision_claims, vision_errors = evaluate_vision_claims(
        raw_vision_claims, raw_downstream, all_criteria, status, informational, release, commit
    )

    all_contract_errors = (
        vp_errors
        + closure_decision_errors
        + invariant_errors
        + capability_errors
        + foundation_errors
        + dangling_owners
        + role_errors
    )

    graph_ok = (
        not missing
        and not missing_activators
        and not all_contract_errors
        and not vision_errors
        and not dropped_beads
        and not new_missing_at
    )
    activation_complete = len(dormant_clause_ids) == 0 and not shipped_dormant_violations
    qual_reasons = []
    if not graph_ok:
        qual_reasons.append("incomplete_release_graph_or_contract_violation")
    if dormant_clause_ids:
        qual_reasons.append(f"{len(dormant_clause_ids)}_dormant_invariant_clauses_unactivated")
    unqualified_goals = (
        vision_claims["scoped_limited_claims"]
        + vision_claims["conditional_unqualified_claims"]
        + vision_claims["deferred_excluded_claims"]
    )
    if unqualified_goals > 0:
        qual_reasons.append(f"{unqualified_goals}_vision_goals_scoped_conditional_or_deferred")
    qual_reasons.append("observed_test_and_conformance_verdicts_not_supplied")

    receipt.update(
        invariants_total=len(invariants),
        clauses_total=len(clauses),
        verbs_total=verb_count,
        foundations_total=len(foundations),
        invariant_checks=clause_checks,
        missing_invariant_activators=missing_activators,
        conditional_escrow=conditional_escrow,
        contract_errors=all_contract_errors,
        vision_claims=vision_claims,
        evidence_graph=evidence_graph,
        closure_health=closure_health,
        release_closure_guard=release_closure_guard,
        graph_coverage=dict(
            status="PASS" if graph_ok else "FAIL",
            scoreboard_checks_total=len(checks),
            scoreboard_missing=missing,
            legacy_25_passed=(len(missing) == 0),
            invariant_clauses_total=len(clauses),
            invariant_activator_missing=missing_activators,
            contract_error_count=len(all_contract_errors),
            conditional_escrow_result=conditional_escrow.get("result"),
            vision_claims_status=vision_claims["status"],
            vision_covered_release_claims=vision_claims["covered_release_claims"],
            vision_scoped_limited_claims=vision_claims["scoped_limited_claims"],
            vision_conditional_unqualified_claims=vision_claims["conditional_unqualified_claims"],
            vision_deferred_excluded_claims=vision_claims["deferred_excluded_claims"],
        ),
        activation=dict(
            status="complete" if activation_complete else "incomplete",
            live_clauses=live_count,
            dormant_clauses=len(dormant_clause_ids),
            dormant_clause_ids=dormant_clause_ids,
            conditional_interim_clauses=conditional_interim_clauses,
            shipped_dormant_violations=shipped_dormant_violations,
        ),
        observed_verdicts=dict(
            status="unobserved",
            note="work-graph and contract audit never executes tests or substitutes for observed Tier-1/conformance verdicts",
        ),
        external_evidence=dict(
            status="unverified_by_work_graph",
            evidence_artifacts_blob=receipt.get("evidence_artifacts_blob"),
            note="external oracles, public cases, and calibration runs are verified separately from work-graph coverage",
        ),
        distribution=dict(
            status="unqualified_local_tree_only",
            note="distinct-builder reproducibility and binary installation are outside local work-graph verification",
        ),
        release_qualification=dict(
            status="unqualified",
            blocking_reasons=qual_reasons,
        ),
    )

    if missing:
        receipt.update(result="FAIL", reason="missing_prerequisite")
        return 1
    if all_contract_errors:
        receipt.update(result="FAIL", reason=all_contract_errors[0]["code"])
        return 1
    if missing_activators:
        receipt.update(result="FAIL", reason="unreachable_invariant_activator")
        return 1
    if vision_errors:
        receipt.update(result="FAIL", reason=vision_errors[0]["code"])
        return 1
    if dropped_beads:
        receipt.update(result="FAIL", reason="release_closure_shrinkage")
        return 1
    if new_missing_at:
        receipt.update(result="FAIL", reason="new_code_bead_missing_acceptance_tests")
        return 1
    receipt.update(result="PASS")
    return 0


def parse_expected_blobs(raw_items):
    expected = {}
    for item in raw_items or ():
        if "=" not in item:
            raise ValueError(f"--expect-blob must be PATH=SHA, got {item!r}")
        path, sha = item.split("=", 1)
        if not path or not HEX_SHA_RE.fullmatch(sha):
            raise ValueError(f"--expect-blob requires valid PATH and 40-hex SHA, got {item!r}")
        if path in expected and expected[path] != sha:
            raise ValueError(f"conflicting --expect-blob expectations for {path}")
        expected[path] = sha
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default="HEAD")
    parser.add_argument(
        "--expect-tree",
        help="Require the resolved commit tree OID to match this 40-hex SHA.",
    )
    parser.add_argument(
        "--expect-blob",
        action="append",
        default=[],
        metavar="PATH=SHA",
        help="Require PATH in the resolved immutable commit to match 40-hex blob SHA.",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Baseline commit to compare release closure and new beads against (defaults to <revision>^1; pass 'none' to disable).",
    )
    args = parser.parse_args()
    receipt = dict(release=RELEASE, evidence="work_graph", execution="unqualified")
    try:
        if args.expect_tree is not None and not HEX_SHA_RE.fullmatch(args.expect_tree):
            raise ValueError(f"--expect-tree requires a 40-hex SHA, got {args.expect_tree!r}")
        expected_blobs = parse_expected_blobs(args.expect_blob)

        commit = git("rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}").strip()
        tree = git("rev-parse", f"{commit}^{{tree}}").strip()
        receipt.update(commit=commit, tree=tree)

        snapshot_paths = (
            ("scoreboard_blob", SCOREBOARD),
            ("beads_blob", BEADS),
            ("invariants_blob", INVARIANTS),
            ("verbs_blob", VERBS),
            ("foundations_blob", FOUNDATIONS),
            ("stack_lock_blob", STACK_LOCK),
            ("evidence_artifacts_blob", EVIDENCE_ARTIFACTS),
            ("conformance_blob", CONFORMANCE),
        )
        texts = {}
        inputs = {}
        for blob_key, path in snapshot_paths:
            blob_sha, content = read_snapshot(commit, path)
            receipt[blob_key] = blob_sha
            inputs[path] = blob_sha
            texts[path] = content

        manifest_payload = json.dumps(
            {"commit": commit, "tree": tree, "inputs": inputs},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        receipt["inputs"] = inputs
        receipt["manifest_digest"] = hashlib.sha256(manifest_payload).hexdigest()

        tree_mismatch = args.expect_tree is not None and tree != args.expect_tree
        blob_mismatches = []
        for path, exp_sha in sorted(expected_blobs.items()):
            if path in inputs:
                actual_sha = inputs[path]
            else:
                try:
                    actual_sha = git("rev-parse", "--verify", f"{commit}:{path}").strip()
                except subprocess.CalledProcessError:
                    actual_sha = None
            if actual_sha != exp_sha:
                blob_mismatches.append(dict(path=path, expected=exp_sha, actual=actual_sha))

        if tree_mismatch or blob_mismatches:
            reasons = []
            if tree_mismatch:
                reasons.append("stale_or_mismatched_tree")
                receipt.update(expected_tree=args.expect_tree, observed_tree=tree)
            if blob_mismatches:
                reasons.append("stale_or_mismatched_blob")
                receipt["blob_mismatches"] = blob_mismatches
            receipt.update(
                result="FAIL",
                reason=reasons[0],
                observed_verdicts=dict(
                    status="unobserved",
                    note="work-graph and contract audit never executes tests or substitutes for observed Tier-1/conformance verdicts",
                ),
                release_qualification=dict(status="unqualified", blocking_reasons=reasons),
            )
            print(json.dumps(receipt, sort_keys=True))
            return 1

        rc = coverage(
            texts[SCOREBOARD],
            texts[BEADS],
            texts[INVARIANTS],
            texts[VERBS],
            texts[FOUNDATIONS],
            texts[STACK_LOCK],
            texts[EVIDENCE_ARTIFACTS],
            texts[CONFORMANCE],
            receipt,
            commit,
            baseline_arg=args.baseline,
        )
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as exc:
        error = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        receipt.update(result="UNRUN", reason=error)
        rc = 2
    print(json.dumps(receipt, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
