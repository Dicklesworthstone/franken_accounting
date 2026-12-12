#!/usr/bin/env python3
"""Check §19 work ownership, invariant activation, and conditional foundation contracts
against the release candidate's immutable tracked Git tree."""

import argparse
from collections import deque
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
        for dep in row.get("depends", []):
            if dep not in clauses:
                errors.append(dict(code="missing_or_stale_reference", clause=full_id,
                                   detail=f"clause {full_id} depends on unknown clause {dep}"))

    gate_g1 = doc.get("gate_g1", {}).get("clauses")
    if not isinstance(gate_g1, list) or not gate_g1:
        errors.append(dict(code="invalid_g1_clauses", detail=f"{INVARIANTS} missing [gate_g1].clauses"))
    else:
        seen_g1 = set()
        for cid in gate_g1:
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
                if cid not in clauses:
                    errors.append(dict(code="missing_or_stale_reference", capability=cap, clause=cid,
                                       detail=f"shipped capability {cap} references unknown clause {cid}"))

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
            clause = clauses.get(cid)
            if clause is not None and clause.get("status") != "live":
                activators = list(clause.get("activating", []))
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
        if match not in cited and not match.isdigit():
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
        if foundation_name not in lock_foundations:
            errors.append(dict(code="missing_or_stale_reference", row=row_id,
                               detail=f"{row_id}: foundation {foundation_name!r} absent from {STACK_LOCK}"))

        if upstream in ("planned", "absent") and fa_status == "live":
            errors.append(dict(code="inflated_foundation_status", row=row_id,
                               detail=f"{row_id}: fa_status='live' is forbidden while upstream={upstream!r}"))

        if fa_status == "interim":
            posture = (cap.get("posture") or "").strip()
            switch_over = (cap.get("switch_over") or "").strip()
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

        for test_name in cap.get("conformance_tests", []):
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
    posture = (r_esc.get("posture") or "").strip()
    switch_over = (r_esc.get("switch_over") or "").strip()
    tracking = r_esc.get("tracking")
    conformance_tests = list(r_esc.get("conformance_tests", []))
    fgdb_rev = lock_foundations.get("frankengraphdb", {}).get("rev", "")

    repin_reconciliations = []
    for act in escrow_clause.get("activating", []):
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
        interim_tracking_status=status.get(tracking) if tracking else None,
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
        owner_path = reconstruct_path(release_parents, owner) if owner else []
        if not owner or owner not in status:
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
        art = artifacts.get(artifact_id) if artifact_id else None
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
        if not tracking or tracking not in status:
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
        for act in escrow_clause.get("activating", []):
            if act not in status:
                interim_errors.append(f"FA-INV-15.escrow activating bead {act} absent from {BEADS}")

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
            acts = clause.get("activating", [])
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
        elif clause.get("status") == "live":
            if clause.get("owner") != expected_owner and expected_owner not in (clause.get("owner"),):
                # A live clause can legitimately be owned by its activating bead.
                pass

    r_erase = foundations.get("R-ERASE")
    r_key = foundations.get("R-KEY")
    erasure_owners = set()
    if r_erase and r_erase.get("tracking"):
        erasure_owners.add(r_erase["tracking"])
        check_contains("FA-INV-14.erasure", r_erase["tracking"], "foundation_dependencies.toml[R-ERASE].tracking")
        check_contains("FA-INV-11.report-replay", r_erase["tracking"], "foundation_dependencies.toml[R-ERASE].tracking")
    if r_key and r_key.get("tracking"):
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
            for act in by_ref.get("activating", []):
                check_contains("FA-INV-11.report-replay", act, "FA-INV-05.by-reference-downgrade")
        if erasure_clause and erasure_clause.get("status") == "dormant":
            for act in erasure_clause.get("activating", []):
                check_contains("FA-INV-11.report-replay", act, "FA-INV-14.erasure")

    # FA-INV-10.access-log activator must depend on G2-07 (fa-0x0) when G2-07 is declared.
    g2_07 = scoreboard_owners.get("G2-07")
    access_log = clauses.get("FA-INV-10.access-log")
    if g2_07 and access_log and access_log.get("status") == "dormant" and g2_07 in status:
        for act in access_log.get("activating", []):
            if act in blocks and g2_07 not in prerequisites(blocks, act):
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
    warden_tracking = r_warden.get("tracking") if r_warden else None

    # Disjoint single-purpose dormant clauses must not share activating owners.
    seen_disjoint = {}
    for cid in DISJOINT_SINGLE_ACTIVATOR_CLAUSES:
        clause = clauses.get(cid)
        if clause and clause.get("status") == "dormant":
            for act in clause.get("activating", []):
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
        for act in whole_entry.get("activating", []):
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
            owner_st = status.get(owner) if owner else None
            if owner and owner not in status:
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

        # Dormant clause.
        dormant_clause_ids.append(full_id)
        activators = list(row.get("activating", []))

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
        clause_reachable = True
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


def coverage(scoreboard, graph, invariants_text, verbs_text, foundations_text,
             stack_lock_text, evidence_artifacts_text, conformance_text, receipt):
    owners, row_count = required_owners(scoreboard)
    status, blocks, informational, issues = read_graph(graph)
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

    all_contract_errors = (
        invariant_errors + capability_errors + foundation_errors + dangling_owners + role_errors
    )

    graph_ok = not missing and not missing_activators and not all_contract_errors
    activation_complete = len(dormant_clause_ids) == 0 and not shipped_dormant_violations
    qual_reasons = []
    if not graph_ok:
        qual_reasons.append("incomplete_release_graph_or_contract_violation")
    if dormant_clause_ids:
        qual_reasons.append(f"{len(dormant_clause_ids)}_dormant_invariant_clauses_unactivated")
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
        graph_coverage=dict(
            status="PASS" if graph_ok else "FAIL",
            scoreboard_checks_total=len(checks),
            scoreboard_missing=missing,
            legacy_25_passed=(len(missing) == 0),
            invariant_clauses_total=len(clauses),
            invariant_activator_missing=missing_activators,
            contract_error_count=len(all_contract_errors),
            conditional_escrow_result=conditional_escrow.get("result"),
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

        if args.expect_tree is not None and tree != args.expect_tree:
            receipt.update(
                result="FAIL",
                reason="stale_or_mismatched_tree",
                expected_tree=args.expect_tree,
                observed_tree=tree,
            )
            print(json.dumps(receipt, sort_keys=True))
            return 1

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
        if blob_mismatches:
            receipt.update(
                result="FAIL",
                reason="stale_or_mismatched_blob",
                blob_mismatches=blob_mismatches,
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
        )
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as exc:
        error = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        receipt.update(result="UNRUN", reason=error)
        rc = 2
    print(json.dumps(receipt, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
