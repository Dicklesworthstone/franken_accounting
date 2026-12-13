#!/usr/bin/env python3
"""Composed single-tree candidate integration verifier (bead fa-xlfb).

Joins discovery/robot-schema (fa-gr10), workspace topology (fa-bnld), release
work-graph + invariant activation + conditional foundations + V01-V40 claims
(fa-nfq2.2, fa-kal6, fa-ynu3), and step-verdict provenance/UNRUN/expected-refusal
honesty checks against ONE immutable Git commit and tree.

Exit codes:
  0 — PASS (all required planes passed; release_qualification remains honest)
  1 — FAIL (contract violation, mixed-tree/stale provenance, request mismatch,
            or forged aggregate verdict)
  2 — UNRUN (missing dependency/input/transcript, watchdog timeout, or
            infrastructure error; never upgraded to PASS)

Never mutates the repository or writes git notes.
"""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
import tomllib


REPO_DEFAULT = Path(__file__).resolve().parents[1]
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

TRACKED_INPUTS = (
    ".beads/issues.jsonl",
    "registries/scoreboard.toml",
    "registries/invariants.toml",
    "registries/verbs.toml",
    "registries/robot_schema/1.jsonl",
    "registries/foundation_dependencies.toml",
    "registries/workspace_topology.toml",
    "franken-stack.lock",
    "registries/evidence_artifacts.toml",
    "crates/fa-conformance/tests/substrate.rs",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> tuple[str, int]:
    raw = path.read_bytes()
    return sha256_bytes(raw), len(raw)


def git_run(repo: Path, *args: str, timeout: int = 30) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", *args],
        check=True,
        capture_output=True,
        encoding="utf-8",
        timeout=timeout,
    ).stdout


def read_blob(repo: Path, commit: str, rel_path: str) -> tuple[str, bytes]:
    blob_sha = git_run(repo, "rev-parse", "--verify", f"{commit}:{rel_path}").strip()
    raw = subprocess.run(
        ["git", "-C", str(repo), "--no-replace-objects", "cat-file", "blob", blob_sha],
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout
    return blob_sha, raw


def detect_shell_version() -> str:
    try:
        out = subprocess.run(
            ["bash", "--version"],
            check=True,
            capture_output=True,
            encoding="utf-8",
            timeout=5,
        ).stdout
        return out.splitlines()[0].strip() if out else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def unique_json_object(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def parse_field_specs(raw_fields, owner_label: str, errors: list) -> list[dict]:
    parsed = []
    if not isinstance(raw_fields, list):
        errors.append(dict(
            code="robot_schema_field_mismatch",
            owner=owner_label,
            detail=f"{owner_label}: fields must be a list of 'name:type' specs",
        ))
        return parsed
    for item in raw_fields:
        if not isinstance(item, str) or ":" not in item:
            errors.append(dict(
                code="robot_schema_field_mismatch",
                owner=owner_label,
                detail=f"{owner_label}: malformed field specification {item!r}",
            ))
            continue
        name, ftype = item.split(":", 1)
        if not name or not ftype:
            errors.append(dict(
                code="robot_schema_field_mismatch",
                owner=owner_label,
                detail=f"{owner_label}: empty name or type in field specification {item!r}",
            ))
            continue
        parsed.append({"name": name, "type": ftype})
    return parsed


PRIMITIVE_FIELD_TYPES = frozenset({
    "string", "text", "hex", "int", "uint", "i64", "u64", "i128", "u128", "bool",
    "date", "seq", "amount", "unit", "oid", "evidence_ref", "json", "object", "any",
    "path", "timestamp", "uuid", "decimal", "ratio", "percent",
})


def extract_referenced_shapes(field_type: str) -> list[str]:
    """Extract custom shape names referenced by a field type like `foo`, `foo?`, `[foo]`, `[foo]?`."""
    cleaned = field_type.strip()
    if cleaned.endswith("?"):
        cleaned = cleaned[:-1]
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned.endswith("?"):
        cleaned = cleaned[:-1]
    if not cleaned or cleaned in PRIMITIVE_FIELD_TYPES:
        return []
    return [cleaned]


def evaluate_discovery(
    verbs_bytes: bytes,
    schema_bytes: bytes,
    expect_schema_sha256: str | None,
    observed_responses_path: Path | None,
    expected_request_binding: dict | None,
) -> dict:
    t0 = time.monotonic()
    errors = []
    schema_sha = sha256_bytes(schema_bytes)

    try:
        vdoc = tomllib.loads(verbs_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return dict(
            status="UNRUN",
            reason="invalid_verbs_toml",
            errors=[dict(code="invalid_verbs_toml", detail=str(exc))],
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    lines = [ln for ln in schema_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if len(lines) != 1:
        errors.append(dict(
            code="robot_schema_drift",
            detail=f"registries/robot_schema/1.jsonl must contain exactly 1 JSONL line, got {len(lines)}",
        ))
        return dict(
            status="FAIL",
            reason="robot_schema_drift",
            schema_sha256=schema_sha,
            errors=errors,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    try:
        sdoc = json.loads(lines[0], object_pairs_hook=unique_json_object)
    except ValueError as exc:
        errors.append(dict(code="robot_schema_drift", detail=f"invalid robot_schema JSON: {exc}"))
        return dict(
            status="FAIL",
            reason="robot_schema_drift",
            schema_sha256=schema_sha,
            errors=errors,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    if sdoc.get("v") != 1 or sdoc.get("event") != "robot_schema" or not isinstance(sdoc.get("data"), dict):
        errors.append(dict(
            code="robot_schema_drift",
            detail="robot_schema/1.jsonl is not a valid Appendix D v1 robot_schema envelope",
        ))
        return dict(
            status="FAIL",
            reason="robot_schema_drift",
            schema_sha256=schema_sha,
            errors=errors,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    if expect_schema_sha256 is not None and schema_sha != expect_schema_sha256:
        errors.append(dict(
            code="robot_schema_pin_mismatch",
            expected=expect_schema_sha256,
            actual=schema_sha,
            detail=f"robot_schema/1.jsonl SHA-256 {schema_sha} != expected {expect_schema_sha256}",
        ))

    data = sdoc["data"]
    raw_v_events = vdoc.get("event", [])
    raw_v_shapes = vdoc.get("shape", [])
    raw_v_verbs = vdoc.get("verb", [])
    raw_s_events = data.get("events", [])
    raw_s_shapes = data.get("shapes", [])

    if not isinstance(raw_v_events, list) or not isinstance(raw_v_shapes, list) or not isinstance(raw_v_verbs, list):
        return dict(
            status="UNRUN",
            reason="invalid_verbs_toml",
            errors=[dict(code="invalid_verbs_toml", detail="verbs.toml missing event/shape/verb arrays")],
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
    if not isinstance(raw_s_events, list) or not isinstance(raw_s_shapes, list):
        errors.append(dict(code="robot_schema_drift", detail="robot_schema data.events/data.shapes must be arrays"))
        return dict(
            status="FAIL",
            reason="robot_schema_drift",
            schema_sha256=schema_sha,
            errors=errors,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    def index_unique_named(rows, kind):
        out = {}
        dups = []
        for idx, item in enumerate(rows):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                errors.append(dict(
                    code="robot_schema_drift",
                    kind=kind,
                    index=idx,
                    detail=f"malformed {kind} entry at index {idx}: missing non-empty string name",
                ))
                continue
            name = item["name"]
            if name in out:
                dups.append(name)
            else:
                out[name] = item
        if dups:
            errors.append(dict(
                code="robot_schema_drift",
                kind=kind,
                duplicates=sorted(set(dups)),
                detail=f"duplicate {kind} entries: {sorted(set(dups))[:8]}",
            ))
        return out

    v_events = index_unique_named(raw_v_events, "verbs.toml event")
    v_shapes = index_unique_named(raw_v_shapes, "verbs.toml shape")
    s_events = index_unique_named(raw_s_events, "robot_schema event")
    s_shapes = index_unique_named(raw_s_shapes, "robot_schema shape")

    emitters = {name: [] for name in v_events}
    undeclared_verb_events = []
    for idx, v in enumerate(raw_v_verbs):
        if not isinstance(v, dict) or not isinstance(v.get("name"), str) or not v["name"]:
            errors.append(dict(
                code="robot_schema_drift",
                kind="verbs.toml verb",
                index=idx,
                detail=f"malformed verbs.toml verb entry at index {idx}: missing non-empty string name",
            ))
            continue
        vname = v["name"]
        vevents = v.get("events", [])
        if not isinstance(vevents, list):
            errors.append(dict(
                code="robot_schema_drift",
                verb=vname,
                detail=f"verb {vname!r} events must be a list",
            ))
            continue
        for ename in vevents:
            if not isinstance(ename, str) or ename not in emitters:
                undeclared_verb_events.append(dict(verb=vname, event=ename))
            elif vname not in emitters[ename]:
                emitters[ename].append(vname)
    if undeclared_verb_events:
        errors.append(dict(
            code="robot_schema_drift",
            undeclared_verb_events=undeclared_verb_events,
            detail=f"verbs.toml verbs reference undeclared event(s): {undeclared_verb_events[:8]}",
        ))

    missing_events = sorted(set(v_events) - set(s_events))
    extra_events = sorted(set(s_events) - set(v_events))
    missing_shapes = sorted(set(v_shapes) - set(s_shapes))
    extra_shapes = sorted(set(s_shapes) - set(v_shapes))

    if missing_events or extra_events:
        errors.append(dict(
            code="robot_schema_drift",
            missing_events=missing_events,
            extra_events=extra_events,
            detail=(
                f"robot_schema event set drifts from verbs.toml "
                f"(declared={len(v_events)}, schema={len(s_events)}, "
                f"missing={missing_events[:8]}, extra={extra_events[:8]})"
            ),
        ))

    if missing_shapes or extra_shapes:
        errors.append(dict(
            code="missing_nested_shape" if missing_shapes else "robot_schema_drift",
            missing_shapes=missing_shapes,
            extra_shapes=extra_shapes,
            detail=(
                f"robot_schema shape set drifts from verbs.toml "
                f"(declared={len(v_shapes)}, schema={len(s_shapes)}, "
                f"missing={missing_shapes[:8]}, extra={extra_shapes[:8]})"
            ),
        ))

    field_mismatches = []
    emitter_mismatches = []
    for name in sorted(set(v_events) & set(s_events)):
        ve = v_events[name]
        se = s_events[name]
        v_fields = parse_field_specs(ve.get("fields", []), f"event:{name}", errors)
        s_fields = se.get("fields", [])
        if v_fields != s_fields:
            field_mismatches.append(dict(kind="event", name=name))
        v_emit = sorted(emitters[name])
        raw_s_emit = se.get("verbs", [])
        s_emit = sorted(x for x in raw_s_emit if isinstance(x, str)) if isinstance(raw_s_emit, list) else []
        if not isinstance(raw_s_emit, list) or len(s_emit) != len(raw_s_emit) or v_emit != s_emit:
            emitter_mismatches.append(dict(
                event=name,
                expected_verbs=v_emit,
                actual_verbs=s_emit,
                missing_verbs=sorted(set(v_emit) - set(s_emit)),
                extra_verbs=sorted(set(s_emit) - set(v_emit)),
            ))
        if bool(ve.get("book", False)) != bool(se.get("book", False)):
            field_mismatches.append(dict(kind="event_book_flag", name=name))

    for name in sorted(set(v_shapes) & set(s_shapes)):
        vs_fields = parse_field_specs(v_shapes[name].get("fields", []), f"shape:{name}", errors)
        ss_fields = s_shapes[name].get("fields", [])
        if vs_fields != ss_fields:
            field_mismatches.append(dict(kind="shape", name=name))

    if emitter_mismatches:
        errors.append(dict(
            code="missing_emitting_verb",
            emitter_mismatches=emitter_mismatches,
            detail=f"{len(emitter_mismatches)} event(s) have emitting-verb mismatch vs verbs.toml",
        ))
    if field_mismatches:
        errors.append(dict(
            code="robot_schema_field_mismatch",
            field_mismatches=field_mismatches,
            detail=f"{len(field_mismatches)} event/shape field mismatch(es) vs verbs.toml",
        ))

    # Validate nested-shape referential integrity across both events and nested shapes.
    dangling_shapes = []
    for owner_kind, table in (("event", s_events), ("shape", s_shapes)):
        for oname, spec in sorted(table.items()):
            raw_f = spec.get("fields", [])
            if not isinstance(raw_f, list):
                errors.append(dict(
                    code="robot_schema_drift",
                    detail=f"robot_schema {owner_kind} {oname!r} fields must be a list",
                ))
                continue
            for f in raw_f:
                if not isinstance(f, dict) or not isinstance(f.get("name"), str) or not isinstance(f.get("type"), str):
                    errors.append(dict(
                        code="robot_schema_drift",
                        detail=f"robot_schema {owner_kind} {oname!r} contains malformed field {f!r}",
                    ))
                    continue
                for ref in extract_referenced_shapes(f["type"]):
                    if ref not in s_shapes:
                        dangling_shapes.append(dict(owner_kind=owner_kind, owner=oname, field=f.get("name"), shape=ref))
    if dangling_shapes:
        errors.append(dict(
            code="missing_nested_shape",
            dangling_shapes=dangling_shapes,
            detail=f"discovered schema references missing nested shape(s): {dangling_shapes[:8]}",
        ))

    # Validate independent-process observed CLI/MCP responses against discovered schema and request binding.
    response_checks = []
    request_binding_checks = []
    if expected_request_binding is not None and observed_responses_path is None:
        return dict(
            status="UNRUN",
            reason="missing_observed_responses",
            schema_sha256=schema_sha,
            errors=[dict(
                code="missing_observed_responses",
                detail="--expect-request-binding requires --observed-responses to verify",
            )],
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
    if observed_responses_path is not None:
        if not observed_responses_path.is_file():
            return dict(
                status="UNRUN",
                reason="missing_observed_responses",
                schema_sha256=schema_sha,
                errors=[dict(code="missing_observed_responses", detail=f"missing file: {observed_responses_path}")],
                elapsed_ms=int((time.monotonic() - t0) * 1000),
            )
        raw_resp = observed_responses_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if not [ln for ln in raw_resp if ln.strip()]:
            errors.append(dict(
                code="empty_observed_responses",
                detail=f"observed responses file {observed_responses_path} contains zero events",
            ))
        for idx, line in enumerate(raw_resp, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line, object_pairs_hook=unique_json_object)
            except ValueError as exc:
                errors.append(dict(code="invalid_observed_response", line=idx, detail=str(exc)))
                continue
            if not isinstance(rec, dict):
                errors.append(dict(code="invalid_observed_response", line=idx, detail="observed response must be a JSON object"))
                continue
            if rec.get("v") != 1:
                errors.append(dict(
                    code="invalid_observed_response",
                    line=idx,
                    v=rec.get("v"),
                    detail=f"observed response envelope version {rec.get('v')!r} != 1",
                ))
                response_checks.append(dict(line=idx, event=rec.get("event"), result="FAIL"))
                continue
            ev_name = rec.get("event")
            ev_data = rec.get("data")
            if not isinstance(ev_name, str) or ev_name not in s_events:
                errors.append(dict(
                    code="undiscovered_emitted_event",
                    line=idx,
                    event=ev_name,
                    detail=f"observed event {ev_name!r} is absent from discovered robot_schema",
                ))
                response_checks.append(dict(line=idx, event=ev_name, result="FAIL"))
                continue
            if not isinstance(ev_data, dict):
                errors.append(dict(
                    code="invalid_observed_response",
                    line=idx,
                    event=ev_name,
                    detail=f"observed event {ev_name!r} data must be an object",
                ))
                response_checks.append(dict(line=idx, event=ev_name, result="FAIL"))
                continue
            missing_req = []
            raw_ev_fields = s_events[ev_name].get("fields", [])
            for f in raw_ev_fields if isinstance(raw_ev_fields, list) else []:
                if not isinstance(f, dict) or not isinstance(f.get("name"), str) or not isinstance(f.get("type"), str):
                    continue
                fname = f["name"]
                ftype = f["type"]
                if not ftype.endswith("?") and (fname not in ev_data or ev_data[fname] is None):
                    missing_req.append(fname)
                if fname in ev_data and ev_data[fname] is not None:
                    base_type = ftype.rstrip("?")
                    is_list_type = base_type.startswith("[") and base_type.endswith("]")
                    val = ev_data[fname]
                    if is_list_type and not isinstance(val, list):
                        missing_req.append(f"{fname}:expected_list")
                        continue
                    for ref in extract_referenced_shapes(ftype):
                        if ref in s_shapes:
                            if not is_list_type and not isinstance(val, dict):
                                missing_req.append(f"{fname}.{ref}:expected_object")
                                continue
                            items = val if is_list_type else [val]
                            raw_sf = s_shapes[ref].get("fields", [])
                            shape_req = [
                                sf["name"]
                                for sf in (raw_sf if isinstance(raw_sf, list) else [])
                                if isinstance(sf, dict)
                                and isinstance(sf.get("name"), str)
                                and isinstance(sf.get("type"), str)
                                and not sf["type"].endswith("?")
                            ]
                            for item in items:
                                if not isinstance(item, dict):
                                    missing_req.append(f"{fname}.{ref}:non_object")
                                else:
                                    for req_sf in shape_req:
                                        if req_sf not in item or item[req_sf] is None:
                                            missing_req.append(f"{fname}.{req_sf}")
            if missing_req:
                errors.append(dict(
                    code="observed_response_schema_mismatch",
                    line=idx,
                    event=ev_name,
                    missing_fields=missing_req,
                    detail=f"observed event {ev_name} missing required fields {missing_req}",
                ))
                response_checks.append(dict(line=idx, event=ev_name, result="FAIL", missing_fields=missing_req))
            else:
                response_checks.append(dict(line=idx, event=ev_name, result="PASS"))

            if expected_request_binding is not None:
                mismatches = []
                for key, exp_val in sorted(expected_request_binding.items()):
                    if key == "branch":
                        coord = rec.get("coordinate") if isinstance(rec.get("coordinate"), dict) else {}
                        actual = coord.get("branch", rec.get("branch"))
                    elif key == "period":
                        coord = rec.get("coordinate") if isinstance(rec.get("coordinate"), dict) else {}
                        actual = coord.get("period", rec.get("period"))
                    else:
                        actual = rec.get(key)
                    if actual != exp_val:
                        mismatches.append(dict(field=key, expected=exp_val, actual=actual))
                if mismatches:
                    errors.append(dict(
                        code="request_binding_mismatch",
                        line=idx,
                        event=ev_name,
                        mismatches=mismatches,
                        detail=f"observed event {ev_name} violates independently expected request binding: {mismatches}",
                    ))
                    request_binding_checks.append(dict(line=idx, event=ev_name, result="FAIL", mismatches=mismatches))
                else:
                    request_binding_checks.append(dict(line=idx, event=ev_name, result="PASS"))

    status = "PASS" if not errors else "FAIL"
    return dict(
        status=status,
        reason="ok" if status == "PASS" else errors[0]["code"],
        schema_sha256=schema_sha,
        events_declared=len(v_events),
        events_schema=len(s_events),
        shapes_declared=len(v_shapes),
        shapes_schema=len(s_shapes),
        missing_events=missing_events,
        extra_events=extra_events,
        missing_shapes=missing_shapes,
        extra_shapes=extra_shapes,
        field_mismatches=field_mismatches,
        emitter_mismatches=emitter_mismatches,
        response_checks=response_checks,
        request_binding_checks=request_binding_checks,
        errors=errors,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )


def evaluate_topology(
    repo: Path,
    topology_script: Path,
    topology_toml_bytes: bytes,
    cargo_metadata_path: Path | None,
    watchdog_secs: int,
    expect_final_edge: str | None,
    tmp_dir: Path,
) -> dict:
    t0 = time.monotonic()
    shell_ver = detect_shell_version()
    if not topology_script.is_file():
        return dict(
            status="UNRUN",
            reason="missing_topology_runner",
            shell_version=shell_ver,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(code="missing_topology_runner", detail=f"missing script: {topology_script}")],
        )
    if cargo_metadata_path is None or not cargo_metadata_path.is_file():
        return dict(
            status="UNRUN",
            reason="missing_cargo_metadata",
            shell_version=shell_ver,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(code="missing_cargo_metadata", detail=f"missing cargo metadata: {cargo_metadata_path}")],
        )

    meta_sha, meta_bytes = sha256_file(cargo_metadata_path)
    try:
        meta_doc = json.loads(cargo_metadata_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return dict(
            status="UNRUN",
            reason="malformed_cargo_metadata",
            shell_version=shell_ver,
            metadata_sha256=meta_sha,
            metadata_bytes=meta_bytes,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(code="malformed_cargo_metadata", detail=str(exc))],
        )
    if not isinstance(meta_doc, dict):
        return dict(
            status="UNRUN",
            reason="malformed_cargo_metadata",
            shell_version=shell_ver,
            metadata_sha256=meta_sha,
            metadata_bytes=meta_bytes,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(code="malformed_cargo_metadata", detail="cargo metadata JSON must be an object")],
        )

    raw_ws_ids = meta_doc.get("workspace_members", [])
    ws_ids = {x for x in raw_ws_ids if isinstance(x, str)} if isinstance(raw_ws_ids, list) else set()
    packages = meta_doc.get("packages", []) if isinstance(meta_doc.get("packages"), list) else []
    ws_pkgs = [p for p in packages if isinstance(p, dict) and p.get("id") in ws_ids]
    edge_list = []
    final_member = ws_pkgs[-1].get("name") if ws_pkgs else None
    final_edges = []
    for p in ws_pkgs:
        pname = p.get("name")
        deps = p.get("dependencies")
        if not isinstance(deps, list):
            return dict(
                status="UNRUN",
                reason="malformed_cargo_metadata",
                shell_version=shell_ver,
                metadata_sha256=meta_sha,
                metadata_bytes=meta_bytes,
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                errors=[dict(code="malformed_cargo_metadata", detail=f"package {pname} has non-list dependencies")],
            )
        for dep in deps:
            if isinstance(dep, dict) and dep.get("path") is not None:
                edge = f"{pname}->{dep.get('name')}"
                edge_list.append(edge)
                if pname == final_member:
                    final_edges.append(edge)

    topo_path = tmp_dir / "workspace_topology.toml"
    topo_path.write_bytes(topology_toml_bytes)

    try:
        proc = subprocess.run(
            ["bash", str(topology_script), str(topo_path), str(cargo_metadata_path)],
            cwd=str(repo),
            capture_output=True,
            encoding="utf-8",
            timeout=watchdog_secs,
        )
    except subprocess.TimeoutExpired:
        return dict(
            status="UNRUN",
            reason="topology_watchdog_timeout",
            exit_code=124,
            timed_out=True,
            shell_version=shell_ver,
            metadata_sha256=meta_sha,
            metadata_bytes=meta_bytes,
            member_count=len(ws_pkgs),
            edge_count=len(edge_list),
            final_member=final_member,
            final_member_edges=len(final_edges),
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(
                code="topology_watchdog_timeout",
                detail=f"topology_check.sh exceeded watchdog ({watchdog_secs}s); timeout is UNRUN, never PASS or FAIL",
            )],
        )
    except OSError as exc:
        return dict(
            status="UNRUN",
            reason="topology_exec_error",
            shell_version=shell_ver,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(code="topology_exec_error", detail=str(exc))],
        )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out_lines = proc.stdout.splitlines()
    pass_lines = [ln for ln in out_lines if ln.startswith("PASS ")]
    fail_lines = [ln for ln in out_lines if ln.startswith("FAIL ")]
    unrun_lines = [ln for ln in out_lines if ln.startswith("UNRUN ")]
    errors = []

    if proc.returncode == 2 or unrun_lines:
        status = "UNRUN"
        reason = "topology_unrun"
        errors.append(dict(
            code="topology_unrun",
            detail=unrun_lines[0] if unrun_lines else f"topology_check.sh exited {proc.returncode}",
        ))
    elif proc.returncode != 0 or fail_lines:
        status = "FAIL"
        reason = "topology_violation"
        for fl in fail_lines or [f"topology_check.sh exited {proc.returncode}"]:
            errors.append(dict(code="topology_violation", detail=fl))
    else:
        status = "PASS"
        reason = "ok"

    final_edge_seen = None
    if expect_final_edge is not None and status != "UNRUN":
        final_edge_seen = expect_final_edge in edge_list
        if not final_edge_seen:
            status = "FAIL"
            reason = "missing_final_edge"
            errors.append(dict(
                code="missing_final_edge",
                expected_final_edge=expect_final_edge,
                observed_last_edge=edge_list[-1] if edge_list else None,
                detail=f"expected final topology edge {expect_final_edge!r} was omitted from candidate metadata",
            ))
        elif final_member and not any(
            (f" {final_member} (" in ln) or (f"`{final_member}`" in ln)
            for ln in pass_lines + fail_lines
        ):
            status = "FAIL"
            reason = "truncated_topology_scan"
            errors.append(dict(
                code="truncated_topology_scan",
                final_member=final_member,
                detail=f"final workspace member {final_member!r} was not reported by topology_check.sh",
            ))

    return dict(
        status=status,
        reason=reason,
        exit_code=proc.returncode,
        timed_out=False,
        shell_version=shell_ver,
        metadata_sha256=meta_sha,
        metadata_bytes=meta_bytes,
        member_count=len(ws_pkgs),
        edge_count=len(edge_list),
        final_member=final_member,
        final_member_edges=len(final_edges),
        pass_assertions=len(pass_lines),
        fail_assertions=len(fail_lines),
        expected_final_edge=expect_final_edge,
        expected_final_edge_seen=final_edge_seen,
        errors=errors,
        elapsed_ms=elapsed_ms,
    )


def evaluate_release_graph(
    repo: Path,
    rwg_script: Path,
    commit: str,
    tree: str,
    expect_tree: str | None,
    expect_blobs: list[str],
    watchdog_secs: int,
) -> dict:
    t0 = time.monotonic()
    if not rwg_script.is_file():
        return dict(
            status="UNRUN",
            reason="missing_release_graph_runner",
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(code="missing_release_graph_runner", detail=f"missing script: {rwg_script}")],
        )

    cmd = [sys.executable, "-B", str(rwg_script), commit, "--expect-tree", expect_tree or tree]
    for spec in expect_blobs:
        cmd.extend(["--expect-blob", spec])

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            capture_output=True,
            encoding="utf-8",
            timeout=watchdog_secs,
        )
    except subprocess.TimeoutExpired:
        return dict(
            status="UNRUN",
            reason="release_graph_watchdog_timeout",
            exit_code=124,
            timed_out=True,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            errors=[dict(code="release_graph_watchdog_timeout", detail=f"release_work_graph.py exceeded {watchdog_secs}s")],
        )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        return dict(
            status="UNRUN",
            reason="invalid_release_graph_output",
            exit_code=proc.returncode,
            elapsed_ms=elapsed_ms,
            errors=[dict(code="invalid_release_graph_output", detail=f"{exc}; stderr={proc.stderr.strip()}")],
        )

    result = payload.get("result")
    if proc.returncode == 0 and result == "PASS":
        status = "PASS"
        reason = "ok"
        errors = []
    elif proc.returncode == 2 or result == "UNRUN":
        status = "UNRUN"
        reason = payload.get("reason", "release_graph_unrun")
        errors = [dict(code="release_graph_unrun", detail=str(reason))]
    else:
        status = "FAIL"
        reason = payload.get("reason", "release_graph_failed")
        errors = [dict(code=reason, detail=f"release_work_graph.py failed with reason={reason}")]

    return dict(
        status=status,
        reason=reason,
        exit_code=proc.returncode,
        timed_out=False,
        tree=payload.get("tree"),
        manifest_digest=payload.get("manifest_digest"),
        graph_coverage=payload.get("graph_coverage"),
        activation=payload.get("activation"),
        conditional_escrow=payload.get("conditional_escrow"),
        vision_claims_summary={
            k: payload["vision_claims"][k]
            for k in (
                "status",
                "present_goals",
                "covered_release_claims",
                "scoped_limited_claims",
                "conditional_unqualified_claims",
                "deferred_excluded_claims",
                "denominator",
            )
            if isinstance(payload.get("vision_claims"), dict) and k in payload["vision_claims"]
        },
        errors=errors,
        elapsed_ms=elapsed_ms,
    )


def evaluate_step_verdicts(
    step_verdicts_path: Path | None,
    candidate_tree: str,
    candidate_check_script_blob: str | None,
    claimed_aggregate: str | None,
    require_positive_coverage: bool,
) -> dict:
    if step_verdicts_path is None:
        return dict(
            status="NOT_SUPPLIED",
            total=0,
            passed_steps=[],
            failed_steps=[],
            unrun_steps=[],
            expected_refusals=[],
            unexpected_failures=[],
            positive_coverage_earned=False,
            claimed_aggregate=claimed_aggregate,
            errors=[],
        )
    if not step_verdicts_path.is_file():
        return dict(
            status="UNRUN",
            reason="missing_step_verdicts_file",
            total=0,
            passed_steps=[],
            failed_steps=[],
            unrun_steps=["step_verdicts_file"],
            expected_refusals=[],
            unexpected_failures=[],
            positive_coverage_earned=False,
            claimed_aggregate=claimed_aggregate,
            errors=[dict(code="missing_step_verdicts_file", detail=f"missing file: {step_verdicts_path}")],
        )

    passed_steps = []
    failed_steps = []
    unrun_steps = []
    expected_refusals = []
    unexpected_failures = []
    errors = []

    raw_lines = [ln for ln in step_verdicts_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    if not raw_lines:
        return dict(
            status="UNRUN",
            reason="empty_step_verdicts",
            total=0,
            passed_steps=[],
            failed_steps=[],
            unrun_steps=["empty_step_verdicts"],
            expected_refusals=[],
            unexpected_failures=[],
            positive_coverage_earned=False,
            claimed_aggregate=claimed_aggregate,
            errors=[dict(code="empty_step_verdicts", detail="step_verdicts file contains zero records")],
        )

    seen_step_names = set()
    for idx, line in enumerate(raw_lines, 1):
        try:
            rec = json.loads(line, object_pairs_hook=unique_json_object)
        except ValueError as exc:
            err = dict(code="malformed_step_record", line=idx, detail=str(exc))
            errors.append(err)
            failed_steps.append(f"line-{idx}")
            unexpected_failures.append(err)
            continue
        if not isinstance(rec, dict):
            err = dict(code="malformed_step_record", line=idx, detail="step record must be a JSON object")
            errors.append(err)
            failed_steps.append(f"line-{idx}")
            unexpected_failures.append(err)
            continue

        step_name = rec.get("step")
        if not isinstance(step_name, str) or not step_name:
            err = dict(code="malformed_step_record", line=idx, detail="step record missing valid step name")
            errors.append(err)
            failed_steps.append(f"line-{idx}")
            unexpected_failures.append(err)
            continue
        if step_name in seen_step_names:
            err = dict(code="duplicate_step_verdict", step=step_name,
                       detail=f"duplicate step verdict for {step_name!r} in {step_verdicts_path}")
            errors.append(err)
            failed_steps.append(step_name)
            unexpected_failures.append(err)
            continue
        seen_step_names.add(step_name)

        st = rec.get("status")
        if st not in ("PASS", "FAIL", "UNRUN", "EXPECTED_REFUSAL"):
            err = dict(code="malformed_step_record", step=step_name, detail=f"invalid step status {st!r}")
            errors.append(err)
            failed_steps.append(step_name)
            unexpected_failures.append(err)
            continue

        # Bind every step verdict to the exact candidate tree and check-script blob.
        rec_tree = rec.get("tree_hash")
        if rec_tree != candidate_tree:
            err = dict(
                code="stale_step_provenance",
                step=step_name,
                expected_tree=candidate_tree,
                actual_tree=rec_tree,
                detail=f"step {step_name} tree_hash {rec_tree!r} != candidate tree {candidate_tree}",
            )
            errors.append(err)
            failed_steps.append(step_name)
            unexpected_failures.append(err)
            continue

        if candidate_check_script_blob is not None:
            rec_script = rec.get("check_script_blob")
            if rec_script != candidate_check_script_blob:
                err = dict(
                    code="stale_step_provenance",
                    step=step_name,
                    expected_check_script_blob=candidate_check_script_blob,
                    actual_check_script_blob=rec_script,
                    detail=(
                        f"step {step_name} check_script_blob {rec_script!r} != "
                        f"candidate scripts/check.sh blob {candidate_check_script_blob}"
                    ),
                )
                errors.append(err)
                failed_steps.append(step_name)
                unexpected_failures.append(err)
                continue

        # Transcript integrity: a claimed PASS whose transcript is omitted, missing, null, or empty is UNRUN, never PASS.
        if st == "PASS":
            tpath = rec.get("transcript_path")
            missing_tx = (not isinstance(tpath, str) or not tpath)
            if not missing_tx:
                tp = Path(tpath)
                missing_tx = (not tp.is_file()) or (tp.stat().st_size == 0)
            if missing_tx:
                err = dict(
                    code="missing_transcript",
                    step=step_name,
                    transcript_path=tpath,
                    detail=f"step {step_name} lacks retained non-empty transcript {tpath!r}; downgraded to UNRUN",
                )
                errors.append(err)
                unrun_steps.append(step_name)
                continue

        if st == "PASS":
            passed_steps.append(step_name)
        elif st == "UNRUN":
            unrun_steps.append(step_name)
            errors.append(dict(
                code="step_unrun",
                step=step_name,
                detail=rec.get("reason") or f"step {step_name} was UNRUN (timeout or missing dependency)",
            ))
        elif st == "EXPECTED_REFUSAL":
            ref_code = rec.get("expected_refusal_code")
            if not isinstance(ref_code, str) or not ref_code:
                err = dict(
                    code="undocumented_refusal",
                    step=step_name,
                    detail=f"EXPECTED_REFUSAL step {step_name} must name expected_refusal_code",
                )
                errors.append(err)
                failed_steps.append(step_name)
                unexpected_failures.append(err)
            else:
                expected_refusals.append(dict(
                    step=step_name,
                    expected_refusal_code=ref_code,
                    positive_coverage_earned=False,
                ))
        else:
            failed_steps.append(step_name)
            err = dict(
                code="step_failed",
                step=step_name,
                detail=rec.get("reason") or f"step {step_name} failed",
            )
            errors.append(err)
            unexpected_failures.append(err)

    positive_coverage_earned = len(passed_steps) > 0 and not failed_steps and not unrun_steps

    if claimed_aggregate == "PASS":
        if failed_steps or unrun_steps or (require_positive_coverage and not positive_coverage_earned):
            errors.insert(0, dict(
                code="forged_aggregate_verdict",
                claimed_aggregate=claimed_aggregate,
                failed_steps=failed_steps,
                unrun_steps=unrun_steps,
                expected_refusals=expected_refusals,
                detail=(
                    "claimed aggregate PASS conflicts with non-passing constituent steps "
                    f"(failed={failed_steps}, unrun={unrun_steps}, expected_refusals={len(expected_refusals)})"
                ),
            ))
            failed_steps.append("aggregate")

    if failed_steps:
        status = "FAIL"
        reason = errors[0]["code"] if errors else "step_failed"
    elif unrun_steps:
        status = "UNRUN"
        reason = errors[0]["code"] if errors else "step_unrun"
    elif expected_refusals and not passed_steps:
        status = "EXPECTED_REFUSAL_ONLY"
        reason = "expected_refusal_no_positive_coverage"
    else:
        status = "PASS"
        reason = "ok"

    return dict(
        status=status,
        reason=reason,
        total=len(raw_lines),
        passed_steps=passed_steps,
        failed_steps=failed_steps,
        unrun_steps=unrun_steps,
        expected_refusals=expected_refusals,
        unexpected_failures=unexpected_failures,
        positive_coverage_earned=positive_coverage_earned,
        claimed_aggregate=claimed_aggregate,
        errors=errors,
    )


def main() -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default="HEAD")
    parser.add_argument("--repo", default=str(REPO_DEFAULT), help="Git repository root.")
    parser.add_argument("--cargo-metadata", required=True, help="Path to cargo metadata JSON for topology check.")
    parser.add_argument("--topology-script", default=None, help="Path to topology_check.sh (defaults to repo's).")
    parser.add_argument("--rwg-script", default=None, help="Path to release_work_graph.py (defaults to repo's).")
    parser.add_argument("--expect-tree", default=None, help="Require resolved commit tree to match 40-hex SHA.")
    parser.add_argument("--expect-blob", action="append", default=[], metavar="PATH=SHA",
                        help="Require PATH in immutable commit to match 40-hex SHA.")
    parser.add_argument("--expect-schema-sha256", default=None, help="Require robot_schema/1.jsonl SHA-256.")
    parser.add_argument("--expect-final-edge", default=None, metavar="SRC->DST",
                        help="Require this final workspace edge to be present and traversed.")
    parser.add_argument("--observed-responses", default=None,
                        help="JSONL of real CLI/MCP responses to validate against discovered robot_schema.")
    parser.add_argument("--expect-request-binding", default=None,
                        help="JSON object of independently expected request coordinates (e.g. book/branch/period).")
    parser.add_argument("--step-verdicts", default=None,
                        help="JSONL of constituent step verdicts bound to candidate tree and scripts/check.sh blob.")
    parser.add_argument("--claimed-aggregate", choices=("PASS", "FAIL", "UNRUN"), default=None,
                        help="Optional producer-claimed aggregate verdict audited for forgery.")
    parser.add_argument("--require-positive-coverage", action="store_true",
                        help="Require at least one PASS step (expected refusal alone cannot satisfy claimed PASS).")
    parser.add_argument("--binary", default=None, help="Optional candidate binary path whose SHA-256 is recorded.")
    parser.add_argument("--watchdog-secs", type=int, default=30, help="Per-runner watchdog timeout in seconds.")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    topology_script = Path(args.topology_script) if args.topology_script else (repo / "scripts/topology_check.sh")
    rwg_script = Path(args.rwg_script) if args.rwg_script else (repo / "scripts/release_work_graph.py")

    receipt = dict(
        schema="fa.composed_candidate_check.v1",
        os=platform.platform(),
        shell=detect_shell_version(),
        python=sys.version.split()[0],
        mutates_notes=False,
    )

    try:
        if args.watchdog_secs <= 0:
            raise ValueError(f"--watchdog-secs must be positive, got {args.watchdog_secs}")
        if args.expect_tree is not None and not HEX40_RE.fullmatch(args.expect_tree):
            raise ValueError(f"--expect-tree must be 40-hex SHA, got {args.expect_tree!r}")
        if args.expect_schema_sha256 is not None and not HEX64_RE.fullmatch(args.expect_schema_sha256):
            raise ValueError(f"--expect-schema-sha256 must be 64-hex SHA, got {args.expect_schema_sha256!r}")

        expected_binding = None
        if args.expect_request_binding is not None:
            expected_binding = json.loads(args.expect_request_binding, object_pairs_hook=unique_json_object)
            if not isinstance(expected_binding, dict):
                raise ValueError("--expect-request-binding must be a JSON object")

        commit = git_run(repo, "rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}").strip()
        tree = git_run(repo, "rev-parse", f"{commit}^{{tree}}").strip()
        try:
            check_script_blob = git_run(repo, "rev-parse", "--verify", f"{commit}:scripts/check.sh").strip()
        except subprocess.CalledProcessError:
            check_script_blob = None

        inputs_meta = {}
        blobs_raw = {}
        for rel_path in TRACKED_INPUTS:
            blob_sha, raw = read_blob(repo, commit, rel_path)
            inputs_meta[rel_path] = dict(blob=blob_sha, sha256=sha256_bytes(raw), bytes=len(raw))
            blobs_raw[rel_path] = raw

        runner_digests = {}
        for label, path in (
            ("composed_candidate_check.py", Path(__file__).resolve()),
            ("topology_check.sh", topology_script),
            ("release_work_graph.py", rwg_script),
        ):
            if path.is_file():
                d, sz = sha256_file(path)
                runner_digests[label] = dict(path=str(path), sha256=d, bytes=sz)
            else:
                runner_digests[label] = dict(path=str(path), missing=True)

        if args.binary is not None:
            bpath = Path(args.binary)
            if not bpath.is_file():
                forged_bin = args.claimed_aggregate == "PASS"
                receipt.update(
                    commit=commit,
                    tree=tree,
                    result="FAIL" if forged_bin else "UNRUN",
                    exit_code=1 if forged_bin else 2,
                    reason="forged_aggregate_verdict" if forged_bin else "missing_candidate_binary",
                    unrun_steps=["candidate_binary"],
                    failed_steps=["aggregate"] if forged_bin else [],
                    expected_refusals=[],
                    unexpected_failures=(
                        [dict(code="forged_aggregate_verdict", detail="claimed aggregate PASS with missing candidate binary")]
                        if forged_bin else []
                    ),
                    platform_completion="incomplete",
                    product_correctness="FAIL" if forged_bin else "UNRUN",
                    release_qualification=dict(status="unqualified", blocking_reasons=["missing_candidate_binary"]),
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                )
                print(json.dumps(receipt, sort_keys=True))
                return 1 if forged_bin else 2
            bd, bsz = sha256_file(bpath)
            runner_digests["candidate_binary"] = dict(path=str(bpath), sha256=bd, bytes=bsz)

        manifest_digest = sha256_bytes(
            json.dumps(
                {
                    "commit": commit,
                    "tree": tree,
                    "check_script_blob": check_script_blob,
                    "inputs": {k: v["blob"] for k, v in inputs_meta.items()},
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )

        with tempfile.TemporaryDirectory(prefix="fa-composed-") as tmp_str:
            tmp_dir = Path(tmp_str)
            discovery = evaluate_discovery(
                blobs_raw["registries/verbs.toml"],
                blobs_raw["registries/robot_schema/1.jsonl"],
                args.expect_schema_sha256,
                Path(args.observed_responses) if args.observed_responses else None,
                expected_binding,
            )
            topology = evaluate_topology(
                repo,
                topology_script,
                blobs_raw["registries/workspace_topology.toml"],
                Path(args.cargo_metadata) if args.cargo_metadata else None,
                args.watchdog_secs,
                args.expect_final_edge,
                tmp_dir,
            )
            rwg = evaluate_release_graph(
                repo,
                rwg_script,
                commit,
                tree,
                args.expect_tree,
                args.expect_blob,
                args.watchdog_secs,
            )
            step_verdicts = evaluate_step_verdicts(
                Path(args.step_verdicts) if args.step_verdicts else None,
                tree,
                check_script_blob,
                args.claimed_aggregate,
                args.require_positive_coverage,
            )

        planes = dict(
            discovery=discovery,
            topology=topology,
            release_work_graph=rwg,
            step_verdicts=step_verdicts,
        )

        failed_steps = []
        unrun_steps = []
        unexpected_failures = []
        for pname, pval in (("discovery", discovery), ("topology", topology), ("release_work_graph", rwg)):
            pst = pval["status"]
            if pst == "FAIL":
                failed_steps.append(pname)
                unexpected_failures.extend(pval.get("errors", []))
            elif pst == "UNRUN":
                unrun_steps.append(pname)

        if step_verdicts["status"] == "FAIL":
            failed_steps.extend(step_verdicts["failed_steps"])
            unexpected_failures.extend(step_verdicts["unexpected_failures"])
        if step_verdicts["unrun_steps"]:
            unrun_steps.extend(step_verdicts["unrun_steps"])

        expected_refusals = list(step_verdicts["expected_refusals"])
        missing_required_positive = (
            args.require_positive_coverage and not step_verdicts.get("positive_coverage_earned")
        )
        forged_plane_aggregate = (
            args.claimed_aggregate == "PASS"
            and (bool(failed_steps) or bool(unrun_steps) or missing_required_positive)
            and step_verdicts.get("reason") != "forged_aggregate_verdict"
        )
        if forged_plane_aggregate:
            forged_err = dict(
                code="forged_aggregate_verdict",
                claimed_aggregate=args.claimed_aggregate,
                failed_steps=list(failed_steps),
                unrun_steps=list(unrun_steps),
                positive_coverage_earned=bool(step_verdicts.get("positive_coverage_earned")),
                detail=(
                    "claimed aggregate PASS conflicts with non-passing composed planes or missing positive coverage "
                    f"(failed={failed_steps}, unrun={unrun_steps}, positive_coverage={step_verdicts.get('positive_coverage_earned')})"
                ),
            )
            failed_steps.append("aggregate")
            unexpected_failures.insert(0, forged_err)
        elif missing_required_positive and not failed_steps and not unrun_steps:
            if step_verdicts["status"] == "NOT_SUPPLIED":
                unrun_steps.append("positive_coverage")
            else:
                missing_pos_err = dict(
                    code="missing_positive_coverage",
                    detail="positive coverage required (--require-positive-coverage) but no PASS step earned positive credit",
                )
                failed_steps.append("positive_coverage")
                unexpected_failures.insert(0, missing_pos_err)

        if failed_steps:
            result = "FAIL"
            exit_code = 1
            reason = (
                "forged_aggregate_verdict"
                if (forged_plane_aggregate or (step_verdicts["status"] == "FAIL" and step_verdicts.get("reason") == "forged_aggregate_verdict"))
                else (
                    "missing_positive_coverage"
                    if "positive_coverage" in failed_steps
                    else next(
                        (p["reason"] for p in (discovery, topology, rwg, step_verdicts) if p["status"] == "FAIL"),
                        "composed_candidate_failed",
                    )
                )
            )
            product_correctness = "FAIL"
        elif unrun_steps:
            result = "UNRUN"
            exit_code = 2
            reason = (
                "missing_positive_coverage"
                if "positive_coverage" in unrun_steps
                else next(
                    (p["reason"] for p in (discovery, topology, rwg, step_verdicts) if p["status"] == "UNRUN"),
                    "composed_candidate_unrun",
                )
            )
            product_correctness = "UNRUN"
        else:
            result = "PASS"
            exit_code = 0
            reason = "ok"
            product_correctness = (
                "EXPECTED_REFUSAL_ONLY"
                if step_verdicts["status"] == "EXPECTED_REFUSAL_ONLY"
                else "PASS"
            )

        platform_completion = "incomplete" if unrun_steps else "complete"
        blocking_reasons = []
        if failed_steps:
            blocking_reasons.append(f"failed_planes:{','.join(failed_steps)}")
        if unrun_steps:
            blocking_reasons.append(f"unrun_planes:{','.join(unrun_steps)}")
        act = rwg.get("activation") or {}
        if act.get("dormant_clauses", 0) > 0:
            blocking_reasons.append(f"{act['dormant_clauses']}_dormant_invariant_clauses_unactivated")
        if step_verdicts["status"] in ("NOT_SUPPLIED", "EXPECTED_REFUSAL_ONLY") or not step_verdicts.get("positive_coverage_earned"):
            blocking_reasons.append("full_tier1_positive_execution_not_qualified")
        else:
            blocking_reasons.append("local_composed_fixture_does_not_qualify_release_distribution")

        receipt.update(
            commit=commit,
            tree=tree,
            check_script_blob=check_script_blob,
            manifest_digest=manifest_digest,
            inputs=inputs_meta,
            runner_digests=runner_digests,
            planes=planes,
            platform_completion=platform_completion,
            product_correctness=product_correctness,
            result=result,
            exit_code=exit_code,
            reason=reason,
            failed_steps=failed_steps,
            unrun_steps=unrun_steps,
            expected_refusals=expected_refusals,
            unexpected_failures=unexpected_failures,
            release_qualification=dict(status="unqualified", blocking_reasons=blocking_reasons),
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
        print(json.dumps(receipt, sort_keys=True))
        return exit_code
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as exc:
        err = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        receipt.update(
            result="UNRUN",
            exit_code=2,
            reason=err,
            unrun_steps=["bootstrap"],
            failed_steps=[],
            expected_refusals=[],
            unexpected_failures=[],
            platform_completion="incomplete",
            product_correctness="UNRUN",
            release_qualification=dict(status="unqualified", blocking_reasons=["bootstrap_unrun"]),
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
        print(json.dumps(receipt, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
