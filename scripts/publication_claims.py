#!/usr/bin/env python3
"""Publication claims-lint and scope traceability verifier for §16.10 reports (fa-rdid, G4-04).

Extends the repository's existing claims-lint and work-witness registries directly
(`registries/claims_lint.toml`, `registries/evidence_artifacts.toml`,
`registries/invariants.toml`, `registries/proof_lanes.toml`, `registries/slo.toml`,
`registries/threat_model.toml`, `registries/refusal_catalog.toml`,
`registries/foundation_dependencies.toml`) without creating a parallel certificate
bureaucracy.

Validates:
1. All four planned §16.10 reports exist at their single canonical paths under
   `docs/reports/` with no versioned duplicates and are listed in
   `registries/claims_lint.toml` (`scanned_docs`).
2. Every `FA-*` marker resolves against its owning registry in `claims_lint.toml`,
   and every prose paragraph matching `verify_prose_claims_lint` triggers cites a
   live `FA-ART-*` or `FA-INV-*` identifier.
3. Foundation pins in each report's `Foundation-Cut` header match
   `registries/foundation_dependencies.toml [revisions]`.
4. Every Claim-to-Evidence Ledger row declares a valid claim class and status,
   resolves all cited source files on disk, binds every cited `FA-ART-*` to its
   exact `manifest_blake3` (verified by live BLAKE3 over `evidence/...`) and
   `git_commit`, refuses dormant/unactivated/statistical proof-class inflation,
   and refuses overstrong claims or missing non-claim boundaries.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import struct
import sys
import tomllib
from typing import Any


PLANNED_REPORTS: tuple[tuple[str, str, str], ...] = (
    ("FA-RPT-01", "docs/reports/palimpsest-ledger.md", "Palimpsest Ledger"),
    ("FA-RPT-02", "docs/reports/balance-equals-fold.md", "Balance = Fold"),
    ("FA-RPT-03", "docs/reports/tracing-as-code.md", "Tracing as Code"),
    ("FA-RPT-04", "docs/reports/agent-operated-books.md", "Agent-Operated Books"),
)

VALID_CLAIM_CLASSES = frozenset(
    {
        "invariant",
        "proof",
        "bounded_model",
        "differential",
        "fixture",
        "statistical",
        "benchmark",
        "unresolved",
    }
)

VALID_STATUSES = frozenset({"live", "dormant", "unactivated", "unresolved"})

PROSE_TRIGGERS = (
    "external oracle",
    "measured",
    "calibrated",
    "constant-time",
    "agreement across",
    "proof",
)

REQUIRED_SECTIONS = (
    "## 1. Scope & Implemented Semantics",
    "## 2. Verification & Independent Oracle Method",
    "## 3. Claim-to-Evidence Ledger",
    "## 4. Exact Bounds, External-Oracle Divergences, & Trust Assumptions",
    "## 5. Cost Registry & Unmeasured Workloads",
    "## 6. Known Failures & Negative Evidence",
    "## 7. Explicit Non-Claims & Publication Boundaries",
)

# Forbidden overstrong assertions when NOT inside an explicit negation clause.
OVERSTRONG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "witnessed_roots_prevent_alteration",
        re.compile(
            r"\bwitnessed\s+(?:cryptographic\s+)?(?:roots|checkpoints)\b[^.\n]{0,60}"
            r"\b(?:prevent|prevents|guarantee|guarantees)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "witnessed_roots_establish_accounting_truth",
        re.compile(
            r"\bwitnessed\s+(?:cryptographic\s+)?(?:roots|checkpoints)\b[^.\n]{0,60}"
            r"\b(?:prove|proves|establish|establishes|certify|certifies)\s+"
            r"(?:economic|accounting|legal)\s+truth\b",
            re.IGNORECASE,
        ),
    ),
    (
        "solvency_is_fair_value",
        re.compile(
            r"\bsolvency\s+screen\b[^.\n]{0,40}\b(?:is|establishes|proves|determines)\s+"
            r"(?:a\s+)?(?:fair[\s-]value|legal\s+insolvency)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "older_cut_proves_current_runtime",
        re.compile(
            r"\b(?:older|prior|historical)\s+(?:source|artifact|commit)[^.\n]{0,50}"
            r"\b(?:proves|establishes|guarantees)\s+current\s+runtime\b",
            re.IGNORECASE,
        ),
    ),
    (
        "authorized_public_release",
        re.compile(
            r"\b(?:authorized|approved)\s+for\s+(?:public\s+submission|1\.0\s+release|external\s+publication)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "legal_admissibility_claimed",
        re.compile(
            r"\b(?:guarantees|establishes|proves)\s+(?:legal\s+compliance|judicial\s+admissibility|court\s+admissibility)\b",
            re.IGNORECASE,
        ),
    ),
)

NEGATION_WORDS = re.compile(
    r"\b(?:not|never|neither|nor|no|without|cannot|can't|does\s+not|do\s+not)\b",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Pure-Python BLAKE3 (official BLAKE3 spec, zero external dependencies)
# ---------------------------------------------------------------------------

_B3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_B3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3
_B3_BLOCK_LEN = 64
_B3_CHUNK_LEN = 1024
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _b3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _b3_round(state: list[int], m: list[int]) -> None:
    _b3_g(state, 0, 4, 8, 12, m[0], m[1])
    _b3_g(state, 1, 5, 9, 13, m[2], m[3])
    _b3_g(state, 2, 6, 10, 14, m[4], m[5])
    _b3_g(state, 3, 7, 11, 15, m[6], m[7])
    _b3_g(state, 0, 5, 10, 15, m[8], m[9])
    _b3_g(state, 1, 6, 11, 12, m[10], m[11])
    _b3_g(state, 2, 7, 8, 13, m[12], m[13])
    _b3_g(state, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(
    cv: tuple[int, ...],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _B3_IV[0],
        _B3_IV[1],
        _B3_IV[2],
        _B3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len,
        flags,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_round(state, m)
        if r < 6:
            m = [m[i] for i in _B3_MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def blake3_hex(data: bytes) -> str:
    """Compute the standard 32-byte BLAKE3 digest as lowercase hex."""
    cv_stack: list[tuple[int, ...]] = []
    chunk_counter = 0
    pos = 0
    total_len = len(data)

    def _chunk_output(chunk: bytes, counter: int) -> tuple[tuple[int, ...], list[int], int, int]:
        cv = _B3_IV
        if not chunk:
            return cv, [0] * 16, 0, _B3_CHUNK_START | _B3_CHUNK_END
        offset = 0
        blocks_compressed = 0
        while offset < len(chunk):
            block = chunk[offset : offset + _B3_BLOCK_LEN]
            is_last = offset + _B3_BLOCK_LEN >= len(chunk)
            padded = block + b"\x00" * (_B3_BLOCK_LEN - len(block))
            words = list(struct.unpack("<16I", padded))
            flags = 0
            if blocks_compressed == 0:
                flags |= _B3_CHUNK_START
            if is_last:
                flags |= _B3_CHUNK_END
                return cv, words, len(block), flags
            out = _b3_compress(cv, words, counter, len(block), flags)
            cv = tuple(out[:8])
            blocks_compressed += 1
            offset += _B3_BLOCK_LEN
        raise AssertionError("unreachable")

    def _parent_output(
        left: tuple[int, ...], right: tuple[int, ...]
    ) -> tuple[tuple[int, ...], list[int], int, int]:
        words = list(left) + list(right)
        return _B3_IV, words, _B3_BLOCK_LEN, _B3_PARENT

    def _chaining_value(node: tuple[tuple[int, ...], list[int], int, int]) -> tuple[int, ...]:
        cv, words, blen, flags = node
        return tuple(_b3_compress(cv, words, 0 if (flags & _B3_PARENT) else chunk_counter, blen, flags)[:8])

    if total_len <= _B3_CHUNK_LEN:
        cv, words, blen, flags = _chunk_output(data, 0)
        root = _b3_compress(cv, words, 0, blen, flags | _B3_ROOT)
        return struct.pack("<8I", *root[:8]).hex()

    while pos < total_len:
        chunk = data[pos : pos + _B3_CHUNK_LEN]
        pos += len(chunk)
        is_final_chunk = pos >= total_len
        node = _chunk_output(chunk, chunk_counter)
        if not is_final_chunk:
            new_cv = tuple(_b3_compress(node[0], node[1], chunk_counter, node[2], node[3])[:8])
            total_chunks = chunk_counter + 1
            while total_chunks & 1 == 0:
                left = cv_stack.pop()
                p = _parent_output(left, new_cv)
                new_cv = tuple(_b3_compress(p[0], p[1], 0, p[2], p[3])[:8])
                total_chunks >>= 1
            cv_stack.append(new_cv)
            chunk_counter += 1
        else:
            if not cv_stack:
                root = _b3_compress(node[0], node[1], chunk_counter, node[2], node[3] | _B3_ROOT)
                return struct.pack("<8I", *root[:8]).hex()
            cur_cv = tuple(_b3_compress(node[0], node[1], chunk_counter, node[2], node[3])[:8])
            while len(cv_stack) > 1:
                left = cv_stack.pop()
                p = _parent_output(left, cur_cv)
                cur_cv = tuple(_b3_compress(p[0], p[1], 0, p[2], p[3])[:8])
            left = cv_stack.pop()
            p = _parent_output(left, cur_cv)
            root = _b3_compress(p[0], p[1], 0, p[2], p[3] | _B3_ROOT)
            return struct.pack("<8I", *root[:8]).hex()

    raise AssertionError("unreachable")


# ---------------------------------------------------------------------------
# Registry loading & verification structures
# ---------------------------------------------------------------------------


@dataclass
class RegistryContext:
    root: Path
    scanned_docs: list[str]
    marker_families: list[tuple[str, set[str]]]
    artifacts: dict[str, dict[str, Any]]
    live_invariants: set[str]
    dormant_clauses_by_inv: dict[str, set[str]]
    all_invariants: set[str]
    proof_lanes: dict[str, dict[str, Any]]
    slos: dict[str, dict[str, Any]]
    foundation_revisions: dict[str, str]


@dataclass
class ValidationResult:
    ok: bool
    reports_checked: int
    claims_checked: int
    artifacts_verified: int
    errors: list[str] = field(default_factory=list)


def _load_toml(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def load_registries(root: Path) -> RegistryContext:
    reg = root / "registries"
    claims_lint = _load_toml(reg / "claims_lint.toml")
    scanned_docs = list(claims_lint.get("scanned_docs", []))

    cache: dict[str, dict[str, Any]] = {}

    def get_reg(name: str) -> dict[str, Any]:
        if name not in cache:
            cache[name] = _load_toml(reg / name)
        return cache[name]

    marker_families: list[tuple[str, set[str]]] = []
    for fam in claims_lint.get("marker_family", []):
        prefix = fam["prefix"]
        doc = get_reg(fam["registry"])
        table = fam["table"]
        key = fam["key"]
        known = {row[key] for row in doc.get(table, []) if key in row}
        if fam["registry"] == "refusal_catalog.toml":
            known.update(row["code"] for row in doc.get("reserved", []) if "code" in row)
        marker_families.append((prefix, known))

    artifacts_doc = get_reg("evidence_artifacts.toml")
    artifacts = {row["id"]: row for row in artifacts_doc.get("artifact", [])}

    inv_doc = get_reg("invariants.toml")
    all_invariants = {row["id"] for row in inv_doc.get("invariant", [])}
    live_invariants: set[str] = set()
    dormant_clauses_by_inv: dict[str, set[str]] = {}
    for clause in inv_doc.get("clause", []):
        inv_id = clause["invariant"]
        cid = clause["id"]
        if clause.get("status") == "live":
            live_invariants.add(inv_id)
        else:
            dormant_clauses_by_inv.setdefault(inv_id, set()).add(cid)

    lanes_doc = get_reg("proof_lanes.toml")
    proof_lanes = {row["id"]: row for row in lanes_doc.get("lane", [])}

    slo_doc = get_reg("slo.toml")
    slos = {row["id"]: row for row in slo_doc.get("slo", [])}

    found_doc = get_reg("foundation_dependencies.toml")
    foundation_revisions = dict(found_doc.get("revisions", {}))

    return RegistryContext(
        root=root,
        scanned_docs=scanned_docs,
        marker_families=marker_families,
        artifacts=artifacts,
        live_invariants=live_invariants,
        dormant_clauses_by_inv=dormant_clauses_by_inv,
        all_invariants=all_invariants,
        proof_lanes=proof_lanes,
        slos=slos,
        foundation_revisions=foundation_revisions,
    )


def _strip_fenced_code_blocks(text: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def _extract_markers(text: str, prefix: str) -> list[str]:
    # Matches registry-check's extract_markers rule: word boundary + prefix +
    # identifier tail (alphanumeric/hyphen ending in digit, at least 2 digits).
    pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(prefix)}[A-Z0-9-]*[0-9]{{2}}(?![A-Za-z0-9_])")
    return pat.findall(text)


def _contains_phrase_word_bounded(haystack_lower: str, phrase: str) -> bool:
    pat = re.compile(rf"(?<![a-z0-9_-]){re.escape(phrase)}(?![a-z0-9_-])")
    return pat.search(haystack_lower) is not None


def _has_live_citation(paragraph: str, ctx: RegistryContext) -> bool:
    for art_id in _extract_markers(paragraph, "FA-ART-"):
        if art_id in ctx.artifacts:
            return True
    for inv_id in _extract_markers(paragraph, "FA-INV-"):
        if inv_id in ctx.live_invariants:
            return True
    return False


def _parse_ledger_rows(text: str) -> list[dict[str, str]]:
    in_ledger = False
    rows: list[dict[str, str]] = []
    headers: list[str] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("## 3. Claim-to-Evidence Ledger"):
            in_ledger = True
            continue
        if in_ledger and line.startswith("## "):
            break
        if not in_ledger or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if headers is None:
            headers = cells
            continue
        if all(set(c) <= {"-", ":", " "} for c in cells):
            continue
        if len(cells) != len(headers):
            rows.append({"__malformed__": line})
            continue
        rows.append(dict(zip(headers, cells)))
    return rows


def _strip_ticks(cell: str) -> list[str]:
    parts = [p.strip().strip("`") for p in cell.split(",")]
    return [p for p in parts if p]


def _verify_report(
    ctx: RegistryContext,
    report_id: str,
    rel_path: str,
    verified_artifact_hashes: dict[str, str],
) -> tuple[int, list[str]]:
    errors: list[str] = []
    path = ctx.root / rel_path
    if not path.is_file():
        return 0, [f"{report_id}: missing required §16.10 report at `{rel_path}`"]

    if rel_path not in ctx.scanned_docs:
        errors.append(
            f"{report_id}: `{rel_path}` is not registered in registries/claims_lint.toml scanned_docs"
        )

    text = path.read_text(encoding="utf-8")

    # Header checks
    if f"**Report-ID:** `{report_id}`" not in text:
        errors.append(f"{report_id}: `{rel_path}` missing exact Report-ID header `{report_id}`")

    has_unresolved_prereqs = (
        any(bool(v) for v in ctx.dormant_clauses_by_inv.values())
        or any(lane.get("status") != "live" for lane in ctx.proof_lanes.values())
        or any(not slo.get("activated", False) for slo in ctx.slos.values())
    )
    if has_unresolved_prereqs and "PRE-RELEASE RESEARCH DRAFT" not in text:
        errors.append(
            f"{report_id}: `{rel_path}` must declare `PRE-RELEASE RESEARCH DRAFT` while dormant clauses, dormant TLA+ lanes, or unactivated SLOs remain"
        )

    # Required sections
    for sec in REQUIRED_SECTIONS:
        if sec not in text:
            errors.append(f"{report_id}: `{rel_path}` missing required section `{sec}`")

    # Foundation-Cut pin check
    found_line = next(
        (ln for ln in text.splitlines() if "**Foundation-Cut:**" in ln),
        None,
    )
    if found_line is None:
        errors.append(f"{report_id}: `{rel_path}` missing Foundation-Cut revision header")
    else:
        cited_pins = dict(re.findall(r"`([A-Za-z0-9_-]+)@([0-9a-f]{40})`", found_line))
        for key in ("frankengraphdb", "asupersync", "franken_networkx", "fastmcp-rust"):
            expected = ctx.foundation_revisions.get(key)
            actual = cited_pins.get(key)
            if actual != expected:
                errors.append(
                    f"{report_id}: `{rel_path}` stale or missing Foundation-Cut pin for `{key}` "
                    f"(got `{actual}`, expected `{expected}`)"
                )

    # Claims-lint marker resolution over entire document
    for prefix, known in ctx.marker_families:
        for marker in _extract_markers(text, prefix):
            if marker not in known:
                errors.append(
                    f"{report_id}: `{rel_path}` cites unregistered marker `{marker}`"
                )

    # Prose claims-lint check matching fa-registry::evidence_artifacts::verify_prose_claims_lint_text
    stripped = _strip_fenced_code_blocks(text)
    for idx, para in enumerate(stripped.split("\n\n"), start=1):
        trimmed = para.strip()
        if not trimmed:
            continue
        lower = trimmed.lower()
        for trigger in PROSE_TRIGGERS:
            if not _contains_phrase_word_bounded(lower, trigger):
                continue
            if trigger == "measured" and "not measured" in lower:
                continue
            if not _has_live_citation(trimmed, ctx):
                preview = trimmed[:100].replace("\n", " ")
                errors.append(
                    f"{report_id}: `{rel_path}` paragraph {idx} asserts `{trigger}` without a live "
                    f"`FA-ART-*` or `FA-INV-*` citation: `{preview}`"
                )

    # Known failures & negative evidence requirement
    if "docs/NEGATIVE_EVIDENCE.md" not in text:
        errors.append(f"{report_id}: `{rel_path}` must cite `docs/NEGATIVE_EVIDENCE.md`")

    # Explicit non-claim boundary checks
    non_claims_idx = text.find("## 7. Explicit Non-Claims & Publication Boundaries")
    non_claims_body = text[non_claims_idx:].lower() if non_claims_idx != -1 else ""
    if "detection" not in non_claims_body or "prevention" not in non_claims_body:
        errors.append(
            f"{report_id}: `{rel_path}` non-claims section must distinguish detection via witnessed roots from prevention/accounting truth"
        )
    if "older" not in non_claims_body or "current" not in non_claims_body:
        errors.append(
            f"{report_id}: `{rel_path}` non-claims section must state that current runtime evidence cannot be inferred from older source/artifact cuts"
        )
    if report_id == "FA-RPT-03" and "fair value" not in non_claims_body and "fair-value" not in non_claims_body:
        errors.append(
            f"{report_id}: `{rel_path}` non-claims section must state that the solvency screen is not fair value"
        )

    # Overstrong claim checks across every sentence in prose
    for line_no, raw_line in enumerate(stripped.splitlines(), start=1):
        for pat_name, pat in OVERSTRONG_PATTERNS:
            for match in pat.finditer(raw_line):
                window_start = max(0, match.start() - 50)
                window_end = min(len(raw_line), match.end() + 40)
                snippet = raw_line[window_start:window_end]
                if not NEGATION_WORDS.search(snippet):
                    errors.append(
                        f"{report_id}: `{rel_path}` line {line_no} makes forbidden overstrong claim "
                        f"`{pat_name}` without negation: `{snippet.strip()}`"
                    )

    # Ledger validation
    rows = _parse_ledger_rows(text)
    if not rows:
        errors.append(f"{report_id}: `{rel_path}` Claim-to-Evidence Ledger has zero rows")

    for row in rows:
        if "__malformed__" in row:
            errors.append(f"{report_id}: malformed ledger row `{row['__malformed__']}`")
            continue
        cid = row.get("Claim ID", "").strip("` ")
        stmt = row.get("Statement", "")
        cclass = row.get("Claim Class", "").strip("` ")
        status = row.get("Status", "").strip("` ")
        ev_ids = _strip_ticks(row.get("Evidence ID", ""))
        hashes = _strip_ticks(row.get("Artifact Manifest BLAKE3", ""))
        commits = _strip_ticks(row.get("Artifact Git Commit", ""))
        src_paths = _strip_ticks(row.get("Source Paths", ""))

        if cclass not in VALID_CLAIM_CLASSES:
            errors.append(f"{report_id}/{cid}: invalid claim class `{cclass}`")
        if status not in VALID_STATUSES:
            errors.append(f"{report_id}/{cid}: invalid status `{status}`")
        if not ev_ids:
            errors.append(f"{report_id}/{cid}: missing Evidence ID")
        if not src_paths:
            errors.append(f"{report_id}/{cid}: missing Source Paths")

        for rel_src in src_paths:
            if not (ctx.root / rel_src).exists():
                errors.append(f"{report_id}/{cid}: cited source path does not exist: `{rel_src}`")

        # Validate artifact hashes & commits against registries/evidence_artifacts.toml and on-disk BLAKE3
        art_ids = [eid for eid in ev_ids if eid.startswith("FA-ART-")]
        if art_ids:
            if len(hashes) != len(art_ids) or len(commits) != len(art_ids):
                errors.append(
                    f"{report_id}/{cid}: cited {len(art_ids)} FA-ART-* id(s) but listed "
                    f"{len(hashes)} BLAKE3 hash(es) and {len(commits)} commit(s)"
                )
            for idx_a, art_id in enumerate(art_ids):
                art = ctx.artifacts.get(art_id)
                if art is None:
                    errors.append(f"{report_id}/{cid}: unknown artifact `{art_id}`")
                    continue
                if art_id not in verified_artifact_hashes:
                    manifest_file = ctx.root / art["manifest_path"]
                    if not manifest_file.is_file():
                        errors.append(
                            f"{report_id}/{cid}: artifact manifest missing on disk: `{art['manifest_path']}`"
                        )
                    else:
                        actual_b3 = blake3_hex(manifest_file.read_bytes())
                        if actual_b3 != art["manifest_blake3"]:
                            errors.append(
                                f"{report_id}/{cid}: on-disk manifest `{art['manifest_path']}` BLAKE3 "
                                f"`{actual_b3}` != registry `{art['manifest_blake3']}`"
                            )
                        verified_artifact_hashes[art_id] = actual_b3
                if idx_a < len(hashes) and hashes[idx_a] != art["manifest_blake3"]:
                    errors.append(
                        f"{report_id}/{cid}: stale or mismatched BLAKE3 for `{art_id}` "
                        f"(report `{hashes[idx_a]}` != registry `{art['manifest_blake3']}`)"
                    )
                if idx_a < len(commits) and commits[idx_a] != art["git_commit"]:
                    errors.append(
                        f"{report_id}/{cid}: stale or mismatched git commit for `{art_id}` "
                        f"(report `{commits[idx_a]}` != registry `{art['git_commit']}`)"
                    )
                # Calibration artifacts are strictly statistical, never proof/invariant!
                if art.get("kind") == "calibration" and cclass in ("invariant", "proof"):
                    errors.append(
                        f"{report_id}/{cid}: statistical calibration artifact `{art_id}` cannot be inflated to claim class `{cclass}`"
                    )
        else:
            if hashes != ["unresolved"] or commits != ["unresolved"]:
                errors.append(
                    f"{report_id}/{cid}: row without FA-ART-* must list `unresolved` for Artifact Manifest BLAKE3 and Git Commit"
                )

        # Refuse claiming dormant lanes / unactivated SLOs / dormant invariant clauses as live!
        for eid in ev_ids:
            if eid.startswith(("FA-PROOF-", "FA-MODEL-")):
                lane = ctx.proof_lanes.get(eid)
                if lane is None:
                    errors.append(f"{report_id}/{cid}: unknown proof/model lane `{eid}`")
                elif status == "live" and lane.get("status") != "live":
                    errors.append(
                        f"{report_id}/{cid}: dormant lane `{eid}` cannot be claimed `live`"
                    )
            if eid.startswith("FA-BENCH-"):
                slo = ctx.slos.get(eid)
                if slo is None:
                    errors.append(f"{report_id}/{cid}: unknown SLO `{eid}`")
                elif status == "live" and not slo.get("activated", False):
                    errors.append(
                        f"{report_id}/{cid}: unactivated SLO `{eid}` cannot be claimed `live`"
                    )
            if eid.startswith("FA-INV-") and status == "live":
                dormant_ids = ctx.dormant_clauses_by_inv.get(eid, set())
                for d_clause in dormant_ids:
                    if f"{eid}.{d_clause}" in stmt:
                        errors.append(
                            f"{report_id}/{cid}: dormant clause `{eid}.{d_clause}` cannot be claimed `live`"
                        )

        if cclass == "benchmark" and status == "live":
            if not any(
                eid.startswith("FA-BENCH-") and ctx.slos.get(eid, {}).get("activated", False)
                for eid in ev_ids
            ):
                errors.append(
                    f"{report_id}/{cid}: benchmark claim cannot be marked `live` without an activated FA-BENCH-* row"
                )

    return len(rows), errors


def validate_publications(root: Path) -> ValidationResult:
    ctx = load_registries(root)
    errors: list[str] = []
    verified_artifact_hashes: dict[str, str] = {}
    claims_checked = 0

    reports_dir = root / "docs" / "reports"
    expected_names = {Path(rel).name for _, rel, _ in PLANNED_REPORTS}
    if reports_dir.is_dir():
        for entry in sorted(reports_dir.iterdir()):
            if entry.is_file() and entry.suffix == ".md" and entry.name not in expected_names:
                errors.append(
                    f"unexpected extra or versioned report file under docs/reports/: `{entry.name}`"
                )

    for report_id, rel_path, _title in PLANNED_REPORTS:
        n_claims, rep_errors = _verify_report(ctx, report_id, rel_path, verified_artifact_hashes)
        claims_checked += n_claims
        errors.extend(rep_errors)

    return ValidationResult(
        ok=not errors,
        reports_checked=len(PLANNED_REPORTS),
        claims_checked=claims_checked,
        artifacts_verified=len(verified_artifact_hashes),
        errors=errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the four §16.10 planned technical reports against repository claims-lint and work-witness registries (fa-rdid)."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    res = validate_publications(args.root.resolve())
    if args.json:
        print(
            json.dumps(
                {
                    "ok": res.ok,
                    "reports_checked": res.reports_checked,
                    "claims_checked": res.claims_checked,
                    "artifacts_verified": res.artifacts_verified,
                    "errors": res.errors,
                },
                sort_keys=True,
            )
        )
    else:
        if res.ok:
            print(
                f"PASS publication_claims — {res.reports_checked} reports, "
                f"{res.claims_checked} claims, {res.artifacts_verified} BLAKE3 work-witness artifacts verified"
            )
        else:
            for err in res.errors:
                print(f"FAIL publication_claims — {err}", file=sys.stderr)
    return 0 if res.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
