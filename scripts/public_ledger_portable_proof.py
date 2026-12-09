#!/usr/bin/env python3
"""Produce and verify portable public-ledger reports.

Export a completed public_ledger.py replay or verify a received report, ADS or SAF-T
package against the original publication. The standalone fa-verify authenticates
the package and computes document commitments. This helper checks source
citations and compares report cells or posting legs.
"""
from __future__ import annotations

import argparse
import base64
from collections import defaultdict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
import csv
from dataclasses import dataclass
import datetime as dt
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET

from public_ledger import (
    ADS_ESCAPED_FORMATS, DIMENSION_COLUMNS, PERIODS, SOURCE_SYSTEM, ReplayError, RuntimeFile, dimension_code,
    dimension_oracle, exported_rows, input_provenance, original_bytes, period_end, preparation_artifacts,
    read_fact, require_usd_audit_postings, source_leg_dimensions, verify_exported_legs,
)
from public_ledger_source import BALANCE_BOUNDARIES, SourceError, amount_cents, read_agency

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_FILES = ("report.fab", "checkpoint.bin", "report.receipt")
HOUSE_PUBLIC_FILES = ("quarter.fab", "report.checkpoint", "quarter.receipt")
ADS_PUBLIC_FILES = ("ADS_Proof.fab", "ADS_Proof.receipt", "ADS_Coordinate_Certificate.toml",
                    "GL_Detail.txt", "Chart_of_Accounts.txt", "Trial_Balance.txt")
SAFT_PUBLIC_FILES = ("SAFT_Proof.fab", "SAFT_Proof.receipt", "SAF-T.xml")
SAFT_NAMESPACE = "{urn:OECD:StandardAuditFile-Taxation/2.00}"
MAX_PUBLIC_COMPRESSED_BYTES = 2 * 1024 * 1024
NATIVE_REPORT_REGISTRIES = ("account_types", "entry_classes", "units", "foundations")
SPREADSHEET_KIND = 18
SOURCE_ROLE = 1
ENTRY_LEAF = 1
SUPPLEMENTAL_EVIDENCE_LEAF = 5
MIGRATION_CLASS = 12
ADS_TEXT_ESCAPES = {code: f"\\u{code:04x}" for code in (*range(32), *range(127, 160))} | str.maketrans({"\\": r"\\", "|": r"\p", "\n": r"\n", "\r": r"\r"})


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def utc() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def run_native_command(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                          encoding="utf-8", timeout=600, check=False)


def source_binding_mode(report: dict, retained: dict, requested: bool | None) -> tuple[bool, str]:
    """Inherit the canonical replay contract; historical companions need a flag.

    Recovery v1 represents an unbound run by absence of bind_source. The older
    fresh-only companion did not record its binding contract, so its reports
    remain explicitly selected rather than retroactively relabeled.
    """
    pinned = "bind_source" in retained
    declared = "bind_source" in report
    if pinned or declared:
        require(not pinned or retained["bind_source"] is True,
                "recovery source-binding pin is not canonical")
        require(declared and type(report["bind_source"]) is bool,
                "completed report lacks its pinned source-binding contract")
        require(report["bind_source"] == pinned,
                "completed report and recovery source-binding mode differ")
        require(requested is None or requested == pinned,
                "requested source-binding mode differs from the completed replay")
        return pinned, "canonical_recovery_pins"
    return bool(requested), "legacy_explicit_selection" if requested is not None else "legacy_unbound_default"


def original_book_identity(retained: dict, report: dict, *, native: dict | None = None) -> dict:
    """Admit the original recovery book, independently of mutable report data."""
    fields = {"book_id", "base_unit", "calendar", "entities"}
    require(isinstance(retained, dict) and set(retained) == fields,
            "original recovery book identity has an unexpected shape")
    require(isinstance(retained["book_id"], str)
            and re.fullmatch(r"[0-9a-f]{32}", retained["book_id"], re.ASCII) is not None
            and retained["base_unit"] == "USD" and retained["entities"] == []
            and isinstance(retained["calendar"], str) and bool(retained["calendar"])
            and retained["calendar"] == retained["calendar"].strip(),
            "original recovery book identity is outside the declared activity-book scope")
    recovery = report.get("recovery")
    require(isinstance(recovery, dict) and recovery.get("book_id") == retained["book_id"],
            "completed report book identity differs from the original recovery book")
    if native is not None:
        require(isinstance(native, dict) and {key: native.get(key) for key in fields} == retained,
                "native book identity or declared scope differs from the original recovery book")
    return dict(retained)


def select_dimension_report(report: dict, dimension: str, value: str | None) -> dict:
    """Choose an exact source code, preserving leading zeroes and case."""
    require(dimension in DIMENSION_COLUMNS, "unsupported source dimension")
    rows = report.get("dimension_certificates", {}).get(dimension)
    require(isinstance(rows, list) and bool(rows),
            f"completed replay has no retained {dimension} reports")
    count = report.get("dimension_value_counts", {}).get(dimension)
    require(type(count) is int and count == len(rows),
            f"retained {dimension} report population differs from the replay")
    by_code = {}
    certificate_ids = set()
    for row in rows:
        require(isinstance(row, dict), "retained dimension report is not an object")
        code = row.get(dimension)
        require(isinstance(code, str) and bool(code) and code == code.strip()
                and code not in by_code, "retained dimension code is blank, altered or repeated")
        require(isinstance(row.get("certificate_oid"), str)
                and re.fullmatch(r"[0-9a-f]{64}", row["certificate_oid"], re.ASCII) is not None,
                "retained certificate identity is invalid")
        require(row["certificate_oid"] not in certificate_ids,
                "distinct source values reuse one retained certificate")
        certificate_ids.add(row["certificate_oid"])
        require(isinstance(row.get("period"), str)
                and re.fullmatch(r"FY[0-9]{4}-P[0-9]{2}", row["period"], re.ASCII) is not None,
                "retained dimension report has no exact fiscal period")
        for name in ("account_nets", "gross_cents"):
            cells = row.get(name)
            require(isinstance(cells, dict)
                    and all(isinstance(key, str) and bool(key) and type(amount) is int
                            for key, amount in cells.items()),
                    "retained source controls must be exact integer-cent cells")
        require(all(amount >= 0 for amount in row["gross_cents"].values()),
                "retained source gross activity cannot be negative")
        by_code[code] = row
    selected = min(by_code) if value is None else value
    require(selected in by_code, f"source {dimension} code {selected!r} has no retained report")
    return by_code[selected]


def cumulative_dimension_cells(activity: dict, period_end: str, value: str) -> dict:
    controls = {"account_nets": {}, "gross_cents": {}}
    for period in PERIODS:
        if period > period_end:
            continue
        require(isinstance(activity[period], dict), "invalid source-period dimension controls")
        cells = activity[period].get(value, {})
        require(isinstance(cells, dict), "invalid source-value dimension controls")
        for name in controls:
            current = cells.get(name, {})
            require(isinstance(current, dict)
                    and all(isinstance(key, str) and bool(key) and type(amount) is int
                            for key, amount in current.items()),
                    "source controls must be exact integer-cent cells")
            require(name != "gross_cents" or all(amount >= 0 for amount in current.values()),
                    "source gross controls cannot be negative")
            for key, amount in current.items():
                controls[name][key] = controls[name].get(key, 0) + amount
    return controls


def original_source_control(manifest: dict, report: dict, selected: dict, dimension: str) -> dict:
    """Recover cumulative cells from the immutable original-source manifest.

    The caller checks its artifact hash against the original recovery pins.
    A mutable completion report cannot substitute a different source oracle.
    """
    require(manifest.get("format") == "fa-public-ledger-replay-v1",
            "unsupported original-source manifest profile")
    for key in ("agency", "source_sha256", "source_rows", "monetary_rows"):
        require(key in manifest and key in report and manifest[key] == report[key],
                f"completed report {key} differs from the pinned source manifest")
    activity = manifest.get("dimension_activity", {}).get(dimension)
    require(isinstance(activity, dict) and set(activity) == set(PERIODS)
            and selected["period"] in PERIODS,
            "source dimension controls do not cover the declared fiscal periods")
    values = manifest.get("dimensions", {}).get(dimension)
    require(isinstance(values, list)
            and sum(isinstance(value, dict) and value.get("code") == selected[dimension]
                    for value in values) == 1,
            "selected dimension does not identify one original source value")
    controls = cumulative_dimension_cells(activity, selected["period"], selected[dimension])
    for name, actual in controls.items():
        expected = selected[name]
        require({key: amount for key, amount in actual.items() if amount}
                == {key: amount for key, amount in expected.items() if amount},
                f"retained report {name} differ from its pinned original-source controls")
    return {**selected, **controls}


class Reader:
    def __init__(self, value: bytes):
        self.value = value
        self.pos = 0

    def take(self, count: int) -> bytes:
        require(0 <= count <= len(self.value) - self.pos, "truncated framing")
        result = self.value[self.pos:self.pos + count]
        self.pos += count
        return result

    def number(self, width: int, endian: str = "little", *, signed: bool = False) -> int:
        return int.from_bytes(self.take(width), endian, signed=signed)

    def blob(self) -> bytes:
        return self.take(self.number(4))

    def finish(self) -> None:
        require(self.pos == len(self.value), "unexpected trailing framing bytes")


def authenticated_ads_prefix(bundle: bytes, report: dict) -> tuple[dict, Reader, Reader]:
    """Read the complete prefix header from the exact bundle fa-verify accepted."""
    manifests = [check["detail"] for check in report["checks"]
                 if check["check"] == "bundle" and check["result"] == "pass"]
    require(len(manifests) == 1, "native ADS verifier did not identify one verified evidence bundle")
    manifest = manifests[0]
    require(manifest["scope"] == "prefix" and manifest["completeness"] == "seq_range_complete",
            "source citations require a verified complete journal prefix")

    body = Reader(bundle)
    require(body.blob() == b"fa:bundle:v1", "unexpected ADS evidence bundle domain")
    major, minor = body.number(2), body.number(2)
    require(major == 1 and minor in (0, 1, 2) and manifest["format"] == f"{major}.{minor}",
            "unexpected ADS evidence bundle version")
    book_branch = body.take(32)
    through_seq, leaf_count = body.number(8), body.number(8)
    checkpoint = body.take(32).hex()
    require(book_branch.hex() == manifest["book_id"] + manifest["branch_id"]
            and (through_seq, leaf_count, checkpoint)
            == (manifest["through_seq"], manifest["leaf_count"], manifest["checkpoint_oid"]),
            "ADS bundle framing differs from the native verifier's manifest")
    scope, completeness = body.number(1), body.number(1)
    first, end = body.number(8), body.number(8)
    require(scope == completeness == 1 and first == 0 and end == leaf_count,
            "ADS evidence bundle does not cover the complete prefix")
    body.blob()  # Signed checkpoint, authenticated by fa-verify.
    prefix = Reader(body.blob())
    require(prefix.blob() == b"fa:acc-prefix-proof:v1" and prefix.take(32) == book_branch
            and (prefix.number(8), prefix.number(8)) == (through_seq, leaf_count),
            "ADS prefix belongs to another journal coordinate")
    prefix.take(32)  # Root, authenticated by fa-verify.
    require(prefix.number(4) == leaf_count, "ADS prefix leaf census differs from the verified manifest")
    return manifest, body, prefix


def bundle_records(body: Reader) -> Iterable[tuple[int, int, bytes]]:
    """Read the entries and skip their document closures after native authentication."""
    for _ in range(body.number(4)):
        index, proposal_len, payload = body.number(8), body.number(4), body.blob()
        for _ in range(body.number(4)):
            body.take(73)  # Document commitment, kind, length and chunk root.
            inline = body.number(1)
            require(inline in (0, 1), "invalid bundle inline-document option")
            if inline:
                body.blob()
        yield index, proposal_len, payload


def ads_migration_witnesses(body: Reader, prefix: bytes, leaves: int) -> tuple[list[tuple[int, bytes]], list[bytes]]:
    """Read source witnesses from the native-verified V4 balance proofs.

    Each proof carries the complete record prefix and the manifests for its
    selected runs. Across the account cells the same witness can recur.
    """
    for _ in bundle_records(body):
        pass

    expected = Reader(prefix)
    expected.blob()
    checkpoint = expected.take(80)
    records = []
    manifests = {}
    for _ in range(body.number(4)):
        body.blob()  # Fold domain, authenticated by fa-verify.
        body.number(2)  # Fold version.
        balance = Reader(body.blob())
        if balance.blob() != b"fa:acc-balance-proof:v4":
            continue
        require(balance.take(80) == checkpoint, "ADS balance witness belongs to another prefix")
        balance.take(20)  # Account and unit selector.
        has_cutoff = balance.number(1)
        require(has_cutoff in (0, 1), "invalid ADS balance cutoff option")
        if has_cutoff:
            balance.take(4)
        balance.take(32)  # Debit and credit claim.
        require(balance.number(4) == leaves, "ADS balance witness has another leaf census")
        for _ in range(leaves):
            balance.blob()
        require(balance.number(4) == leaves, "ADS balance witness lacks complete prefix payloads")
        if records:
            for _ in range(leaves):
                balance.take(12)
                balance.blob()
        else:
            for index in range(leaves):
                require(balance.number(8) == index, "ADS balance witness reorders journal payloads")
                records.append((balance.number(4), balance.blob()))
        for _ in range(balance.number(4)):
            balance.take(8)  # Run Open leaf index.
            balance.blob()
        for _ in range(balance.number(4)):
            index, witness = balance.number(8), balance.blob()
            require(index < leaves and manifests.setdefault(index, witness) == witness,
                    "ADS balance proofs disagree on an authenticated source witness")
        balance.finish()
    require(bool(records) and bool(manifests), "ADS package lacks native source-bound migration witnesses")
    return records, list(manifests.values())


def inspect_output(value: bytes) -> dict:
    """Read a dimension selection and its authenticated stock cells."""
    outer = Reader(value)
    domain = b"fa:dimension-trial-balance:v1"
    require(outer.take(len(domain)) == domain, "unexpected dimension output domain")
    dimension, code = outer.blob().decode("utf-8"), outer.blob().decode("utf-8")
    count = outer.number(4)
    require(count <= len(outer.value) // 4, "impossible dimension-value count")
    values = [outer.blob().decode("utf-8") for _ in range(count)]
    trial_balance = outer.blob()
    outer.finish()
    return {"dimension": dimension, "value": code, "values": values,
            **inspect_trial_balance(trial_balance)}


def inspect_trial_balance(value: bytes, *, include_account_codes: bool = False) -> dict:
    """Read exact USD stock or activity cells after standalone verification."""
    tb = Reader(value)
    domain = b"fa:trial-balance:v1"
    require(tb.take(len(domain)) == domain, "unexpected trial-balance output domain")
    count = tb.number(4)
    require(count <= len(tb.value) // 4, "impossible output-period count")
    periods = [tb.blob().decode("utf-8") for _ in range(count)]
    known_at = tb.number(8)
    present = tb.number(1)
    require(present in (0, 1), "invalid output effective-date option")
    effective_through = tb.number(4, signed=True) if present else None
    activity = tb.number(1)
    require(activity in (0, 1), "invalid output activity flag")
    count = tb.number(4)
    require(count <= len(tb.value) // 93, "impossible output-account count")
    nets, gross, accounts = {}, {}, {}
    debit_total, credit_total = 0, 0
    for _ in range(count):
        account = tb.take(16).hex()
        account_code = tb.blob().decode("utf-8")
        tb.blob().decode("utf-8")  # Name is authenticated by fa-verify.
        account_type, unit = tb.number(1), tb.number(4)
        debits, credits, pending_debits, pending_credits = [tb.number(16, signed=True) for _ in range(4)]
        require(account not in accounts and account_code not in nets,
                "portable output repeats an account identity or code")
        require(account_code and unit == 0 and 1 <= account_type <= 5,
                "portable output is outside the declared USD activity-book chart")
        require(debits >= 0 and credits >= 0 and pending_debits == pending_credits == 0,
                "portable output has negative gross amounts or pending activity")
        accounts[account] = account_code
        nets[account_code] = debits - credits
        gross[f"{account_code}:debit"] = debits
        gross[f"{account_code}:credit"] = credits
        debit_total += debits
        credit_total += credits
    totals = []
    for _ in range(2):
        count = tb.number(4)
        require(count <= len(tb.value) // 36, "impossible output-unit count")
        units = {}
        for _ in range(count):
            unit = tb.number(4)
            require(unit == 0 and unit not in units, "portable output has an unexpected or repeated unit")
            units[unit] = (tb.number(16, signed=True), tb.number(16, signed=True))
        totals.append(units)
    tb.finish()
    require(totals[0].get(0, (0, 0)) == (debit_total, credit_total)
            and totals[1].get(0, (0, 0)) == (0, 0), "portable output totals differ from its exact rows")
    result = {"periods": periods, "known_at": known_at,
              "effective_through": effective_through, "activity": bool(activity),
              "account_nets": nets, "gross_cents": gross, "account_rows": len(accounts),
              "unit_id": 0, "unit_code": "USD", "unit_scale": 2}
    if include_account_codes:
        result["account_codes"] = accounts
    return result


def reconcile_source_output(closure: dict, selected: dict, dimension: str) -> dict:
    """Compare the verified portable cells with the completed source oracle."""
    output = closure["output"]
    require(selected["period"] in PERIODS, "portable report period is outside the pinned source quarter")
    # DateDay is signed days since 1970-01-01. Native stock Periods selections
    # end at period.end - 1; source FY2024 periods 10/11/12 declare these exact
    # inclusive civil dates, not merely a matching label or any non-null cutoff.
    expected_date = dt.date.fromisoformat(period_end(int(selected["period"].rsplit("-P", 1)[1])))
    require(closure["dimension"] == output["dimension"] == dimension
            and closure["dimension_value"] == output["value"] == selected[dimension]
            and output["values"] == [selected[dimension]],
            "portable dimension scope differs from the retained source report")
    compared = reconcile_stock_cells(closure, selected, expected_date)
    return {"status": "PASS", "dimension": dimension, "value": selected[dimension],
            "period": selected["period"], "effective_through": expected_date.isoformat(),
            "nonzero_cells_compared": compared,
            "scope": "Verified native output compared with the completed replay's original-source oracle; no publisher-signature claim."}


def reconcile_stock_cells(closure: dict, selected: dict, effective_through: dt.date) -> dict[str, int]:
    output = closure["output"]
    expected_day = (effective_through - dt.date(1970, 1, 1)).days
    require(closure["selected"] == output["periods"] == [selected["period"]]
            and closure["known_at"] == output["known_at"]
            and not output["activity"] and type(output["effective_through"]) is int
            and output["effective_through"] == expected_day,
            "portable period, snapshot or stock selection differs from the retained source report")
    compared = {}
    for name in ("account_nets", "gross_cents"):
        actual = {key: amount for key, amount in output[name].items() if amount}
        expected = {key: amount for key, amount in selected[name].items() if amount}
        require(actual == expected, f"portable {name} differ from the original-source control cells")
        compared[name] = len(expected)
    return compared


@dataclass(frozen=True)
class SourcePosting:
    entry_vid: bytes
    recorded_at: int
    proposal_len: int
    payload: bytes


def original_source_citations(
    prefix: bytes, records: list[tuple[int, bytes]], manifests: list[bytes], book: bytes,
    known_at: int, documents: dict[str, bytes], *, normalized_source: tuple[bytes, int, int] | None = None,
) -> tuple[dict, list[tuple[bytes, int, int]], dict[tuple[bytes, int], bytes], dict[bytes, list[SourcePosting]]]:
    """Read citations from the already authenticated report closure."""
    checkpoint = Reader(prefix)
    require(checkpoint.blob() == b"fa:acc-prefix-proof:v1", "unexpected report prefix format")
    require(checkpoint.take(16) == book, "source citations belong to another book")
    checkpoint.take(64)  # Rest of the fixed checkpoint.
    require(checkpoint.number(4) == len(records), "report record and prefix counts differ")
    entries = {}
    proposals = {}
    cited_at = {commit: {} for commit in documents.values()}
    for proposal_len, payload in records:
        leaf = Reader(checkpoint.blob())
        kind = leaf.number(1)
        leaf.take(32)  # Book and branch are authenticated by fa-verify.
        sequence = leaf.number(8)
        leaf.take(4)  # Commit ordinal.
        digest = leaf.take(32)
        entry_class = leaf.number(2)
        if sequence > known_at:
            continue
        if kind == ENTRY_LEAF and entry_class == MIGRATION_CLASS:
            require(len(payload) >= proposal_len + 64 and payload[-32:] == digest,
                    "migration record framing differs from the verified prefix")
            proposal_digest = payload[-64:-32]
            require(proposal_digest not in entries, "report repeats a migration proposal digest")
            entries[proposal_digest] = (digest, sequence)
            proposals[proposal_digest] = (proposal_len, payload)
        elif kind == SUPPLEMENTAL_EVIDENCE_LEAF:
            evidence = Reader(payload[:proposal_len])
            require(evidence.number(2) == 1 and evidence.take(16) == book,
                    "unexpected supplemental evidence version or book")
            entry_vid, entry_digest = evidence.take(16), evidence.take(32)
            for _ in range(evidence.number(4)):
                evidence.take(32)  # Document OID.
                commitment, role = evidence.take(32), evidence.number(1)
                if role == SOURCE_ROLE and commitment in cited_at:
                    cited_at[commitment][entry_vid, entry_digest] = sequence
            evidence.take(16)  # Attaching principal.
            evidence.finish()
    checkpoint.finish()

    members = {}
    source_witnesses = []
    if normalized_source is not None:
        require(len(manifests) == 1, "expected a single native migration source witness")
    for body in manifests:
        manifest = Reader(body)
        magic = b"FA-MIGRATION-SOURCE\x00"
        require(manifest.take(len(magic)) == magic and manifest.number(2) == 1
                and manifest.take(16) == book, "unexpected migration source manifest version or book")
        manifest.take(16 + 2 * 32)  # Run, run-body digest and source document OID.
        source_commit = manifest.take(32)
        manifest.take(2 * 32)  # Prepared package OID and commitment.
        row_count, member_count = manifest.number(8), manifest.number(4)
        source_witness = (source_commit, row_count, member_count)
        source_witnesses.append(source_witness)
        require(normalized_source is None or source_witness == normalized_source,
                "native migration source witness differs from the original publication normalization or census")
        for _ in range(member_count):
            entry_vid, proposal_digest = manifest.take(16), manifest.take(32)
            require(entry_vid not in members, "source manifests repeat an Entry identity")
            members[entry_vid] = (proposal_digest, source_commit)
        manifest.finish()
    require(bool(members) and set(entries) == {digest for digest, _ in members.values()} and len(entries) == len(members),
            "verified prefix and source manifests differ in their migration Entry population")
    observed = {}
    for name, commit in documents.items():
        matched = 0
        for entry_vid, (proposal_digest, _) in members.items():
            digest, recorded_at = entries[proposal_digest]
            if cited_at[commit].get((entry_vid, digest), 0) > recorded_at:
                matched += 1
        require(matched == len(members),
                f"{name} commitment is cited as Source by {matched} of {len(members)} bound Entries")
        observed[name] = {"document_commit": commit.hex(), "role": "Source", "entries_citing_source": matched}
    recorded_imports = {}
    by_source = defaultdict(list)
    for vid, (digest, commit) in members.items():
        sequence = entries[digest][1]
        recorded_imports[vid, sequence] = commit
        by_source[commit].append(SourcePosting(vid, sequence, *proposals[digest]))
    return observed, source_witnesses, recorded_imports, dict(by_source)


def skip_sealed_text(proposal: Reader) -> None:
    proposal.take(32)  # Salted field digest.
    subject = proposal.number(1)
    require(subject in (0, 1), "unexpected sealed field subject option")
    if subject:
        proposal.take(16)
    proposal.take(24)  # Nonce.
    proposal.blob()


def read_posting_fields(proposal: Reader, entry_class: int, *, source_memos: bool) -> tuple:
    """Read the common fields of a native-verified, single-currency source posting."""
    require(proposal.number(2) == 1, "unsupported source posting schema")
    proposal.number(2)  # Additive schema minor.
    proposal.take(32)  # Book and branch, verified by fa-verify.
    require(proposal.number(2) == entry_class, "source posting has the wrong entry class")
    day = proposal.number(4, signed=True)
    document_date = proposal.number(1)
    require(document_date in (0, 1) and (entry_class != MIGRATION_CLASS or document_date == 1),
            "source posting has an unexpected document date")
    if document_date:
        require(proposal.number(4, signed=True) == day, "source document date differs from its modeled effective date")
    skip_sealed_text(proposal)  # Description.
    has_period = proposal.number(1)
    require(has_period in (0, 1) and (entry_class != MIGRATION_CLASS or has_period == 1),
            "unexpected source fiscal calendar")
    period = None
    if has_period:
        require(proposal.blob() == b"fiscal", "unexpected source fiscal calendar")
        period = proposal.blob().decode("ascii")
    count = proposal.number(4)
    require(0 < count <= (len(proposal.value) - proposal.pos) // 47, "impossible source posting leg count")
    legs = []
    for _ in range(count):
        side = proposal.number(1)
        account = proposal.take(16)
        unit = proposal.number(4)
        amount = proposal.number(16, signed=True)
        require(side in (0, 1) and unit == 0 and amount > 0, "source posting has an invalid side, unit or amount")
        require(proposal.number(1) == 0, "source posting has an undeclared base conversion")
        dimension_count = proposal.number(4)
        require(dimension_count <= 64, "source posting exceeds the dimension bound")
        dimensions = tuple((proposal.number(4), proposal.take(16)) for _ in range(dimension_count))
        require(proposal.number(1) == int(source_memos), "source posting has an unexpected sealed memo field")
        if source_memos:
            skip_sealed_text(proposal)
        require(proposal.number(4) == 0, "source posting has an undeclared settlement")
        legs.append((account, -amount if side else amount, dimensions))
    require(proposal.number(1) == 0 and proposal.number(4) == 1 and proposal.number(4) == 0,
            "source posting must be monetary activity in the single USD unit")
    proposal.take(32)  # USD debit and credit totals, verified by fa-verify.
    require(proposal.number(1) == 0, "source posting has undeclared base totals")
    return proposal.blob(), day, period, legs


def read_source_posting(proposal: Reader, source_system: str, *, source_memos: bool) -> tuple:
    """Project a native-verified FullDetail entry's public posting fields."""
    fields = read_posting_fields(proposal, MIGRATION_CLASS, source_memos=source_memos)
    require(proposal.number(1) == 2, "source posting lacks its migration origin")
    proposal.take(16)  # Run identity, verified against the source manifest.
    require(proposal.blob() == source_system.encode("utf-8"), "posting refers to another source system")
    return fields


def reconcile_house_postings(proposals: list[SourcePosting], account_codes: dict[str, str],
                             normalized_csv: bytes, source_system: str) -> tuple[dict[str, int], dict[str, tuple[str, int]]]:
    """Compare every ordered monetary leg of each authenticated source group."""
    epoch = dt.date(1970, 1, 1)
    accounts = {code: bytes.fromhex(vid) for vid, code in account_codes.items()}
    groups = {}
    for row in csv.DictReader(io.StringIO(normalized_csv.decode("utf-8"), newline=""), strict=True):
        source_id = row["entry_id"]
        date = dt.date.fromisoformat(row["effective_date"])
        source_day, legs = groups.setdefault(source_id, (date, []))
        require(source_day == date and row["currency"] == "USD" and row["side"] in ("D", "C"),
                f"invalid original posting date, unit or side in {source_id}")
        account = accounts.get(row["account_code"])
        require(account is not None, "authenticated House chart lacks an original account")
        amount = amount_cents(row["amount"])
        legs.append((account, amount if row["side"] == "D" else -amount, ()))
    # The native FullDetail importer numbers source groups in first-seen CSV order.
    expected = {f"legacy-full-detail:v1:{index}".encode("ascii"): (source_id, date, legs)
                for index, (source_id, (date, legs)) in enumerate(groups.items())}
    require(len(proposals) == len(expected) and bool(expected), "House posting group census differs from the originals")
    matched = 0
    recorded_entries = {}
    for posting in proposals:
        proposal = Reader(posting.payload[:posting.proposal_len])
        key, day, period, actual = read_source_posting(proposal, source_system, source_memos=True)
        require(key in expected, "House posting repeats or is outside the original source groups")
        source_id, date, legs = expected.pop(key)
        require(day == (date - epoch).days and period == f"FY{date.year}-P{date.month:02}",
                f"authenticated effective date or period differs for House source group {source_id}")
        require(actual == legs, f"authenticated ordered posting legs differ for House source group {source_id}")
        # Native CSV renders the little-endian wire VID as a hexadecimal integer.
        recorded_entries[f"{source_system}:{source_id}"] = (posting.entry_vid[::-1].hex(), posting.recorded_at)
        matched += len(actual)
    return {"entries": len(proposals), "legs": matched}, recorded_entries


def inspect(bundle: bytes, *, source_bound: bool, require_fragments: bool,
            stock: bool = False, original_documents: dict[str, bytes] | None = None,
            normalized_source: tuple[bytes, int, int] | None = None,
            house_normalization: tuple[bytes, str] | None = None,
            include_source_postings: bool = False) -> dict:
    """Describe independently verified stock or dimension reports.

    Version 2 adds the complete authenticated native-report registry closure.
    Its certificate and source-selection wire remain unchanged. Authentication
    and registry semantics belong to the preceding fa-verify invocation. With
    recipient document commitments, this reader also checks the authenticated
    source citation inventory at the report's recorded sequence.
    """
    require(house_normalization is None or (stock and original_documents and normalized_source is not None),
            "House posting checks require a source-bound stock report")
    require(not include_source_postings or original_documents, "posting records require original source citations")
    container = Reader(bundle)
    require(container.blob() == b"fa:report-bundle:v1", "unexpected bundle domain")
    major, minor = container.number(2), container.number(2)
    if stock:
        require(major == 1, "this helper supports version-1 native stock report bundles")
    else:
        require(major in (1, 2), "this helper supports version-1 and version-2 native dimension report bundles")
    require(minor == int(source_bound), "bundle source profile differs from request")
    certificate = Reader(container.blob())
    fmt = certificate.take(24).decode("ascii")
    expected_format = "fa:report-certificate:v1" if stock else "fa:report-certificate:v8"
    require(fmt == expected_format, "unexpected native report certificate format")
    require(certificate.blob() == b"fa-fold-over-prefix", "unexpected certificate scope")
    require(certificate.blob() == b"embedded-owner", "unexpected certificate authority")
    output_format = b"fa:trial-balance:v1" if stock else b"fa:dimension-trial-balance:v1"
    require(certificate.blob() == output_format, "unexpected output format")
    book, branch = certificate.take(16).hex(), certificate.take(16).hex()
    known_at = certificate.number(8)
    if not stock:
        require(certificate.number(1) == 6, "expected dimension selector")
    selector = certificate.number(1)
    require(not stock or selector == 0, "expected a stock report selected by period")
    if selector in (0, 2):
        count = certificate.number(4)
        require(0 < count <= 1024, "invalid period count")
        selected = [certificate.blob().decode("utf-8") for _ in range(count)]
    else:
        require(selector == 1, "unsupported period selector")
        selected = [int.from_bytes(certificate.take(4), "little", signed=True)]
    dimension, value = (None, None) if stock else (certificate.blob().decode("utf-8"),
                                                    certificate.blob().decode("utf-8"))
    certificate.take(64)  # Registry and journal commitments: checked by fa-verify.
    leaves = certificate.number(8)
    native_count = certificate.number(4)
    base_inputs = 7 if stock else 8
    require(base_inputs <= native_count <= base_inputs + 4, "invalid report native-input count")
    native = []
    for _ in range(native_count):
        payload = Reader(certificate.blob())
        magic = b"fgdb:native-result-certificate:v1"
        require(payload.take(len(magic)) == magic, "unexpected native input domain")
        version = payload.number(1)
        payload.take(32)
        snapshot = payload.number(8, "big")
        payload.take(128)
        facade = payload.number(1)
        statement = payload.take(payload.number(8, "big")).decode("utf-8")
        require(version == 1 and snapshot == known_at, "native input coordinate differs")
        native.append({"statement": statement, "facade": facade, "snapshot": snapshot,
                       "trailing_bytes": len(payload.value) - payload.pos})
    labels = []
    for item in native[base_inputs:]:
        match = re.match(r"MATCH \(n:([A-Za-z]+)\)", item["statement"])
        require(match is not None, "unrecognized additive storage selector")
        labels.append(match.group(1))
    run_fragments = "MigrationRunFragment" in labels
    entry_fragments = "EntryFragment" in labels
    expected = (["MigrationRunFragment"] if run_fragments else [])
    if source_bound:
        expected += ["MigrationSource", "MigrationSourceFragment"]
    if entry_fragments:
        expected += ["EntryFragment"]
    require(labels == expected, "additive storage selectors are missing, extra or reordered")
    for item, label in zip(native[base_inputs:], expected):
        statement = (f"MATCH (n:{label}) FOR SYSTEM_TIME AS OF SEQ {known_at} "
                     "RETURN n,n._fa_payload,n._fa_digest,n.book_id ORDER BY n")
        require(item["statement"] == statement and item["facade"] == 4
                and item["trailing_bytes"] == 0, "storage selector differs from fixed native profile")
    if require_fragments:
        require(run_fragments and entry_fragments, "required real storage-fragment closure is absent")
        require(native_count == base_inputs + (4 if source_bound else 2), "fragment storage-input count differs")
    output_bytes = certificate.blob()
    output = (inspect_trial_balance(output_bytes, include_account_codes=house_normalization is not None)
              if stock else inspect_output(output_bytes))
    certificate.take(32)
    if not stock:
        require(certificate.number(1) == 0, "expected sequence-selected driver certificate")
    digest = certificate.take(32).hex()
    certificate.finish()
    container.blob()  # Signed checkpoint.
    prefix = container.blob()
    records = container.number(4)
    record_bytes = []
    for _ in range(records):
        proposal_len, payload = container.number(4), container.blob()
        if original_documents is not None:
            record_bytes.append((proposal_len, payload))
    run_bodies = container.number(4)
    for _ in range(run_bodies):
        container.number(8)
        container.blob()
    witnesses = 0
    manifests = []
    if source_bound:
        witnesses = container.number(4)
        for _ in range(witnesses):
            container.number(8)
            body = container.blob()
            if original_documents is not None:
                manifests.append(body)
        require(witnesses > 0, "source-bound profile has no source witnesses")
    require(run_bodies > 0, "public-ledger report has no canonical migration bodies")
    registries = []
    if major == 2:
        require(container.number(4) == len(NATIVE_REPORT_REGISTRIES),
                "dimension report requires its complete four-registry closure")
        for expected in NATIVE_REPORT_REGISTRIES:
            name = container.blob()
            require(name == expected.encode("ascii"),
                    "dimension report registry names are missing, extra or reordered")
            canonical = container.blob()
            require(0 < len(canonical) <= 1024 * 1024,
                    "dimension report registry bytes are empty or exceed the native limit")
            registries.append({"name": expected, "bytes": len(canonical),
                               "sha256": hashlib.sha256(canonical).hexdigest()})
    container.finish()
    closure = {"bundle_major": major, "bundle_minor": minor, "certificate_format": fmt,
            "book": book, "branch": branch, "known_at": known_at, "selected": selected,
            "dimension": dimension, "dimension_value": value, "journal_leaves": leaves,
            "native_input_count": native_count, "native_inputs": native,
            "additive_input_labels": labels, "certificate_digest": digest,
            "canonical_records": records, "migration_run_bodies": run_bodies,
            "migration_source_witnesses": witnesses,
            "registry_closure": registries,
            "output": output,
            "scope": "Descriptive framing only; separate fa-verify establishes authentication."}
    if original_documents is not None:
        citations, source_witnesses, _, proposals = original_source_citations(
            prefix, record_bytes, manifests, bytes.fromhex(book), known_at, original_documents,
            normalized_source=normalized_source,
        )
        closure["original_source_citations"] = citations
        closure["normalized_source_witnesses"] = source_witnesses
        if include_source_postings:
            closure["migration_postings"] = proposals
        if house_normalization is not None:
            closure["source_postings"], closure["house_recorded_entries"] = reconcile_house_postings(
                next(iter(proposals.values())), output.pop("account_codes"), *house_normalization,
            )
    return closure


def proof_file_snapshot(out: Path, *, names: tuple[str, ...] = PUBLIC_FILES, expected: dict | None = None) -> dict:
    """Bind acceptance to the exact three files submitted to fa-verify."""
    current = {name: {"bytes": (out / name).stat().st_size, "sha256": sha(out / name)}
               for name in names}
    require(expected is None or current == expected,
            "produced proof files changed from the bytes submitted for native verification")
    return current


def recipient_source_control(source: RuntimeFile, agency: str, period: str,
                             dimension: str, value: str) -> tuple[dict, dict]:
    require(re.fullmatch(r"[0-9]{5}", agency, re.ASCII) is not None,
            "agency must be the five-digit original source code")
    require(period in PERIODS, "report period is outside the pinned source quarter")
    require(dimension_code(value, dimension) is not None, "recipient dimension code must be nonblank")
    provenance, records = input_provenance(source.path, agency)
    require(provenance["sha256"] == source.digest, "original source changed during admission")
    rows = read_agency(source.path, agency, source_records=records)["rows"]
    source.check()
    activity = dimension_oracle(rows, dimension)
    require(any(value in cells for cells in activity.values()),
            f"source agency {agency} has no {dimension} code {value!r}")
    controls = cumulative_dimension_cells(activity, period, value)
    return {"period": period, dimension: value, **controls}, {
        "agency": agency, "profile": provenance["kind"], "sha256": source.digest, "rows": len(rows),
    }


def run_recipient_verifier(verifier: RuntimeFile, command: list[str]) -> dict:
    result = run_native_command([str(verifier.path), *command, "--json"])
    verifier.check()
    label = command[0]
    try:
        accepted = json.loads(result.stdout)
    except ValueError as error:
        raise ValueError(f"native {label} verifier returned no valid JSON (exit {result.returncode})") from error
    require(isinstance(accepted, dict), f"native {label} verifier returned an invalid report")
    if result.returncode != 0:
        reason = next((check["reason"] for check in accepted.get("checks", [])
                       if check.get("result") == "fail" and check.get("reason")),
                      accepted.get("error") or result.stderr.strip())
        raise ValueError(f"native {label} verifier exited {result.returncode}: {reason}")
    require(accepted.get("command") == label
            and accepted.get("verdict") == "verified"
            and isinstance(accepted.get("checks"), list) and bool(accepted["checks"]),
            f"native {label} verifier did not accept")
    return accepted


def document_commit(verifier: RuntimeFile, source_path: Path, *, kind: int) -> bytes:
    checked = run_recipient_verifier(verifier, ["doc-commit", str(source_path), "--kind", str(kind)])
    checks = checked["checks"]
    require(len(checks) == 1 and isinstance(checks[0], dict)
            and checks[0].get("check") == "doc_commit" and checks[0].get("result") == "pass",
            "native document commitment check is absent")
    detail = checks[0].get("detail")
    require(isinstance(detail, dict) and detail.get("kind") == kind
            and detail.get("length") == source_path.stat().st_size,
            "native document commitment has the wrong kind or byte length")
    commit = detail.get("doc_commit")
    require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{64}", commit, re.ASCII) is not None,
            "native document commitment is invalid")
    return bytes.fromhex(commit)


def csv_bytes_commit(verifier: RuntimeFile, content: bytes) -> bytes:
    with tempfile.NamedTemporaryFile(suffix=".csv") as csv_file:
        csv_file.write(content)
        csv_file.flush()
        return document_commit(verifier, Path(csv_file.name), kind=SPREADSHEET_KIND)


def recipient_document_commit(verifier: RuntimeFile, source: RuntimeFile, identity: dict) -> bytes:
    source.check()
    if identity["profile"] == "complete_distribution":
        # The original upload contains only this agency's exact records, even
        # when the input was the statewide publisher distribution.
        commitment = csv_bytes_commit(verifier, original_bytes(source.path, identity["agency"]))
    else:
        commitment = document_commit(verifier, source.path, kind=SPREADSHEET_KIND)
    source.check()
    return commitment


def normalized_imports(verifier: RuntimeFile, runs: list[dict], artifacts: dict[str, bytes],
                       witnesses: list[tuple[bytes, int, int]]) -> list[dict] | None:
    observed = sorted(witnesses)
    observed_census = sorted((rows, entries) for _, rows, entries in observed)
    if sorted((run["rows"], len(run["entry_ids"])) for run in runs) != observed_census:
        return None
    expected = [(csv_bytes_commit(verifier, artifacts[run["source"]]), run["rows"], len(run["entry_ids"]))
                for run in runs]
    if sorted(expected) != observed:
        return None
    return [{"run": run["name"], "document_commit": commitment.hex(), "rows": rows, "entries": entries}
            for run, (commitment, rows, entries) in zip(runs, expected, strict=True)]


def recipient_normalization(verifier: RuntimeFile, source: RuntimeFile, agency: str,
                            witnesses: list[tuple[bytes, int, int]], boundary: str | None,
                            *, posting_scope: tuple[bytes, dict] | None = None) -> dict:
    """Compare complete prepared CSV populations with the verified migration witnesses."""
    for candidate in (boundary,) if boundary is not None else BALANCE_BOUNDARIES:
        # An agency-period preparation has one quarter-wide import.
        if candidate == "agency-period" and len(witnesses) != 1:
            continue
        source.check()
        try:
            manifest, artifacts = preparation_artifacts(source.path, agency, balance_boundary=candidate)
        except (ReplayError, SourceError):
            if boundary is not None:
                raise
            source.check()
            continue
        source.check()
        imports = normalized_imports(verifier, manifest["runs"], artifacts, witnesses)
        if imports is not None:
            result = {"balance_boundary": candidate, "imports": imports}
            if posting_scope is not None:
                book, postings = posting_scope
                accounts = source_account_identities(manifest, book)
                dimensions = source_dimension_identities(manifest["dimensions"], book)
                result["source_postings"] = reconcile_omes_postings(manifest, imports, postings, accounts, dimensions)
            return result
    raise ValueError("native migration source witnesses differ from the original CSV normalization or census")


def source_vid(domain: bytes, *parts: bytes) -> bytes:
    """Apply the native length-framed identity law and return wire-order bytes."""
    framed = bytearray(domain)
    for part in parts:
        framed.extend(len(part).to_bytes(4, "little"))
        framed.extend(part)
    try:
        digest = subprocess.run(["b3sum", "--no-names"], input=bytes(framed),
                                capture_output=True, timeout=30, check=False)
    except FileNotFoundError as error:
        raise ValueError("source posting identity checks require b3sum on PATH") from error
    hex_digest = digest.stdout.strip()
    require(digest.returncode == 0 and re.fullmatch(rb"[0-9a-f]{64}", hex_digest) is not None,
            "b3sum did not produce a native source identity")
    return bytes.fromhex(hex_digest[:32].decode("ascii"))


def source_account_identities(manifest: dict, book: bytes) -> dict[str, bytes]:
    return {code: source_vid(b"fa:vid:account:v1", book, code.encode("utf-8"))
            for code in sorted({row["account"] for row in manifest["row_mapping"]})}


def source_dimension_identities(source_dimensions: dict, book: bytes) -> dict:
    """Derive native VIDs from the authenticated book ID and original chartfield codes."""
    dimensions = {}
    for kind, values in source_dimensions.items():
        dimensions[kind] = {}
        for spec in values:
            code = spec["code"]
            key = source_vid(b"fa:vid:dimension-value:v1", book, kind.encode("utf-8"), code.encode("utf-8"))
            value = key[::-1].hex()
            dimensions[kind][code] = {"dimension": DIMENSION_COLUMNS[kind][2], "value": value}
    return dimensions


def reconcile_omes_postings(manifest: dict, imports: list[dict], postings: dict[bytes, list[SourcePosting]],
                            accounts: dict[str, bytes], dimension_values: dict, *,
                            displayed_entries: dict[str, tuple[str, int]] | None = None) -> dict[str, int]:
    """Match native FullDetail groups within each independently matched import."""
    groups = defaultdict(list)
    for row in manifest["row_mapping"]:
        group = groups[row["run"], row["entry_id"]]
        require(row["leg"] == len(group) + 1, "invalid source posting ordinal in OMES preparation")
        values = source_leg_dimensions(row, dimension_values)
        dimensions = tuple(sorted((value["dimension"], bytes.fromhex(value["value"])[::-1]) for value in values))
        group.append((accounts[row["account"]], row["cents"], dimensions))

    commits = {item["run"]: bytes.fromhex(item["document_commit"]) for item in imports}
    require(set(commits.values()) == postings.keys() and len(commits) == len(postings),
            "OMES posting groups differ from the selected source imports")
    epoch = dt.date(1970, 1, 1)
    entries = legs = tagged = 0
    for run in manifest["runs"]:
        proposals = postings[commits[run["name"]]]
        remaining = {f"legacy-full-detail:v1:{index}".encode("ascii"): entry_id
                     for index, entry_id in enumerate(run["entry_ids"])}
        require(len(proposals) == len(remaining), "OMES posting group census differs from the original source")
        for posting in proposals:
            proposal = Reader(posting.payload[:posting.proposal_len])
            key, day, period, actual = read_source_posting(proposal, SOURCE_SYSTEM, source_memos=False)
            require(key in remaining, "OMES posting repeats or is outside the selected source groups")
            entry_id = remaining.pop(key)
            if displayed_entries is not None:
                require(displayed_entries.get(entry_id) == (posting.entry_vid[::-1].hex(), posting.recorded_at),
                        f"displayed journal ID or recorded sequence differs from the signed posting for {entry_id}")
            month = int(entry_id.split(":")[3])
            expected_day = (dt.date.fromisoformat(period_end(month)) - epoch).days
            require(day == expected_day and period == f"FY2024-P{month:02}",
                    f"authenticated effective date or period differs for OMES source group {entry_id}")
            require(actual == groups[run["name"], entry_id],
                    f"authenticated ordered posting legs differ for OMES source group {entry_id}")
            entries += 1
            legs += len(actual)
            tagged += sum(bool(dimensions) for _, _, dimensions in actual)
    return {"entries": entries, "legs": legs, "tagged_legs": tagged}


def audit_source_entries(manifest: dict, rows: Iterable[dict], *, escaped: bool) -> dict[str, tuple[str, int]]:
    """Resolve the displayed migration labels before comparing every proven leg."""
    expected = {f"{SOURCE_SYSTEM}:{entry}": entry for run in manifest["runs"] for entry in run["entry_ids"]}
    if escaped:
        expected = {label.translate(ADS_TEXT_ESCAPES): entry for label, entry in expected.items()}
    identities = {}
    for row in rows:
        label = row["migrated_from"]
        identity = row["entry_id"]
        require(label in expected and re.fullmatch(r"[0-9a-f]{32}", identity) is not None,
                "audit extract displays a migration label or journal identity outside the original source preparation")
        coordinate = (identity, int(row["recorded_seq"]))
        require(identities.setdefault(expected[label], coordinate) == coordinate,
                f"audit extract divides source group {expected[label]} across journal entries or sequences")
    require(identities.keys() == set(expected.values())
            and len({identity for identity, _ in identities.values()}) == len(identities),
            "audit migration labels do not identify every prepared source entry exactly once")
    return identities


def saft_root(xml: bytes) -> ET.Element:
    require(b"<!" not in xml, "unexpected declaration in the signed SAF-T profile")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as error:
        raise ValueError(f"invalid SAF-T XML: {error}") from error
    require(root.tag == SAFT_NAMESPACE + "AuditFile"
            and len(root.findall(SAFT_NAMESPACE + "GeneralLedgerEntries")) == 1, "expected one SAF-T general ledger")
    return root


def saft_field(node: ET.Element, name: str, *, namespace: str = SAFT_NAMESPACE, optional: bool = False) -> str:
    children = node.findall(namespace + name)
    if optional and not children:
        return ""
    require(len(children) == 1 and len(children[0]) == 0 and (optional or children[0].text is not None),
            f"expected one SAF-T transaction {name}")
    return children[0].text or ""


def saft_transaction_elements(root: ET.Element, *, require_migration: bool = True):
    seen = set()
    for transaction in root.findall(f"{SAFT_NAMESPACE}GeneralLedgerEntries/{SAFT_NAMESPACE}Transaction"):
        identity = saft_field(transaction, "TransactionID")
        require(identity not in seen, "SAF-T repeats a transaction identity")
        seen.add(identity)
        yield transaction, {"entry_id": identity, "recorded_seq": saft_field(transaction, "RecordedSeq"),
                            "migrated_from": saft_field(transaction, "MigratedFrom", optional=not require_migration)}


def saft_transactions(xml: bytes) -> Iterable[dict]:
    """Read source labels from the exact XML accepted by the native SAF-T verifier."""
    for _, fields in saft_transaction_elements(saft_root(xml)):
        yield fields


def saft_posting_rows(xml: bytes, *, require_migration: bool = True) -> Iterable[dict]:
    root = saft_root(xml)
    headers = root.findall(SAFT_NAMESPACE + "Header")
    require(len(headers) == 1 and saft_field(headers[0], "DefaultCurrencyCode") == "USD",
            "source SAF-T requires its original USD denomination")
    scale = saft_field(headers[0], "DefaultCurrencyScale")
    for transaction, identity in saft_transaction_elements(root, require_migration=require_migration):
        entry = {**identity, "effective_date": saft_field(transaction, "TransactionDate"),
                 "entry_class": saft_field(transaction, "EntryClass"),
                 "description": saft_field(transaction, "Description")}
        for line in transaction.findall(SAFT_NAMESPACE + "Line"):
            debit = line.find(SAFT_NAMESPACE + "DebitAmount") is not None
            credit = line.find(SAFT_NAMESPACE + "CreditAmount") is not None
            require(debit != credit, "SAF-T line requires one signed side")
            yield {**entry, "line_no": saft_field(line, "RecordID"), "account_code": saft_field(line, "AccountID"),
                   "side": "D" if debit else "C", "amount": saft_field(line, "DebitAmount" if debit else "CreditAmount"),
                   "currency": saft_field(line, "CurrencyCode"), "unit_scale": scale,
                   "memo": saft_field(line, "Memo"),
                   "dimension_set_v1": saft_field(line, "DimensionSetV1", optional=True,
                                                  namespace="{urn:frankenaccounting:saft:extensions:v1}")}


@dataclass
class AuditPrefix:
    submitted: dict
    native: dict
    manifest: dict
    prefix: Reader
    body: Reader
    selection: dict

    def migration_witnesses(self) -> tuple[list[tuple[int, bytes]], list[bytes]]:
        return ads_migration_witnesses(self.body, self.prefix.value, self.manifest["leaf_count"])

    def require_population(self, rows: int, entries: int, command: str, *, require_dimensions: bool = True) -> dict:
        return require_usd_audit_postings(self.native, rows, entries, selection=self.selection, command=command,
                                          require_dimensions=require_dimensions)


@dataclass(frozen=True)
class AuditPackage:
    directory: Path
    submitted: dict


def _audit_file_state(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def audit_package(received: Path, command: str) -> Iterator[AuditPackage]:
    """Keep the native verifier and all source comparisons on one private copy."""
    names = {"ads": ADS_PUBLIC_FILES, "saft": SAFT_PUBLIC_FILES}[command]
    require(stat.S_ISDIR(received.lstat().st_mode), "audit package must be a directory, not a symlink")
    states, submitted = {}, {}
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with tempfile.TemporaryDirectory(prefix="fa-audit-recipient-") as scratch:
        directory = Path(scratch)
        for name in names:
            path = received / name
            before = path.lstat()
            require(stat.S_ISREG(before.st_mode), f"audit package member must be a regular file: {name}")
            with os.fdopen(os.open(path, flags), "rb") as source, (directory / name).open("xb") as target:
                opened = os.fstat(source.fileno())
                require(stat.S_ISREG(opened.st_mode) and _audit_file_state(opened) == _audit_file_state(before),
                        f"audit package member changed on open: {name}")
                digest = hashlib.sha256()
                remaining = opened.st_size
                while remaining:
                    chunk = source.read(min(remaining, 1024 * 1024))
                    require(bool(chunk), f"audit package member was truncated: {name}")
                    target.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                states[name] = _audit_file_state(opened)
                require(_audit_file_state(os.fstat(source.fileno())) == states[name],
                        f"audit package member changed during capture: {name}")
            submitted[name] = {"bytes": opened.st_size, "sha256": digest.hexdigest()}
        yield AuditPackage(directory, submitted)
        require(stat.S_ISDIR(received.lstat().st_mode)
                and all(_audit_file_state((received / name).lstat()) == states[name] for name in names),
                "received audit package changed since submission")


def verified_audit_prefix(package: AuditPackage, verifier: RuntimeFile, command: str, key: str,
                          checkpoint_oid: str, cutoff: str, *, usd_turnover: tuple[int, int] | None = None) -> AuditPrefix:
    for name, value in (("trusted public key", key), ("expected checkpoint OID", checkpoint_oid)):
        require(re.fullmatch(r"[0-9a-f]{64}", value) is not None, f"{name} must be 64 lowercase hex digits")
    files = {"ads": ADS_PUBLIC_FILES, "saft": SAFT_PUBLIC_FILES}[command]
    directory, submitted = package.directory, package.submitted
    bundle = (directory / files[0]).read_bytes()
    day = (dt.date.fromisoformat(cutoff) - dt.date(1970, 1, 1)).days
    args = [command, str(directory), "--key", key, "--through", str(day), "--expect-checkpoint", checkpoint_oid,
            "--require-entry-ids", "--unit-definition", "0:USD:2"]
    if usd_turnover is not None:
        debits, credits = usd_turnover
        args.extend(["--expect-turnover", f"USD:{debits}:{credits}"])
    native = run_recipient_verifier(verifier, args)
    manifest, body, prefix = authenticated_ads_prefix(bundle, native)
    require(manifest["branch_id"] == "0" * 32 and manifest["checkpoint_oid"] == checkpoint_oid,
            "audit extract must cover the selected trunk checkpoint")
    selection = {"account_scope": None, "effective_through": cutoff, "checkpoint_oid": checkpoint_oid,
                 "through_seq": manifest["through_seq"]}
    return AuditPrefix(submitted, native, manifest, prefix, body, selection)


def verify_omes_audit(argv: list[str], command: str) -> int:
    files = {"ads": ADS_PUBLIC_FILES, "saft": SAFT_PUBLIC_FILES}[command]
    bundle_name = files[0]
    parser = argparse.ArgumentParser(description=f"Verify a complete OMES {command} package against its original CSV.",
                                     allow_abbrev=False)
    parser.add_argument("--package", type=Path, required=True, help="received signed audit package directory")
    parser.add_argument("--source", type=Path, required=True, help="pinned distribution or complete agency CSV")
    parser.add_argument("--agency", required=True, help="five-digit OMES business-unit code")
    parser.add_argument("--balance-boundary", choices=BALANCE_BOUNDARIES, default="fund-class")
    parser.add_argument("--fa-verify", type=Path, required=True)
    parser.add_argument("--key", required=True, help="independently trusted checkpoint public key")
    parser.add_argument("--expect-checkpoint", required=True, help="independently selected signed checkpoint OID")
    args = parser.parse_args(argv)
    try:
        require(re.fullmatch(r"[0-9]{5}", args.agency) is not None, "agency must be a five-digit OMES business-unit code")
        with audit_package(args.package, command) as package:
            directory = package.directory
            verifier = RuntimeFile.capture(args.fa_verify)
            audit = verified_audit_prefix(package, verifier, command, args.key, args.expect_checkpoint, period_end(12))
            submitted, selection = audit.submitted, audit.selection
            source = RuntimeFile.capture(args.source)
            prepared, artifacts = preparation_artifacts(source.path, args.agency, balance_boundary=args.balance_boundary)
            entry_count = sum(len(run["entry_ids"]) for run in prepared["runs"])
            extract = audit.require_population(prepared["monetary_rows"], entry_count, command)
            book = bytes.fromhex(audit.manifest["book_id"])
            commitment = csv_bytes_commit(verifier, artifacts["original-agency.csv"])
            citations, observed, _, postings = original_source_citations(
                audit.prefix.value, *audit.migration_witnesses(), book, selection["through_seq"], {"original CSV": commitment},
            )
            imports = normalized_imports(verifier, prepared["runs"], artifacts, observed)
            require(imports is not None, "native migration source witnesses differ from the selected CSV normalization or census")
            require(citations["original CSV"]["entries_citing_source"] == entry_count,
                    "original CSV citations differ from the prepared source entry census")

            if command == "ads":
                detail = directory / "GL_Detail.txt"
                coordinate = tomllib.loads((directory / "ADS_Coordinate_Certificate.toml").read_text(encoding="utf-8"))
                displayed = audit_source_entries(prepared, exported_rows(detail, "ads"),
                                                 escaped=coordinate["format"] in ADS_ESCAPED_FORMATS)
            else:
                xml = (directory / "SAF-T.xml").read_bytes()
                displayed = audit_source_entries(prepared, saft_transactions(xml), escaped=False)
            dimensions = source_dimension_identities(prepared["dimensions"], book)
            posting_comparison = reconcile_omes_postings(prepared, imports, postings, source_account_identities(prepared, book),
                                                         dimensions, displayed_entries=displayed)
            if command == "ads":
                entry_ids = {entry: identity for entry, (identity, _) in displayed.items()}
                comparison = verify_exported_legs(prepared, entry_ids, dimensions, detail, "ads")
            else:
                # Native replay binds each XML transaction ID, ordered monetary leg
                # and dimension set. The source comparison above binds those same
                # proposals to every original OMES source row and displayed label.
                comparison = {"format": "saft", "transactions": len(displayed), "rows": extract["rows"],
                              "dimension_rows": extract["dimension_rows"], "denomination_rows": extract["denomination_rows"],
                              "xml_sha256": submitted["SAF-T.xml"]["sha256"]}
            require(prepared["input_sha256"] == source.digest, "original source CSV changed during verification")
            source.check()
            verifier.check()
    except (OSError, ValueError, KeyError, ReplayError, SourceError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "FAIL", "error": str(error)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({"status": "PASS", "agency": args.agency, "balance_boundary": args.balance_boundary,
                      "source_observations": prepared["source_rows"], "zero_observations": len(prepared["zero_rows"]),
                      "source_input_sha256": source.digest, "agency_csv_sha256": prepared["original_selection_sha256"],
                      "proof_bundle_sha256": submitted[bundle_name]["sha256"], "verifier_sha256": verifier.digest,
                      "native_verifier_checks": len(audit.native["checks"]), "entries": entry_count,
                      "recipient_selection": selection, "original_source_citations": citations["original CSV"],
                      "normalized_imports": imports, "source_postings": posting_comparison,
                      "export_comparison": comparison}, sort_keys=True))
    return 0


def verify_existing(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog=f"{Path(sys.argv[0]).name} verify", allow_abbrev=False,
        description="Verify a source-bound OMES dimension report, its original CSV citations and exact cells.",
    )
    parser.add_argument("--artifacts", type=Path, required=True, help="directory with the three public proof files")
    parser.add_argument("--fa-verify", type=Path, required=True)
    parser.add_argument("--key", required=True, help="independently trusted checkpoint public key")
    parser.add_argument("--expect", required=True, help="independently retained report certificate digest")
    parser.add_argument("--source", type=Path, required=True, help="pinned distribution or complete agency CSV")
    parser.add_argument("--agency", required=True)
    parser.add_argument("--balance-boundary", choices=BALANCE_BOUNDARIES,
                        help="require this exact normalization boundary; otherwise check the documented profiles")
    parser.add_argument("--period", choices=PERIODS, required=True)
    parser.add_argument("--dimension", choices=tuple(DIMENSION_COLUMNS), required=True)
    parser.add_argument("--value", required=True, help="exact original dimension code")
    parser.add_argument("--known-at", type=int, required=True, help="expected recorded sequence")
    parser.add_argument("--check-postings", action="store_true",
                        help="reconcile every authenticated OMES migration leg; requires b3sum on PATH")
    args = parser.parse_args(argv)
    record = {"status": "FAIL"}
    try:
        for name, value in (("trusted public key", args.key), ("expected certificate", args.expect)):
            require(re.fullmatch(r"[0-9a-f]{64}", value, re.ASCII) is not None,
                    f"{name} must be 64 lowercase hex digits")
        require(0 <= args.known_at < 2**64, "expected recorded sequence is outside the native range")
        source = RuntimeFile.capture(args.source)
        selected, source_identity = recipient_source_control(source, args.agency, args.period,
                                                             args.dimension, args.value)
        directory = args.artifacts.resolve(strict=True)
        submitted = proof_file_snapshot(directory)
        bundle = directory / "report.fab"
        bundle_bytes = bundle.read_bytes()
        require({"bytes": len(bundle_bytes), "sha256": hashlib.sha256(bundle_bytes).hexdigest()}
                == submitted["report.fab"], "report bundle changed before native verification")
        verifier = RuntimeFile.capture(args.fa_verify)
        accepted = run_recipient_verifier(
            verifier, ["report", str(bundle), "--key", args.key,
             "--checkpoint", str(directory / "checkpoint.bin"), "--receipt", str(directory / "report.receipt"),
             "--expect", args.expect],
        )
        record.update(native_verdict=accepted["verdict"], native_checks=len(accepted["checks"]))
        doc_commit = recipient_document_commit(verifier, source, source_identity)
        closure = inspect(bundle_bytes, source_bound=True, require_fragments=False,
                          original_documents={"original CSV": doc_commit}, include_source_postings=args.check_postings)
        require(closure["certificate_digest"] == args.expect, "authenticated certificate differs from the request")
        require(closure["known_at"] == args.known_at, "authenticated recorded sequence differs from the request")
        comparison = reconcile_source_output(closure, selected, args.dimension)
        comparison["scope"] = "Exact report cells compared with the recipient's pinned original-source controls."
        posting_scope = None
        if args.check_postings:
            require(closure["branch"] == "0" * 32, "OMES posting comparison requires a trunk report")
            posting_scope = bytes.fromhex(closure["book"]), closure["migration_postings"]
        normalization = recipient_normalization(verifier, source, args.agency, closure["normalized_source_witnesses"],
                                                args.balance_boundary, posting_scope=posting_scope)
        source.check()
        proof_file_snapshot(directory, expected=submitted)
        record.update(status="PASS", book=closure["book"], certificate=args.expect, known_at=args.known_at,
                      source=source_identity, source_comparison=comparison,
                      original_source_citations=closure["original_source_citations"]["original CSV"],
                      migration_source_witnesses=closure["migration_source_witnesses"],
                      normalization=normalization,
                      proof_files=submitted, verifier_sha256=verifier.digest)
    except (OSError, ValueError, ReplayError, subprocess.SubprocessError) as error:
        record["error"] = str(error)
        print(json.dumps(record, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(record, sort_keys=True))
    return 0


def verify_house_journal(journal: RuntimeFile, normalized_csv: bytes, expected: dict,
                         recorded_entries: dict[str, tuple[str, int]], *,
                         known_at: int, cutoff: dt.date) -> dict:
    """Match the optional plaintext journal to the verified House report and source rows."""
    from house_disbursements_replay import check_export_rows
    from plaintext_oracle import read_native_csv
    from run_live import CheckError

    content = journal.path.read_bytes()
    require(hashlib.sha256(content).hexdigest() == journal.digest, "House CSV changed before comparison")
    coordinate, _, _, rows = read_native_csv(content.decode("utf-8"))
    require(coordinate["base"] == "USD@2" and coordinate["effective_through"] == cutoff.isoformat()
            and int(coordinate["known_at"]) == known_at and int(coordinate["entries"]) == expected["entry_count"],
            "House CSV journal coordinate differs from the signed report or source census")
    originals = csv.DictReader(io.StringIO(normalized_csv.decode("utf-8"), newline=""), strict=True)
    try:
        counts = check_export_rows(rows, originals, expected, recorded_entries=recorded_entries)
    except CheckError as error:
        raise ValueError(str(error)) from error
    journal.check()
    return {"sha256": journal.digest, **counts}


def house_audit_export(directory: Path, command: str, normalized: bytes, expected: dict,
                      recorded_entries: dict[str, tuple[str, int]], submitted: dict) -> dict:
    from house_disbursements_replay import check_export_rows

    originals = csv.DictReader(io.StringIO(normalized.decode("utf-8"), newline=""), strict=True)
    if command == "saft":
        xml = (directory / "SAF-T.xml").read_bytes()
        require(hashlib.sha256(xml).hexdigest() == submitted["SAF-T.xml"]["sha256"],
                "House SAF-T XML changed after native admission")
        exported = saft_posting_rows(xml)
    else:
        detail = directory / "GL_Detail.txt"
        coordinate = tomllib.loads((directory / "ADS_Coordinate_Certificate.toml").read_text(encoding="utf-8"))
        exported = exported_rows(detail, "ads", require_dimensions=False)
        if coordinate["format"] in ADS_ESCAPED_FORMATS:
            # Compare against the writer's lossless encoding, including literal
            # backslashes in source text. Each row remains a logical GL leg.
            expected = {**expected, "source_system": expected["source_system"].translate(ADS_TEXT_ESCAPES)}
            originals = ({key: value.translate(ADS_TEXT_ESCAPES) for key, value in row.items()} for row in originals)
            recorded_entries = {label.translate(ADS_TEXT_ESCAPES): entry for label, entry in recorded_entries.items()}
    return check_export_rows(exported, originals, expected, recorded_entries=recorded_entries)


def load_house_sources(detail_path: Path, summary_path: Path, organization: str):
    sys.path.insert(0, str(ROOT / "tools/public-data"))
    import house_disbursements as house

    spec = house.load_spec()
    sources = {kind: RuntimeFile.capture(path) for kind, path in (("detail", detail_path), ("summary", summary_path))}
    prepared = house.build_bundle(house.acquire_source("detail", spec, sources["detail"].path),
                                  house.acquire_source("summary", spec, sources["summary"].path),
                                  organization, spec=spec)
    cutoff = dt.date.fromisoformat(spec["period_end"]) - dt.timedelta(days=1)
    return sources, prepared, json.loads(prepared["expected_tb.json"]), cutoff


def verify_house_audit(argv: list[str], command: str) -> int:
    """Check a signed audit extract against both original House publications for one office."""
    from house_disbursements_replay import live

    parser = argparse.ArgumentParser(description=verify_house_audit.__doc__, allow_abbrev=False)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--fa-verify", type=Path, required=True)
    parser.add_argument("--key", required=True, help="independently trusted checkpoint public key")
    parser.add_argument("--expect-checkpoint", required=True, help="independently selected signed checkpoint OID")
    parser.add_argument("--detail", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--organization", required=True, help="exact publisher organization label")
    args = parser.parse_args(argv)
    try:
        with audit_package(args.package, command) as package:
            directory = package.directory
            verifier = RuntimeFile.capture(args.fa_verify)
            sources, prepared, expected, cutoff = load_house_sources(args.detail, args.summary, args.organization)
            audit = verified_audit_prefix(package, verifier, command, args.key, args.expect_checkpoint, cutoff.isoformat())
            # House's model has no dimension annotations. The signed proposals
            # below must have empty sets on every leg, including for legacy exports.
            audit.require_population(expected["leg_count"], expected["entry_count"], command, require_dimensions=False)
            book = bytes.fromhex(audit.manifest["book_id"])
            documents = {kind: document_commit(verifier, source.path, kind=SPREADSHEET_KIND)
                         for kind, source in sources.items()}
            normalized = prepared["legacy.csv"]
            commitment = csv_bytes_commit(verifier, normalized)
            citations, _, _, postings = original_source_citations(
                audit.prefix.value, *audit.migration_witnesses(), book, audit.selection["through_seq"], documents,
                normalized_source=(commitment, expected["leg_count"], expected["entry_count"]),
            )
            account_codes = {source_vid(b"fa:vid:account:v1", book, row["code"].encode()).hex(): row["code"]
                             for row in json.loads(prepared["chart.json"])["accounts"]}
            posting_comparison, entries = reconcile_house_postings(postings[commitment], account_codes,
                                                                  normalized, expected["source_system"])
            export_comparison = house_audit_export(directory, command, normalized, expected, entries, audit.submitted)
            for source in sources.values():
                source.check()
            verifier.check()
        result = {"status": "PASS", "format": command, "book": book.hex(), "organization": args.organization,
                  "recipient_selection": audit.selection, "source_stats": expected["source_stats"],
                  "source_sha256": {kind: source.digest for kind, source in sources.items()},
                  "original_source_citations": citations, "normalized_document_commit": commitment.hex(),
                  "source_postings": posting_comparison, "export_comparison": export_comparison,
                  "native_verifier_checks": len(audit.native["checks"]), "verifier_sha256": verifier.digest,
                  "proof_files": audit.submitted}
    except (OSError, ValueError, KeyError, ReplayError, live.CheckError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "FAIL", "error": str(error)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


def verify_house(argv: list[str]) -> int:
    """Verify the complete selected office's published quarter without its book."""
    parser = argparse.ArgumentParser(description=verify_house.__doc__)
    parser.add_argument("--artifacts", type=Path, required=True, help="directory with the three public House proof files")
    parser.add_argument("--fa-verify", type=Path, required=True)
    parser.add_argument("--key", required=True, help="independently trusted checkpoint public key")
    parser.add_argument("--expect", required=True, help="independently retained report certificate digest")
    parser.add_argument("--known-at", type=int, required=True, help="expected recorded sequence")
    parser.add_argument("--detail", type=Path, required=True, help="complete original pinned House detail CSV")
    parser.add_argument("--summary", type=Path, required=True, help="complete original pinned House summary CSV")
    parser.add_argument("--organization", required=True, help="exact publisher organization label")
    parser.add_argument("--journal", type=Path, help="optional native CSV-GL journal from the same signed snapshot")
    args = parser.parse_args(argv)
    record = {"status": "FAIL"}
    try:
        for name, value in (("trusted public key", args.key), ("expected certificate", args.expect)):
            require(re.fullmatch(r"[0-9a-f]{64}", value, re.ASCII) is not None,
                    f"{name} must be 64 lowercase hex digits")
        require(0 <= args.known_at < 2**64, "expected recorded sequence is outside the native range")
        directory = args.artifacts.resolve(strict=True)
        bundle, checkpoint, receipt = (directory / name for name in HOUSE_PUBLIC_FILES)
        submitted = proof_file_snapshot(directory, names=HOUSE_PUBLIC_FILES)
        require(0 < submitted[bundle.name]["bytes"] <= 64 * 1024 * 1024, "House report bundle exceeds its native bound")
        bundle_bytes = bundle.read_bytes()
        require({"bytes": len(bundle_bytes), "sha256": hashlib.sha256(bundle_bytes).hexdigest()}
                == submitted[bundle.name], "report bundle changed before native verification")
        verifier = RuntimeFile.capture(args.fa_verify)
        accepted = run_recipient_verifier(verifier, ["report", str(bundle), "--key", args.key,
                                           "--checkpoint", str(checkpoint), "--receipt", str(receipt),
                                           "--expect", args.expect])
        record.update(native_verdict=accepted["verdict"], native_checks=len(accepted["checks"]))

        sources, prepared, expected, cutoff = load_house_sources(args.detail, args.summary, args.organization)
        documents = {name: document_commit(verifier, source.path, kind=SPREADSHEET_KIND)
                     for name, source in sources.items()}
        source_commit = csv_bytes_commit(verifier, prepared["legacy.csv"])
        closure = inspect(bundle_bytes, source_bound=True, require_fragments=False, stock=True,
                          original_documents=documents,
                          normalized_source=(source_commit, expected["leg_count"], expected["entry_count"]),
                          house_normalization=(prepared["legacy.csv"], expected["source_system"]))
        require(closure["certificate_digest"] == args.expect, "authenticated certificate differs from the request")
        require(closure["known_at"] == args.known_at and closure["branch"] == "0" * 32,
                "authenticated recorded sequence or branch differs from the requested trunk report")

        control = next((row for row in expected["controls"] if row["at_date"] == cutoff.isoformat()), None)
        require(control is not None, "original House publications contain no quarter-end control")
        selected = {"period": control["period"], "account_nets": {}, "gross_cents": {}}
        for account in control["accounts"]:
            code = account["account"]
            selected["account_nets"][code] = int(account["signed_minor"])
            selected["gross_cents"][f"{code}:debit"] = int(account["debit_minor"])
            selected["gross_cents"][f"{code}:credit"] = int(account["credit_minor"])
        compared = reconcile_stock_cells(closure, selected, cutoff)
        if args.journal is not None:
            record["journal"] = verify_house_journal(RuntimeFile.capture(args.journal), prepared["legacy.csv"], expected,
                                                     closure["house_recorded_entries"], known_at=closure["known_at"],
                                                     cutoff=cutoff)
        for source in sources.values():
            source.check()
        proof_file_snapshot(directory, names=HOUSE_PUBLIC_FILES, expected=submitted)
        record.update(status="PASS", organization=args.organization, book=closure["book"], certificate=args.expect,
                      known_at=args.known_at, period=control["period"], effective_through=cutoff.isoformat(),
                      source_sha256={kind: source.digest for kind, source in sources.items()},
                      source_stats=expected["source_stats"], source_cells=compared,
                      source_postings=closure["source_postings"],
                      normalized_source={"document_commit": source_commit.hex(), "entries": expected["entry_count"],
                                         "rows": expected["leg_count"]},
                      original_source_citations=closure["original_source_citations"],
                      verifier_sha256=verifier.digest, proof_files=submitted,
                      scope="Complete selected House organization under the published expenditure analysis model and caller-trusted checkpoint key.")
    except (OSError, ValueError, ReplayError, subprocess.SubprocessError) as error:
        record["error"] = str(error)
        print(json.dumps(record, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps(record, sort_keys=True))
    return 0


def public_example(out: Path, key: str, certificate: str, source_bound: bool,
                   *, verified_files: dict) -> tuple[dict, list]:
    """Fixed public-proof allowlist; never includes a native book or private key."""
    encoded = []
    files = []
    require(set(verified_files) == set(PUBLIC_FILES), "public example lacks the exact verified proof-file inventory")
    for name in PUBLIC_FILES:
        raw = (out / name).read_bytes()
        identity = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        require(identity == verified_files[name],
                "public example bytes differ from the native-verified proof files")
        packed = gzip.compress(raw, mtime=0)
        require(gzip.decompress(packed) == raw, "public example compression changed bytes")
        files.append({"name": name, **identity,
                      "gzip_bytes": len(packed), "gzip_sha256": hashlib.sha256(packed).hexdigest()})
        encoded.append((name, base64.b64encode(packed).decode("ascii")))
    total = sum(item["gzip_bytes"] for item in files)
    if total > MAX_PUBLIC_COMPRESSED_BYTES:
        return {"status": "OMITTED_SIZE_CAP", "compressed_bytes": total,
                "compressed_limit": MAX_PUBLIC_COMPRESSED_BYTES}, []
    return {"format": "fa:public-proof-example:v1", "status": "READY",
            "public_key": key, "certificate": certificate, "source_bound": source_bound,
            "trust": "Caller-trusted fixture key; no external identity claim.",
            "compressed_bytes": total, "files": files}, encoded


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["verify"]:
        return verify_existing(argv[1:])
    if argv[:1] in (["verify-house-ads"], ["verify-house-saft"]):
        return verify_house_audit(argv[1:], argv[0].removeprefix("verify-house-"))
    if argv[:1] == ["verify-house"]:
        return verify_house(argv[1:])
    if argv[:1] in (["verify-ads"], ["verify-saft"]):
        return verify_omes_audit(argv[1:], argv[0].removeprefix("verify-"))
    parser = argparse.ArgumentParser(description=__doc__, epilog="Use verify or verify-house for reports. For audit packages use verify-ads, verify-saft, verify-house-ads or verify-house-saft.")
    parser.add_argument("--run", required=True, type=Path, help="completed public-ledger output")
    parser.add_argument("--out", required=True, type=Path, help="new sibling proof directory")
    parser.add_argument("--fa", required=True, type=Path)
    parser.add_argument("--fa-verify", required=True, type=Path)
    parser.add_argument("--replay-source-dir", type=Path, default=ROOT / "scripts",
                        help="directory with the original pinned public_ledger.py and public_ledger_source.py")
    binding = parser.add_mutually_exclusive_group()
    binding.add_argument("--source-bound", dest="source_bound", action="store_true", default=None,
                         help="require source binding; canonical replay pins are inherited when omitted")
    binding.add_argument("--unbound", dest="source_bound", action="store_false",
                         help="require an unbound replay; refuses a pinned source-bound run")
    parser.add_argument("--dimension", choices=tuple(DIMENSION_COLUMNS), default="department",
                        help="retained source dimension to verify; default department")
    parser.add_argument("--value", help="exact source code; default first code in lexical order")
    parser.add_argument("--require-entry-fragments", action="store_true",
                        help="require both RunFragment and EntryFragment; 10/12 native inputs")
    parser.add_argument("--emit-public-example", action="store_true",
                        help="emit bounded gzip/base64 of the three public proof files after PASS")
    args = parser.parse_args(argv)
    out = args.out.resolve()
    record = {"status": "RUNNING", "started_utc": utc(), "invocation": sys.argv,
              "source_bound_requested": args.source_bound,
              "dimension_requested": args.dimension, "value_requested": args.value,
              "entry_fragments_required": args.require_entry_fragments,
              "trust_scope": "Caller-trusted public key of the fixture book; no external identity claim.",
              "commands": []}
    owned = False
    watched: dict[str, Path] = {}
    pins: dict[str, str] = {}
    verified_files: dict = {}
    emission: list = []
    started = time.monotonic()
    try:
        run = args.run.resolve(strict=True)
        require(out != run and run not in out.parents, "proof output must be separate from the completed run")
        require(not out.exists(), "proof output already exists; preserve it and use a new directory")
        report_path, pins_path = run / "report.json", run / "recovery/pins.json"
        book_path = run / "recovery/book.json"
        manifest_path = run / "manifest.json"
        report = json.loads(report_path.read_text())
        retained_pins = read_fact(pins_path)
        require(retained_pins.get("format") == "fa-public-ledger-recovery-v1",
                "unexpected completed-run recovery profile")
        require(report["status"] == "PASS", "public-ledger replay did not pass")
        original_book_sha = sha(book_path)
        original_book = original_book_identity(read_fact(book_path), report)
        source_bound, binding_origin = source_binding_mode(report, retained_pins, args.source_bound)
        selected = select_dimension_report(report, args.dimension, args.value)
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        binary, verifier = args.fa.resolve(strict=True), args.fa_verify.resolve(strict=True)
        watched = {"report": report_path, "recovery_pins": pins_path,
                   "original_book": book_path,
                   "source_manifest": manifest_path,
                   "fa": binary, "fa_verify": verifier, "helper": Path(__file__).resolve(),
                   "driver": args.replay_source_dir / "public_ledger.py",
                   "normalizer": args.replay_source_dir / "public_ledger_source.py"}
        pins = {name: sha(path) for name, path in watched.items()}
        require(pins["original_book"] == original_book_sha,
                "original recovery book identity changed during admission")
        require(hashlib.sha256(manifest_bytes).hexdigest() == pins["source_manifest"]
                == retained_pins["artifacts"]["manifest.json"],
                "original-source manifest differs from the completed replay's immutable pin")
        selected = original_source_control(manifest, report, selected, args.dimension)
        require(pins["fa"] == retained_pins["runtime"]["fa_sha256"]
                and pins["fa_verify"] == retained_pins["runtime"]["fa_verify_sha256"],
                "executables differ from the completed replay")
        require(pins["driver"] == retained_pins["runtime"]["driver_sha256"]
                and pins["normalizer"] == retained_pins["runtime"]["normalizer_sha256"],
                "source helpers differ from the completed replay")
        certificate = selected["certificate_oid"]
        record.update(book_output=str(run), selected_retained_certificate=selected,
                      original_book_identity=original_book,
                      source_bound=source_bound, source_binding_selection=binding_origin,
                      source_rows=report["source_rows"], migration_entries=report["migration_entries"],
                      binary_and_input_sha256_before=pins)
        out.mkdir(parents=True, exist_ok=False)
        owned = True

        def execute(arguments: list[str], *, verify: bool = False) -> list[dict]:
            command = ([str(verifier)] if verify else [str(binary), "--book", str(run / "book")])
            command += arguments + ["--json"]
            item = {"command": command}
            try:
                result = run_native_command(command)
                item.update(exit=result.returncode, stdout=result.stdout, stderr=result.stderr)
            except subprocess.TimeoutExpired as error:
                def text(value: str | bytes | None) -> str:
                    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")
                item.update(exit=None, stdout=text(error.stdout), stderr=text(error.stderr), timed_out=True)
            record["commands"].append(item)
            with (out / "commands.jsonl").open("a") as stream:
                stream.write(json.dumps(item, sort_keys=True) + "\n")
            require(item["exit"] == 0, "native command failed: " + json.dumps(item, sort_keys=True))
            return [json.loads(line) for line in item["stdout"].splitlines() if line]

        info = execute(["book", "info"])
        require(len(info) == 1, "native book inspection did not return one identity")
        original_book_identity(original_book, report, native=info[0]["data"])
        checkpoint = out / "checkpoint.bin"
        signed = execute(["proof", "signed-checkpoint", "--state", "latest", "--out", str(checkpoint)])
        require(len(signed) == 1 and signed[0]["event"] == "proof_exported",
                "signed checkpoint was not exported")
        state = signed[0]["data"]["state_oid"]
        key = signed[0]["data"]["checkpoint_public_key"]
        require(re.fullmatch(r"[0-9a-f]{64}", key, re.ASCII) is not None, "invalid fixture public key")
        require(re.fullmatch(r"[0-9a-f]{64}", state, re.ASCII) is not None, "invalid checkpoint state")
        bundle, receipt = out / "report.fab", out / "report.receipt"
        produced = execute(["bundle", "produce", "--certificate", "C:" + certificate, "--state", state,
                            "--out", str(bundle), "--receipt-out", str(receipt)])
        require(len(produced) == 1 and produced[0]["event"] == "bundle_produced"
                and produced[0]["data"]["scope"] == "report"
                and produced[0]["data"]["checkpoint_public_key"] == key,
                "report bundle or its fixture signing key differs")
        verified_files = proof_file_snapshot(out)
        record["proof_files_before_verification"] = verified_files
        bundle_bytes = bundle.read_bytes()
        require({"bytes": len(bundle_bytes), "sha256": hashlib.sha256(bundle_bytes).hexdigest()}
                == verified_files["report.fab"], "report bundle changed while capturing its verification input")
        accepted = execute(["report", str(bundle), "--key", key, "--checkpoint", str(checkpoint),
                            "--receipt", str(receipt), "--expect", certificate], verify=True)
        require(len(accepted) == 1 and accepted[0].get("verdict") == "verified",
                "independent report verifier did not accept")
        proof_file_snapshot(out, expected=verified_files)
        closure = inspect(bundle_bytes, source_bound=source_bound,
                          require_fragments=args.require_entry_fragments)
        require(closure["certificate_digest"] == certificate
                and closure["book"] == original_book["book_id"],
                "portable certificate identity differs from retained report")
        source_controls = reconcile_source_output(closure, selected, args.dimension)
        require(closure["migration_run_bodies"] == report["migration_runs"],
                "portable report does not retain every migration run body")
        require(closure["migration_source_witnesses"] == (report["migration_runs"] if source_bound else 0),
                "portable source witness count differs from actual replay")
        (out / "trusted-public-key.txt").write_text(key + "\n")
        record.update(status="PASS", closure=closure, independent_verifier=accepted,
                      original_source_control_comparison=source_controls,
                      trusted_public_key=key, expected_certificate=certificate, checkpoint_state=state,
                      artifact_files={**verified_files, "trusted-public-key.txt": {
                          "bytes": (out / "trusted-public-key.txt").stat().st_size,
                          "sha256": sha(out / "trusted-public-key.txt"),
                      }})
        if args.emit_public_example:
            example, emission = public_example(out, key, certificate, source_bound, verified_files=verified_files)
            record["public_example"] = example
    except Exception as error:
        record.update(status="FAIL", error=str(error))
    finally:
        record.update(finished_utc=utc(), elapsed_seconds=round(time.monotonic() - started, 3))
        if pins:
            try:
                after = {name: sha(path) for name, path in watched.items()}
                record["binary_and_input_sha256_after"] = after
                record["input_hashes_unchanged"] = after == pins
                if after != pins:
                    record.update(status="FAIL", error="input or executable bytes changed during verification")
            except OSError as error:
                record.update(status="FAIL", pin_check_error=str(error))
        if verified_files:
            try:
                after_proof = proof_file_snapshot(out)
                record["proof_files_after_verification"] = after_proof
                record["verified_proof_files_unchanged"] = after_proof == verified_files
                if after_proof != verified_files:
                    record.update(status="FAIL", error="produced proof bytes changed after native verification")
            except OSError as error:
                record.update(status="FAIL", proof_file_check_error=str(error))
        if owned:
            try:
                (out / "validation.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
            except OSError as error:
                record.update(status="FAIL", evidence_write_error=str(error))
    if record["status"] != "PASS":
        print(json.dumps(record, sort_keys=True), file=sys.stderr)
        return 1
    if args.emit_public_example:
        example = record["public_example"]
        print("BEGIN FA_PUBLIC_PROOF_MANIFEST_V1")
        print(json.dumps(example, sort_keys=True, indent=2))
        print("END FA_PUBLIC_PROOF_MANIFEST_V1")
        for name, encoded in emission:
            print("BEGIN FA_PUBLIC_PROOF_GZIP_BASE64 " + name)
            for start in range(0, len(encoded), 76):
                print(encoded[start:start + 76])
            print("END FA_PUBLIC_PROOF_GZIP_BASE64 " + name)
    print(json.dumps({"status": "PASS", "output": str(out), "elapsed_seconds": record["elapsed_seconds"],
                      "dimension": args.dimension, "value": selected[args.dimension],
                      "source_bound": source_bound,
                      "original_source_control_comparison": record["original_source_control_comparison"],
                      "native_input_count": record["closure"]["native_input_count"],
                      "migration_source_witnesses": record["closure"]["migration_source_witnesses"],
                      "artifact_files": record["artifact_files"],
                      "binary_sha256": {"fa": pins["fa"], "fa_verify": pins["fa_verify"]}}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
