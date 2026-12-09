"""Portable selection and source-control contracts using a real public bundle.

The committed university bundle was produced by an actual native replay. These
tests inspect its framing and compare its output with an independent Decimal
fold of the original CSV. They do not execute fa-verify and do not establish a
new native or cryptographic PASS. Synthetic metadata below is protocol-test
input, never an authenticated report.
"""

from collections import defaultdict
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import base64
import csv
import datetime as dt
from decimal import Decimal
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import public_ledger as ledger
import public_ledger_portable_proof as portable
from plaintext_oracle import CSV_COLUMNS


def nonzero(cells):
    return {key: amount for key, amount in cells.items() if amount}


class AdsRecipientTests(unittest.TestCase):
    def test_recipient_snapshot_supplies_identical_private_bytes_to_both_readers(self):
        for command, names in [("ads", portable.ADS_PUBLIC_FILES), ("saft", portable.SAFT_PUBLIC_FILES)]:
            with self.subTest(command=command), tempfile.TemporaryDirectory() as tmp:
                received = Path(tmp)
                original = {name: (name + "\n").encode() for name in names}
                for name, data in original.items():
                    (received / name).write_bytes(data)
                (received / "unrelated").write_bytes(b"outside the audit format")
                changed = names[-1]
                with self.assertRaisesRegex(ValueError, "changed since submission"):
                    with portable.audit_package(received, command) as snapshot:
                        self.assertNotEqual(snapshot.directory, received)
                        self.assertEqual(set(snapshot.directory.iterdir()), {snapshot.directory / name for name in names})
                        self.assertEqual(snapshot.submitted, {name: {"bytes": len(data),
                            "sha256": hashlib.sha256(data).hexdigest()} for name, data in original.items()})
                        native_input = (snapshot.directory / changed).read_bytes()
                        (received / changed).write_bytes(b"changed between observations")
                        source_comparison_input = (snapshot.directory / changed).read_bytes()
                        self.assertEqual(native_input, original[changed])
                        self.assertEqual(source_comparison_input, native_input)
                self.assertFalse(snapshot.directory.exists())

    def test_recipient_snapshot_rejects_symlinks_and_special_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            received = root / "package"
            received.mkdir()
            for name in portable.SAFT_PUBLIC_FILES:
                (received / name).write_text("test", encoding="utf-8")
            alias = root / "alias"
            alias.symlink_to(received, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "directory"):
                with portable.audit_package(alias, "saft"):
                    self.fail("directory link admitted")
            member = received / "SAF-T.xml"
            member.rename(root / "saved")
            member.symlink_to(root / "saved")
            with self.assertRaisesRegex(ValueError, "regular file"):
                with portable.audit_package(received, "saft"):
                    self.fail("member link admitted")
            member.unlink()
            if hasattr(os, "mkfifo"):
                os.mkfifo(member)
                with self.assertRaisesRegex(ValueError, "regular file"):
                    with portable.audit_package(received, "saft"):
                        self.fail("FIFO admitted")

    def test_v4_gl_reader_matches_the_escaped_source_group(self):
        source_key = "OK:20400:2024:10:ACTUALS:fund\\local:class|01"
        shown_label = portable.SOURCE_SYSTEM + r":OK:20400:2024:10:ACTUALS:fund\\local:class\p01"
        journal_id = "a" * 32
        prepared = {"runs": [{"entry_ids": [source_key]}]}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            detail = directory / "GL_Detail.txt"
            (directory / "ADS_Coordinate_Certificate.toml").write_text(
                'format = "aicpa_ads_gl_v4"\ndimension_encoding = "fa-dimension-ids-v1"\n', encoding="utf-8")
            detail.write_text("|".join(ledger.ADS_GL_COLUMNS) + "\n"
                              + f"{journal_id}|1|2024-04-30|52|12|101000|D|1.00|USD|2|Source|{shown_label}|\\N|\n",
                              encoding="utf-8")
            rows = list(portable.exported_rows(detail, "ads"))
            self.assertEqual(portable.audit_source_entries(prepared, rows, escaped=True), {source_key: (journal_id, 52)})
            with self.assertRaisesRegex(ValueError, "migration label .*outside"):
                portable.audit_source_entries(prepared, rows, escaped=False)
            with self.assertRaisesRegex(ValueError, "across journal entries or sequences"):
                portable.audit_source_entries(prepared, rows + [dict(rows[0], recorded_seq="53")], escaped=True)

    def test_saft_source_labels_resolve_in_the_signed_namespace(self):
        source_key = "OK:20400:2024:10:ACTUALS:research&care"
        identity = "123456789abcdef0" * 2
        tx = (f"<Transaction><TransactionID>{identity}</TransactionID><RecordedSeq>52</RecordedSeq>"
              f"<MigratedFrom>{portable.SOURCE_SYSTEM}:{source_key.replace('&', '&amp;')}</MigratedFrom></Transaction>")

        def read(contents, namespace="urn:OECD:StandardAuditFile-Taxation/2.00"):
            xml = (f'<AuditFile xmlns="{namespace}"><GeneralLedgerEntries>{contents}'
                   '</GeneralLedgerEntries></AuditFile>').encode()
            prepared = {"runs": [{"entry_ids": [source_key]}]}
            return portable.audit_source_entries(prepared, portable.saft_transactions(xml), escaped=False)

        self.assertEqual(read(tx), {source_key: (identity, 52)})
        with self.assertRaisesRegex(ValueError, "repeats a transaction"):
            read(tx + tx)
        with self.assertRaisesRegex(ValueError, "migration label .*outside"):
            read(tx.replace("research&amp;care", "another-group"))
        with self.assertRaisesRegex(ValueError, "expected one SAF-T general ledger"):
            read(tx, "urn:other")
        with self.assertRaisesRegex(ValueError, "expected one SAF-T transaction RecordedSeq"):
            read(tx.replace("<RecordedSeq>52</RecordedSeq>", ""))
        with self.assertRaisesRegex(ValueError, "unexpected declaration"):
            list(portable.saft_transactions(b'<!DOCTYPE AuditFile><AuditFile/>'))

    def test_saft_recipient_requires_the_signed_format_dimensions_and_requested_checkpoint(self):
        scope = {"account_scope": None, "effective_through": "2024-06-30", "checkpoint_oid": "b" * 64}
        selection = {**scope, "through_seq": 52}
        extract = {"check": "saft_extract", "result": "pass", "detail": {
            "entries": 2, "rows": 4, "dimension_rows": 4, "known_at_seq": 52,
            "account_scope": None, "effective_through": scope["effective_through"],
        }}
        recipient = {"check": "recipient_selection", "result": "pass", "detail": scope}
        report = {"tool": "fa-verify", "command": "saft", "verdict": "verified", "checks": [extract, recipient]}
        self.assertEqual(ledger.require_audit_recipient_proof(report, 4, selection=selection, command="saft"),
                         extract["detail"])
        with self.assertRaises(ledger.ReplayError):
            ledger.require_audit_recipient_proof(report, 4, selection=selection, command="ads")
        for changed in ({"through_seq": 53}, {"effective_through": "2024-05-31"}, {"checkpoint_oid": "c" * 64}):
            with self.subTest(changed=changed), self.assertRaises(ledger.ReplayError):
                ledger.require_audit_recipient_proof(report, 4, selection={**selection, **changed}, command="saft")

    def test_balance_reader_collects_each_source_witness_once_across_cells(self):
        # Framing exercises the projection after native authentication.
        def blob(body):
            return struct.pack("<I", len(body)) + body

        checkpoint = b"b" * 32 + struct.pack("<QQ", 7, 2) + b"r" * 32
        envelopes = struct.pack("<I", 2) + blob(b"first") + blob(b"second")
        records = (struct.pack("<I", 2) + struct.pack("<QI", 0, 1) + blob(b"record 0")
                   + struct.pack("<QI", 1, 2) + blob(b"record 1"))
        prefix = blob(b"fa:acc-prefix-proof:v1") + checkpoint + envelopes

        def balance(witness_index, witness):
            proof = (blob(b"fa:acc-balance-proof:v4") + checkpoint + bytes(53) + envelopes + records
                     + struct.pack("<IIQ", 0, 1, witness_index) + blob(witness))
            return blob(b"fa:register-fold:v2") + struct.pack("<H", 2) + blob(proof)

        first = balance(0, b"run A")
        second = balance(1, b"run B")
        cells = portable.Reader(struct.pack("<II", 0, 3) + first + second + first)
        self.assertEqual(portable.ads_migration_witnesses(cells, prefix, 2),
                         ([(1, b"record 0"), (2, b"record 1")], [b"run A", b"run B"]))


class HouseAuditExportTests(unittest.TestCase):
    def setUp(self):
        self.identity = "12" * 16
        self.entries = {"house:batch": (self.identity, 37)}
        self.expected = {"source_system": "house", "entry_count": 1, "leg_count": 2}
        self.memo = "published|line\\item"
        normalized = io.StringIO(newline="")
        writer = csv.writer(normalized)
        writer.writerow(["entry_id", "effective_date", "account_code", "side", "amount",
                         "currency", "description", "memo"])
        for code, side in (("travel", "D"), ("offset", "C")):
            writer.writerow(["batch", "2026-06-30", code, side, "4.25", "USD", "Office & travel", self.memo])
        self.normalized = normalized.getvalue().encode()

    def test_dimensionless_ads_preserves_the_original_memo_and_signed_entry(self):
        from house_disbursements_replay import live

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "ADS_Coordinate_Certificate.toml").write_text('format = "aicpa_ads_gl_v4"\n')
            detail = directory / "GL_Detail.txt"
            header = "|".join(ledger.ADS_GL_COLUMNS[:-1]) + "\n"
            data = "".join(f"{self.identity}|{n}|2026-06-30|37|12|{code}|{side}|4.25|USD|2|Office & travel|"
                           + r"house:batch|published\pline\\item" + "\n"
                           for n, (code, side) in enumerate((("travel", "D"), ("offset", "C")), 1))

            def compare(text):
                detail.write_text(header + text, encoding="utf-8")
                return portable.house_audit_export(directory, "ads", self.normalized, self.expected, self.entries, {})

            self.assertEqual(compare(data), {"entries": 1, "legs": 2})
            for before, after in (("published", "amended"), (self.identity, "43" * 16), ("|37|", "|38|")):
                with self.subTest(after=after), self.assertRaises(live.CheckError):
                    compare(data.replace(before, after))
            with self.assertRaisesRegex(ledger.ReplayError, "does not declare native dimension"):
                list(ledger.exported_rows(detail, "ads"))

    def test_saft_reconciles_visible_lines_and_source_text_even_when_money_balances(self):
        from house_disbursements_replay import live

        xml = (f'<AuditFile xmlns="urn:OECD:StandardAuditFile-Taxation/2.00"><Header>'
               f'<DefaultCurrencyCode>USD</DefaultCurrencyCode><DefaultCurrencyScale>2</DefaultCurrencyScale>'
               f'</Header><GeneralLedgerEntries><Transaction><TransactionID>{self.identity}</TransactionID>'
               f'<RecordedSeq>37</RecordedSeq><EntryClass>12</EntryClass><TransactionDate>2026-06-30</TransactionDate>'
               f'<Description>Office &amp; travel</Description><MigratedFrom>house:batch</MigratedFrom>')
        for n, account, amount in ((1, "travel", "DebitAmount"), (2, "offset", "CreditAmount")):
            xml += (f'<Line><RecordID>{n}</RecordID><AccountID>{account}</AccountID><{amount}>4.25</{amount}>'
                    f'<CurrencyCode>USD</CurrencyCode><Memo>{self.memo}</Memo></Line>')
        xml += '</Transaction></GeneralLedgerEntries></AuditFile>'
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)

            def compare(text):
                data = text.encode()
                (directory / "SAF-T.xml").write_bytes(data)
                files = {"SAF-T.xml": {"sha256": hashlib.sha256(data).hexdigest()}}
                return portable.house_audit_export(directory, "saft", self.normalized, self.expected, self.entries, files)

            self.assertEqual(compare(xml), {"entries": 1, "legs": 2})
            for before, after in (("4.25", "4.26"), (self.memo, "changed"), ("house:batch", "house:other"),
                                  ("Office &amp; travel", "Other description"), (self.identity, "43" * 16)):
                with self.subTest(after=after), self.assertRaises(live.CheckError):
                    compare(xml.replace(before, after))


def full_detail_proposal(index, date, period, source, postings, *, source_memos=False):
    # Clear posting fields with opaque text frames. Separate native tests
    # authenticate the source proposals before inspecting their fields.
    def blob(value):
        return struct.pack("<I", len(value)) + value

    day = (dt.date.fromisoformat(date) - dt.date(1970, 1, 1)).days
    sealed = bytes(32 + 1 + 24) + blob(b"opaque")
    legs = bytearray()
    for account, cents, dimensions in postings:
        legs.extend(struct.pack("<B16sI", cents < 0, account, 0))
        legs.extend(abs(cents).to_bytes(16, "little", signed=True))
        legs.extend(struct.pack("<BI", 0, len(dimensions)))
        for kind, vid in dimensions:
            legs.extend(struct.pack("<I16s", kind, vid))
        legs.extend(b"\x01" + sealed if source_memos else b"\x00")
        legs.extend(bytes(4))
    key = f"legacy-full-detail:v1:{index}".encode("ascii")
    prefix = (struct.pack("<HH32sHiBi", 1, 1, bytes(32), 12, day, 1, day) + sealed
              + b"\x01" + blob(b"fiscal") + blob(period.encode()) + struct.pack("<I", len(postings)))
    debits = sum(cents for _, cents, _ in postings if cents > 0)
    credits = -sum(cents for _, cents, _ in postings if cents < 0)
    totals = (struct.pack("<BII", 0, 1, 0) + debits.to_bytes(16, "little", signed=True)
              + credits.to_bytes(16, "little", signed=True))
    wire = prefix + legs + totals + b"\x00" + blob(key) + b"\x02" + bytes(16) + blob(source.encode())
    return portable.SourcePosting((index + 1).to_bytes(16, "little"), 28 + index, len(wire), wire)


class HousePostingTests(unittest.TestCase):
    source = "house-source"
    expense = b"e" * 16
    offset = b"o" * 16
    accounts = {expense.hex(): "expense", offset.hex(): "offset"}

    @classmethod
    def proposal(cls, index, date, amount):
        legs = [(cls.expense, amount, ()), (cls.offset, -amount, ())]
        return full_detail_proposal(index, date, "FY2026-P04", cls.source, legs, source_memos=True)

    def setUp(self):
        self.rows = [["first", "2026-04-01", "expense", "D", "100.00", "USD"],
                     ["first", "2026-04-01", "offset", "C", "100.00", "USD"],
                     ["second", "2026-04-02", "expense", "D", "200.00", "USD"],
                     ["second", "2026-04-02", "offset", "C", "200.00", "USD"]]
        self.proposals = [self.proposal(0, "2026-04-01", 10_000), self.proposal(1, "2026-04-02", 20_000)]

    def normalized_csv(self):
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(["entry_id", "effective_date", "account_code", "side", "amount", "currency", "description", "memo"])
        writer.writerows([*row, f"Published expenditure {row[0]}", "Source observation"] for row in self.rows)
        return stream.getvalue().encode()

    def compare(self, *, proposals=None, source=None):
        return portable.reconcile_house_postings(
            self.proposals if proposals is None else proposals, self.accounts,
            self.normalized_csv(), self.source if source is None else source,
        )

    def test_source_keys_match_entries_independently_of_their_recorded_order(self):
        counts, entries = self.compare(proposals=self.proposals[::-1])
        self.assertEqual(counts, {"entries": 2, "legs": 4})
        self.assertEqual(entries, {"house-source:first": (f"{1:032x}", 28), "house-source:second": (f"{2:032x}", 29)})

    def test_same_stock_debits_and_credits_can_hide_different_individual_postings(self):
        for row, changed in zip(self.rows, ("100.01", "100.01", "199.99", "199.99"), strict=True):
            row[4] = changed
        self.assertEqual(sum(Decimal(row[4]) for row in self.rows if row[3] == "D"), 300)
        self.assertEqual(sum(Decimal(row[4]) for row in self.rows if row[3] == "C"), 300)
        with self.assertRaisesRegex(ValueError, "ordered posting legs differ"):
            self.compare()

    def test_effective_date_and_ordered_source_positions_are_checked(self):
        self.rows[0], self.rows[1] = self.rows[1], self.rows[0]
        with self.assertRaisesRegex(ValueError, "ordered posting legs differ"):
            self.compare()
        self.rows[0], self.rows[1] = self.rows[1], self.rows[0]
        self.rows[0][1] = self.rows[1][1] = "2026-04-03"
        with self.assertRaisesRegex(ValueError, "effective date or period differs"):
            self.compare()

    def test_missing_repeated_and_other_source_groups_are_refused(self):
        with self.assertRaisesRegex(ValueError, "group census differs"):
            self.compare(proposals=self.proposals[:1])
        with self.assertRaisesRegex(ValueError, "repeats or is outside"):
            self.compare(proposals=self.proposals[:1] * 2)
        with self.assertRaisesRegex(ValueError, "another source system"):
            self.compare(source="different-office")

    def check_journal(self, *, metadata=None, first_row=None):
        normalized = self.normalized_csv()
        counts, recorded = self.compare()
        expected = {"entry_count": counts["entries"], "leg_count": counts["legs"], "source_system": self.source}
        coordinate = {"book": "Published expenditure analysis", "base": "USD@2", "effective_through": "2026-06-30",
                      "known_at": "32", "entries": "2", "content_digest": "a" * 64, "certificate_digest": "b" * 64}
        coordinate.update(metadata or {})
        stream = io.StringIO(newline="")
        stream.write("# fa_csv_gl_v1|" + "|".join(f"{key}={value}" for key, value in coordinate.items()) + "\n")
        stream.write("# fa_account|expense|Expenses|Expense|D\n# fa_account|offset|Offset|Equity|C\n")
        writer = csv.DictWriter(stream, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for index, row in enumerate(csv.DictReader(io.StringIO(normalized.decode()))):
            source_id = row["entry_id"]
            row.update(entry_id=f"{index // 2 + 1:032x}", line_no=str(index % 2 + 1),
                       recorded_seq=str(28 + index // 2), entry_class="12", unit_scale="2",
                       migrated_from=f"{self.source}:{source_id}")
            if index == 0:
                row.update(first_row or {})
            writer.writerow(row)
        content = stream.getvalue().encode()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "native.csv"
            path.write_bytes(content)
            receipt = portable.verify_house_journal(ledger.RuntimeFile.capture(path), normalized, expected, recorded,
                                                    known_at=32, cutoff=dt.date(2026, 6, 30))
        self.assertEqual(receipt, {"entries": 2, "legs": 4, "sha256": hashlib.sha256(content).hexdigest()})

    def test_journal_receipt_binds_the_exact_file(self):
        self.check_journal()

    def test_journal_rejects_a_different_coordinate_with_identical_postings(self):
        for field, value in (("known_at", "33"), ("effective_through", "2026-07-01"),
                             ("base", "USD@3"), ("entries", "3")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "journal coordinate differs"):
                self.check_journal(metadata={field: value})

    def test_journal_rejects_different_recorded_identities_or_source_text(self):
        for field, value in (("recorded_seq", "27"), ("entry_id", f"{3:032x}")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "Entry VID or recorded sequence"):
                self.check_journal(first_row={field: value})
        for field, value in (("memo", "Different source"), ("description", "A different expense"), ("line_no", "2")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "changed dated source legs or provenance"):
                self.check_journal(first_row={field: value})


class OmesPostingTests(unittest.TestCase):
    def setUp(self):
        self.accounts = {"101000": b"a" * 16, "209900": b"b" * 16}
        first, second, fund = bytes(range(16)), bytes(range(16, 32)), bytes(range(32, 48))
        self.dimensions = {"department": {"D1": {"dimension": 3, "value": first[::-1].hex()},
                                          "D2": {"dimension": 3, "value": second[::-1].hex()}},
                           "fund": {"F1": {"dimension": 7, "value": fund[::-1].hex()}}}
        self.manifest = {"runs": [], "row_mapping": []}
        self.imports = []
        self.postings = {}
        for index, (department, vid, amount) in enumerate((("D1", first, 100), ("D2", second, 200))):
            run = f"run-00{index}"
            entry = f"OK:20400:2024:10:ACTUALS:F1-class{index}"
            commit = bytes([index]) * 32
            self.manifest["runs"].append({"name": run, "entry_ids": [entry]})
            self.imports.append({"run": run, "document_commit": commit.hex()})
            self.manifest["row_mapping"].extend([
                {"run": run, "entry_id": entry, "leg": 1, "account": "101000", "cents": amount,
                 "department": department, "dimensions": {"department": department, "fund": "F1"}},
                {"run": run, "entry_id": entry, "leg": 2, "account": "209900", "cents": -amount,
                 "department": None, "dimensions": {}},
            ])
            native_legs = [(b"a" * 16, amount, ((3, vid), (7, fund))), (b"b" * 16, -amount, ())]
            self.postings[commit] = [full_detail_proposal(0, "2024-04-30", "FY2024-P10", portable.SOURCE_SYSTEM, native_legs)]

    def compare(self):
        return portable.reconcile_omes_postings(self.manifest, self.imports, self.postings, self.accounts, self.dimensions)

    def test_postings_can_share_an_ordinal_in_distinct_signed_imports(self):
        self.assertEqual(self.compare(), {"entries": 2, "legs": 4, "tagged_legs": 2})

    def test_exchanging_runs_preserves_book_totals_and_fails_the_posting_check(self):
        first, second = self.postings
        self.postings[first], self.postings[second] = self.postings[second], self.postings[first]
        with self.assertRaisesRegex(ValueError, "ordered posting legs differ"):
            self.compare()

    def test_identical_postings_in_one_commit_retain_their_original_source_identities(self):
        first_run, second_run = self.manifest["runs"]
        first_id, second_id = first_run["entry_ids"] + second_run["entry_ids"]
        commit = next(iter(self.postings))
        first = self.postings[commit][0]
        first_legs = self.manifest["row_mapping"][:2]
        self.manifest["row_mapping"] = first_legs + [dict(row, entry_id=second_id) for row in first_legs]
        first_run["entry_ids"].append(second_id)
        self.manifest["runs"] = [first_run]
        second = full_detail_proposal(1, "2024-04-30", "FY2024-P10", portable.SOURCE_SYSTEM, [
            (self.accounts["101000"], 100, ((3, bytes(range(16))), (7, bytes(range(32, 48))))),
            (self.accounts["209900"], -100, ()),
        ])
        second = portable.SourcePosting(second.entry_vid, first.recorded_at, second.proposal_len, second.payload)
        posted = {commit: [second, first]}
        displayed = {first_id: (first.entry_vid[::-1].hex(), first.recorded_at),
                     second_id: (second.entry_vid[::-1].hex(), second.recorded_at)}

        def check(display):
            return portable.reconcile_omes_postings(self.manifest, self.imports[:1], posted, self.accounts,
                                                    self.dimensions, displayed_entries=display)

        self.assertEqual(check(displayed), {"entries": 2, "legs": 4, "tagged_legs": 2})
        with self.assertRaisesRegex(ValueError, "journal ID or recorded sequence"):
            check({first_id: displayed[second_id], second_id: displayed[first_id]})

    def test_replacing_one_chartfield_preserves_amounts_and_fails_the_posting_check(self):
        row = self.manifest["row_mapping"][0]
        row["department"] = row["dimensions"]["department"] = "D2"
        with self.assertRaisesRegex(ValueError, "ordered posting legs differ"):
            self.compare()

    def test_missing_import_cannot_be_hidden_by_the_other_run(self):
        postings = self.postings.copy()
        self.postings = {next(iter(postings)): [proposal for run in postings.values() for proposal in run]}
        with self.assertRaisesRegex(ValueError, "differ from the selected source imports"):
            self.compare()


class PortableSelectionTests(unittest.TestCase):
    @staticmethod
    def row(dimension, code):
        return {
            dimension: code, "period": "FY2024-P12",
            "certificate_oid": hashlib.sha256(f"protocol fixture:{dimension}:{code}".encode()).hexdigest(),
            "account_nets": {"101000": 100},
            "gross_cents": {"101000:debit": 150, "101000:credit": 50},
        }

    def report(self, dimension="project", codes=("007", "7", "Alpha", "alpha")):
        return {
            "dimension_certificates": {dimension: [self.row(dimension, code) for code in codes]},
            "dimension_value_counts": {dimension: len(codes)},
        }

    def test_canonical_bound_and_unbound_modes_inherit_and_accept_only_matching_requests(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                retained = {"bind_source": True} if enabled else {}
                report = {"bind_source": enabled}
                for requested in (None, enabled):
                    self.assertEqual(portable.source_binding_mode(report, retained, requested),
                                     (enabled, "canonical_recovery_pins"))
                with self.assertRaisesRegex(ValueError, "differs from the completed replay"):
                    portable.source_binding_mode(report, retained, not enabled)

    def test_binding_contract_contradictions_and_noncanonical_pins_refuse(self):
        for report, retained in (
            ({"bind_source": True}, {}), ({"bind_source": False}, {"bind_source": True}),
            ({}, {"bind_source": True}), ({"bind_source": 1}, {"bind_source": True}),
            ({"bind_source": "true"}, {"bind_source": True}),
            ({"bind_source": False}, {"bind_source": False}),
            ({"bind_source": True}, {"bind_source": 1}),
        ):
            with self.subTest(report=report, retained=retained):
                with self.assertRaises(ValueError):
                    portable.source_binding_mode(report, retained, None)

    def test_legacy_companion_binding_requires_explicit_selection_without_rewriting_metadata(self):
        report, retained = {}, {"format": "fa-public-ledger-recovery-v1"}
        self.assertEqual(portable.source_binding_mode(report, retained, True),
                         (True, "legacy_explicit_selection"))
        self.assertEqual(portable.source_binding_mode(report, retained, False),
                         (False, "legacy_explicit_selection"))
        self.assertEqual(portable.source_binding_mode(report, retained, None),
                         (False, "legacy_unbound_default"))
        self.assertEqual(report, {})
        self.assertEqual(retained, {"format": "fa-public-ledger-recovery-v1"})

    def test_exact_dimension_selection_preserves_leading_zeroes_and_case(self):
        report = self.report()
        self.assertEqual(portable.select_dimension_report(report, "project", None)["project"], "007")
        for code in ("007", "7", "Alpha", "alpha"):
            with self.subTest(code=code):
                selected = portable.select_dimension_report(report, "project", code)
                self.assertEqual(selected["project"], code)
                self.assertEqual(selected["certificate_oid"], self.row("project", code)["certificate_oid"])
        for code in ("07", "ALPHA", " Alpha", "alpha ", 7):
            with self.subTest(code=code):
                with self.assertRaises(ValueError):
                    portable.select_dimension_report(report, "project", code)

    def test_empty_or_missing_project_population_never_falls_back_to_department(self):
        report = self.report("department", ("1000001",))
        for present in (False, True):
            with self.subTest(present=present):
                if present:
                    report["dimension_certificates"]["project"] = []
                    report["dimension_value_counts"]["project"] = 0
                with self.assertRaisesRegex(ValueError, "no retained project reports"):
                    portable.select_dimension_report(report, "project", None)
        with self.assertRaisesRegex(ValueError, "unsupported source dimension"):
            portable.select_dimension_report(report, "imagined_dimension", None)

    def test_duplicate_codes_and_incorrect_or_boolean_population_counts_refuse(self):
        for change in ("duplicate", "missing_count", "wrong_count", "boolean_count"):
            with self.subTest(change=change):
                report = self.report("fund", ("01000", "02000"))
                if change == "duplicate":
                    report["dimension_certificates"]["fund"][1]["fund"] = "01000"
                elif change == "missing_count":
                    report["dimension_value_counts"].pop("fund")
                else:
                    report["dimension_value_counts"]["fund"] = True if change == "boolean_count" else 1
                with self.assertRaises(ValueError):
                    portable.select_dimension_report(report, "fund", None)

    def test_malformed_retained_report_metadata_refuses_before_a_certificate_is_selected(self):
        for change in ("nonobject", "blank_code", "padded_code", "numeric_code", "certificate",
                       "uppercase_certificate", "period", "float_net", "boolean_net", "negative_gross"):
            with self.subTest(change=change):
                report = self.report("fund", ("01000",))
                row = report["dimension_certificates"]["fund"][0]
                if change == "nonobject":
                    report["dimension_certificates"]["fund"][0] = []
                elif change in ("blank_code", "padded_code", "numeric_code"):
                    row["fund"] = {"blank_code": "", "padded_code": " 01000", "numeric_code": 1000}[change]
                elif change in ("certificate", "uppercase_certificate"):
                    row["certificate_oid"] = "invalid" if change == "certificate" else "A" * 64
                elif change == "period":
                    row["period"] = "FY24-P12"
                elif change == "negative_gross":
                    row["gross_cents"]["101000:debit"] = -1
                else:
                    row["account_nets"]["101000"] = 1.5 if change == "float_net" else True
                with self.assertRaises(ValueError):
                    portable.select_dimension_report(report, "fund", None)


class OriginalBookAdmissionTests(unittest.TestCase):
    """No native command is run by these identity-admission regressions."""

    def setUp(self):
        self.original = {"book_id": "a" * 32, "base_unit": "USD", "calendar": "fiscal", "entities": []}
        self.report = {"recovery": {"book_id": self.original["book_id"], "attempt": "attempts/000002"}}

    def test_original_book_identity_matches_the_report_and_exact_native_scope(self):
        actual = {**self.original, "head": 300, "name": "a descriptive label"}
        self.assertEqual(portable.original_book_identity(self.original, self.report, native=actual), self.original)
        for field, value in (("book_id", "b" * 32), ("base_unit", "EUR"),
                             ("calendar", "a-different-calendar"), ("entities", ["foreign"])):
            with self.subTest(field=field):
                changed = {**actual, field: value}
                with self.assertRaisesRegex(ValueError, "original recovery book"):
                    portable.original_book_identity(self.original, self.report, native=changed)
        changed_report = {"recovery": {"book_id": "b" * 32}}
        with self.assertRaisesRegex(ValueError, "completed report book identity differs"):
            portable.original_book_identity(self.original, changed_report)

    def test_incomplete_or_noncanonical_original_book_facts_refuse(self):
        cases = [
            {key: value for key, value in self.original.items() if key != "calendar"},
            {**self.original, "unexpected": True}, {**self.original, "book_id": "A" * 32},
            {**self.original, "base_unit": "EUR"}, {**self.original, "entities": ["foreign"]},
            {**self.original, "calendar": None}, {**self.original, "calendar": " fiscal"},
        ]
        for changed in cases:
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):
                    portable.original_book_identity(changed, self.report)

    def test_changed_completion_report_cannot_adopt_another_book_before_any_native_command(self):
        def fact(value):
            canonical = (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()
            return json.dumps({"sha256": hashlib.sha256(canonical).hexdigest(), "value": value})

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run, output = root / "run", root / "proof"
            (run / "recovery").mkdir(parents=True)
            (run / "report.json").write_text(json.dumps({"status": "PASS", "recovery": {"book_id": "b" * 32}}))
            (run / "recovery/pins.json").write_text(fact({"format": "fa-public-ledger-recovery-v1"}))
            (run / "recovery/book.json").write_text(fact(self.original))
            before = {path.relative_to(run): path.read_bytes() for path in run.rglob("*") if path.is_file()}
            with mock.patch.object(portable.subprocess, "run") as execute, \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
                result = portable.main(["--run", str(run), "--out", str(output),
                                        "--fa", "/unobserved-fa", "--fa-verify", "/unobserved-verifier"])
            self.assertEqual(result, 1)
            self.assertIn("completed report book identity differs", errors.getvalue())
            execute.assert_not_called()
            self.assertFalse(output.exists())
            self.assertEqual({path.relative_to(run): path.read_bytes()
                              for path in run.rglob("*") if path.is_file()}, before)


class PinnedUniversityProofParsingTests(unittest.TestCase):
    """Actual committed wire and independent source arithmetic; no verifier run."""

    # Exact document commitments from standalone fa-verify doc-commit --kind 18.
    UNIVERSITY_COMMIT = "e66d940da02449b185539ecadf94e4fd2feb9e315e5aad653bc9315b2d580f8c"
    MUSEUM_COMMIT = "82f11adf676287465bf73255afab0e6d35e705eee4e4edad40da1b8e5e9474b7"

    @classmethod
    def setUpClass(cls):
        example = ROOT / "examples/public_ledger/university_source_bound"
        cls.public = json.loads((example / "manifest.json").read_text())
        packed = (example / "report.fab.gz").read_bytes()
        specification = next(value for value in cls.public["files"] if value["name"] == "report.fab")
        assert hashlib.sha256(packed).hexdigest() == specification["gzip_sha256"]
        cls.bundle = gzip.decompress(packed)
        assert len(cls.bundle) == specification["bytes"]
        assert hashlib.sha256(cls.bundle).hexdigest() == specification["sha256"]
        raw = (ROOT / "crates/fa-oracles/fixtures/public_ledger/omes-fy2024-q4-66000.csv").read_bytes()
        assert hashlib.sha256(raw).hexdigest() == cls.public["source"]["fixture_sha256"]
        rows = list(csv.DictReader(io.StringIO(raw.decode("cp1252"), newline="")))
        assert len(rows) == 1055
        cls.periods = ("FY2024-P10", "FY2024-P11", "FY2024-P12")
        activity = {period: {} for period in cls.periods}
        departments, monetary_rows = set(), 0
        for row in rows:
            assert row["BUSINESS_UNIT"] == "66000" and row["LEDGER"] == "ACTUALS"
            assert row["FISCAL_YEAR"] == "2024"
            period = f"FY2024-P{int(row['ACCOUNTING_PERIOD']):02}"
            assert period in activity
            amount = Decimal(row["SUM(L.POSTED_TOTAL_AMT)"]) * Decimal(100)
            assert amount.is_finite() and amount == amount.to_integral_value()
            cents = int(amount)
            monetary_rows += cents != 0
            code, account = row["DEPTID"].strip(), row["ACCOUNT"]
            if code:
                departments.add(code)
            cells = activity[period].setdefault(code, {"account_nets": {}, "gross_cents": {}})
            cells["account_nets"][account] = cells["account_nets"].get(account, 0) + cents
            if cents:
                key = account + (":debit" if cents > 0 else ":credit")
                cells["gross_cents"][key] = cells["gross_cents"].get(key, 0) + abs(cents)
        assert monetary_rows == 1051
        cls.manifest = {
            "format": "fa-public-ledger-replay-v1", "agency": "66000",
            "source_sha256": cls.public["source"]["statewide_csv_sha256"],
            "source_rows": len(rows), "monetary_rows": monetary_rows,
            "dimensions": {"department": [{"code": code} for code in sorted(departments)]},
            "dimension_activity": {"department": activity},
        }
        cls.report = {key: cls.manifest[key] for key in ("agency", "source_sha256", "source_rows", "monetary_rows")}
        cls.selected = {"department": "1000001", "period": "FY2024-P12",
                        "certificate_oid": cls.public["expected_certificate"]}
        for name in ("account_nets", "gross_cents"):
            total = defaultdict(int)
            for period in cls.periods:
                for key, amount in activity[period].get("1000001", {}).get(name, {}).items():
                    total[key] += amount
            cls.selected[name] = dict(total)
        cls.closure = portable.inspect(cls.bundle, source_bound=True, require_fragments=True)
        # Locate the actual canonical output blob without reusing Reader or
        # reconstructing a producer-shaped fixture. The short output-format
        # label is a different blob; only the actual report has a longer body.
        domain = b"fa:dimension-trial-balance:v1"
        candidates = []
        offset = cls.bundle.find(domain)
        while offset >= 0:
            if offset >= 4:
                size = struct.unpack_from("<I", cls.bundle, offset - 4)[0]
                if len(domain) < size <= len(cls.bundle) - offset:
                    candidates.append(cls.bundle[offset:offset + size])
            offset = cls.bundle.find(domain, offset + len(domain))
        assert len(candidates) == 1
        cls.output = candidates[0]

    def test_actual_university_bundle_cells_match_independent_decimal_source_fold(self):
        closure = self.closure
        self.assertEqual(closure["certificate_digest"], self.public["expected_certificate"])
        self.assertEqual(closure["dimension"], "department")
        self.assertEqual(closure["dimension_value"], "1000001")
        self.assertEqual(closure["known_at"], 270)
        self.assertEqual(closure["native_input_count"], 12)
        self.assertEqual(closure["migration_run_bodies"], 9)
        self.assertEqual(closure["migration_source_witnesses"], 9)
        self.assertEqual(closure["additive_input_labels"], [
            "MigrationRunFragment", "MigrationSource", "MigrationSourceFragment", "EntryFragment",
        ])
        decoded = portable.inspect_output(self.output)
        self.assertEqual(decoded, closure["output"])
        for name in ("account_nets", "gross_cents"):
            self.assertEqual(nonzero(decoded[name]), nonzero(self.selected[name]))
        selected = portable.original_source_control(self.manifest, self.report, self.selected, "department")
        self.assertIsNot(selected, self.selected)
        result = portable.reconcile_source_output(closure, selected, "department")
        self.assertEqual(result["status"], "PASS")  # Arithmetic comparison only.
        self.assertEqual(result["effective_through"], "2024-06-30")
        self.assertEqual(result["nonzero_cells_compared"], {
            name: len(nonzero(self.selected[name])) for name in ("account_nets", "gross_cents")
        })

    def test_recipient_recomputes_pinned_university_cells_from_the_csv(self):
        source = portable.RuntimeFile.capture(
            ROOT / "crates/fa-oracles/fixtures/public_ledger/omes-fy2024-q4-66000.csv"
        )
        selected, identity = portable.recipient_source_control(
            source, "66000", "FY2024-P12", "department", "1000001"
        )
        self.assertEqual(identity, {
            "agency": "66000", "profile": "complete_agency_selection",
            "sha256": self.public["source"]["fixture_sha256"], "rows": 1055,
        })
        for key in ("account_nets", "gross_cents"):
            self.assertEqual(nonzero(selected[key]), nonzero(self.selected[key]))
        self.assertEqual(portable.reconcile_source_output(self.closure, selected, "department")["status"], "PASS")

    def test_recipient_rejects_the_same_dimension_code_from_another_pinned_agency(self):
        source = portable.RuntimeFile.capture(
            ROOT / "crates/fa-oracles/fixtures/public_ledger/omes-fy2024-q4-20400.csv"
        )
        selected, identity = portable.recipient_source_control(
            source, "20400", "FY2024-P12", "department", "1000001"
        )
        self.assertEqual(identity["rows"], 125)
        with self.assertRaisesRegex(ValueError, "differ from the original-source control cells"):
            portable.reconcile_source_output(self.closure, selected, "department")

    def test_verified_record_projection_requires_the_selected_documents_actual_commitment(self):
        university = bytes.fromhex(self.UNIVERSITY_COMMIT)
        closure = portable.inspect(self.bundle, source_bound=True, require_fragments=True,
                                   original_documents={"original CSV": university})
        self.assertEqual(closure["original_source_citations"]["original CSV"], {
            "document_commit": self.UNIVERSITY_COMMIT, "role": "Source", "entries_citing_source": 27,
        })
        self.assertEqual(closure["output"], self.closure["output"])
        with self.assertRaisesRegex(ValueError, "0 of 27 bound Entries"):
            portable.inspect(self.bundle, source_bound=True, require_fragments=True,
                             original_documents={"original CSV": bytes.fromhex(self.MUSEUM_COMMIT)})

    def test_multiple_source_commitments_each_require_the_complete_entry_census(self):
        # The committed bundle cites both its original CSV and its preparation
        # manifest on the same native Entries.
        documents = {
            "agency CSV": bytes.fromhex(self.UNIVERSITY_COMMIT),
            "prep manifest": bytes.fromhex("4a7f53fd4717514ac03b6292a5b18955255212f4153665938d1bc06ff3e039a3"),
        }
        closure = portable.inspect(self.bundle, source_bound=True, require_fragments=True,
                                   original_documents=documents)
        self.assertEqual(closure["original_source_citations"], {
            name: {"document_commit": commit.hex(), "role": "Source", "entries_citing_source": 27}
            for name, commit in documents.items()
        })
        with self.assertRaisesRegex(ValueError, "prep manifest commitment is cited as Source by 0 of 27"):
            portable.inspect(self.bundle, source_bound=True, require_fragments=True,
                             original_documents={**documents, "prep manifest": bytes.fromhex(self.MUSEUM_COMMIT)})
        with self.assertRaisesRegex(ValueError, "expected a single native migration source witness"):
            portable.inspect(self.bundle, source_bound=True, require_fragments=True,
                             original_documents=documents, normalized_source=(documents["agency CSV"], 1051, 27))

    def test_recipient_requires_each_normalized_source_commitment_and_its_census(self):
        source = portable.RuntimeFile.capture(
            ROOT / "crates/fa-oracles/fixtures/public_ledger/omes-fy2024-q4-66000.csv"
        )
        projection = portable.inspect(
            self.bundle, source_bound=True, require_fragments=True,
            original_documents={"original CSV": bytes.fromhex(self.UNIVERSITY_COMMIT)},
        )
        witnesses = projection["normalized_source_witnesses"]
        self.assertEqual(len(witnesses), 9)
        self.assertEqual(sum(rows for _, rows, _ in witnesses), 1051)
        self.assertEqual(sum(entries for _, _, entries in witnesses), 27)
        self.assertEqual(len({commit for commit, _, _ in witnesses}), 9)

        # Protocol controls for the source check after native verification.
        # The real immutable bundle supplies the observed commitments and census.
        with mock.patch.object(portable, "csv_bytes_commit", return_value=bytes(32)) as commit:
            first, *others = witnesses
            wrong_census = [(first[0], first[1] + 1, first[2]), *others]
            for observed in (witnesses[:-1], wrong_census):
                with self.assertRaisesRegex(ValueError, "normalization or census"):
                    portable.recipient_normalization(None, source, "66000", observed, "fund-class")
            commit.assert_not_called()
            with self.assertRaisesRegex(ValueError, "normalization or census"):
                portable.recipient_normalization(None, source, "66000", witnesses, "fund-class")
            self.assertEqual(commit.call_count, 9)

    def test_stock_body_uses_the_same_authenticated_cells_as_the_dimension_wrapper(self):
        stock = b"fa:trial-balance:v1"
        offset = self.output.index(stock)
        expected = {field: value for field, value in self.closure["output"].items()
                    if field not in {"dimension", "value", "values"}}
        self.assertEqual(portable.inspect_trial_balance(self.output[offset:]), expected)
        with self.assertRaisesRegex(ValueError, "unexpected native report certificate format"):
            portable.inspect(self.bundle, source_bound=True, require_fragments=False, stock=True)

    def test_projected_source_citation_must_name_the_matching_entry_at_the_report_sequence(self):
        # Mutate only the framing input to exercise the citation join after
        # native verification. This altered wire is not an authenticated proof.
        report = portable.Reader(self.bundle)
        report.blob()
        report.take(4)
        report.blob()
        report.blob()
        prefix = portable.Reader(report.blob())
        prefix_start = report.pos - len(prefix.value)
        prefix.blob()
        prefix.take(80)
        count = prefix.number(4)
        self.assertEqual(report.number(4), count)
        for _ in range(count):
            leaf = prefix.blob()
            report.number(4)
            payload = report.blob()
            if leaf[0] == portable.SUPPLEMENTAL_EVIDENCE_LEAF:
                reference = report.pos - len(payload) + 2 + 16 + 16
                sequence = prefix_start + prefix.pos - len(leaf) + 1 + 16 + 16
                break
        else:
            self.fail("published proof has no supplemental evidence record")
        for mismatch in ("entry_digest", "late_attachment"):
            with self.subTest(mismatch=mismatch):
                altered = bytearray(self.bundle)
                if mismatch == "entry_digest":
                    altered[reference] ^= 1
                else:
                    struct.pack_into("<Q", altered, sequence, self.closure["known_at"] + 1)
                with self.assertRaisesRegex(ValueError, "26 of 27 bound Entries"):
                    portable.inspect(bytes(altered), source_bound=True, require_fragments=True,
                                     original_documents={"original CSV": bytes.fromhex(self.UNIVERSITY_COMMIT)})

    def test_equal_debit_and_credit_increase_keeps_net_but_refuses_source_gross_comparison(self):
        altered = deepcopy(self.closure)
        code = next(iter(altered["output"]["account_nets"]))
        for side in ("debit", "credit"):
            key = f"{code}:{side}"
            altered["output"]["gross_cents"][key] = altered["output"]["gross_cents"].get(key, 0) + 1
        self.assertEqual(altered["output"]["account_nets"], self.closure["output"]["account_nets"])
        with self.assertRaisesRegex(ValueError, "gross_cents differ"):
            portable.reconcile_source_output(altered, self.selected, "department")

    def test_a_matching_period_label_and_cells_cannot_hide_the_wrong_non_null_cutoff(self):
        expected = (dt.date(2024, 6, 30) - dt.date(1970, 1, 1)).days
        self.assertEqual(self.closure["output"]["effective_through"], expected)
        for day in (expected - 1, expected + 1, 0, True):
            with self.subTest(day=day):
                altered = deepcopy(self.closure)
                altered["output"]["effective_through"] = day
                with self.assertRaisesRegex(ValueError, "stock selection differs"):
                    portable.reconcile_source_output(altered, self.selected, "department")

    def test_wrong_dimension_scope_period_snapshot_or_activity_selection_refuses(self):
        for change in ("dimension", "code", "multiple_values", "outer_period", "inner_period",
                       "outer_snapshot", "inner_snapshot", "activity", "no_effective_date", "net"):
            with self.subTest(change=change):
                altered = deepcopy(self.closure)
                output = altered["output"]
                if change == "dimension":
                    altered["dimension"] = "fund"
                elif change == "code":
                    output["value"] = "01000001"
                elif change == "multiple_values":
                    output["values"].append("7999999")
                elif change in ("outer_period", "inner_period"):
                    (altered if change == "outer_period" else output)["selected" if change == "outer_period" else "periods"] = ["FY2024-P11"]
                elif change in ("outer_snapshot", "inner_snapshot"):
                    (altered if change == "outer_snapshot" else output)["known_at"] += 1
                elif change == "activity":
                    output["activity"] = True
                elif change == "no_effective_date":
                    output["effective_through"] = None
                else:
                    code = next(iter(output["account_nets"]))
                    output["account_nets"][code] += 1
                with self.assertRaises(ValueError):
                    portable.reconcile_source_output(altered, self.selected, "department")

    def test_real_bundle_and_output_truncation_and_trailing_framing_refuse(self):
        for value, decode in (
            (self.bundle, lambda wire: portable.inspect(wire, source_bound=True, require_fragments=True)),
            (self.output, portable.inspect_output),
        ):
            for position in (0, 1, 4, 24, len(value) // 2, len(value) - 1):
                with self.subTest(bytes=len(value), truncated_at=position):
                    with self.assertRaises(ValueError):
                        decode(value[:position])
            with self.assertRaisesRegex(ValueError, "trailing framing"):
                decode(value + b"unexpected")
        with self.assertRaisesRegex(ValueError, "source profile differs"):
            portable.inspect(self.bundle, source_bound=False, require_fragments=True)

    def version_two_envelope(self, registry_rows=None):
        # The pinned v1 certificate, native inputs, sources and exact output are
        # untouched. These registry bytes exercise transport framing only;
        # this fixture is deliberately NOT a new authenticated native bundle.
        rows = registry_rows if registry_rows is not None else [
            (name.encode("ascii"), b"protocol fixture: " + name.encode("ascii"))
            for name in ("account_types", "entry_classes", "units", "foundations")
        ]
        wire = bytearray(self.bundle)
        header = 4 + len(b"fa:report-bundle:v1")
        self.assertEqual(struct.unpack_from("<H", wire, header)[0], 1)
        struct.pack_into("<H", wire, header, 2)
        wire += struct.pack("<I", len(rows))
        for name, canonical in rows:
            wire += struct.pack("<I", len(name)) + name
            wire += struct.pack("<I", len(canonical)) + canonical
        return bytes(wire)

    def test_v2_registry_transport_preserves_native_certificate_and_source_comparison(self):
        wire = self.version_two_envelope()
        closure = portable.inspect(wire, source_bound=True, require_fragments=True)
        expected = {**self.closure, "bundle_major": 2, "registry_closure": [
            {"name": name, "bytes": len(b"protocol fixture: " + name.encode("ascii")),
             "sha256": hashlib.sha256(b"protocol fixture: " + name.encode("ascii")).hexdigest()}
            for name in ("account_types", "entry_classes", "units", "foundations")
        ]}
        self.assertEqual(closure, expected)
        self.assertEqual(portable.reconcile_source_output(closure, self.selected, "department"),
                         portable.reconcile_source_output(self.closure, self.selected, "department"))

    def test_v2_registry_inventory_and_framing_remain_exact(self):
        rows = [(name, b"framing only") for name in
                (b"account_types", b"entry_classes", b"units", b"foundations")]
        cases = [rows[:-1], rows + [(b"unexpected", b"extra")],
                 list(reversed(rows)), [rows[0], rows[0], *rows[2:]],
                 [*rows[:2], (b"units", b""), rows[3]],
                 [*rows[:2], (b"units", b"x" * (1024 * 1024 + 1)), rows[3]]]
        for changed in cases:
            with self.subTest(names=[row[0] for row in changed], sizes=[len(row[1]) for row in changed]):
                with self.assertRaises(ValueError):
                    portable.inspect(self.version_two_envelope(changed),
                                     source_bound=True, require_fragments=True)
        valid = self.version_two_envelope(rows)
        for malformed in (valid[:-1], valid + b"unexpected"):
            with self.assertRaises(ValueError):
                portable.inspect(malformed, source_bound=True, require_fragments=True)
        for major in (0, 3, 65535):
            wire = bytearray(valid)
            struct.pack_into("<H", wire, 4 + len(b"fa:report-bundle:v1"), major)
            with self.assertRaisesRegex(ValueError, "native dimension report bundles"):
                portable.inspect(bytes(wire), source_bound=True, require_fragments=True)

    def write_public_files(self, out):
        example = ROOT / "examples/public_ledger/university_source_bound"
        for name in portable.PUBLIC_FILES:
            raw = gzip.decompress((example / f"{name}.gz").read_bytes())
            specification = next(item for item in self.public["files"] if item["name"] == name)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), specification["sha256"])
            (out / name).write_bytes(raw)

    def test_proof_snapshot_refuses_changes_to_each_submitted_public_artifact(self):
        # This exercises the byte-stability guard only, without a mock or real
        # verifier verdict. Native acceptance remains the separate CLI step.
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            self.write_public_files(out)
            submitted = portable.proof_file_snapshot(out)
            self.assertEqual(portable.proof_file_snapshot(out, expected=submitted), submitted)
            for name in portable.PUBLIC_FILES:
                with self.subTest(name=name):
                    path = out / name
                    original = path.read_bytes()
                    changed = original[:-1] + bytes([original[-1] ^ 1])
                    self.assertEqual(len(changed), len(original))
                    path.write_bytes(changed)
                    with self.assertRaisesRegex(ValueError, "bytes submitted for native verification"):
                        portable.proof_file_snapshot(out, expected=submitted)
                    with self.assertRaisesRegex(ValueError, "native-verified proof files"):
                        portable.public_example(out, self.public["trusted_fixture_public_key"],
                                                self.public["expected_certificate"], True,
                                                verified_files=submitted)
                    path.write_bytes(original)
            self.assertEqual(portable.proof_file_snapshot(out, expected=submitted), submitted)

    def test_public_emission_compresses_exactly_the_submitted_proof_bytes_and_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            self.write_public_files(out)
            submitted = portable.proof_file_snapshot(out)
            manifest, encoded = portable.public_example(
                out, self.public["trusted_fixture_public_key"], self.public["expected_certificate"], True,
                verified_files=submitted,
            )
            self.assertEqual(manifest["status"], "READY")
            self.assertEqual({name for name, _ in encoded}, set(portable.PUBLIC_FILES))
            for item in manifest["files"]:
                packed = base64.b64decode(dict(encoded)[item["name"]], validate=True)
                raw = gzip.decompress(packed)
                self.assertEqual({"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
                                 submitted[item["name"]])
                self.assertEqual(item["bytes"], submitted[item["name"]]["bytes"])
                self.assertEqual(item["sha256"], submitted[item["name"]]["sha256"])
                self.assertEqual(item["gzip_sha256"], hashlib.sha256(packed).hexdigest())
            self.assertEqual(portable.proof_file_snapshot(out, expected=submitted), submitted)

    def test_mutable_report_cells_cannot_replace_pinned_original_source_controls(self):
        for change in ("net", "same_net_gross"):
            with self.subTest(change=change):
                selected = deepcopy(self.selected)
                code = next(iter(selected["account_nets"]))
                if change == "net":
                    selected["account_nets"][code] += 1
                else:
                    for side in ("debit", "credit"):
                        key = f"{code}:{side}"
                        selected["gross_cents"][key] = selected["gross_cents"].get(key, 0) + 1
                with self.assertRaisesRegex(ValueError, "pinned original-source controls"):
                    portable.original_source_control(self.manifest, self.report, selected, "department")

    def test_source_profile_identity_period_coverage_and_unique_value_are_required(self):
        for change in ("format", "agency", "source_sha256", "source_rows", "monetary_rows",
                       "missing_period", "extra_period", "missing_value", "duplicate_value", "bad_period"):
            with self.subTest(change=change):
                manifest, report, selected = deepcopy(self.manifest), deepcopy(self.report), deepcopy(self.selected)
                if change == "format":
                    manifest["format"] = "unknown"
                elif change in ("agency", "source_sha256", "source_rows", "monetary_rows"):
                    report[change] = "foreign" if isinstance(report[change], str) else report[change] + 1
                elif change == "missing_period":
                    manifest["dimension_activity"]["department"].pop("FY2024-P10")
                elif change == "extra_period":
                    manifest["dimension_activity"]["department"]["FY2024-P09"] = {}
                elif change == "missing_value":
                    manifest["dimensions"]["department"] = []
                elif change == "duplicate_value":
                    manifest["dimensions"]["department"].append({"code": "1000001"})
                else:
                    selected["period"] = "FY2024-P09"
                with self.assertRaises(ValueError):
                    portable.original_source_control(manifest, report, selected, "department")

    def test_original_source_control_sums_only_through_the_selected_period(self):
        selected = deepcopy(self.selected)
        selected["period"] = "FY2024-P10"
        april = self.manifest["dimension_activity"]["department"]["FY2024-P10"]["1000001"]
        selected.update(deepcopy(april))
        observed = portable.original_source_control(self.manifest, self.report, selected, "department")
        self.assertEqual(observed["account_nets"], april["account_nets"])
        self.assertEqual(observed["gross_cents"], april["gross_cents"])
        self.assertNotEqual(nonzero(observed["gross_cents"]), nonzero(self.selected["gross_cents"]))


if __name__ == "__main__":
    unittest.main()
