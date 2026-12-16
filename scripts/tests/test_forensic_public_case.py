"""Offline agent workflows. Derive controls from published cells, outside the product."""

from collections import Counter, defaultdict
import csv
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "crates/fa-oracles/data"
MAGNIFY = DATA / "blmis_magnify/rows.csv"
CASE = [sys.executable, "-B", str(ROOT / "scripts/forensic_case_run.py")]
INTAKE = [sys.executable, "-B", str(ROOT / "scripts/forensic_intake.py")]


def principal(cell):
    # The schedule gives whole dollars. A marked withdrawal carries no
    # principal movement. Reported credits are a separate column.
    if cell in {"-", "*", "* [4]"}:
        return 0
    return int(cell.strip("()").replace(",", "")) * (-100 if cell.startswith("(") else 100)


class PublicCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def event(self, argv, expected=0, *, timeout=15):
        result = subprocess.run(argv, cwd=self.root, capture_output=True, timeout=timeout, check=False)
        self.assertEqual(result.returncode, expected, (argv[:4], result.stdout[:400], result.stderr[:400]))
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        return json.loads(result.stdout)

    def test_intake_pins_renamed_exhibits_and_rejects_directory_drift(self):
        names = {"cover sheet.txt": "glantz_1za192", "Schedule B.CSV": "square_one", "03": "magnify"}
        pins = {}
        for name, case in names.items():
            raw = (DATA / f"blmis_{case}/rows.csv").read_bytes()
            (self.root / name).write_bytes(raw)
            pins[name] = hashlib.sha256(raw).hexdigest()
        report = self.event([*INTAKE, self.root])
        self.assertEqual(report["counts"]["rows"], 3489)
        self.assertEqual(report["counts"]["import_candidates"], 0)
        self.assertEqual({f["path"]: f["sha256"] for f in report["files"]}, pins)
        manifest = json.dumps(sorted(pins.items()), separators=(",", ":")).encode()
        self.assertEqual(report["manifest_sha256"], hashlib.sha256(manifest).hexdigest())
        for item in report["files"]:
            name = item["path"]
            self.assertEqual(item["kind"], "exhibit_csv")
            self.assertEqual(item["scan_argv"], [*CASE, "scan", "--exhibit-csv",
                                                 str(self.root / name), "--csv-sha256", pins[name]])
        self.assertEqual(self.event(report["read_argv"])["manifest_sha256"], report["manifest_sha256"])
        (self.root / "late arrival.csv").write_bytes(MAGNIFY.read_bytes())
        self.assertEqual(self.event(report["read_argv"], 8)["code"], "manifest_mismatch")

    def test_scan_refuses_substitution_even_when_both_exhibits_are_known(self):
        path = self.root / "selected.csv"
        path.write_bytes(MAGNIFY.read_bytes())
        command = self.event([*INTAKE, path])["files"][0]["scan_argv"]
        accepted = self.event(command)
        self.assertEqual(accepted["csv_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(accepted["source_observations"], 2364)
        # A valid but different exhibit passes the allowlist. Only the caller's pin distinguishes it.
        path.write_bytes((DATA / "blmis_square_one/rows.csv").read_bytes())
        self.assertEqual(self.event([*CASE, "scan", "--exhibit-csv", path])["source_observations"], 1050)
        refused = self.event(command, 8)
        self.assertIn("changed since intake", refused["message"])
        self.assertNotIn("accounts", refused)
        path.write_bytes(MAGNIFY.read_bytes() + b"\n")
        altered = [*command[:-1], hashlib.sha256(path.read_bytes()).hexdigest()]
        self.assertIn("must match", self.event(altered, 8)["message"])

    def test_recover_a_misspelled_selector_without_echoing_the_path(self):
        path = self.root / "review packet.csv"
        path.write_bytes(MAGNIFY.read_bytes())
        error = self.event([*CASE, "scan", "--exhibit-cvs", path], 2)
        self.assertNotIn(path.name, json.dumps(error))
        self.assertEqual(error["code"], "unknown_option")
        self.assertEqual(error["help_argv"], [*CASE, "--json", "scan", "--help"])
        help_event = self.event(error["help_argv"])
        self.assertEqual(help_event["command"], "scan")
        self.assertTrue(help_event["flags"][error["suggestion"]]["value"])
        recovered = self.event([*CASE, "scan", error["suggestion"], path])
        self.assertEqual(recovered["change_count"], 335)

    def test_follow_all_changes_and_both_sides_of_the_magnify_transfer(self):
        balances, gaps = Counter(), Counter()
        changes = defaultdict(list)
        with MAGNIFY.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        for row in rows:
            account = row["account"]
            balances[account] += sum(principal(row[key + "_literal"]) for key in
                                     ("deposits", "withdrawals", "transfers_in", "transfers_out"))
            printed = principal(row["printed_balance_literal"])
            gap = balances[account] - printed
            if gap != gaps[account]:
                changes[account].append([account, row["row_id"], gaps[account], gap, balances[account],
                                         printed, int(row["pdf_page"]), int(row["source_line"])])
                gaps[account] = gap
        expected = [item for account in sorted(changes) for item in changes[account]]
        self.assertEqual((len(rows), len(expected)), (2364, 335))
        base = [*CASE, "scan", "--exhibit-csv", MAGNIFY, "--csv-sha256",
                hashlib.sha256(MAGNIFY.read_bytes()).hexdigest()]
        selector = ["--compact", "--limit", "128"]
        for offset in range(0, len(expected), 128):
            page = self.event([*base, *selector])
            self.assertEqual(page["offset"], offset)
            self.assertEqual(page["columns"], ["account", "row_id", "previous_difference_cents",
                             "difference_cents", "source_principal_cents", "printed_principal_cents",
                             "pdf_page", "source_line"])
            self.assertEqual(page["changes"], expected[offset:offset + 128], f"page at {offset}")
            selector = page["selector_argv"].get("next_page")
        self.assertIsNone(selector)

        # The gap persists across the transfer. A changes-only view cannot identify its cause.
        for handle, before, transfer, printed in (
            ("SRC-BLM-006:1FN024:p116:l43", 281662700, -281666100, 0),
            ("SRC-BLM-006:1FN037:p122:l18", 0, 281666100, 281666100),
        ):
            source, = [row for row in rows if row["row_id"] == handle]
            detail = self.event([*base, "--row", handle])["row"]
            self.assertEqual(detail["row_id"], handle)
            self.assertEqual(detail["raw_line_sha256"], source["raw_line_sha256"])
            self.assertEqual(detail["transfer_movement_cents"], transfer)
            self.assertEqual(detail["before_cents"], before)
            self.assertEqual(detail["after_cents"], before + transfer)
            self.assertEqual(detail["difference_cents"], before + transfer - printed)
            self.assertNotIn("journal", detail)
        self.assertEqual(self.event([*base, "--row", handle + "0"], 2)["code"], "unknown_row")

    def test_omes_account_movements_reproduce_each_original_month_and_cited_leg(self):
        source = DATA / "oklahoma/source.csv"
        raw = source.read_bytes()
        lines = raw.splitlines(keepends=True)
        period_ends = {"10": "2024-04-30", "11": "2024-05-31", "12": "2024-06-30"}
        expected = defaultdict(dict)
        with (DATA / "oklahoma/source_rows.csv").open() as stream:
            positions = list(csv.DictReader(stream))
        for n, record in enumerate(csv.DictReader(raw.decode("cp1252").splitlines()), 2):
            amount = Decimal(record["SUM(L.POSTED_TOTAL_AMT)"]) * 100
            if amount:
                expected[period_ends[record["ACCOUNTING_PERIOD"]], record["ACCOUNT"]][n] = amount
        self.assertEqual((len(expected), sum(map(len, expected.values()))), (12, 306))
        inventory = self.event([*INTAKE, source])
        index = self.event(inventory["accounts_argv"])
        self.assertIsNone(index["next_argv"])
        self.assertEqual(index["sources"], {source.name: hashlib.sha256(raw).hexdigest()})
        for cell in index["cells"]:
            rows = expected.pop((cell["period_end"], cell["account"]))
            self.assertEqual((cell["unit"], cell["scale"], cell["postings"]), ("USD", 2, len(rows)))
            self.assertEqual(int(cell["debit_minor"]), sum(v for v in rows.values() if v > 0))
            self.assertEqual(int(cell["credit_minor"]), -sum(v for v in rows.values() if v < 0))
            self.assertEqual(int(cell["net_minor"]), sum(rows.values()))
            argv = [*index["read_argv"], *cell["selector_argv"]]
            while argv:
                detail = self.event(argv)
                self.assertEqual(detail["cell"], cell)
                self.assertNotIn("rehearsal", detail)
                self.assertEqual(detail["activity"]["zero_rows_retained"], 6)
                self.assertEqual(detail["offset"], cell["postings"] - len(rows))
                self.assertTrue(1 <= len(detail["legs"]) <= 12)
                for leg in detail["legs"]:
                    n = leg["row"]
                    self.assertEqual(int(leg["signed_minor"]), rows.pop(n))
                    self.assertEqual(leg["source"]["sha256"], hashlib.sha256(lines[n - 1]).hexdigest())
                    self.assertEqual(str(leg["source"]["source_record"]), positions[n - 2]["source_record"])
                    self.assertEqual((leg["date"], leg["account"]), (cell["period_end"], cell["account"]))
                argv = detail["next_argv"]
            self.assertFalse(rows)
        self.assertFalse(expected)

    def test_omes_inventory_to_cited_groups_and_pinned_ledger(self):
        source = self.root / "--renamed extract.dat"
        raw = (DATA / "oklahoma/source.csv").read_bytes()
        source.write_bytes(raw)
        scan = self.event([*INTAKE, source, "--cash-account", "101000"])
        item, = scan["files"]
        self.assertEqual(item["kind"], "omes_period_activity")
        self.assertEqual(scan["counts"]["issues"], {})
        self.assertEqual(scan["counts"]["rows"], 312)
        self.assertEqual(scan["counts"]["import_candidates"], 0)
        self.assertNotIn("rehearsal", scan)
        self.assertEqual(item["activity"]["zero_rows_retained"], 6)
        self.assertEqual([p["debit_cents"] for p in item["activity"]["period_totals"]],
                         [2301421504, 780628575, 777711423])
        # Independently fold every cited physical row, including checks on the publisher's record numbers.
        lines = raw.splitlines(keepends=True)
        with (DATA / "oklahoma/source_rows.csv").open() as stream:
            index = list(csv.DictReader(stream))
        cells = list(csv.DictReader(raw.decode("cp1252").splitlines()))
        remaining = {i + 2 for i, cell in enumerate(cells) if Decimal(cell["SUM(L.POSTED_TOTAL_AMT)"])}
        cursor = item["group_argv"]
        totals = Counter()
        pages = 0
        while cursor:
            page = self.event(cursor)
            self.assertNotIn("rehearsal", page)
            self.assertIn("derived month ends", page["activity"]["basis"])
            self.assertEqual(len(page["entry_ids"]), 8)
            self.assertTrue(set(totals).isdisjoint(page["entry_ids"]))
            for leg in page["rows"]:
                n = leg["row"]
                remaining.remove(n)
                self.assertEqual(leg["source"]["sha256"], hashlib.sha256(lines[n - 1]).hexdigest())
                self.assertEqual(str(leg["source"]["source_record"]), index[n - 2]["source_record"])
                self.assertEqual(leg["account"], cells[n - 2]["ACCOUNT"])
                self.assertEqual(int(leg["signed_minor"]), 100 * Decimal(cells[n - 2]["SUM(L.POSTED_TOTAL_AMT)"]))
                totals[leg["entry_id"]] += int(leg["signed_minor"])
            cursor = page["next_argv"]
            pages += 1
        self.assertEqual((pages, len(totals), set(totals.values()), remaining), (13, 104, {0}, set()))
        selector = item["tables"][0]["selector_argv"]["entries"][0]
        original, = self.event([*scan["read_argv"], *selector])["groups"]
        self.assertEqual(list(self.root.iterdir()), [source])
        prefix = item["prepare"]["argv_prefix"]
        package = self.root / "package"
        prepared = self.event([*prefix, "--output", package])
        self.assertEqual(prepared["selection_sha256"], item["sha256"])
        self.event([*prefix, "--output", package], 2)
        ledger = self.event(prepared["intake_argv"])
        self.assertEqual(ledger["counts"]["import_candidates"], 1)
        self.assertEqual(ledger["options"]["source_system"], item["activity"]["source_system"])
        derived, = self.event([*ledger["read_argv"], *selector])["groups"]
        self.assertEqual(original["activity"], derived["activity"])
        self.assertEqual([leg["source"] for leg in original["legs"]], [leg["source"] for leg in derived["legs"]])
        with (package / "legacy.csv").open("ab") as stream:
            stream.write(b"\n")
        self.assertEqual(self.event(prepared["intake_argv"], 8)["code"], "manifest_mismatch")
        with source.open("ab") as stream:
            stream.write(b"\n")
        self.assertEqual(self.event(item["group_argv"], 8)["code"], "manifest_mismatch")
        self.assertNotIn("prepare", self.event([*INTAKE, source])["files"][0])
        self.event([*prefix, "--output", self.root / "changed"], 2)
        self.assertFalse((self.root / "changed").exists())

    def test_prepare_oklahoma_and_trace_every_leg_to_the_source_record(self):
        source = DATA / "oklahoma/source.csv"
        original = source.read_bytes()
        output = self.root / "package"
        prepare = [sys.executable, "-B", str(ROOT / "tools/public-data/oklahoma_gl.py"), "prepare",
                   "--source", source, "--source-kind", "fixture", "--output", output]
        self.assertEqual(self.event(prepare), {"status": "prepared", "rows": 312, "legs": 306, "entries": 104})
        self.assertEqual((output / "source.csv").read_bytes(), original)
        with source.open(encoding="cp1252", newline="") as stream, source.with_name("source_rows.csv").open() as idx:
            records = {position["source_record"]: row for row, position in
                       zip(csv.DictReader(stream), csv.DictReader(idx), strict=True)}
        expected = {key: row for key, row in records.items() if Decimal(row["SUM(L.POSTED_TOTAL_AMT)"])}
        totals = Counter()
        with (output / "legacy.csv").open(encoding="utf-8", newline="") as stream:
            for leg in csv.DictReader(stream):
                row = expected.pop(leg["source_record"])
                self.assertEqual(leg["account"], row["ACCOUNT"])
                self.assertEqual(leg["currency"], "USD")
                amount = Decimal(leg["amount"])
                self.assertEqual(amount, Decimal(row["SUM(L.POSTED_TOTAL_AMT)"]))
                totals[leg["entry_id"]] += amount
        self.assertFalse(expected)
        self.assertEqual((len(totals), set(totals.values())), (104, {Decimal(0)}))
        manifest = json.loads((output / "manifest.json").read_bytes())
        self.assertEqual(manifest["zero_rows_retained"], 6)
        self.assertEqual(manifest["selection_sha256"], hashlib.sha256(original).hexdigest())
        for filename in ("legacy.csv", "chart.json", "column_map.toml", "source.csv"):
            digest = hashlib.sha256((output / filename).read_bytes()).hexdigest()
            self.assertEqual(manifest["outputs"][filename]["sha256"], digest)
        refusal = subprocess.run(prepare, cwd=self.root, capture_output=True, timeout=15, check=False)
        self.assertEqual(refusal.returncode, 2)
        self.assertIn(b"already exists", refusal.stderr)
        self.assertEqual(json.loads((output / "manifest.json").read_bytes()), manifest)

    @unittest.skipUnless(os.environ.get("FA_BLMIS_MAGNIFY_ADS"), "supply a signed Magnify ADS export and external pins")
    def test_verified_compact_changes_match_all_magnify_journal_citations(self):
        package = Path(os.environ["FA_BLMIS_MAGNIFY_ADS"])
        report = self.event([*CASE, "verify", "--pdf", os.environ["FA_BLMIS_MAGNIFY_PDF"],
                             "--package", package, "--key", os.environ["FA_BLMIS_MAGNIFY_KEY"],
                             "--expect-checkpoint", os.environ["FA_BLMIS_MAGNIFY_CHECKPOINT"],
                             "--compact", "--limit", "512"], timeout=120)
        self.assertEqual((report["event"], report["change_count"], report["next_offset"]),
                         ("recipient_verified", 335, None))
        self.assertEqual(report["columns"][-2:], ["recorded_seq", "entry"])
        # Join by printed location, independently of the verifier's recording-order traversal.
        by_citation = {}
        with (package / "GL_Detail.txt").open(encoding="utf-8", newline="") as stream:
            for leg in csv.DictReader(stream, delimiter="|"):
                if leg["Journal_Entry_Line_Number"] == "1":
                    key = leg["GL_Account_Number"], leg["Line_Description"]
                    self.assertNotIn(key, by_citation)
                    by_citation[key] = [int(leg["Recorded_Seq"]), "E:" + leg["Journal_ID"]]
        self.assertEqual(len(by_citation), 1586)
        source = self.event([*CASE, "scan", "--exhibit-csv", MAGNIFY, "--compact", "--limit", "512"])
        self.assertEqual([row[:-2] for row in report["changes"]], source["changes"])
        self.assertEqual(len(report["changes"]), 335)
        unposted = []
        for row in report["changes"]:
            account, row_id, _, _, _, _, page, line, seq, entry = row
            key = f"BLMIS-{account}", f"analysis counterpart; SRC-BLM-006 Exhibit B PDF p{page} line {line}"
            if key in by_citation:
                self.assertEqual([seq, entry], by_citation.pop(key), row_id)
            else:
                self.assertEqual((seq, entry), (None, None))
                unposted.append(row_id)
        self.assertEqual(unposted, ["SRC-BLM-006:1FN037:p143:l29"])

    @unittest.skipUnless(os.environ.get("FA_BLMIS_MAGNIFY_ADS"), "supply a signed Magnify ADS export and external pins")
    def test_recipient_checks_the_original_transfer_and_rejects_crossed_trust_and_tampering(self):
        # The package being challenged must never supply its own trust anchors.
        submitted = Path(os.environ["FA_BLMIS_MAGNIFY_ADS"]).resolve(strict=True)
        package = self.root / "received"
        package.mkdir()
        filenames = {"ADS_Coordinate_Certificate.toml", "ADS_Proof.fab", "ADS_Proof.receipt",
                     "Chart_of_Accounts.txt", "Trial_Balance.txt", "GL_Detail.txt"}
        self.assertEqual({file.name for file in submitted.iterdir()}, filenames)
        for name in filenames:
            self.assertFalse((submitted / name).is_symlink())
            shutil.copyfile(submitted / name, package / name)
        original = self.root / "original.pdf"
        shutil.copyfile(os.environ["FA_BLMIS_MAGNIFY_PDF"], original)
        verifier = (ROOT / "target/debug/fa-verify").resolve(strict=True)
        def pin(name):
            value = os.environ[name]
            self.assertRegex(value, r"\A[0-9a-fA-F]{64}\Z", name)
            return value.lower()

        key = pin("FA_BLMIS_MAGNIFY_KEY")
        checkpoint = pin("FA_BLMIS_MAGNIFY_CHECKPOINT")

        def verify(directory, issuer, oid, expected):
            command = [*CASE, "verify", "--pdf", original, "--package", directory, "--fa-verify", verifier,
                       "--key", issuer, "--expect-checkpoint", oid, "--row", "SRC-BLM-006:1FN024:p116:l43"]
            answer = self.event(command, expected, timeout=120)
            if expected:
                self.assertEqual((answer["event"], answer["exit"]), ("error", expected))
                self.assertNotIn("row", answer)
            return answer

        report = verify(package, key, checkpoint, 0)
        self.assertEqual(report["event"], "recipient_verified")
        self.assertEqual(report["source_sha256"], hashlib.sha256(original.read_bytes()).hexdigest())
        self.assertEqual(report["recipient_selection"]["checkpoint_oid"], checkpoint)
        self.assertEqual(report["verifier_sha256"], hashlib.sha256(verifier.read_bytes()).hexdigest())
        detail = package / "GL_Detail.txt"
        with detail.open(encoding="utf-8", newline="") as stream:
            leg, = [line for line in csv.DictReader(stream, delimiter="|")
                    if line["GL_Account_Number"] == "BLMIS-1FN024" and
                    line["Line_Description"].endswith("Exhibit B PDF p116 line 43")]
        self.assertEqual((leg["Amount"], leg["Debit_Credit_Indicator"]), ("2816661.00", "D"))
        self.assertEqual(report["row"]["difference_cents"], -3400)
        self.assertEqual(report["row"]["journal"],
                         {"entry": "E:" + leg["Journal_ID"], "recorded_seq": int(leg["Recorded_Seq"])})

        def flip(pin):
            return ("1" if pin[0] == "0" else "0") + pin[1:]

        verify(package, key, flip(checkpoint), 8)
        verify(package, flip(key), checkpoint, 8)
        altered = self.root / "changed"
        altered.mkdir()
        for name in filenames - {detail.name}:
            shutil.copyfile(package / name, altered / name)
        raw = detail.read_bytes()
        changed = raw.replace(b"|2816661.00|", b"|2816661.01|")
        self.assertNotEqual(raw, changed)
        (altered / detail.name).write_bytes(changed)
        verify(altered, key, checkpoint, 8)
        self.assertEqual(detail.read_bytes(), raw)
