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

    @unittest.skipUnless(os.getenv("FA_BLMIS_GLANTZ_PDF"), "requires public Glantz original and pdftotext")
    def test_unknown_pdf_retains_searchable_layout_without_inheriting_trust(self):
        original = Path(os.environ["FA_BLMIS_GLANTZ_PDF"]).read_bytes()
        source = self.root / "-unrecognized.pdf"
        source.write_bytes(original + b"\n")
        self.event([*CASE, "scan", "--pdf", source], 8)
        scan = self.event([*INTAKE, self.root])
        pdf, = scan["files"]
        self.assertNotIn("public_case", pdf)
        self.assertNotIn("scan_argv", pdf)
        self.assertEqual(pdf["sha256"], hashlib.sha256(original + b"\n").hexdigest())
        layout = subprocess.check_output(["pdftotext", "-layout", "-", "-"], input=original, timeout=20)
        query = self.event([*pdf["text_argv"], "--find=1,093,511", "--page=38"])
        self.assertEqual(query["sha256"], pdf["sha256"])
        self.assertEqual(query["text_sha256"], hashlib.sha256(layout).hexdigest())
        self.assertEqual(query["lines"][0], dict(page=38, line=23,
                                                text=layout.decode().split("\f")[37].split("\n")[22]))
        self.assertNotIn("public_case", query)
        base = query["text_argv"]
        self.assertEqual(self.event([*base, "--find=1,093,511", "--page=38"]), query)
        matches = self.event([*base, "--find=CHECK"])
        self.assertGreater(matches["total"], 12)
        self.assertEqual(len(matches["lines"]), 12)
        next_page = self.event(matches["next_argv"])
        self.assertEqual(next_page["offset"], 12)
        expected = [dict(page=p, line=n, text=line) for p, page in enumerate(layout.decode().split("\f"), 1)
                    for n, line in enumerate(page.split("\n"), 1) if "CHECK" in line]
        self.assertEqual(matches["total"], len(expected))
        self.assertEqual(matches["lines"] + next_page["lines"], expected[:24])
        altered = ["--find=WIRE" if word == "--find=CHECK" else word for word in matches["next_argv"]]
        self.assertEqual(self.event(altered, 8)["code"], "cursor_mismatch")
        self.assertEqual(self.event([*pdf["text_argv"], "--expect-text", "0" * 64], 8)["code"], "pdf_text_mismatch")
        self.assertEqual(self.event([*base, "--find=1,093,511", "--page=1"])["total"], 0)
        self.event([*base, "--page=0"], 2)
        bad = self.root / "broken.pdf"
        bad.write_bytes(b"%PDF-1.7\n")
        self.assertEqual(self.event(base, 8)["code"], "manifest_mismatch")
        invalid = self.event([*INTAKE, bad])["files"][0]
        self.assertEqual(self.event(invalid["text_argv"], 8)["code"], "pdf_text_unavailable")
        self.assertEqual(source.read_bytes(), original + b"\n")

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

    def test_unsigned_reexport_matches_every_original_glantz_principal_observation(self):
        # This is a re-encoding of the published analysis model. Its bytes
        # cannot inherit exhibit identity or establish a real journal.
        source = DATA / "blmis_glantz_1za192/rows.csv"
        expected = []
        with source.open(encoding="utf-8", newline="") as stream:
            for record in csv.DictReader(stream):
                cash = principal(record["deposits_literal"]) + principal(record["withdrawals_literal"])
                transfer = principal(record["transfers_in_literal"]) + principal(record["transfers_out_literal"])
                self.assertFalse(cash and transfer)
                if cash or transfer:
                    month, day, year = map(int, record["date_literal"].split("/"))
                    for account, value in (("BLMIS-1ZA192", -cash - transfer),
                                           ("BLMIS-CASH" if cash else "BLMIS-TRANSFER", cash + transfer)):
                        expected.append((record["row_id"], f"{year:04}-{month:02}-{day:02}", account, value))
        self.assertEqual(len(expected), 148)
        path = self.root / "ledger.csv"
        with path.open("x", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["Journal ID", "Date", "Account", "Side", "Amount"])
            for entry, date, account, value in expected:
                writer.writerow([entry, date, account, "D" if value > 0 else "C", f"{abs(value) // 100}.00"])
        scan = self.event([*INTAKE, path, "--unit=USD"])
        template = scan["files"][0]["tables"][0]["columns_template"]
        self.assertEqual(template["side"], dict(column="Side", debit="D", credit="C"))
        review = self.event([*scan["read_argv"], "--columns", json.dumps(template)])
        item, = review["files"]
        self.assertNotIn("public_case", item)
        self.assertNotIn("scan_argv", item)
        self.assertNotIn("native_fields_argv", item)
        fields = self.event(item["import_fields_argv"])
        self.assertEqual((fields["entries"], fields["rows"]), (74, 148))
        self.assertEqual(fields["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        full = self.event([*fields["read_argv"], *fields["selector_argv"]])
        table, = full["files"][0]["tables"]
        self.assertEqual(fields["import_fields"], table["import_fields"])
        self.assertEqual([r["row"] for r in table["rows"]], list(range(2, 150)))
        for row, leg in zip(table["rows"], expected, strict=True):
            self.assertEqual((row["entry_id"], row["date"], row["account"], int(row["signed_minor"])),
                             leg, f"Glantz CSV row {row['row']} for {leg[0]}")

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

    def test_reexported_months_match_every_published_cell_without_original_authority(self):
        source = DATA / "oklahoma/source.csv"
        with source.open(encoding="cp1252", newline="") as stream:
            header, *records = csv.reader(stream)
        amount = header.index("SUM(L.POSTED_TOTAL_AMT)")
        account = header.index("ACCOUNT")
        period = header.index("ACCOUNTING_PERIOD")
        dates = {"10": "2024-04-30", "11": "2024-05-31", "12": "2024-06-30"}
        periods = self.event([*INTAKE, source, "--accounts"])

        def cells(view):
            return {(c["period_end"], c["account"]): (c["postings"], c["debit_minor"], c["credit_minor"])
                    for c in view["cells"]}

        for separator, encoding in ((",", "utf-8"), ("\t", "utf-16")):
            path = self.root / (encoding + ".csv")
            with path.open("w", encoding=encoding, newline="") as out:
                if separator == "\t":
                    out.write("sep=\t\r\n")
                writer = csv.writer(out, delimiter=separator, quoting=csv.QUOTE_ALL)
                writer.writerow(header)
                writer.writerows(records)
            original = path.read_bytes()
            with path.open(encoding=encoding, newline="") as stream:
                if separator == "\t":
                    next(stream)
                self.assertEqual(list(csv.reader(stream, delimiter=separator)), [header, *records])
            first = self.event([*INTAKE, path, "--cash-account", "101000"])
            self.assertEqual(first["counts"]["issues"], {"monthly_controls": 1})
            item, = first["files"]
            self.assertNotIn("prepare", item)
            binding = item["tables"][0]["monthly_template"]
            self.assertEqual(binding["monthly"]["group_by"], ["BUSINESS_UNIT", "LEDGER", "FUND_CODE", "CLASS_FLD"])
            self.assertIsNone(binding["monthly"]["year_end_month"])
            self.event([*first["read_argv"], "--columns", json.dumps(binding)], 2)
            binding["monthly"]["year_end_month"] = 6
            review = self.event([*first["read_argv"], "--columns", json.dumps(binding), "--unit=USD"])
            self.assertEqual(review["counts"], dict(files=1, rows=312, match_candidates=0, invoice_candidates=0,
                                                     import_candidates=0, issues={}))
            self.assertNotIn("rehearsal", review)
            item, = review["files"]
            self.assertEqual(item["kind"], "monthly_comparison")
            self.assertNotIn("prepare", item)
            self.assertNotIn("source_sha256", item["activity"])
            self.assertNotIn("selection_sha256", item["activity"])
            self.assertEqual(item["sha256"], hashlib.sha256(original).hexdigest())
            self.assertEqual(item["activity"]["zero_rows_retained"], 6)
            self.assertEqual(cells(self.event(review["accounts_argv"])), cells(periods))
            remaining = dict(enumerate(records, start=2 + (separator == "\t")))
            groups = Counter()
            cursor = item["group_argv"]
            while cursor:
                page = self.event(cursor)
                self.assertNotIn("rehearsal", page)
                for leg in page["rows"]:
                    record = remaining.pop(leg["row"])
                    self.assertEqual(leg["account"], record[account])
                    self.assertEqual(leg["date"], dates[record[period]])
                    self.assertEqual(int(leg["signed_minor"]), Decimal(record[amount]) * 100)
                    self.assertNotIn("source", leg)
                    self.assertEqual(leg["dimensions"], {h: record[header.index(h)] for h in binding["monthly"]["group_by"]})
                    groups[leg["entry_id"]] += int(leg["signed_minor"])
                cursor = page["next_argv"]
            self.assertEqual((len(remaining), len(groups), set(groups.values())), (6, 104, {0}))
            self.assertTrue(all(Decimal(r[amount]) == 0 for r in remaining.values()))
            detail = self.event([*review["read_argv"], "--detail"])
            self.assertEqual(detail["files"][0]["tables"][0]["zero_rows"], list(remaining))
            self.assertEqual(path.read_bytes(), original)

    def test_monthly_issues_locate_offsetting_classes_before_expanding_the_ledger(self):
        path = ROOT / "crates/fa-oracles/fixtures/public_ledger/omes-fy2024-q4-80700.csv"
        control = json.loads(path.with_suffix(".json").read_bytes())
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), control["subset_sha256"])
        with path.open(encoding=control["encoding"], newline="") as stream:
            records = dict(enumerate(csv.DictReader(stream), 2))
        self.assertEqual(len(records), 1440)
        signed = {n: Decimal(r["SUM(L.POSTED_TOTAL_AMT)"]) * 100 for n, r in records.items()}
        scan = self.event([*INTAKE, path])
        binding = scan["files"][0]["tables"][0]["monthly_template"]
        binding["monthly"]["year_end_month"] = 6
        args = [*scan["read_argv"], "--unit=USD", "--columns"]
        review = self.event([*args, json.dumps(binding)])
        self.assertEqual(review["counts"]["issues"], {"unbalanced_activity": 2})
        self.assertNotIn("accounts_argv", review)
        page = self.event(review["issues_argv"])
        self.assertEqual(list(page["sources"].values()), [control["subset_sha256"]])
        inventory = review["files"][0]["tables"][0]["issues"]
        self.assertEqual(len(inventory), 2)
        gaps = {}
        for sample, problem in zip(inventory, page["issues"], strict=True):
            self.assertEqual(sample, {k: problem[k] for k in sample})
            self.assertEqual((sample["unit"], sample["scale"], sample["period_end"]), ("USD", 2, "2024-04-30"))
            self.assertEqual((sample["fiscal_year"], sample["period"]), ("2024", "10"))
            dims = sample["dimensions"]
            scope = dims["CLASS_FLD"]
            self.assertEqual(dims, dict(BUSINESS_UNIT="80700", LEDGER="ACTUALS", FUND_CODE="1000", CLASS_FLD=scope))
            expected = {n: signed[n] for n, r in records.items() if signed[n] and r["ACCOUNTING_PERIOD"] == "10"
                        and all(r[k] == v for k, v in dims.items())}
            debits = sum(v for v in expected.values() if v > 0)
            credits = -sum(v for v in expected.values() if v < 0)
            self.assertEqual((sample["rows"], sample["row_count"]), (list(expected)[:3], len(expected)))
            self.assertEqual((sample["debit_minor"], sample["credit_minor"]), (str(int(debits)), str(int(credits))))
            self.assertEqual(int(sample["difference_minor"]), debits - credits)
            gaps[scope] = (len(expected), debits - credits)
            entry = self.event([*page["read_argv"], *problem["selector_argv"]])
            group, = entry["groups"]
            self.assertEqual([(r["row"], int(r["signed_minor"])) for r in group["legs"]], list(expected.items()))
        self.assertEqual(gaps, {"20000": (379, -47986), "99400": (1, 47986)})

        # The agency balances at month end. Regrouping must preserve the source observations.
        binding["monthly"]["group_by"] = ["BUSINESS_UNIT", "LEDGER"]
        agency = self.event([*args, json.dumps(binding), "--detail"])
        self.assertEqual(agency["counts"]["issues"], {})
        self.assertEqual(agency["counts"]["import_candidates"], 0)
        table = agency["files"][0]["tables"][0]
        self.assertEqual(table["entry_count"], 3)
        self.assertEqual([(r["row"], int(r["signed_minor"])) for r in table["rows"]],
                         [(n, v) for n, v in signed.items() if v])
        self.assertEqual(table["zero_rows"], [n for n, v in signed.items() if not v])

    def test_monthly_groups_keep_disagreements_visible_across_units_and_funds(self):
        path = self.root / "another.csv"
        header = "FY,Fiscal Period,Fund,Account,Net Activity,Currency\n"

        def review(records):
            with path.open("a" if path.exists() else "x") as out:
                out.write(records)
            scan = self.event([*INTAKE, path])
            binding = scan["files"][0]["tables"][0]["monthly_template"]
            binding["monthly"]["year_end_month"] = 6
            return self.event([*scan["read_argv"], "--columns", json.dumps(binding)])

        valid = review(header + "2024,8,A,010,10,USD\n2024,8,A,020,-10,USD\n"
                       "2024,1,A,010,3,USD\n2024,1,A,020,-3,USD\n")
        before = valid["files"][0]["group_argv"]
        page = self.event(before)
        self.assertEqual([r["date"] for r in page["rows"]], ["2024-02-29"] * 2 + ["2023-07-31"] * 2)
        self.assertEqual(page["rows"][0]["account"], "010")
        bad = review("2024,8,B,010,1,USD\n2024,8,C,020,-1,USD\n"
                     "2024,8,A,010,2,EUR\n2024,8,A,020,-2,USD\n")
        self.assertEqual(bad["counts"]["issues"], {"unbalanced_activity": 4})
        self.assertNotIn("accounts_argv", bad)
        self.assertNotIn("group_argv", bad["files"][0])
        issues = self.event(bad["issues_argv"])
        self.assertCountEqual([i["difference_minor"] for i in issues["issues"]], ["-200", "100", "-100", "200"])
        for row in issues["issues"]:
            entry = self.event([*issues["read_argv"], *row["selector_argv"]])
            self.assertEqual(sum(int(r["signed_minor"]) for r in entry["groups"][0]["legs"]),
                             int(row["difference_minor"]))
        self.assertEqual(self.event(before, 8)["code"], "columns_mismatch")
        invalid = review("2024,13,A,010,1,USD\n2024,8,A,010,1.001,USD\n2024,8,A,010,10,USD\n")
        for code in ("invalid_period", "invalid_amount", "repeated_row"):
            self.assertIn(code, invalid["counts"]["issues"])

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
