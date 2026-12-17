"""Exercise the read-only intake CLI and its native CSV mapping contract."""

import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import blmis_magnify
import blmis_source
import blmis_square_one
import forensic_intake as intake

HEADER = "Journal ID,Posting Date,Account Code,Debit,Credit,Currency,Party,Memo\n"
LEDGER = (HEADER + 'J1,2025-03-01,1000,19.46,,USD,P1,"A, B\nC"\n'
          + "J1,2025-03-01,4000,,19.46,USD,P1,sale\n")
BANK = "Booking Date\tPayee\tAmount\tCurrency\tRunning Balance\n2025-03-01\tP1\t19.46\tUSD\t200.12\n"
STATEMENT = ("sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,"
             "booking_date,value_date,side,amount,counterparty,reference\n"
             "7,CHECKING,USD,2025-03-31,200.00,214.46,2025-03-01,2025-03-01,CRDT,19.46,P1,AB7\n"
             '7,CHECKING,USD,2025-03-31,200.00,214.46,2025-03-02,2025-03-03,DBIT,5.00,"Bank, Inc.",Fee\n')
NATIVE = ("# fa_csv_text_encoding_v1|percent-utf8\n"
          "# fa_csv_gl_v1|book=Demo%20Book|base=USD@2|effective_through=2025-03-31|known_at=30|entries=1|"
          f"content_digest={'a' * 64}|certificate_digest={'b' * 64}\n"
          "# fa_account|1000|Cash|Asset|D\n# fa_account|4000|Sales|Revenue|C\n"
          "entry_id,line_no,effective_date,recorded_seq,entry_class,account_code,side,amount,currency,"
          "unit_scale,description,migrated_from,memo\n"
          'E1,1,2025-03-01,25,12,1000,D,19.46,USD,2,"Sale,\nP1",,AB7\n'
          'E1,2,2025-03-01,25,12,4000,C,19.46,USD,2,"Sale,\nP1",,\n')


def sheet(xml, shared=None, calendar=None):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("xl/worksheets/sheet1.xml", xml)
        if shared:
            archive.writestr("xl/sharedStrings.xml", shared)
        if calendar is not None:
            archive.writestr("xl/workbook.xml", f'<workbook><workbookPr date1904="{calendar}"/></workbook>')
            archive.writestr("xl/styles.xml", '<styles><cellXfs><xf/><xf numFmtId="14"/></cellXfs></styles>')
    return raw.getvalue()


class IntakeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def add(self, relative, content):
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as out:
            out.write(content.encode() if isinstance(content, str) else content)
        return target

    def run_cli(self, *args, exit_code=0):
        result = subprocess.run([sys.executable, "-B", intake.__file__, str(self.root), "--json", *args],
                                capture_output=True, timeout=15, check=False)
        self.assertEqual(result.returncode, exit_code, result)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        return json.loads(result.stdout)

    def test_closed_pipeline_preserves_refusals_and_reports_incomplete_success(self):
        def closed(driver, args, expected):
            path = Path(intake.__file__).with_name("forensic_" + driver + ".py")
            read, write = os.pipe()
            os.close(read)
            with os.fdopen(write, "wb") as pipe:
                result = subprocess.run([sys.executable, "-B", str(path), *args], stdout=pipe,
                                        stderr=subprocess.PIPE, timeout=15, check=False)
            self.assertEqual((result.returncode, result.stderr), (expected, b""), result)

        for driver in ("intake", "case_run", "book"):
            closed(driver, ["--help", "--json"], 5)
            closed(driver, ["--help"], 5)
            closed(driver, ["--json"], 2)
        self.add("ledger.csv", LEDGER)
        closed("intake", [str(self.root), "--expect-manifest", "0" * 64], 8)
        # A single large response can fail during the write itself, before flush.
        self.add("long.csv", LEDGER.replace("sale", "a" * 64000))
        closed("intake", [str(self.root), "--detail"], 5)

    def test_json_help_matches_each_driver_without_accessing_a_book_or_echoing_values(self):
        def call(name, *args, code=0):
            script = Path(intake.__file__).with_name(name)
            run = subprocess.run([sys.executable, "-B", str(script), *args], cwd=self.root,
                                 capture_output=True, timeout=15, check=False)
            self.assertEqual(run.returncode, code, run.stdout)
            self.assertEqual(run.stderr, b"")
            self.assertEqual(len(run.stdout.splitlines()), 1)
            self.assertNotIn(b"private-value", run.stdout)
            result = json.loads(run.stdout)
            self.assertEqual(result["v"], 1)
            self.assertEqual(result["event"], "error" if code else "help")
            return result

        for name in ("forensic_intake.py", "forensic_book.py", "forensic_case_run.py"):
            event = call(name, "--json", "--help")
            self.assertEqual(event["tool"], name)
            self.assertEqual(event, call(name, "-h", "--json"))
            self.assertNotIn("verified", event)
            error = call(name, "--json", "--help", "--token=private-value", code=2)
            self.assertEqual(error["help_argv"][-2:], ["--json", "--help"])
            self.assertEqual(event, call(name, *error["help_argv"][3:]))
            if name == "forensic_intake.py":
                self.assertEqual(event["positionals"], ["directory"])
                self.assertEqual(event["flags"]["--date-order"]["choices"], ["MDY", "DMY"])
                self.assertIn("--entry", event["mutually_exclusive"][0]["flags"])
                self.assertEqual(set(event["mutually_exclusive"][1]["flags"]),
                                 {"--accounts", "--account", "--cell", "--reconcile", "--cash-group", "--issues",
                                  "--invoices", "--invoice", "--invoice-group", "--pdf-text", "--import-fields",
                                  "--triage", "--cash-reference", "--controls"})
                self.assertIn("--expect-controls", event["flags"]["--controls"]["help"])
                self.assertIn("--dates", event["flags"])
                self.assertTrue(event["flags"]["--columns"]["repeatable"])
                self.assertIn("--expect-text", event["flags"])
                self.assertEqual(event["flags"]["--invoices"]["choices"], ["unresolved", "all"])
            elif name == "forensic_book.py":
                self.assertTrue(event["flags"]["--document"]["repeatable"])
                self.assertTrue(event["flags"]["--token"]["required"])
                self.assertIn("--bank-entry", event["flags"])
                self.assertIn("--expect-proposal", event["flags"]["--draft"]["help"])
                self.assertIn({"flags": ["--document", "--bank-preview"], "required": True},
                              event["mutually_exclusive"])
                self.assertIn("proposals", event["flags"]["--bank-page"]["choices"])
            else:
                self.assertEqual(set(event["commands"]), {"scan", "run", "verify", "metrics"})
                for topic in event["commands"]:
                    scope = call(name, "--json", topic, "--help")
                    self.assertEqual(scope, call(name, topic, "--help", "--json"))
                    self.assertEqual(scope["command"], topic)
                    self.assertEqual("--compact" in scope["flags"], topic in ("scan", "verify"))
                    if topic == "scan":
                        self.assertTrue(scope["mutually_exclusive"][0]["required"])
                        self.assertIn("512", scope["flags"]["--limit"]["help"])
                    if topic == "verify":
                        self.assertTrue(scope["flags"]["--expect-checkpoint"]["required"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_balanced_csv_import_handoff(self):
        self.add("books/GL.CSV", LEDGER)
        summary = self.run_cli()
        self.assertEqual(summary["counts"]["import_candidates"], 1)
        self.assertNotIn("rows", summary["files"][0]["tables"][0])
        result = self.run_cli("--detail", "--expect-manifest", summary["manifest_sha256"])
        item, = result["files"]
        self.assertEqual(item["path"], "books/GL.CSV")
        self.assertEqual(item["sha256"], hashlib.sha256(LEDGER.encode()).hexdigest())
        table, = item["tables"]
        self.assertEqual([r["row"] for r in table["rows"]], [2, 4])
        self.assertEqual([r["signed_minor"] for r in table["rows"]], ["1946", "-1946"])
        fields = table["import_fields"]
        self.assertEqual(fields["account_map"], {"1000": "1000", "4000": "4000"})
        self.assertEqual(fields["default_unit"], "USD")
        mapping = tomllib.loads(fields["column_map"])
        self.assertEqual(mapping["parsing"], {"date_order": "ISO"})
        self.assertEqual(mapping["dimension_columns"], {"party": "Party"})
        self.assertEqual(mapping["columns"]["entry_id_column"], "Journal ID")
        self.assertEqual(mapping["columns"]["debit_column"], "Debit")
        self.assertEqual(mapping["columns"]["credit_column"], "Credit")
        self.assertEqual(mapping["columns"]["memo_column"], "Memo")
        self.assertEqual(result, self.run_cli("--detail"))
        self.assertEqual(list((self.root / "books").iterdir()), [self.root / "books/GL.CSV"])
        self.assertEqual((self.root / "books/GL.CSV").read_text(), LEDGER)

    def test_native_fields_use_joint_headers_and_never_override_source_or_date_controls(self):
        header = "JournalNumber,JournalDate,AccountCode,Debit,Credit,Gross,Currency,Reference,CreatedBy\n"
        source = header + ("Q1,2025-01-17,1000,10,,10,USD,hidden-memo,Pat\n"
                           "Q1,2025-01-17,4000,,10,-10,USD,hidden-memo,Pat\n")
        path = self.add("--xero.csv", source)
        scan = self.run_cli()
        item, = scan["files"]
        self.assertEqual(item["tables"][0]["native_format"], "xero-csv")
        generic = self.follow_intake(item["import_fields_argv"])
        columns = tomllib.loads(generic["import_fields"]["column_map"])["columns"]
        self.assertEqual((columns["memo_column"], columns["entered_by_column"], columns["signed_amount_column"]),
                         ("Reference", "CreatedBy", "Gross"))
        named = self.follow_intake(item["native_fields_argv"])
        self.assertEqual(named["import_fields"], dict(format="xero-csv", default_unit="USD",
                                                       account_map={"1000": "1000", "4000": "4000"}))
        self.assertEqual((named["entries"], named["rows"], named["source_system"]), (1, 2, "xero-csv"))
        self.assertNotIn("hidden-memo", json.dumps(named))
        expanded = self.follow_intake(named["read_argv"] + named["selector_argv"])
        self.assertEqual(expanded["files"][0]["tables"][0]["import_fields"], named["import_fields"])
        alt = self.run_cli("--source-system=Archive")["files"][0]
        self.assertNotIn("native_fields_argv", alt)
        mapping = self.follow_intake(alt["import_fields_argv"])["import_fields"]["column_map"]
        self.assertEqual(tomllib.loads(mapping)["columns"]["source_system"], "Archive")
        self.run_cli("--import-fields=--xero.csv", exit_code=2)
        for flag in ("--detail", "--issues=all", "--file=--xero.csv", "--cursor=unused"):
            self.follow_intake([*item["native_fields_argv"], flag], 2)
        path.write_text(source.replace("2025-01-17", "07/01/2025"))
        self.assertEqual(self.follow_intake(item["native_fields_argv"], 8)["code"], "manifest_mismatch")
        self.assertNotIn("import_fields_argv", self.run_cli()["files"][0])
        dmy = self.run_cli("--date-order=DMY", "--source-system=xero-csv")["files"][0]
        self.assertNotIn("native_fields_argv", dmy)
        mapping = self.follow_intake(dmy["import_fields_argv"])["import_fields"]
        self.assertEqual(mapping["format"], "csv", "the named reader would reverse day and month")
        self.assertEqual(tomllib.loads(mapping["column_map"])["parsing"]["date_order"], "DMY")
        path.write_text(source.replace("10,-10", "10,-11"))
        bad = self.run_cli()
        self.assertEqual(bad["counts"]["issues"]["invalid_amount"], 1)
        self.assertNotIn("native_fields_argv", bad["files"][0])
        self.follow_intake([*bad["read_argv"], "--import-fields=--xero.csv"], 2)

    def test_profile_metadata_and_custom_dimensions_never_disappear_into_a_named_reader(self):
        source = ("Transaction ID,Date,Account,Debit,Credit,Currency,Memo/Description,Created By\n"
                  "Q1,2026-02-28,Cash,3,,USD,receipt,person\nQ1,2026-02-28,Sales,,3,USD,sale,person\n")
        path = self.add("qb.csv", source)
        item = self.run_cli()["files"][0]
        self.assertEqual(item["tables"][0]["columns"]["memo"], "Memo/Description")
        self.assertEqual(item["tables"][0]["columns"]["entered_by"], "Created By")
        self.assertEqual(self.follow_intake(item["native_fields_argv"])["import_fields"]["format"], "quickbooks-csv")
        path.write_text(source.replace("sale,person", "sale,other"))
        self.assertEqual(self.run_cli()["counts"]["issues"], {"conflicting_entry": 1})
        path.write_text(source.replace("Created By\n", "Created By,Entity\n").replace(",person\n", ",person,East\n"))
        custom = self.run_cli()["files"][0]
        self.assertNotIn("native_fields_argv", custom)
        mapping = self.follow_intake(custom["import_fields_argv"])["import_fields"]["column_map"]
        self.assertEqual(tomllib.loads(mapping)["dimension_columns"], {"legal_entity": "Entity"})
        self.add("copy.csv", path.read_bytes())
        duplicate = self.run_cli()
        self.assertTrue(all("import_fields_argv" not in f for f in duplicate["files"]))
        self.follow_intake([*duplicate["read_argv"], "--import-fields=qb.csv"], 2)

    def test_unsigned_side_requires_review_and_cannot_override_amount_or_currency(self):
        raw = ("Journal ID,Date,Account,Debit,Credit,Amount,Dr/Cr,Currency,Other\n"
               "J1,2025-02-18,A,1.001,,1.001,DR,KWD,private-memo\n"
               "J1,2025-02-18,B,,1.001,1.001,cr,KWD,private-memo\n")
        path = self.add("side.csv", raw)
        first = self.run_cli()
        self.assertEqual(first["counts"]["issues"], {"unknown_side": 1})
        self.assertNotIn("rehearsal", first)
        choice = first["files"][0]["tables"][0]["columns_template"]
        self.assertEqual(choice["side"], dict(column="Dr/Cr", debit="Dr", credit="Cr"))
        args = ["--columns", json.dumps(choice)]
        reviewed = self.run_cli(*args)
        self.assertEqual(reviewed["counts"]["issues"], {})
        fields = self.follow_intake(reviewed["files"][0]["import_fields_argv"])["import_fields"]
        cols = tomllib.loads(fields["column_map"])["columns"]
        self.assertNotIn("signed_amount_column", cols)
        self.assertEqual([cols[k] for k in ("side_column", "amount_column", "debit_marker", "credit_marker")],
                         ["Dr/Cr", "Amount", "Dr", "Cr"])
        rows = self.run_cli(*args, "--entry=J1")["groups"][0]["legs"]
        self.assertEqual([(r["row"], r["side_marker"], r["signed_minor"]) for r in rows],
                         [(2, "DR", "1001"), (3, "cr", "-1001")])
        for invalid in (dict(column="Currency"), dict(column="Other", debit="cr"),
                        dict(credit="dR"), dict(credit=""), dict(debit='D"'), dict(credit=None)):
            changed = dict(choice, side={**choice["side"], **invalid})
            self.run_cli("--columns", json.dumps(changed), exit_code=2)
        for text in ("1.001,DR", "-1.001,cr", "1.002,cr", "0,cr", "1.001,unknown", "1.001,"):
            path.write_text(raw.replace("1.001,cr", text))
            self.assertEqual(self.run_cli(*args, exit_code=8)["code"], "columns_mismatch")
            rebound = dict(choice, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            rejected = self.run_cli("--columns", json.dumps(rebound))
            self.assertEqual(rejected["counts"]["issues"].get("invalid_amount"), 1, text)
            self.assertNotIn("import_fields_argv", rejected["files"][0], text)
            bad = self.run_cli("--columns", json.dumps(rebound), "--issues=invalid_amount")
            problem, = bad["issues"]
            self.assertEqual(problem["row"], 3)
            self.assertEqual(set(problem["cells"]), {"debit", "credit", "side", "amount"})
            self.assertNotIn("private-memo", json.dumps(problem))
            self.assertEqual(bad["counts"]["import_candidates"], 0)

    def test_scoped_columns_trace_unfamiliar_ledgers_and_downloads_without_rewriting(self):
        original = LEDGER.replace(HEADER, "Vchr,Date,Posting Date,Nominal,Plus,Minus,Currency,Party,Memo\n")
        original = original.replace("J1,", "J1,2024-12-31,")
        path = self.add("general.csv", original)
        bank = self.add("other.tsv", BANK.replace("Amount", "Local movement").replace(
            "Booking Date", "Posting Date").replace("Running Balance", "After"))
        scan = self.run_cli("--cash-account", "1000", "--bank-positive", "credit")
        self.assertEqual(scan["counts"]["import_candidates"], 0)
        self.assertIn("ambiguous_column", scan["counts"]["issues"])
        ledger_map, bank_map = [item["tables"][0]["columns_template"].copy() for item in scan["files"]]
        ledger_map["fields"] = dict(entry_id="Vchr", date="Posting Date", account="Nominal",
                                    debit="Plus", credit="Minus")
        bank_map["fields"] = dict(amount="Local movement", balance="After")

        def follow(argv, status=0):
            return self.run_cli(*argv[4:], exit_code=status)

        review = follow([*scan["read_argv"], "--columns", json.dumps(bank_map),
                         "--columns", json.dumps(ledger_map)])
        self.assertEqual(review["counts"]["match_candidates"], 1)
        self.assertEqual(review["counts"]["import_candidates"], 1)
        self.assertEqual(review["manifest_sha256"], scan["manifest_sha256"])
        self.assertEqual(follow(review["read_argv"]), review)
        ledger, download = review["files"]
        self.assertEqual(download["bank_layout"]["layout"]["amount"],
                         {"column": "Local movement", "positive": "credit"})
        self.assertEqual(download["bank_layout"]["layout"]["headers"], bank.read_text().splitlines()[0].split("\t"))
        detail = follow([*review["read_argv"], "--detail"])
        table = detail["files"][0]["tables"][0]
        mapping = tomllib.loads(table["import_fields"]["column_map"])["columns"]
        self.assertEqual(mapping["effective_date_column"], "Posting Date")
        self.assertEqual(mapping["debit_column"], "Plus")
        self.assertEqual(table["unmapped"], ["Date"])
        page = follow(ledger["group_argv"])
        self.assertEqual([(r["date"], r["row"], r["signed_minor"]) for r in page["rows"]],
                         [("2025-03-01", 2, "1946"), ("2025-03-01", 4, "-1946")])
        self.assertEqual(len([s for s in page["rehearsal"]["argv_prefix"] if s.startswith("--columns=")]), 2)
        revised = [a.replace("Posting Date", "Date") for a in ledger["group_argv"]]
        self.assertEqual(follow(revised, 8)["code"], "group_mismatch")
        self.assertEqual(self.run_cli("--cash-account", "1000", "--bank-positive", "credit"), scan)
        self.assertEqual(path.read_bytes(), original.encode())
        self.add("duplicate.csv", original)
        self.assertEqual(follow(review["read_argv"], 8)["code"], "columns_mismatch")

    def test_columns_refuse_unbound_roles_controls_and_competing_declarations(self):
        path = self.add("unmapped.csv", "Key,Date,Acct,Amount,Currency,Side,Other\n"
                        "X,2026-03-01,1000,5,USD,C,5\nX,2026-03-01,4000,-5,USD,D,-5\n")
        pin = hashlib.sha256(path.read_bytes()).hexdigest()
        mapping = dict(sha256=pin, table="csv", fields={"entry_id": "Key"})
        raw = json.dumps(mapping)
        result = self.run_cli("--columns", raw)
        self.assertIn("unknown_side", result["counts"]["issues"])
        self.assertNotIn("rehearsal", result)
        for fields in ({"invalid": "Key"}, {"memo": "Side"}, {"amount": "Other"},
                       {"memo": "Currency"}, {"account": "Key"}, {"entry_id": "Missing"},
                       {"entry_id": "Key", "memo": "Key"}, {"entry_id": 0}):
            self.run_cli("--columns", json.dumps(dict(mapping, fields=fields)), exit_code=2)
        for malformed in (raw.replace('"Key"', '"private-value", "entry_id":"Key"'),
                          '{"fields":', '[]', 'null'):
            self.assertNotIn("private-value", json.dumps(self.run_cli("--columns", malformed, exit_code=2)))
        self.run_cli("--columns", raw, "--columns", raw, exit_code=2)
        for wrong in (dict(mapping, sha256="0" * 64), dict(mapping, table="delimited")):
            self.assertEqual(self.run_cli("--columns", json.dumps(wrong), exit_code=8)["code"], "columns_mismatch")

    def test_bom_and_excel_separator_keep_original_rows_and_never_promote_converted_bytes(self):
        text = ("sep=;\r\n" + LEDGER.replace(",", ";")).replace("P1", "Québec 東京")
        original = b"\xff\xfe" + text.encode("utf-16-le")
        path = self.add("ledger.csv", original)
        self.add("money.tsv", b"\xfe\xff" + BANK.replace("P1", "Québec 東京").encode("utf-16-be"))
        opts = ["--cash-account", "1000", "--bank-positive", "credit"]
        summary = self.run_cli(*opts)
        ledger, bank = summary["files"]
        self.assertEqual((ledger["encoding"], bank["encoding"]), ("UTF-16LE", "UTF-16BE"))
        self.assertEqual((ledger["delimiter_source"], bank["delimiter_source"]), ("sep=", "header"))
        self.assertEqual((ledger["delimiter"], bank["delimiter"]), (";", "\t"))
        self.assertEqual(ledger["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(summary["counts"]["import_candidates"], 0)
        self.assertEqual(summary["counts"]["issues"], {"requires_export": 1})
        self.assertNotIn("group_argv", ledger)
        self.assertFalse(ledger["tables"][0]["import_candidate"])
        self.assertNotIn("rehearsal", summary)
        action = ledger["tables"][0]["group_argv"]
        group = json.loads(subprocess.check_output(action, cwd=self.root, timeout=15))
        self.assertEqual(group["table"], "delimited")
        self.assertEqual(group["encoding"], "UTF-16LE")
        self.assertEqual(group["delimiter"], ";")
        self.assertEqual(group["rehearsal"]["mode"], "dry-run")
        self.assertEqual(group["sha256"], ledger["sha256"])
        event = self.run_cli(*opts, "--entry=J1")
        legs = event["groups"][0]["legs"]
        self.assertEqual(group["rows"], legs)
        self.assertEqual([(r["row"], r["signed_minor"], r["party"]) for r in legs],
                         [(3, "1946", "Québec 東京"), (5, "-1946", "Québec 東京")])
        self.assertEqual(event["match_candidates"][0]["bank"]["row"], 2)
        movements = json.loads(subprocess.check_output(summary["accounts_argv"], timeout=15))
        credit, = [c for c in movements["cells"] if c["account"] == "4000"]
        self.assertEqual((credit["credit_minor"], credit["net_minor"]), ("1946", "-1946"))
        audit = json.loads(subprocess.check_output([*movements["read_argv"], *credit["selector_argv"]], timeout=15))
        self.assertEqual((audit["sha256"], audit["encoding"], audit["legs"][0]["row"]),
                         (ledger["sha256"], "UTF-16LE", 5))
        self.assertEqual(path.read_bytes(), original)

    def test_declared_formats_are_checked_and_unmarked_input_is_not_guessed(self):
        self.add("mismatch.csv", "sep=;\n" + LEDGER)
        self.add("unmarked.txt", LEDGER.encode("utf-16-le"))
        self.add("truncated.tsv", b"\xff\xfe" + BANK.encode("utf-16-le")[:-1])
        self.add("legacy.csv", LEDGER.replace("sale", "café").encode("cp1252"))
        self.add("declared.csv", "SEP=,\r\n" + LEDGER)
        result = self.run_cli("--detail")
        files = {f["path"]: f for f in result["files"]}
        self.assertEqual(result["counts"]["issues"], {"unreadable_table": 4, "requires_export": 1})
        self.assertIn("conflicts", files["mismatch.csv"]["issues"][0]["detail"])
        table, = files["declared.csv"]["tables"]
        self.assertFalse(table["import_candidate"])
        self.assertNotIn("import_fields", table)
        self.assertEqual([r["row"] for r in table["rows"]], [3, 5])

    def test_table_review_never_suggests_partial_or_competing_entries(self):
        self.add("first.tsv", LEDGER.replace(",", "\t"))
        self.add("second.psv", LEDGER.replace(",", "|"))
        self.add("unbalanced.tsv", LEDGER.replace("J1", "J2").replace(",", "\t").replace("19.46", "19.45", 1))
        self.add("ambiguous.txt", LEDGER.replace("J1", "J3").replace("2025-03-01", "03/01/2025").replace(",", ";"))
        self.add("bank.tsv", BANK)
        report = self.run_cli("--bank-positive=credit", "--cash-account=1000")
        self.assertEqual(report["counts"]["issues"]["shared_entry_id"], 2)
        self.assertEqual(report["counts"]["issues"]["ambiguous_dates"], 1)
        self.assertEqual(report["counts"]["issues"]["unbalanced_entry"], 1)
        self.assertNotIn("accounts_argv", report)
        blocked = self.run_cli("--accounts")
        self.assertEqual(blocked["coverage"]["excluded_ledger_tables"], 4)
        self.assertEqual(blocked["cells"], [])
        for item in report["files"]:
            self.assertNotIn("group_argv", item)
            for table in item["tables"]:
                self.assertNotIn("group_argv", table)
                self.assertFalse(table["import_candidate"])

    def test_retained_exhibit_csv_to_cited_change_without_book_or_pdf(self):
        cases = {"glantz_1za192": (75, 1, 0), "square_one": (1050, 1, 75), "magnify": (2364, 6, 335)}
        for case in cases:
            original = blmis_source.FIXTURE_DIR.parent / ("blmis_" + case) / "rows.csv"
            self.add(case + ".txt", original.read_bytes())
        report = self.run_cli()
        self.assertEqual(report["counts"]["rows"], 3489)
        self.assertEqual(report["counts"]["import_candidates"], 0)
        self.assertEqual(report["counts"]["issues"], {"case_source": 3})
        for item in report["files"]:
            count, accounts, changes = cases[Path(item["path"]).stem]
            self.assertEqual(item["kind"], "exhibit_csv")
            argv = item["scan_argv"]
            self.assertEqual(argv[-2:], ["--csv-sha256", item["sha256"]])
            event = json.loads(subprocess.check_output(argv, cwd=self.root, timeout=15))
            self.assertEqual(event["event"], "exhibit_csv_scanned")
            self.assertEqual(event["source_observations"], count)
            self.assertEqual(event["csv_sha256"], item["sha256"])
            self.assertEqual(len(event["account_scope"]), accounts)
            self.assertEqual(sum(row["change_count"] for row in event["accounts"].values()), changes)
            self.assertEqual(event["change_count"], changes)
            self.assertEqual(event["changed_account_count"], {0: 0, 75: 1, 335: 3}[changes])
            if changes:
                row_arg = event["selector_argv"]["row"]
                detail = json.loads(subprocess.check_output([*argv, *row_arg], cwd=self.root, timeout=15))
                self.assertEqual(detail["row"]["row_id"], row_arg[1])
                self.assertNotIn("journal", detail["row"])
                self.assertEqual(len(detail["row"]["raw_line_sha256"]), 64)
            else:
                self.assertEqual(event["account_scope"], ["1ZA192"])
                self.assertNotIn("row", event["selector_argv"])

    def test_grouped_original_exhibit_cells_agree_with_independent_case_readers(self):
        # Read the original field text separately. Case-specific decoders may
        # interpret a dash or remove a footnote. Generic intake must refuse both.
        exact = grouped = negatives = refused = 0
        for module in (blmis_source, blmis_square_one, blmis_magnify):
            rows, _ = module.load_fixture()
            with (module.FIXTURE_DIR / "rows.csv").open(encoding="utf-8", newline="") as stream:
                for original, parsed in zip(csv.DictReader(stream), rows, strict=True):
                    self.assertEqual(original["row_id"], parsed["row_id"])
                    for field, cell in original.items():
                        if not field.endswith("_literal") or field == "date_literal":
                            continue
                        citation = (original["row_id"], field)
                        if cell in ("", "-") or "*" in cell or "[" in cell:
                            with self.assertRaises(ValueError, msg=citation):
                                intake.minor(cell, 2, number_format="1,234.56")
                            refused += 1
                            continue
                        actual = intake.minor(cell, 2, number_format="1,234.56")
                        self.assertEqual(actual, parsed[field.removesuffix("_literal") + "_cents"], citation)
                        exact += 1
                        grouped += "," in cell
                        negatives += cell.startswith("(")
        self.assertEqual((exact, grouped, negatives, refused), (10873, 5606, 9273, 23792))

    def test_reformatted_exhibits_locate_every_balance_change_including_unposted_rows(self):
        # Controlled bank-shaped projections of public observations, in original
        # order. Compare adjacent balances against an independent cumulative fold.
        streams = {}
        for module in (blmis_source, blmis_square_one, blmis_magnify):
            rows, _ = module.load_fixture()
            for row in rows:
                streams.setdefault(row["account"], []).append(row)
        expected = {}
        for account, rows in streams.items():
            export = ["Date,Amount,Currency,Running Balance,Reference\n"]
            running = previous_gap = 0
            for number, row in enumerate(rows, 2):
                movement = row["cash_movement_cents"] + row["transfer_movement_cents"]
                printed = row["printed_balance_cents"]
                running += movement
                gap = printed - running
                if gap != previous_gap:
                    expected[account, number] = gap - previous_gap
                previous_gap = gap
                export.append(f'{row["date"]},{blmis_source.money(movement)},USD,'
                              f'{blmis_source.money(printed)},{row["row_id"]}\n')
            self.add(account + ".csv", "".join(export))
        scan = intake.scan(self.root, bank_positive="credit", cash_account="1000", detail=True)
        self.assertEqual(scan["counts"]["rows"], 3489)
        self.assertEqual(scan["counts"]["issues"], dict(balance_gap=410, balance_observations=6,
                                                        unmatched_bank_line=4))
        self.assertEqual(scan["reconciliation"]["excluded"], {"bank_candidate_tables": 7})
        self.assertEqual(scan["reconciliation"]["movements"], 4)
        actual = {}
        observations = 0
        for item in scan["files"]:
            table, = item["tables"]
            self.assertEqual(len(table["rows"]), table["row_count"])
            observations += sum(bool(row.get("observation_only")) for row in table["rows"])
            for issue in table["issues"]:
                if issue["code"] == "balance_gap":
                    actual[Path(item["path"]).stem, issue["row"]] = int(issue["difference_minor"])
        self.assertEqual(observations, 1489)
        self.assertEqual(actual, expected)

    def test_explicit_zero_with_balance_never_becomes_a_movement_or_preview(self):
        path = self.add("bank.csv", "Date,Amount,Currency,Balance\n2025-03-01,0.00,USD,10.00\n"
                        "2025-03-02,2.00,USD,12.00\n2025-03-03,-0.00,USD,12.01\n")
        args = ["--cash-account=1000", "--bank-positive=credit"]
        scan = self.run_cli(*args)
        self.assertEqual(scan["reconciliation"]["movements"], 0)
        self.assertNotIn("bank_layout", scan["files"][0])
        self.assertNotIn("bank_preview", scan["files"][0])
        notice, = self.run_cli(*args, "--issues=balance_observations")["issues"]
        self.assertEqual(notice["rows"], [2, 4])
        gap, = self.run_cli(*args, "--issues=balance_gap")["issues"]
        self.assertEqual((gap["previous_row"], gap["row"], gap["difference_minor"]), (3, 4, "1"))
        self.assertEqual(gap["balance_check"]["signed_minor"], "0")
        path.write_text(path.read_text().replace("12.01", "12.00"))
        exact = self.run_cli(*args)
        self.assertEqual(exact["counts"]["issues"], {"balance_observations": 1})
        self.assertEqual(exact["reconciliation"]["excluded"], {"bank_candidate_tables": 1})
        self.assertNotIn("bank_layout", exact["files"][0])
        self.assertNotIn("bank_preview", exact["files"][0])
        for header, row in [("Amount", "0"), ("Amount,Balance", ",0"), ("Amount,Balance", "0,"),
                            ("Debit,Credit,Balance", "0,,0"), ("Amount,Balance", "0.000,0")]:
            with self.subTest(header=header, row=row):
                path.write_text(f"Date,Currency,{header}\n2025-03-01,USD,{row}\n")
                invalid = self.run_cli(*args)
                self.assertEqual(invalid["counts"]["issues"], {"invalid_amount": 1})
                self.assertEqual(invalid["reconciliation"]["movements"], 0)

    def test_glantz_real_normalized_rows(self):
        # Use every monetary row of the authenticated B-2 exhibit. The
        # source profile and units are external declarations, not inferred.
        _, payloads = blmis_source.package_payloads(blmis_source.FIXTURE_DIR)
        self.add("legacy.csv", payloads["legacy.csv"])
        result = intake.scan(self.root, unit="USD", source_system=blmis_source.SOURCE_SYSTEM, detail=True)
        table = result["files"][0]["tables"][0]
        self.assertEqual(result["counts"]["issues"], {})
        self.assertEqual((table["entry_count"], table["row_count"]), (74, 148))
        mapping = tomllib.loads(table["import_fields"]["column_map"])
        self.assertEqual(mapping["columns"], tomllib.loads(blmis_source.COLUMN_MAP)["columns"])
        self.assertEqual(set(table["import_fields"]["account_map"]),
                         {blmis_source.PRINCIPAL_ACCOUNT, blmis_source.CASH_ACCOUNT, blmis_source.TRANSFER_ACCOUNT})
        self.assertEqual(sum(int(row["signed_minor"]) for row in table["rows"]), 0)

    def test_ambiguities_block_handoff(self):
        self.add("ambiguous.csv", LEDGER.replace("2025-03-01", "03/01/2025"))
        self.add("competing.csv", LEDGER.replace("Debit", "DR,Debit"))
        self.add("unknown.csv", LEDGER.replace("USD", "ZZZ"))
        self.add("wrong-unit.csv", LEDGER.replace("USD", "EUR", 1))
        self.add("broken.csv", LEDGER.replace("19.46", "19.461"))
        self.add("date.csv", LEDGER.replace("2025-03-01", "2025-02-29"))
        self.add("date-conflict.csv", LEDGER.replace("2025-03-01", "2025-02-28", 1))
        self.add("identity.csv", LEDGER.replace("J1,", ",", 1))
        self.add("debit.csv", LEDGER.replace(",19.46,,", ",19.46,1,"))
        self.add("ragged.csv", LEDGER + "too,few,columns\n")
        self.add("header.csv", "Date,Date,Amount\n2010-01-01,,5\n")
        self.add("control.csv", LEDGER.replace("Credit", "Credit,Amount").replace("USD", "-19.46,USD"))
        result = intake.scan(self.root, detail=True)
        self.assertEqual(result["counts"]["import_candidates"], 0)
        for code in ("ambiguous_dates", "ambiguous_column", "unknown_unit", "unbalanced_entry",
                     "invalid_amount", "invalid_date", "conflicting_entry", "missing_identity",
                     "ragged_row", "bad_header"):
            self.assertIn(code, result["counts"]["issues"])
        for report in result["files"]:
            self.assertNotIn("import_fields", report["tables"][0])

    def test_explicit_date_order_preserves_exact_identity_and_scale(self):
        self.add("ledger.csv", "entry_id,date,account,amount\n"
                 " A,05/04/2025,1000,1.001\n A,05/04/2025,4000,-1.001\n"
                 "A,05/04/2025,1000,7\nA,05/04/2025,4000,-7\n")
        for order, resolved in (("MDY", "2025-05-04"), ("DMY", "2025-04-05")):
            report = intake.scan(self.root, date_order=order, unit="KWD", detail=True)
            table = report["files"][0]["tables"][0]
            self.assertEqual(table["entry_count"], 2)
            self.assertEqual(table["rows"][0]["entry_id"], " A")
            self.assertEqual(table["rows"][0]["signed_minor"], "1001")
            self.assertEqual(table["rows"][0]["date"], resolved)
            self.assertEqual(tomllib.loads(table["import_fields"]["column_map"])["parsing"]["date_order"], order)
        self.assertEqual(intake.scan(self.root, date_order="MDY", unit="JPY")["counts"]["import_candidates"], 0)

    def test_duplicate_and_bank_match(self):
        self.add("a.csv", LEDGER)
        self.add("b.tsv", BANK)
        options = {"cash_account": "1000", "bank_positive": "credit", "detail": True}
        self.assertEqual(intake.scan(self.root)["counts"]["issues"]["unknown_direction"], 1)
        scan = intake.scan(self.root, **options)
        match, = scan["match_candidates"]
        self.assertEqual(match["bank"], {"path": "b.tsv", "table": "delimited", "row": 2})
        self.assertEqual(match["ledger"], {"path": "a.csv", "table": "csv", "row": 2})
        self.assertEqual((match["account"], match["entry_id"], match["signed_minor"]), ("1000", "J1", "1946"))
        self.add("copy.csv", LEDGER)
        duplicate = intake.scan(self.root, **options)
        self.assertEqual(duplicate["counts"]["issues"]["duplicate_file"], 2)
        self.assertEqual(duplicate["counts"]["import_candidates"], 0)
        self.assertEqual(duplicate["match_candidates"], [])
        refusal = self.run_cli("--expect-manifest", scan["manifest_sha256"], exit_code=8)
        self.assertEqual(refusal["code"], "manifest_mismatch")
        self.assertNotIn("files", refusal)

    def test_native_csv_is_cited_at_its_coordinate_and_never_offered_for_reimport(self):
        self.add("renamed export", NATIVE)
        self.add("bank.csv", STATEMENT)
        page = self.run_cli("--cash-account", "1000")
        self.assertEqual(page["counts"]["issues"], {"unmatched_bank_line": 1})
        self.assertEqual(page["counts"]["import_candidates"], 0)
        self.assertNotIn("rehearsal", page)
        bank, ledger = page["files"]
        statement = bank["tables"][0]["statement"]
        self.assertEqual((statement["instrument_id"], statement["opening_minor"], statement["closing_minor"]),
                         ("CHECKING", "20000", "21446"))
        self.assertEqual(page["reconciliation"]["by_unit"]["USD"]["bank_minus_ledger_minor"], "-500")
        self.assertEqual(page["match_candidates"][0]["ledger"]["row"], 6)
        self.assertEqual(ledger["kind"], "csv_gl")
        group = json.loads(subprocess.check_output(ledger["group_argv"], cwd=self.root, timeout=15))
        self.assertNotIn("rehearsal", group)
        self.assertEqual(group["entry_ids"], ["E1"])
        self.assertEqual([(r["row"], r["line_no"], r["recorded_seq"], r["signed_minor"]) for r in group["rows"]],
                         [(6, 1, "25", "1946"), (8, 2, "25", "-1946")])
        coordinate = group["native_export"]["declared_coordinate"]
        self.assertEqual((coordinate["book"], coordinate["known_at"]), ("Demo Book", "30"))
        self.assertEqual(coordinate["certificate_digest"], "b" * 64)
        entry = self.run_cli("--entry=E1", "--cash-account=1000")
        self.assertEqual(entry["groups"][0]["native_export"], group["native_export"])
        index = self.run_cli("--cash-account=1000", "--account=1000")
        self.assertEqual(index["declared_coordinates"], {"renamed export": coordinate})
        cash, = index["cells"]
        detail = json.loads(subprocess.check_output([*index["read_argv"], *cash["selector_argv"]], timeout=15))
        self.assertEqual(detail["native_export"], group["native_export"])
        self.assertEqual(detail["legs"][0]["cash_review"]["counterpart"]["row"], 2)
        self.assertEqual(cash["net_minor"], "1946")
        self.assertNotIn("rehearsal", detail)
        self.assertEqual(json.loads(subprocess.check_output(
            [*detail["read_argv"], *detail["legs"][0]["selector_argv"]], timeout=15)), entry)
        missing, = self.run_cli("--reconcile=unresolved", "--cash-account=1000")["movements"]
        self.assertEqual((missing["party"], missing["signed_minor"], missing["value_date"]),
                         ("Bank, Inc.", "-500", "2025-03-03"))

    def test_native_dimensions_preserve_per_entity_activity_and_unresolved_bank_identities(self):
        a, b, party = "a" * 32, "b" * 32, "c" * 32
        header = NATIVE.split("E1,1,")[0].replace("memo\n", "memo,dimension_set_v1\n").replace(
            "|entries=1", "|entries=1|dimension_encoding=fa-dimension-ids-v1")
        rows = (f"E1,1,2025-03-01,25,12,1000,D,19.46,USD,2,,,,1:{a};12:{party}\n"
                f"E1,2,2025-03-01,25,12,4000,C,19.46,USD,2,,,,1:{a}\n"
                f"E1,3,2025-03-01,25,12,1000,C,19.46,USD,2,,,,1:{b}\n"
                f"E1,4,2025-03-01,25,12,4000,D,19.46,USD,2,,,,1:{b}\n")
        self.add("multi.csv", header + rows)
        self.add("statement.csv", STATEMENT)
        result = self.run_cli("--account=1000", "--cash-account=1000")
        self.assertEqual(result["counts"]["match_candidates"], 0)
        self.assertEqual(result["counts"]["issues"]["unresolved_identity"], 1)
        self.assertEqual([(c["legal_entity_vid"], c["net_minor"]) for c in result["cells"]],
                         [(a, "1946"), (b, "-1946")])
        detail = json.loads(subprocess.check_output([*result["read_argv"], *result["cells"][0]["selector_argv"]],
                                                    timeout=15))
        leg, = detail["legs"]
        self.assertEqual(leg["dimensions"], [{"dimension": 1, "value": a}, {"dimension": 12, "value": party}])
        self.assertEqual((leg["cash_review"]["status"], leg["party_vid"]), ("unresolved_identity", party))
        self.assertNotIn("party", leg)
        page = self.run_cli("--cash-account=1000", "--issues=unresolved_identity")
        issue, = page["issues"]
        self.assertEqual(issue["comparison"], {"party": dict(bank="P1", ledger_field="party_vid", ledger=party)})
        disputed = self.follow_intake(page["read_argv"] + issue["selector_argv"])
        self.assertEqual(disputed["entry_id"], "E1")
        self.assertEqual(disputed["match_candidates"], [])
        # Each damaged export still nets to zero in USD.
        for i, (replacement, code) in enumerate(((f"1:{b}", "unbalanced_entry"),
                                                  ("", "unresolved_native_entity"),
                                                  (f"1:{a};1:{b}", "unreadable_table"),
                                                  (f"12:{party};1:{a}", "unreadable_table"),
                                                  (f"1:{a.upper()}", "unreadable_table"))):
            path = self.add(f"changed-{i}.csv", header + rows.replace(f"1:{a}\n", replacement + "\n"))
            reply = json.loads(subprocess.check_output([sys.executable, "-B", intake.__file__, path, "--accounts"],
                                                       timeout=15))
            self.assertIn(code, reply["counts"]["issues"])
            self.assertEqual(reply["cells"], [])

    def test_native_coordinates_scales_sides_and_bank_controls_fail_closed(self):
        for index, (old, new) in enumerate([
                ("known_at=30", "known_at=24"), ("entries=1", "entries=0"), ("E1,2", "E1,1"),
                ("4000,C,", "4000,?,"), ("4000,C,19.46", "4000,C,19.45"),
                ("USD,2", "USD,3"), ("2025-03-31", "2025-02-28")]):
            path = self.add(f"bad{index}.csv", NATIVE.replace(old, new))
            scan = intake.scan(path, detail=True, cash_account="1000")
            self.assertTrue(scan["counts"]["issues"], old)
            self.assertEqual(scan["counts"]["import_candidates"], 0)
            self.assertEqual(scan["reconciliation"]["movements"], 0)
        for index, bad in enumerate([
                STATEMENT.replace("214.46", "214.47"), STATEMENT.replace("CRDT", "D"),
                STATEMENT.replace("19.46", "-19.46"), STATEMENT.replace("CHECKING", "OTHER", 1),
                STATEMENT.replace("2025-03-03", "2025-02-31"), STATEMENT.replace("7,CHECKING", "x,CHECKING"),
                STATEMENT.replace("DBIT", "CRDT")]):
            path = self.add(f"statement{index}.csv", bad)
            scan = intake.scan(path, cash_account="1000", bank_positive="credit")
            self.assertTrue(scan["counts"]["issues"], index)
            self.assertEqual(scan["reconciliation"]["movements"], 0)

    def test_bank_sequence_checks_all_files_before_proposing_matches(self):
        self.add("gl.csv", LEDGER)
        self.add("z.csv", STATEMENT)
        # The later statement sorts first by filename.
        later = (STATEMENT.replace("7,CHECKING", "8,CHECKING").replace("2025-03", "2025-04")
                 .replace("04-31", "04-30").replace("214.46", "228.92").replace("200.00", "214.46"))
        self.add("a.csv", later)
        scan = self.run_cli("--cash-account", "1000")
        self.assertEqual(scan["counts"]["issues"], {"unmatched_bank_line": 3})
        self.assertEqual(scan["counts"]["match_candidates"], 1)
        self.add("alternate.csv", later.replace("214.46", "214.45").replace("228.92", "228.91"))
        conflict = self.run_cli("--cash-account", "1000")
        self.assertEqual(conflict["counts"]["issues"], {"statement_discontinuity": 3})
        self.assertEqual(conflict["counts"]["match_candidates"], 0)
        duplicate = self.run_cli("--cash-account=1000", "--issues=statement_discontinuity")
        for problem in duplicate["issues"]:
            self.assertEqual(problem["reasons"], ["duplicate_sequence"])
            self.assertNotIn("difference_minor", problem)
            self.assertEqual({problem["previous_path"], problem["next_path"]}, {"a.csv", "alternate.csv"})
        self.add("second.csv", later.replace("CHECKING", "SAVINGS"))
        mixed = self.run_cli("--cash-account", "1000")
        self.assertEqual(mixed["counts"]["issues"]["competing_instruments"], 4)
        self.assertEqual(mixed["counts"]["issues"]["statement_discontinuity"], 3)
        self.assertEqual(mixed["counts"]["match_candidates"], 0)

    def test_discontinuities_explain_every_break_without_subtracting_unrelated_balances(self):
        # Reverse path order. The first discontinuity must not mask the later ones.
        self.add("z.csv", STATEMENT)
        self.add("y.csv", STATEMENT.replace("7,CHECKING", "10,CHECKING"))
        self.add("x.csv", STATEMENT.replace("7,CHECKING", "11,CHECKING").replace("03-31", "03-30")
                 .replace("200.00", "214.47").replace("214.46", "228.93"))
        self.add("a.csv", STATEMENT.replace("7,CHECKING,USD", "12,CHECKING,EUR"))
        inventory = self.run_cli("--cash-account=1000", "--triage")
        self.assertEqual(inventory["reconciliation"]["excluded"], {"bank_candidate_tables": 4})
        self.assertEqual(inventory["reconciliation"]["movements"], 0)
        self.assertFalse(any("preview" in f for f in inventory["files"]))
        page = self.follow_intake(inventory["read_argv"] + ["--issues=statement_discontinuity"])
        self.assertEqual(page["total"], 4)
        problems = {p["path"]: p for p in page["issues"]}
        missing = problems["y.csv"]
        self.assertEqual(missing["reasons"], ["missing_sequences"])
        self.assertEqual(missing["missing_sequences"], "2")
        self.assertNotIn("difference_minor", missing)
        gap = problems["x.csv"]
        self.assertEqual((gap["previous_path"], gap["next_path"]), ("y.csv", "x.csv"))
        self.assertEqual(gap["reasons"], ["date_regression", "opening_balance"])
        self.assertEqual(gap["previous"], dict(sequence_number="10", statement_date="2025-03-31",
                                               unit="USD", closing_minor="21446"))
        self.assertEqual(gap["following"], dict(sequence_number="11", statement_date="2025-03-30",
                                                unit="USD", opening_minor="21447"))
        self.assertEqual(gap["difference_minor"], "1")
        self.assertEqual(problems["a.csv"]["reasons"], ["unit_change"])
        self.assertNotIn("difference_minor", problems["a.csv"])
        self.assertEqual(set(page["sources"]), set(problems))

    def test_cash_review_accounts_for_both_sides_even_when_net_gap_is_zero(self):
        ledger = "Journal ID,Date,Account,Amount,Currency,Reference,Party\n"
        for entry, day, amount, unit, ref in (
                ("A", "01", "4", "USD", "R1"), ("B", "01", "4", "USD", "R2"),
                ("C", "02", "3", "USD", "R3"), ("D", "03", "9", "USD", "R4"),
                ("E", "03", "9", "USD", ""), ("F", "04", "1.01", "USD", "R5"),
                ("G", "05", "7", "JPY", "R6")):
            ledger += (f"{entry},2026-01-{day},1000,{amount},{unit},{ref},P\n"
                       f"{entry},2026-01-{day},4000,-{amount},{unit},{ref},P\n")
        self.add("ledger.csv", ledger)
        self.add("bank.csv", "Date,Amount,Currency,Reference,Party\n"
                 "2026-01-01,4,USD,R2,P\n2026-01-01,4,USD,R1,P\n"
                 "2026-01-02,3,USD,R3,OTHER\n"
                 "2026-01-03,9,USD,R4,P\n2026-01-03,9,USD,R8,P\n"
                 "2026-01-06,1.01,USD,R5,P\n2026-01-05,-7,EUR,R6,P\n")
        opts = ["--cash-account=1000", "--bank-positive=credit"]
        scan = self.run_cli(*opts)
        self.assertEqual(scan["counts"]["import_candidates"], 1)
        pairs = scan["match_candidates"]
        self.assertEqual([(p["entry_id"], p["bank"]["row"]) for p in pairs], [("B", 2), ("A", 3)])
        self.assertTrue(all("unique_reference" in p["basis"] for p in pairs))
        review = scan["reconciliation"]
        self.assertEqual(review["by_side"], {
            side: {"candidate": 2, "conflict": 1, "ambiguous": 2, side + "_only": 2}
            for side in ("ledger", "bank")})
        self.assertEqual((review["movements"], review["unresolved"]), (14, 10))
        self.assertEqual(review["by_unit"], {
            "USD": dict(ledger_minor="3001", bank_minor="3001", bank_minus_ledger_minor="0"),
            "JPY": dict(ledger_minor="7", bank_minor="0", bank_minus_ledger_minor="-7"),
            "EUR": dict(ledger_minor="0", bank_minor="-700", bank_minus_ledger_minor="-700")})
        page = json.loads(subprocess.check_output(scan["reconcile_argv"], cwd=self.root, timeout=15))
        self.assertEqual(page, self.run_cli(*opts, "--reconcile", "unresolved"))
        self.assertEqual(page["event"], "forensic_reconciliation")
        self.assertIsNone(page["next_argv"])
        self.assertEqual(len(page["movements"]), 10)
        self.assertEqual(len({(r["path"], r["row"]) for r in page["movements"]}), 10)
        self.assertFalse(any(r["cash_review"]["status"] == "candidate" for r in page["movements"]))
        entry = self.run_cli(*opts, "--entry=C")
        conflict = next(r for r in page["movements"] if r["side"] == "bank" and r["row"] == 4)
        self.assertEqual(conflict["cash_review"]["status"], "conflict")
        self.assertEqual(self.follow_intake(page["read_argv"] + conflict["cash_review"]["selector_argv"]), entry)
        issues = self.run_cli(*opts, "--issues=conflicting_match")
        problem, = issues["issues"]
        self.assertEqual(problem["movement"], dict(date="2026-01-02", unit="USD", signed_minor="300"))
        self.assertEqual(problem["comparison"], {"party": dict(bank="OTHER", ledger_field="party", ledger="P")})
        self.assertEqual(self.follow_intake(issues["read_argv"] + problem["selector_argv"]), entry)
        self.assertEqual(issues["sources"], entry["sources"])
        unpaired = self.run_cli(*opts, "--issues=unmatched_bank_line")["issues"]
        self.assertEqual([p["movement"] for p in unpaired], [
            dict(date="2026-01-06", unit="USD", signed_minor="101"),
            dict(date="2026-01-05", unit="EUR", signed_minor="-700")])
        self.assertFalse(any("selector_argv" in p or "comparison" in p for p in unpaired))
        for row in page["movements"]:
            if row["cash_review"]["status"] == "ambiguous":
                self.assertNotIn("selector_argv", row["cash_review"])
        self.assertEqual(set(entry["sources"]), {"bank.csv", "ledger.csv"})
        leg, other = entry["groups"][0]["legs"]
        self.assertEqual(leg["cash_review"]["fields"], ["party"])
        self.assertEqual(leg["cash_review"]["counterpart"]["row"], 4)
        self.assertNotIn("cash_review", other)
        self.assertEqual(self.run_cli(*opts, "--entry=F")["groups"][0]["legs"][0]["cash_review"]["status"],
                         "ledger_only")
        self.assertNotIn("reconciliation", self.run_cli())
        self.assertIn("--cash-account", self.run_cli("--reconcile", "all", exit_code=2)["fix"])
        self.run_cli(*opts, "--reconcile", "all", "--detail", exit_code=2)

    def test_movement_cells_isolate_entities_units_sources_and_zero_nets(self):
        header = "Journal ID,Posting Date,Entity,Account,Amount,Currency\n"
        rows = ("A,2025-01-01,X,cash,90071992547409.93,USD\nA,2025-01-01,X,other,-90071992547409.93,USD\n"
                "B,2025-01-02,X,other,90071992547409.93,USD\nB,2025-01-02,X,cash,-90071992547409.93,USD\n"
                "C,2025-01-03,Y,cash,9.10,USD\nC,2025-01-03,Y,other,-9.10,USD\n"
                "D,2025-01-04,X,cash,9.10,KWD\nD,2025-01-04,X,other,-9.10,KWD\n")
        self.add("first.csv", header + rows)
        self.add("second.csv", header + "E,2025-01-05,X,cash,9.10,USD\nE,2025-01-05,X,other,-9.10,USD\n")
        self.add("duplicate.csv", LEDGER)
        self.add("copy.csv", LEDGER)
        result = self.run_cli("--account=cash")
        self.assertEqual(result["total_cells"], 4)
        self.assertEqual(result["coverage"], {"excluded_ledger_tables": 2, "included_tables": 2, "included_legs": 10})
        self.assertEqual(result["counts"]["issues"]["duplicate_file"], 2)
        self.assertEqual({(c["path"], c["legal_entity"], c["unit"], c["scale"]):
                          (c["debit_minor"], c["credit_minor"], c["net_minor"], c["postings"])
                          for c in result["cells"]}, {
                              ("first.csv", "X", "USD", 2): ("9007199254740993", "9007199254740993", "0", 2),
                              ("first.csv", "Y", "USD", 2): ("910", "0", "910", 1),
                              ("first.csv", "X", "KWD", 3): ("9100", "0", "9100", 1),
                              ("second.csv", "X", "USD", 2): ("910", "0", "910", 1)})
        zero, = [c for c in result["cells"] if c["net_minor"] == "0"]
        self.assertEqual((zero["first_date"], zero["last_date"], zero["entries"]), ("2025-01-01", "2025-01-02", 2))
        self.assertEqual(self.run_cli("--account=CASH")["cells"], [])

    def control_args(self, rows):
        # The reviewer supplies an independent file outside the evidence inventory.
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        control = folder / "trial activity.csv"
        with control.open("x", encoding="utf-8", newline="") as out:
            writer = csv.writer(out)
            writer.writerow("path table start end account legal_entity legal_entity_vid unit postings "
                            "debit_minor credit_minor".split())
            writer.writerows(rows)
        return ["--controls", str(control), "--expect-controls", hashlib.sha256(control.read_bytes()).hexdigest()]

    def test_irregular_period_controls_detect_balanced_date_shift_and_drill_to_exact_entry(self):
        self.add("journal.csv", "Journal ID,Posting Date,Account,Amount,Currency\n"
                 "A,2025-01-25,cash,1.00,USD\nA,2025-01-25,sales,-1.00,USD\n"
                 "B,2025-01-26,cash,2.00,USD\nB,2025-01-26,sales,-2.00,USD\n"
                 "C,2025-02-15,cash,4.00,USD\nC,2025-02-15,sales,-4.00,USD\n")
        first, second = ("2024-12-29", "2025-01-25"), ("2025-01-26", "2025-02-22")
        controls = [["journal.csv", "csv", *period, code, "", "", "USD", count, debit, credit]
                    for period, count, cents in ((first, 2, 300), (second, 1, 400))
                    for code, debit, credit in (("cash", cents, 0), ("sales", 0, cents))]
        whole = self.run_cli("--accounts")
        self.assertEqual([c["net_minor"] for c in whole["cells"]], ["700", "-700"])
        args = self.control_args(controls)
        report = self.follow_intake(whole["read_argv"] + args, 8)
        self.assertEqual((report["event"], report["status"], report["controls_sha256"]),
                         ("forensic_controls", "mismatch", args[-1]))
        self.assertEqual(report["totals"], dict(expected=4, observed=4, matched=0, changed=4, missing=0, extra=0))
        cash, = [c for c in report["differences"] if c["account"] == "cash" and c["start"] == second[0]]
        self.assertEqual(cash["delta"], dict(postings=1, debit_minor="200", credit_minor="0", net_minor="200"))
        detail = self.follow_intake(report["read_argv"] + cash["selector_argv"])
        self.assertEqual([leg["entry_id"] for leg in detail["legs"]], ["B", "C"])
        self.assertEqual(detail["cell"]["debit_minor"], "600")
        entry = self.follow_intake(detail["read_argv"] + detail["legs"][0]["selector_argv"])
        self.assertEqual([r["row"] for r in entry["groups"][0]["legs"]], [4, 5])
        period = self.run_cli("--dates=" + "..".join(second), "--account=cash")
        self.assertEqual(period["cells"], [detail["cell"]])
        # Even changing only a boundary that leaves membership unchanged invalidates the citation.
        drift = [a.replace(second[1], "2025-02-23") for a in cash["selector_argv"]]
        self.assertEqual(self.follow_intake(report["read_argv"] + drift, 8)["code"], "cell_mismatch")

    def test_omes_controls_from_original_columns_and_paged_source_record_recovery(self):
        # Independent of the native preparer's grouping, date and money functions.
        source = intake.oklahoma_gl.DATA_DIR / "source.csv"
        self.add("agency.csv", source.read_bytes())
        periods = {"10": ("2024-04-01", "2024-04-30"), "11": ("2024-05-01", "2024-05-31"),
                   "12": ("2024-06-01", "2024-06-30")}
        expected = {}
        with source.open(encoding="cp1252", newline="") as stream:
            for number, row in enumerate(csv.DictReader(stream), 1):
                cents = Decimal(row["SUM(L.POSTED_TOTAL_AMT)"]) * 100
                self.assertEqual(cents, int(cents))
                if cents:
                    expected.setdefault((row["ACCOUNTING_PERIOD"], row["ACCOUNT"]), {})[number] = int(cents)
        controls = [["agency.csv", "monthly_activity", *periods[period], account, "", "", "USD", len(amounts),
                     sum(max(x, 0) for x in amounts.values()), sum(max(-x, 0) for x in amounts.values())]
                    for (period, account), amounts in sorted(expected.items())]
        base = self.run_cli("--triage")["read_argv"]
        match = self.follow_intake(base + self.control_args(controls))
        self.assertEqual((match["status"], match["totals"]["matched"], match["differences"]), ("matched", 12, []))
        self.assertEqual((match["counts"]["rows"], match["coverage"]["included_legs"]), (312, 306))
        self.assertEqual(controls[0][4:], ["101000", "", "", "USD", 68, 734751321, 1558520183])
        controls[0][-2] += 1
        report = self.follow_intake(base + self.control_args(controls), 8)
        self.assertEqual(report["totals"]["matched"], 11)
        diff, = report["differences"]
        self.assertEqual((diff["delta"]["debit_minor"], diff["control_line_end"]), ("-1", 2))
        # Recover every contributing record from a fresh process using only the receipt.
        recovered = {}
        argv = report["read_argv"] + diff["selector_argv"]
        while argv:
            page = self.follow_intake(argv)
            self.assertEqual(page["offset"], len(recovered))
            self.assertEqual((page["start"], page["end"]), periods["10"])
            for leg in page["legs"]:
                record = leg["source"]["selected_record"]
                self.assertNotIn(record, recovered)
                self.assertEqual(record + 1, leg["row"])
                recovered[record] = int(leg["signed_minor"])
            argv = page["next_argv"]
        self.assertEqual(recovered, expected["10", "101000"])
        for row in controls:
            if row[2] == "2024-04-01":
                row[2] = "2024-04-02"
        partial = self.follow_intake(base + self.control_args(controls), 2)
        self.assertIn("complete calendar months", partial["fix"])

    def test_control_coverage_cannot_net_opposite_errors_across_sources_or_ignore_unresolved_tables(self):
        self.add("a.csv", LEDGER)
        self.add("b.csv", LEDGER.replace("J1,", "J2,").replace("19.46", "19.47"))
        rows = [[path, "csv", "2025-03-01", "2025-03-31", code, "", "", "USD", 1, debit, credit]
                for path, amount in (("a.csv", 1946), ("b.csv", 1947))
                for code, debit, credit in (("1000", amount, 0), ("4000", 0, amount))]
        base = self.run_cli()["read_argv"]
        swapped = [["b.csv" if r[0] == "a.csv" else "a.csv", *r[1:]] for r in rows]
        wrong = self.follow_intake(base + self.control_args(swapped), 8)
        self.assertEqual([d["delta"]["net_minor"] for d in wrong["differences"]], ["-1", "1", "1", "-1"])
        pin = self.control_args(rows)
        self.assertEqual(self.follow_intake(base + pin)["status"], "matched")
        self.add("unknown.csv", "Account,Missing Column\n900,x\n")
        incomplete = self.follow_intake(self.run_cli()["read_argv"] + pin, 8)
        self.assertEqual((incomplete["status"], incomplete["differences"]), ("incomplete", []))
        self.assertEqual(incomplete["coverage"]["unresolved_tables"], 1)

    def test_control_union_keeps_zero_net_count_only_missing_extra_and_excluded_sources(self):
        self.add("first.csv", "Entry ID,Date,Account,Entity,Amount,Currency\n"
                 "A,2025-02-01,a,X,90071992547409.93,USD\nA,2025-02-01,b,X,-90071992547409.93,USD\n"
                 "B,2025-02-02,b,X,90071992547409.93,USD\nB,2025-02-02,a,X,-90071992547409.93,USD\n"
                 "C,2025-03-01,a,Y,0.100,KWD\nC,2025-03-01,b,Y,-0.100,KWD\n")
        common = ["first.csv", "csv", "2025-02-01", "2025-02-28"]
        amount = 9007199254740993
        args = self.control_args([[*common, "a", "X", "", "USD", 2, amount - 1, amount - 1],
                                  [*common, "b", "X", "", "USD", 3, amount, amount],
                                  [*common, "b", "Y", "", "KWD", 1, 0, 100]])
        result = self.follow_intake(self.run_cli()["read_argv"] + args, 8)
        self.assertEqual(result["totals"], dict(expected=3, observed=4, matched=0, changed=2, missing=1, extra=2))
        gross, count, missing, *extras = result["differences"]
        self.assertEqual(gross["delta"], dict(postings=0, debit_minor="1", credit_minor="1", net_minor="0"))
        self.assertEqual(count["delta"], dict(postings=-1, debit_minor="0", credit_minor="0", net_minor="0"))
        self.assertIsNone(missing["observed"])
        self.assertNotIn("selector_argv", missing)
        self.assertEqual([(c["start"], c["end"], c["expected"], c["unit"]) for c in extras],
                         [("2025-03-01", "2025-03-01", None, "KWD")] * 2)
        self.add("broken.csv", LEDGER.splitlines()[0] + "\nJ2,2025-03-01,1000,19.46,,USD,P1,no credit\n")
        blocked = self.follow_intake(self.run_cli()["read_argv"] + args, 8)
        self.assertEqual((blocked["status"], blocked["coverage"]["excluded_ledger_tables"]), ("incomplete", 1))
        self.assertIn("--issues", blocked["next"])

    def test_control_pages_bind_all_inputs_and_never_drop_a_balanced_missing_entry(self):
        ledger = self.add("book.csv", LEDGER)
        good = [["book.csv", "csv", "2025-03-01", "2025-03-31", account, "", "", "USD", 1, d, c]
                for account, d, c in (("1000", 1946, 0), ("4000", 0, 1946))]
        base = self.run_cli()["read_argv"]
        self.assertEqual(self.follow_intake(base + self.control_args(good))["status"], "matched")
        absent = [[*row[:4], f"missing{i}-{row[4]}", *row[5:]] for i in range(7) for row in good]
        args = self.control_args(good + absent)
        report = self.follow_intake(base + args, 8)
        self.assertEqual((len(report["differences"]), report["totals"]["missing"]), (12, 14))
        more = self.follow_intake(report["next_argv"], 8)
        self.assertEqual((more["offset"], more["next_argv"], more["totals"]), (12, None, report["totals"]))
        self.assertEqual({r["account"] for r in report["differences"] + more["differences"]},
                         {r[4] for r in absent})
        cursor = ["--cursor", report["next_cursor"]]
        changed = self.control_args(good + absent[::-1])
        for command in (base + changed + cursor, base + args + ["--unit=USD"] + cursor, base + ["--accounts"] + cursor):
            self.assertEqual(self.follow_intake(command, 8)["code"], "cursor_mismatch")
        self.assertEqual(self.follow_intake(base + args[:-1] + ["0" * 64], 8)["code"], "controls_mismatch")
        with ledger.open("a") as out:
            out.write("J2,2025-04-01,1000,1,,USD,P2,z\nJ2,2025-04-01,4000,,1,USD,P2,z\n")
        self.assertEqual(self.follow_intake(report["next_argv"], 8)["code"], "manifest_mismatch")

    def test_activity_controls_refuse_malformed_or_unpinned_comparisons(self):
        self.add("book.csv", LEDGER)
        base = self.run_cli()["read_argv"]
        row = ["book.csv", "csv", "2025-03-01", "2025-03-31", "1000", "", "", "USD", 1, 1946, 0]
        for rows in ([], [row, row], [row[:-1]], [row + ["surplus"]], [[*row[:-1], "0.0"]],
                     [[*row[:-2], "-1", 0]], [[*row[:-3], 0, 10, 0]], [[*row[:-2], 0, 0]],
                     [[*row[:2], "2025-02-29", *row[3:]]],
                     [row, [*row[:2], "2025-03-31", "2025-04-30", *row[4:]]]):
            error = self.follow_intake(base + self.control_args(rows), 2)
            self.assertIn("activit", error["message"])
            self.assertTrue(error["fix"])
        args = self.control_args([row])
        for command in (args[:2], args[2:], [*args, "--detail"], [*args, "--dates=2025-03-01..2025-03-31"],
                        ["--account=1000", "--dates=2025-03-31..2025-03-01"]):
            self.assertEqual(self.follow_intake(base + command, 2)["event"], "error")
        self.assertIn("read_argv", self.run_cli(*args, exit_code=2)["fix"])

    def test_account_pagination_binds_scope_and_drills_interleaved_legs_to_whole_entries(self):
        # Same two accounts appear in 13 legs each. Other codes require a second index page.
        rows = "Journal ID,Date,Account,Amount\n"
        for account, sign in (("--file", 1), ("other", -1)):
            rows += "".join(f"--detail={i},2025-02-03,{account},{i * sign}\n" for i in range(1, 14))
        for i in range(12):
            rows += f"T{i},2025-02-03,A{i},1\nT{i},2025-02-03,B{i},-1\n"
        path = self.add("--entry=source.csv", rows)
        inventory = self.run_cli("--unit=JPY")
        index = json.loads(subprocess.check_output(inventory["accounts_argv"], cwd=self.root, timeout=15))
        self.assertEqual(index, self.run_cli("--accounts", "--unit=JPY"))
        self.assertEqual(index["sources"], {path.name: hashlib.sha256(rows.encode()).hexdigest()})
        self.assertEqual((index["total_cells"], len(index["cells"])), (26, 12))
        first, second = index["cells"][:2]
        self.assertEqual((first["net_minor"], second["net_minor"]), ("91", "-91"))
        self.assertEqual(self.run_cli("--unit=JPY", "--account=--file")["cells"], [first])
        codes = []
        page = index
        while True:
            self.assertEqual(page["offset"], len(codes))
            codes.extend(c["account"] for c in page["cells"])
            if not page["next_argv"]:
                break
            page = json.loads(subprocess.check_output(page["next_argv"], cwd=self.root, timeout=15))
        self.assertCountEqual(codes, ["--file", "other", *(f"{side}{i}" for i in range(12) for side in "AB")])
        action = [*index["read_argv"], *first["selector_argv"]]
        detail = json.loads(subprocess.check_output(action, cwd=self.root, timeout=15))
        self.assertEqual(detail["cell"], first)
        self.assertEqual([row["row"] for row in detail["legs"]], list(range(2, 14)))
        last = json.loads(subprocess.check_output(detail["next_argv"], cwd=self.root, timeout=15))
        self.assertIsNone(last["next_argv"])
        self.assertEqual(last["offset"], 12)
        leg, = last["legs"]
        self.assertEqual((leg["row"], leg["signed_minor"], leg["selector_argv"]), (14, "13", ["--entry=--detail=13"]))
        entry = json.loads(subprocess.check_output([*last["read_argv"], *leg["selector_argv"]], timeout=15))
        group, = entry["groups"]
        self.assertEqual([r["row"] for r in group["legs"]], [14, 27])
        self.assertEqual(json.loads(subprocess.check_output(group["group_argv"], timeout=15))["rows"], group["legs"])
        for args, cursor in [(["--account=--file"], index["next_cursor"]), (first["selector_argv"], index["next_cursor"]),
                             (second["selector_argv"], detail["next_cursor"]), (["--accounts"], detail["next_cursor"])]:
            self.assertEqual(self.run_cli("--unit=JPY", *args, "--cursor", cursor, exit_code=8)["code"], "cursor_mismatch")
        self.assertEqual(self.run_cli("--unit=USD", *first["selector_argv"], exit_code=8)["code"], "cell_mismatch")
        substituted = first["selector_argv"][0].replace("--cell=0.", "--cell=1.")
        self.assertEqual(self.run_cli("--unit=JPY", substituted, exit_code=8)["code"], "cell_mismatch")
        self.add("more.csv", LEDGER)
        stale = subprocess.run(action, timeout=15, capture_output=True, check=False)
        self.assertEqual((stale.returncode, json.loads(stale.stdout)["code"]), (8, "manifest_mismatch"))

    def test_large_ledger_movements_remain_read_only_and_require_every_leg(self):
        # The native batch ceiling must not truncate the last journal during a read.
        rows = "Journal ID,Date,Account,Amount,Currency\n" + "".join(
            f"{i},2025-03-01,cash,0.01,USD\n{i},2025-03-01,other,-0.01,USD\n" for i in range(4097))
        source = self.add("full.csv", rows)
        scan = self.run_cli()
        self.assertEqual(scan["counts"]["issues"], {"native_limit": 1})
        self.assertEqual(scan["counts"]["import_candidates"], 0)
        self.assertNotIn("rehearsal", scan)
        self.assertNotIn("group_argv", scan["files"][0])
        result = json.loads(subprocess.check_output(scan["accounts_argv"], timeout=15))
        self.assertEqual([(c["account"], c["net_minor"], c["entries"]) for c in result["cells"]],
                         [("cash", "4097", 4097), ("other", "-4097", 4097)])
        with source.open("a", encoding="utf-8") as out:
            out.write("4097,2025-03-01,cash,1.00,USD\n")
        blocked = self.run_cli("--accounts")
        self.assertEqual(blocked["counts"]["issues"], {"native_limit": 1, "unbalanced_entry": 1})
        self.assertEqual(blocked["cells"], [])

    def test_comparisons_use_all_4097_entries_without_unlocking_import_or_draft(self):
        source = self.add("full.csv", "Journal ID,Date,Account,Amount,Currency,Party,Reference\n" + "".join(
            f"J{i},2025-03-01,{account},{sign}{i}.01,USD,P,R{i}\n"
            for account, sign in (("cash", ""), ("other", "-")) for i in range(1, 4098)))
        self.add("bank.csv", "Date,Amount,Currency,Payee,Reference\n2025-03-01,4097.01,USD,P,R4097\n")
        self.add("bills.csv", "Invoice ID,Date,Amount,Currency,Party\nR4097,2025-03-01,4097.01,USD,P\n")
        opts = ("--cash-account=cash", "--bank-positive=credit")
        inventory = self.run_cli(*opts)
        self.assertEqual(inventory["counts"]["issues"], {"native_limit": 1})
        self.assertEqual(inventory["counts"]["import_candidates"], 0)
        self.assertNotIn("rehearsal", inventory)
        file = next(f for f in inventory["files"] if f["path"] == source.name)
        self.assertNotIn("group_argv", file)
        self.assertNotIn("group_argv", file["tables"][0])
        self.assertFalse(file["tables"][0]["import_candidate"])
        self.assertEqual(inventory["reconciliation"]["by_side"]["ledger"], {"ledger_only": 4096, "candidate": 1})
        totals = inventory["reconciliation"]["by_unit"]["USD"]
        self.assertEqual(int(totals["ledger_minor"]), sum(i * 100 + 1 for i in range(1, 4098)))
        match, = inventory["match_candidates"]
        self.assertEqual((match["ledger"]["row"], match["entry_id"]), (4098, "J4097"))
        invoice, = inventory["invoice_candidates"]
        self.assertEqual([r["row"] for r in invoice["ledger"]], [4098, 8195])
        entry = self.follow_intake(inventory["read_argv"] + ["--entry=J4097"])
        self.assertNotIn("group_argv", entry["groups"][0])
        self.assertEqual(entry["invoice_candidates"], [invoice])
        with source.open("a", encoding="utf-8") as out:
            out.write("unbalanced,2025-03-01,cash,1.00,USD,P,R4097\n")
        blocked = self.run_cli(*opts)
        self.assertEqual(blocked["counts"]["issues"]["unbalanced_entry"], 1)
        self.assertEqual(blocked["invoice_candidates"], [])
        self.assertEqual(blocked["match_candidates"], [])
        self.assertEqual(blocked["reconciliation"]["excluded"], {"ledger_tables": 1})
        self.assertEqual(blocked["reconciliation"]["by_side"]["ledger"], {})

    def test_account_view_rejects_competing_selectors_before_reading(self):
        for args in (["--account="], ["--account=cash", "--file=private-value"], ["--accounts", "--detail"],
                     ["--cell=private-value"], ["--account=cash", "--reconcile=all"], ["--accounts", "--account=A"]):
            with self.subTest(args=args):
                error = self.run_cli(*args, exit_code=2)
                self.assertNotIn("private-value", json.dumps(error))
                self.assertNotIn("nonempty directory", error["message"])
                self.assertIn("--", error["fix"])

    def test_cash_pages_pin_scope_view_and_excluded_sources(self):
        rows = "Date,Amount,Currency,Reference\n" + "".join(
            f"2025-03-01,19.46,USD,{n}\n" for n in range(25))
        self.add("bank.csv", rows)
        self.add("ledger.csv", LEDGER)
        self.add("copy.csv", LEDGER)
        self.add("feed.ofx", "OFXHEADER:100\r\n")
        opts = ["--cash-account=1000", "--bank-positive=debit"]
        page = self.run_cli(*opts, "--reconcile", "unresolved")
        review = page["reconciliation"]
        self.assertEqual(review["excluded"], {"ledger_tables": 2, "unparsed_statements": 1})
        self.assertEqual(review["by_unit"]["USD"]["bank_minor"], "-48650")
        self.assertEqual(review["by_side"], {"bank": {"bank_only": 25}, "ledger": {}})
        cursor = page["next_cursor"]
        for args in (opts, [*opts, "--reconcile=all"],
                     ["--cash-account=other", "--bank-positive=debit", "--reconcile=unresolved"]):
            self.assertEqual(self.run_cli(*args, "--cursor", cursor, exit_code=8)["code"], "cursor_mismatch")
        observed = []
        while True:
            self.assertEqual(page["offset"], len(observed))
            self.assertLessEqual(len(page["movements"]), 12)
            observed.extend(r["row"] for r in page["movements"])
            if not page["next_argv"]:
                break
            page = json.loads(subprocess.check_output(page["next_argv"], cwd=self.root, timeout=15))
        self.assertEqual(observed, list(range(2, 27)))
        self.add("new.txt", "more")
        self.assertEqual(self.run_cli(*opts, "--reconcile", "unresolved", "--cursor", cursor,
                                      "--expect-manifest", page["manifest_sha256"], exit_code=8)["code"],
                         "manifest_mismatch")

    def test_equal_day_reused_references_never_break_ties(self):
        body = LEDGER[len(HEADER):]
        self.add("two.csv", (HEADER + body + body.replace("J1", "J2")).replace("Memo", "Reference")
                 .replace('"A, B\nC"', "R"))
        self.add("lines.csv", "Date,Amount,Currency,Reference,Memo\n"
                 "2025-03-01,19.46,USD,R,one\n2025-03-01,19.46,USD,R,two\n")
        report = self.run_cli("--cash-account", "1000", "--bank-positive=credit", "--reconcile=all")
        self.assertEqual(report["reconciliation"]["by_side"], {"bank": {"ambiguous": 2}, "ledger": {"ambiguous": 2}})
        self.assertEqual(len(report["movements"]), 4)
        self.assertTrue(all("counterpart" not in r["cash_review"] for r in report["movements"]))
        selectors = [r["cash_review"]["group_selector_argv"] for r in report["movements"]]
        self.assertEqual(selectors, [selectors[0]] * 4)
        expanded = self.follow_intake(report["read_argv"] + selectors[0])
        self.assertEqual(expanded["group"]["movements"], 4)
        self.assertIsNone(expanded["next_argv"])
        self.assertEqual(expanded["movements"], report["movements"])

    def test_preamble_review_binds_physical_lines_before_cash_or_draft_actions(self):
        raw = '"North, Inc.\nCash book"\r\nMarch 2025,,,,,,,\r\n' + LEDGER
        path = self.add("journal.csv", raw)
        statement = "sep=;\r\nAccount activity\r\nDate;Amount;Currency\r\n2025-03-01;19.46;USD\r\n"
        self.add("statement.csv", b"\xff\xfe" + statement.encode("utf-16le"))
        opts = ["--cash-account=1000", "--bank-positive=credit"]
        cold = self.run_cli(*opts, "--triage")
        self.assertEqual(cold["counts"]["issues"].get("header_review"), 2)
        self.assertEqual(cold["counts"]["rows"], 3)
        self.assertEqual(cold["counts"]["match_candidates"], 0)
        self.assertNotIn("North", json.dumps(cold))
        for item, line, titles in zip(cold["files"], [4, 3], [2, 1], strict=True):
            table, = item["tables"]
            self.assertEqual((table["header_row"], table["preamble_count"], table["header_reviewed"]),
                             (line, titles, False))
            self.assertFalse(table.get("movement_candidate") or table.get("draft_candidate"))
            self.assertNotIn("preview", item)
            self.assertEqual(table["columns_template"], dict(sha256=item["sha256"], table=table["name"],
                                                             fields={}, header_row=line))
        ledger, bank = [f["tables"][0]["columns_template"] for f in cold["files"]]
        review = self.follow_intake(cold["read_argv"] + cold["selector_argv"]["headers"])
        self.assertEqual([i["columns_template"] for i in review["issues"]], [ledger, bank])
        self.assertEqual(review["issues"][0]["header"], HEADER.strip().split(","))
        self.assertEqual(review["issues"][1]["preamble"], [dict(row=2, column=1, text="Account activity")])
        self.assertNotIn("19.46", json.dumps(review))
        self.assertNotIn("North", json.dumps(self.follow_intake(cold["read_argv"] + ["--issues=all"])))
        detail = self.follow_intake(cold["read_argv"] + cold["files"][0]["selector_argv"]["file"])
        table = detail["files"][0]["tables"][0]
        self.assertEqual(table["preamble"], [dict(row=1, column=1, text="North, Inc.\nCash book"),
                                             dict(row=3, column=1, text="March 2025")])
        self.assertEqual(table["preamble"], review["issues"][0]["preamble"])
        self.assertNotIn("group_argv", table)
        for value in (0, -1, True, 1, "4", 4.0, None):
            self.run_cli("--columns", json.dumps(dict(ledger, header_row=value)), exit_code=2)
        for bad in (dict(ledger, header_row=3), dict(ledger, header_row=5),
                    dict(sha256=ledger["sha256"], table="csv", fields={"account": "Account Code"})):
            self.assertEqual(self.run_cli("--columns", json.dumps(bad), exit_code=8)["code"], "columns_mismatch")
        reviewed = self.follow_intake(cold["read_argv"] + ["--columns", json.dumps(bank),
                                                         "--columns", json.dumps(ledger)])
        self.assertEqual(reviewed["counts"]["match_candidates"], 1)
        self.assertEqual(reviewed["counts"]["import_candidates"], 0)
        self.assertEqual(reviewed["manifest_sha256"], cold["manifest_sha256"])
        self.assertNotIn("bank_layout", reviewed["files"][1])
        self.assertNotIn("bank_preview", reviewed["files"][1])
        cash = self.follow_intake(reviewed["read_argv"] + ["--reconcile=all"])
        self.assertEqual({(m["header_row"], m["row"]) for m in cash["movements"]}, {(4, 5), (3, 4)})
        table = reviewed["files"][0]["tables"][0]
        self.assertTrue(table["header_reviewed"] and table["draft_candidate"] and table["movement_candidate"])
        group = self.follow_intake(table["group_argv"])
        self.assertEqual((group["header_row"], group["header_reviewed"]), (4, True))
        self.assertEqual([(r["row"], r["signed_minor"]) for r in group["rows"]], [(5, "1946"), (7, "-1946")])
        self.assertIn("rehearsal", group)
        self.assertEqual(self.follow_intake(reviewed["read_argv"]), reviewed)
        self.assertEqual(self.run_cli(*opts, "--triage"), cold)
        self.assertEqual(path.read_bytes(), raw.encode())
        self.add("copy.csv", raw)
        self.assertEqual(self.follow_intake(table["group_argv"], 8)["code"], "columns_mismatch")

    def test_preamble_unfamiliar_journal_labels_require_explicit_mapping(self):
        self.add("local.csv", "January totals\nEntry ID,Date,Account,Local,Dr/Cr,Party\n"
                 "J1,03/04/2026,Cash,1.002,DR,P1\nJ1,03/04/2026,Sales,1.002,CR,P1\n")
        self.add("dates.csv", "Journal\nEntry ID,When,Account,Amount,Currency\n"
                 "J2,2026-04-03,Cash,10.02,USD\nJ2,2026-04-03,Sales,-10.02,USD\n")
        self.add("contacts.csv", "Phone list\nEntry ID,Account,Name,Phone\nJ3,A,P1,1000\n")
        cold = self.run_cli("--triage")
        self.assertEqual(cold["counts"]["issues"].get("header_review"), 2)
        review = self.follow_intake(cold["read_argv"] + cold["selector_argv"]["headers"])
        dates, local = review["issues"]
        self.assertEqual(dates["unmapped"], ["When"])
        self.assertNotIn("date", dates["columns"])
        self.assertEqual(local["unmapped"], ["Local", "Dr/Cr"])
        self.assertNotIn("amount", local["columns"])
        choices = [i["columns_template"] for i in review["issues"]]
        self.assertEqual([c["fields"] for c in choices], [{}, {}])

        def read():
            return self.follow_intake(review["read_argv"] + ["--columns=" + json.dumps(c) for c in choices])

        incomplete = read()
        self.assertEqual(incomplete["counts"]["issues"]["unmapped_table"], 2)
        self.assertNotIn("accounts_argv", incomplete)
        self.assertNotIn("rehearsal", incomplete)
        choices[0]["fields"] = {"date": "When"}
        choices[1].update(fields={"amount": "Local"}, options={"date_order": "DMY", "unit": "KWD"},
                          side=dict(column="Dr/Cr", debit="DR", credit="CR"))
        approved = read()
        self.assertEqual(approved["counts"]["import_candidates"], 0)
        dates_file, local_file = approved["files"][1:]
        for item, unit in ((dates_file, "USD"), (local_file, "KWD")):
            group = self.follow_intake(item["tables"][0]["group_argv"])
            self.assertEqual([r["signed_minor"] for r in group["rows"]], ["1002", "-1002"])
            self.assertEqual([r["row"] for r in group["rows"]], [3, 4])
            self.assertEqual({r["date"] for r in group["rows"]}, {"2026-04-03"})
            self.assertEqual({r["unit"] for r in group["rows"]}, {unit})

    def test_preamble_review_pages_preserve_title_identity_without_expanding_transactions(self):
        for i in range(13):
            self.add(f"r{i:02}.csv", f"Monthly report {i}\n" + LEDGER.replace("J1", f"id{i}"))
        cold = self.run_cli("--triage")
        first = self.follow_intake(cold["read_argv"] + cold["selector_argv"]["headers"])
        last = self.follow_intake(first["next_argv"])
        self.assertEqual((len(first["issues"]), len(last["issues"]), last["next_argv"]), (12, 1, None))
        self.assertEqual([i["preamble"][0]["text"] for i in first["issues"] + last["issues"]],
                         [f"Monthly report {i}" for i in range(13)])
        self.assertNotIn("19.46", json.dumps([first, last]))
        changed = first["next_argv"] + ["--columns", json.dumps(first["issues"][0]["columns_template"])]
        self.assertEqual(self.follow_intake(changed, 8)["code"], "cursor_mismatch")

    def test_preamble_includes_comment_titles_and_blank_padding_in_the_review_budget(self):
        raw = "# Accounting report\n" + ",,,,,,,\n" * 7 + LEDGER
        self.add("padded.csv", raw)
        first = self.run_cli("--triage")
        item, = first["files"]
        table, = item["tables"]
        self.assertEqual((table["header_row"], table["preamble_count"]), (9, 8))
        self.assertNotIn("draft_candidate", table)
        self.assertEqual(first["counts"]["import_candidates"], 0)
        issues = self.follow_intake(first["read_argv"] + ["--issues=header_review"])
        self.assertEqual(issues["issues"][0]["row"], 9)
        opened = self.follow_intake(issues["read_argv"] + issues["selector_argv"]["sources"][item["path"]])
        cells = opened["files"][0]["tables"][0]["preamble"]
        self.assertEqual(cells[0], dict(row=1, column=1, text="# Accounting report"))
        self.assertEqual(cells[1:], [dict(row=n, column=None, text="") for n in range(2, 9)])
        self.add("too-many.csv", ",,,,,,,\n" + raw)
        excess = self.run_cli("--file=too-many.csv")["files"][0]
        self.assertNotIn("header_row", excess["tables"][0])
        self.assertNotIn("group_argv", excess)

    def test_preamble_cannot_skip_structured_records_or_later_defects(self):
        for name, prefix in (("movement", "2025-03-01,19.46,USD\n"), ("other", "x;y;z\n"),
                             ("amount", "19.46\n"), ("long", "title\n" * 9), ("marker", "Title\n# fa_csv_gl_v1|x\n")):
            self.add(name + ".csv", prefix + LEDGER)
        self.add("statement.csv", "Title\n" + STATEMENT)
        plain = self.add("normal.csv", LEDGER)
        for item in self.run_cli("--triage")["files"]:
            for table in item["tables"]:
                self.assertNotIn("header_row", table, item)
        wrong = dict(sha256=hashlib.sha256(plain.read_bytes()).hexdigest(), table="csv", fields={}, header_row=2)
        self.assertEqual(self.run_cli("--columns", json.dumps(wrong), exit_code=8)["code"], "columns_mismatch")
        # Date inference precedes amount parsing. Exercise each refusal on its own.
        for defect, tail in (("invalid_date", HEADER), ("invalid_amount", "J2,2025-03-04,1000,?,,USD,P1,x\n")):
            path = self.add(defect + ".csv", "Monthly journal\n" + LEDGER + tail)
            selector = "--file=" + path.name
            choice = self.run_cli(selector)["files"][0]["tables"][0]["columns_template"]
            result = self.run_cli(selector, "--columns", json.dumps(choice))
            table = result["files"][0]["tables"][0]
            self.assertTrue(table["header_reviewed"])
            self.assertEqual(table["row_count"], 3)
            self.assertFalse(table["draft_candidate"] or table["movement_candidate"])
            self.assertNotIn("group_argv", table)
            self.assertIn((defect, 6), [(i["code"], i.get("row")) for i in table["issues"]])

    def test_preamble_cannot_supply_date_direction_or_invoice_evidence(self):
        self.add("ledger.csv", "Entry ID,Date,Account,Amount,Currency,Party,Invoice Number\n"
                 "J1,2026-01-07,1100,9.23,USD,P1,Inv1\nJ1,2026-01-07,4000,-9.23,USD,P1,Inv1\n")
        self.add("bank.csv", "Credit activity\nDate,Amount,Currency\n2026-01-07,9.23,USD\n")
        invoice = self.add("invoice.csv", "February 2026\nInvoice ID;Invoice Date;Customer;Invoice Total;Currency\n"
                           "Inv1;07/01/2026;P1;9.23;USD\n")
        cold = self.run_cli("--triage", "--cash-account=1100")
        bank, billing, _ = cold["files"]
        first, second = [item["tables"][0]["columns_template"] for item in (bank, billing)]
        self.assertEqual(first["options"], {"bank_positive": None})
        self.assertEqual(second["options"], {"date_order": None})
        self.assertEqual(cold["invoice_review"]["excluded"]["invoice_candidate_tables"], 1)
        self.assertEqual(cold["counts"]["invoice_candidates"], 0)
        first["options"]["bank_positive"] = "credit"
        second["options"]["date_order"] = "DMY"
        approved = self.follow_intake(cold["read_argv"] + ["--columns=" + json.dumps(c) for c in (first, second)])
        self.assertEqual(approved["invoice_candidates"][0]["invoice"]["row"], 3)
        self.assertEqual(approved["match_candidates"][0]["bank"]["row"], 3)
        self.assertNotIn("bank_layout", approved["files"][0])
        self.assertNotIn("bank_preview", approved["files"][0])
        invoice.write_bytes(invoice.read_bytes().replace(b"February", b"January"))
        self.assertEqual(self.follow_intake(approved["read_argv"], 8)["code"], "columns_mismatch")

    def test_cash_reference_follows_a_split_deposit_without_pairing_it(self):
        opts = ["--cash-account=1000", "--bank-positive=credit"]
        self.add("bank.csv", "Date,Amount,Currency,Reference,Party\n"
                 "2026-01-04,100,USD,--inv=5,P\n2026-01-05,9,USD,,P\n")
        self.add("gl.csv", "Journal ID,Date,Account,Amount,Currency,Reference,Party\n"
                 "A,2026-01-01,1000,60,USD,--inv=5,P\nA,2026-01-01,4000,-60,USD,--inv=5,P\n"
                 "B,2026-01-03,1000,40,USD,--inv=5,Q\nB,2026-01-03,4000,-40,USD,--inv=5,Q\n")
        self.add("invoices.csv", "Invoice ID,Invoice Date,Customer,Invoice Total,Currency\n"
                 "--inv=5,2026-01-01,P,100,USD\n")
        self.add("copy.pdf", b"%PDF-1.4\n")
        issues = self.run_cli(*opts, "--issues=unmatched_bank_line")
        first, blank = issues["issues"]
        self.assertNotIn("reference_selector_argv", blank)
        self.assertNotIn("--inv=5", json.dumps(first))
        selector = first["reference_selector_argv"]
        self.assertRegex(selector[0], r"^--cash-reference=[0-9a-f]{64}$")
        page = self.follow_intake(issues["read_argv"] + selector)
        self.assertEqual(page["event"], "forensic_cash_reference")
        self.assertIsNone(page["next_argv"])
        self.assertEqual(page["reconciliation"]["unresolved"], 4)
        self.assertEqual(page["reconciliation"]["by_unit"]["USD"]["bank_minus_ledger_minor"], "900")
        group = page["group"]
        self.assertEqual((group["reference"], group["movements"], group["cash_account"]), ("--inv=5", 3, "1000"))
        self.assertEqual(group["distinct_identities"]["party"], 2)
        self.assertEqual(group["by_unit"], {"USD": dict(
            scale=2, bank_minus_ledger_minor="0",
            bank=dict(count=1, first_date="2026-01-04", last_date="2026-01-04",
                      inflows_minor="10000", outflows_minor="0", net_minor="10000"),
            ledger=dict(count=2, first_date="2026-01-01", last_date="2026-01-03",
                        inflows_minor="10000", outflows_minor="0", net_minor="10000"))})
        self.assertEqual([(r["path"], r["row"], r["cash_review"]["status"]) for r in page["movements"]],
                         [("bank.csv", 2, "bank_only"), ("gl.csv", 2, "ledger_only"), ("gl.csv", 4, "ledger_only")])
        for row in page["movements"]:
            self.assertEqual(row["cash_review"]["reference_selector_argv"], selector)
            self.assertNotIn("counterpart", row["cash_review"])
        entry = self.follow_intake(page["read_argv"] + page["movements"][2]["selector_argv"])
        self.assertEqual((entry["entry_id"], entry["match_candidates"]), ("B", []))
        self.assertEqual(entry["groups"][0]["legs"][0]["cash_review"]["reference_selector_argv"], selector)
        invoice = self.follow_intake(page["read_argv"] + group["invoice_selector_argv"])
        self.assertEqual((invoice["event"], invoice["total"]), ("forensic_invoice_group", 5))
        self.assertEqual(invoice["group"]["reference_selector_argv"], selector)
        self.assertEqual(page["pdf_search"]["selectors"], [["--pdf-text=copy.pdf", "--find=--inv=5"]])
        self.assertEqual(page["pdf_search"], invoice["pdf_search"])

    def test_cash_reference_index_pages_partition_the_original_movements(self):
        opts = ["--cash-account=1000", "--bank-positive=credit"]
        self.add("bank.csv", "Date,Amount,Currency,Reference\n"
                 + "".join(f"2026-01-{n:02d},{n},USD,R{n}\n" for n in range(1, 14))
                 + "2026-01-14,-1,USD,R1\n2026-01-15,7,JPY,R1\n"
                 + "2026-01-16,3,USD,\n2026-01-17,5,USD,   \n")
        self.add("ledger.csv", "Entry ID,Date,Account,Amount,Currency,Reference\n"
                 "A,2026-01-01,1000,1,USD,R1\nA,2026-01-01,4000,-1,USD,R1\n"
                 "B,2026-01-18,1000,2,USD,\nB,2026-01-18,4000,-2,USD,\n")
        triage = self.run_cli(*opts, "--triage")
        first = self.follow_intake(triage["read_argv"] + triage["selector_argv"]["references"])
        self.assertEqual(first["event"], "forensic_cash_references")
        self.assertEqual(first["total"], 13)
        self.assertEqual(first["unreferenced"], {"bank": 2, "ledger": 1})
        self.assertEqual(first["reconciliation"]["movements"], 19)
        self.assertNotIn("movements", first)
        last = self.follow_intake(first["next_argv"])
        self.assertEqual((last["offset"], last["next_argv"]), (12, None))
        groups = first["groups"] + last["groups"]
        self.assertEqual([g["reference"] for g in groups], [f"R{i}" for i in range(1, 14)])
        self.assertEqual(sum(g["movements"] for g in groups), 16)
        self.assertEqual(sum(g["unresolved"] for g in groups), 14)
        self.assertEqual(groups[0]["by_unit"]["USD"]["bank_minus_ledger_minor"], "-100")
        self.assertEqual(groups[0]["by_unit"]["JPY"]["bank_minus_ledger_minor"], "7")
        for group in (groups[0], groups[-1]):
            page = self.follow_intake(first["read_argv"] + group["reference_selector_argv"])
            self.assertEqual(page["group"]["by_unit"], group["by_unit"])
            self.assertEqual(page["group"]["reference"], group["reference"])
            self.assertEqual(len(page["movements"]), group["movements"])
        missing = self.follow_intake(first["read_argv"] + first["unreferenced_selector_argv"])
        self.assertEqual([(r["path"], r["row"]) for r in missing["movements"]],
                         [("bank.csv", 17), ("bank.csv", 18), ("ledger.csv", 4)])
        self.assertEqual(self.follow_intake(missing["read_argv"] + missing["movements"][-1]["selector_argv"])
                         ["entry_id"], "B")
        self.assertEqual(self.run_cli(*opts, "--reconcile=all", "--cursor", first["next_cursor"],
                                      exit_code=8)["code"], "cursor_mismatch")

    def test_cash_reference_views_preserve_whole_scan_across_repeated_reads(self):
        self.add("bank.csv", "Date,Amount,Currency,Reference\n2026-01-02,10,USD,ONE\n")
        self.add("bills.csv", "Invoice ID,Invoice Date,Customer,Invoice Total,Currency\nONE,2026-01-02,P,10,USD\n")
        self.add("ledger.csv", "Entry ID,Date,Account,Amount,Currency,Reference,Party\n"
                 "A,2026-01-02,1000,10,USD,ONE,P\nA,2026-01-02,4000,-10,USD,ONE,P\n")
        for n in range(11):
            self.add(f"doc{n}.txt", f"source {n}")
        scan = intake.scan(self.root, detail=True, cash_account="1000", bank_positive="credit")
        snapshot = intake.encoded(scan)
        self.assertEqual(len(scan["match_candidates"]), 1)
        self.assertEqual(len(scan["invoice_candidates"]), 1)
        bank = intake.single_source(scan, "bank.csv")
        self.assertEqual(len(bank["files"]), 1)
        self.assertEqual(bank["invoice_candidates"], [])
        self.assertEqual(len(bank["match_candidates"]), 1)
        self.assertEqual(intake.encoded(scan), snapshot)
        with self.assertRaises(intake.Usage):
            intake.pdf_text_page(scan, self.root, "bills.csv", None, None, None, None)
        self.assertEqual(intake.encoded(scan), snapshot)
        triage = intake.inventory_page(scan, self.root, None, triage=True)
        self.assertEqual(intake.inventory_page(scan, self.root, triage["next_cursor"])["code"], "cursor_mismatch")
        first = intake.inventory_page(scan, self.root, None)
        last = intake.inventory_page(scan, self.root, first["next_cursor"])
        self.assertEqual([f["path"] for f in first["files"] + last["files"]],
                         [f["path"] for f in scan["files"]])
        self.assertEqual(last["files"][-1]["path"], "ledger.csv")
        self.assertEqual(intake.encoded(scan), snapshot)
        mapping = intake.migration_fields(scan, self.root, "ledger.csv")
        self.assertEqual(mapping["entries"], 1)
        marker = last["files"][-1]["group_argv"][-1]
        group = intake.entry_group(scan, self.root, "ledger.csv", marker)
        self.assertEqual(group["match_candidates"], scan["match_candidates"])
        self.assertEqual(group["invoice_candidates"], scan["invoice_candidates"])
        self.assertEqual(intake.encoded(scan), snapshot)
        invoice = intake.invoice_page(scan, self.root, None, None, "ONE", None)
        marker, = invoice["group"]["reference_selector_argv"]
        cash = intake.reconciliation_page(scan, self.root, None, None, reference_id=marker.partition("=")[2])
        self.assertEqual([(m["path"], m["row"]) for m in cash["movements"]], [("bank.csv", 2), ("ledger.csv", 2)])
        self.assertEqual(intake.encoded(scan), snapshot)

    def test_cash_reference_pages_keep_offsets_units_and_interpretations_separate(self):
        opts = ["--cash-account=1000", "--bank-positive=credit"]
        header = "Date,Amount,Currency,Reference\n"
        self.add("bank.csv", header + "".join(f"2026-02-{i:02d},1.01,USD,R\n" for i in range(1, 13))
                 + "2026-02-13,-2.12,USD,R\n2026-02-14,7,JPY,R\n2026-02-15,8,JPY,r\n")
        self.add("duplicates.csv", header + "2026-02-16,5,USD,R\n" * 2)
        self.add("ledger.csv", "Journal ID,Date,Account,Amount,Currency,Reference\n"
                 "A,2026-02-01,1000,10,USD,R\nA,2026-02-01,4000,-10,USD,R\n"
                 "B,2026-02-01,1000,-0.007,KWD,R\nB,2026-02-01,4000,0.007,KWD,R\n")
        review = self.run_cli(*opts, "--reconcile=all")
        selector = review["movements"][0]["cash_review"]["reference_selector_argv"]
        page = self.follow_intake(review["read_argv"] + selector)
        self.assertEqual(page["reconciliation"], review["reconciliation"])
        self.assertEqual(page["reconciliation"]["excluded"]["bank_candidate_tables"], 1)
        self.assertNotIn("invoice_selector_argv", page["group"])
        self.assertEqual(page["group"]["movements"], 16)
        by_unit = page["group"]["by_unit"]
        self.assertEqual({k: (v["scale"], v["bank_minus_ledger_minor"]) for k, v in by_unit.items()},
                         {"USD": (2, "0"), "JPY": (0, "7"), "KWD": (3, "7")})
        self.assertEqual(by_unit["USD"]["bank"]["inflows_minor"], "1212")
        self.assertEqual(by_unit["USD"]["bank"]["outflows_minor"], "212")
        self.assertEqual(by_unit["USD"]["ledger"]["outflows_minor"], "0")
        self.assertEqual(by_unit["KWD"]["ledger"]["net_minor"], "-7")
        self.assertEqual(by_unit["JPY"]["ledger"]["count"], 0)
        self.assertIsNone(by_unit["JPY"]["ledger"]["first_date"])
        end = self.follow_intake(page["next_argv"])
        self.assertEqual(end["group"], page["group"])
        self.assertIsNone(end["next_argv"])
        self.assertEqual([(r["path"], r["row"]) for r in page["movements"] + end["movements"]],
                         [("bank.csv", i) for i in range(2, 16)] + [("ledger.csv", 2), ("ledger.csv", 4)])
        for source in ("bank.csv", "ledger.csv"):
            self.assertEqual(end["sources"][source], hashlib.sha256((self.root / source).read_bytes()).hexdigest())
        self.assertEqual(self.run_cli(*opts, *selector, "--cursor", review["next_cursor"], exit_code=8)["code"],
                         "cursor_mismatch")
        for override in ("--cash-account=4000", "--bank-positive=debit", "--date-order=MDY"):
            changed = [o for o in opts if o.split("=")[0] != override.split("=")[0]]
            self.assertEqual(self.run_cli(*changed, override, *selector, exit_code=8)["code"], "cash_reference_mismatch")
        self.run_cli(*selector, exit_code=2)
        self.run_cli(*opts, "--cash-reference=", exit_code=2)
        self.run_cli(*opts, *selector, "--entry=A", exit_code=2)
        conflict = self.run_cli(*opts, *selector, "--invoice=private-value", exit_code=2)
        self.assertIn("--invoice", conflict["fix"])
        self.assertIn("--cash-reference", conflict["fix"])
        self.assertNotIn("private-value", json.dumps(conflict))
        self.add("new.csv", header + "2026-02-17,3,USD,R\n")
        self.assertEqual(self.follow_intake(page["next_argv"], 8)["code"], "manifest_mismatch")
        self.assertEqual(self.run_cli(*opts, *selector, exit_code=8)["code"], "cash_reference_mismatch")

    def test_cash_group_pages_include_all_and_only_the_tied_movements(self):
        opts = ["--cash-account=1000", "--bank-positive=credit"]
        lines = (["01,19.46,USD"] * 13 + ["01,-19.46,USD"] * 2
                 + ["01,19.46,EUR"] * 2 + ["02,19.46,USD"] * 2)
        self.add("bank.csv", "Date,Amount,Currency,Reference,Memo\n" + "".join(
            f"2025-03-{line},REUSED,receipt {i}\n" for i, line in enumerate(lines)))
        # Identical physical rows are a separate intake issue. Their table stays excluded.
        self.add("repeated.csv", "Date,Amount,Currency,Reference\n" + "2025-03-01,19.46,USD,REUSED\n" * 2)
        self.add("extra.csv", "Date,Amount,Currency,Reference\n2025-03-01,19.46,USD,OTHER\n")
        ledger = "Journal ID,Date,Account,Amount,Currency,Reference\n"
        for index, (day, unit, amt, acct) in enumerate(
                [("01", "USD", "19.46", "1000")] * 11 + [
                    ("01", "USD", "-19.46", "1000"), ("01", "EUR", "19.46", "1000"),
                    ("02", "USD", "19.46", "1000"), ("01", "USD", "19.46", "1001")]):
            opposite = amt[1:] if amt.startswith("-") else "-" + amt
            ledger += (f"--e={index},2025-03-{day},{acct},{amt},{unit},REUSED\n"
                       f"--e={index},2025-03-{day},4000,{opposite},{unit},REUSED\n")
        self.add("ledger.csv", ledger)
        issues = self.run_cli(*opts, "--issues=ambiguous_match")
        marker = issues["issues"][0]["group_selector_argv"]
        self.assertEqual(issues["total"], 20)
        self.assertEqual(issues["issues"][0]["movement"], dict(date="2025-03-01", unit="USD", signed_minor="1946"))
        self.assertEqual(len(marker), 1)
        self.assertRegex(marker[0], r"^--cash-group=[0-9a-f]{64}$")
        page = self.follow_intake(issues["read_argv"] + marker)
        group = page["group"]
        self.assertEqual(page["event"], "forensic_cash_group")
        self.assertEqual(group, dict(id=marker[0].split("=")[1], cash_account="1000", date="2025-03-01",
                                     signed_minor="1946", unit="USD", bank_lines=14, cash_legs=11, movements=25))
        self.assertEqual(page["reconciliation"]["movements"], 34)
        self.assertEqual(page["reconciliation"]["excluded"], {"bank_candidate_tables": 1})
        first_cursor = page["next_cursor"]
        selected = []
        for offset, count in ((0, 12), (12, 12), (24, 1)):
            self.assertEqual(page["group"], group)
            self.assertEqual(page["offset"], offset)
            self.assertEqual(len(page["movements"]), count)
            for row in page["movements"]:
                self.assertEqual(row["cash_review"]["group_selector_argv"], marker)
                self.assertNotIn("counterpart", row["cash_review"])
                self.assertNotIn("selector_argv", row["cash_review"])
                path = row["path"]
                self.assertEqual(page["sources"][path], hashlib.sha256((self.root / path).read_bytes()).hexdigest())
                selected.append((path, row["row"]))
            if page["next_argv"]:
                page = self.follow_intake(page["next_argv"])
        self.assertIsNone(page["next_argv"])
        self.assertEqual(selected, [("bank.csv", i) for i in range(2, 15)] + [("extra.csv", 2)]
                         + [("ledger.csv", i) for i in range(2, 24, 2)])
        last, = page["movements"]
        entry = self.follow_intake(page["read_argv"] + last["selector_argv"])
        self.assertEqual(entry["entry_id"], "--e=10")
        cash, revenue = entry["groups"][0]["legs"]
        self.assertEqual(cash["cash_review"]["group_selector_argv"], marker)
        self.assertNotIn("cash_review", revenue)
        self.assertFalse(entry["match_candidates"])
        other = self.run_cli(*opts, "--entry=--e=11")["groups"][0]["legs"][0]["cash_review"]["group_selector_argv"]
        self.assertNotEqual(marker, other)
        for selection in (other, ["--reconcile=unresolved"]):
            self.assertEqual(self.run_cli(*opts, *selection, "--cursor", first_cursor, exit_code=8)["code"],
                             "cursor_mismatch")
        for changed in (["--source-system=elsewhere", *opts], [opts[0], "--bank-positive=debit"]):
            self.assertEqual(self.run_cli(*changed, *marker, exit_code=8)["code"], "cash_group_mismatch")
        for flags in ([], [*opts, "--detail"], [*opts, "--reconcile=all"], [*opts, "--entry=--e=10"]):
            self.run_cli(*flags, *marker, exit_code=2)
        self.add("unrelated.txt", "new evidence")
        self.assertEqual(self.follow_intake(issues["read_argv"] + marker, 8)["code"], "manifest_mismatch")
        self.assertEqual(self.run_cli(*opts, *marker, exit_code=8)["code"], "cash_group_mismatch")

    def test_traverse_all_files_without_losing_conflicts_off_page(self):
        self.add("a.csv", LEDGER)
        for number in range(23):
            self.add(f"receipts/{number:02d}.bin", f"document {number}")
        self.add("z.csv", LEDGER)
        opts = ["--unit", "USD", "--source-system", "GL-Q1", "--date-order", "dmy"]
        page = self.run_cli(*opts)
        self.assertEqual(page["counts"]["files"], 25)
        self.assertEqual(page["counts"]["import_candidates"], 0)
        self.assertEqual(page["files"][0]["issues"][0]["other"], "z.csv")
        self.assertEqual(self.run_cli("--cursor", page["next_cursor"], exit_code=8)["code"], "cursor_mismatch")
        cursor = page["next_cursor"]
        files = []
        for expected in [12, 12, 1]:
            self.assertEqual(len(page["files"]), expected)
            self.assertEqual(page["offset"], len(files))
            files.extend(item["path"] for item in page["files"])
            if page["next_cursor"] is not None:
                self.assertEqual(page["next_argv"][0], sys.executable)
                page = json.loads(subprocess.check_output(page["next_argv"], cwd=self.root, timeout=15))
        self.assertIsNone(page["next_cursor"])
        self.assertEqual(files, sorted(set(files)))
        detail = self.run_cli(*opts, "--file", "z.csv", "--expect-manifest", page["manifest_sha256"])
        selected, = detail["files"]
        self.assertEqual(selected["issues"][0]["other"], "a.csv")
        self.assertEqual(len(selected["tables"][0]["rows"]), 2)
        self.assertIn("unknown --file", self.run_cli("--file", "../a.csv", exit_code=2)["message"])
        self.add("extra.bin", "changed")
        self.assertEqual(self.run_cli(*opts, "--cursor", cursor, exit_code=8)["code"], "cursor_mismatch")

    def test_triage_keeps_pins_issues_and_followable_actions_across_pages(self):
        path = self.add("--small ledger.csv", LEDGER)
        self.add("credit.tsv", BANK)
        for i in range(11):
            self.add(f"note{i}.txt", f"unknown evidence {i}")
        full = self.run_cli("--cash-account=1000")
        page = self.run_cli("--triage", "--cash-account=1000")
        self.assertEqual(page["event"], "forensic_triage")
        for key in ("scope", "read_argv", "manifest_sha256", "units_sha256", "counts", "reconciliation"):
            self.assertEqual(page[key], full[key], key)
        self.assertLess(len(json.dumps(page)), len(json.dumps(full)))
        self.assertNotIn("rehearsal", page)
        self.assertEqual(page["files"][1]["tables"][0]["issue_sample"], ["unknown_direction"])
        self.assertEqual(page["files"][2]["file_issues"], {"unreadable_table": 1})
        base = page["read_argv"]
        for action in ("accounts", "issues", "reconcile"):
            expanded = base + page["selector_argv"][action]
            self.assertEqual(expanded, full[action + "_argv"])
            self.assertEqual(self.follow_intake(expanded)["manifest_sha256"], full["manifest_sha256"])
        item = page["files"][0]
        chosen = self.follow_intake(base + item["selector_argv"]["file"])
        self.assertEqual(chosen["files"][0]["sha256"], item["sha256"])
        self.assertEqual(chosen["files"][0]["group_argv"], full["files"][0]["group_argv"])
        last = self.follow_intake(page["next_argv"])
        self.assertEqual(last["event"], "forensic_triage")
        self.assertIsNone(last["next_cursor"])
        self.assertEqual(len({f["path"] for f in page["files"] + last["files"]}), 13)
        for crossed in (base + ["--cursor", page["next_cursor"]], full["next_argv"] + ["--triage"]):
            self.assertEqual(self.follow_intake(crossed, 8)["code"], "cursor_mismatch")
        self.run_cli("--triage", "--file=" + path.name, exit_code=2)
        self.run_cli("--triage", "--issues=all", exit_code=2)
        path.write_text(LEDGER.replace("19.46", "19.47"))
        self.assertEqual(self.follow_intake(page["next_argv"], 8)["code"], "manifest_mismatch")

    def test_inventory_pages_complete_entries_without_a_book(self):
        path = self.add("--small ledger.csv", HEADER + "".join(
            LEDGER[len(HEADER):].replace("J1", f"J{i}").replace("19.46", f"{i}.46") for i in range(1, 10)))
        self.add("bank.tsv", BANK)
        summary = self.run_cli("--bank-positive", "credit")
        ledger, bank = summary["files"]
        self.assertNotIn("group_argv", bank)
        argv = ledger["group_argv"]
        self.assertIn("--file=" + path.name, argv)
        self.assertNotIn("--token", argv)
        first = json.loads(subprocess.check_output(argv, cwd=self.root, timeout=15))
        self.assertEqual(first["entry_ids"], [f"J{i}" for i in range(1, 9)])
        self.assertEqual(first["options"], summary["options"])
        self.assertEqual(len(first["rows"]), 16)
        last = json.loads(subprocess.check_output(first["next_argv"], cwd=self.root, timeout=15))
        self.assertEqual(last["entry_ids"], ["J9"])
        self.assertEqual(len(last["rows"]), 2)
        self.assertIsNone(last["next_argv"])
        self.add("duplicate.csv", path.read_bytes())
        self.assertFalse(any("group_argv" in item for item in self.run_cli()["files"]))
        drift = subprocess.run(argv, capture_output=True, timeout=15, check=False)
        self.assertEqual(drift.returncode, 8)
        self.assertEqual(json.loads(drift.stdout)["code"], "manifest_mismatch")

    def test_source_pinned_entry_drill_down(self):
        self.add("ledger.csv", LEDGER + LEDGER[len(HEADER):].replace("J1", "J2").replace("19.46", "2.04"))
        self.add("download.tsv", BANK)
        self.add("other.bin", b"unrelated")
        options = ["--bank-positive", "credit", "--cash-account", "1000"]
        summary = self.run_cli(*options)
        expected = summary["manifest_sha256"]
        self.assertEqual(summary["files"][1]["tables"][0]["sample_entry_ids"], ["J1", "J2"])
        event = self.run_cli(*options, "--expect-manifest", expected, "--entry", "J1")
        entry_selector = summary["files"][1]["tables"][0]["selector_argv"]["entries"][0]
        self.assertEqual(event, json.loads(subprocess.check_output(
            [*summary["read_argv"], *entry_selector], cwd=self.root, timeout=15)))
        self.assertEqual(event["read_argv"], summary["read_argv"])
        prefix = [sys.executable, "-B", str(Path(intake.__file__).resolve()), str(self.root)]
        self.assertEqual(event["read_argv"][:4], prefix)
        self.assertEqual(set(event["selector_argv"]["sources"]), {"download.tsv", "ledger.csv"})
        for path, selector in event["selector_argv"]["sources"].items():
            self.assertEqual(selector, ["--file=" + path])
            source = json.loads(subprocess.check_output(
                [*prefix, *event["read_argv"][4:], *selector], cwd=self.root, timeout=15))
            self.assertEqual(source["files"][0]["path"], path)
            self.assertEqual(source["match_candidates"], event["match_candidates"])
            self.assertEqual(source["options"], event["options"])
        self.assertEqual(event["event"], "forensic_entry")
        self.assertEqual(event["sources"], {f["path"]: f["sha256"] for f in summary["files"][:2]})
        self.assertEqual([row["row"] for row in event["groups"][0]["legs"]], [2, 4])
        self.assertEqual(event["match_candidates"][0]["bank"]["row"], 2)
        self.assertEqual(self.run_cli(*options, "--file", "download.tsv")["match_candidates"],
                         event["match_candidates"])
        self.assertNotIn("J2", json.dumps(event))
        self.assertIn("unknown entry", self.run_cli("--entry", "J404", exit_code=2)["message"])
        self.add("another.bin", b"new")
        self.run_cli(*options, "--expect-manifest", expected, "--entry", "J1", exit_code=8)

    def test_pinned_actions_keep_untrusted_ids_separate_from_controls(self):
        entry = "--detail=with spaces"
        path = self.add("--cursor=ledger one.csv", LEDGER.replace("J1", entry))
        summary = self.run_cli("--unit=USD", "--date-order=MDY", "--source-system=Export_1")
        item, = summary["files"]
        self.assertEqual(item["selector_argv"]["file"], ["--file=" + path.name])
        base = summary["read_argv"]
        self.assertIn("--expect-units", base)
        self.assertIn(summary["units_sha256"], base)
        selected = json.loads(subprocess.check_output([*base, *item["selector_argv"]["file"]], timeout=15))
        suffix, = selected["files"][0]["tables"][0]["selector_argv"]["entries"]
        self.assertEqual(suffix, ["--entry=" + entry])
        argv = [*selected["read_argv"], *suffix]
        event = json.loads(subprocess.check_output(argv, cwd=self.root, timeout=15))
        self.assertEqual(event["event"], "forensic_entry")
        self.assertEqual(event["entry_id"], entry)
        self.assertEqual(event["options"], summary["options"])
        self.add("duplicate.csv", LEDGER.replace("J1", entry))
        stale = subprocess.run(argv, capture_output=True, timeout=15, check=False)
        self.assertEqual(stale.returncode, 8)
        self.assertEqual(json.loads(stale.stdout)["code"], "manifest_mismatch")
        ambiguous = self.run_cli(*suffix)
        self.assertEqual(len(ambiguous["groups"]), 2)
        self.assertEqual(len(ambiguous["selector_argv"]["sources"]), 2)

    def test_unit_pin_precedes_interpretation_and_errors_omit_private_paths(self):
        self.add("ledger.csv", LEDGER)
        error = self.run_cli("--expect-units", "not-a-digest", exit_code=2)
        self.assertIn("units_sha256", error["fix"])
        error = self.run_cli("--expect-units", "0" * 64, "--unit", "unknown", exit_code=8)
        self.assertEqual(error["code"], "units_mismatch")
        self.assertNotIn("files", error)
        private = "private-name-123"
        missing = subprocess.run([sys.executable, "-B", intake.__file__, str(self.root / private)],
                                 capture_output=True, timeout=15, check=False)
        self.assertEqual(missing.returncode, 2)
        self.assertEqual(json.loads(missing.stdout)["code"], "unreadable_input")
        self.assertNotIn(private.encode(), missing.stdout + missing.stderr)

    def test_reused_entry_and_repeated_lines(self):
        self.add("first.csv", LEDGER)
        self.add("second.csv", LEDGER.replace("19.46", "20.01"))
        self.add("third.csv", (LEDGER + LEDGER[len(HEADER):]).replace("J1", "J3"))
        counts = intake.scan(self.root)["counts"]
        self.assertEqual(counts["issues"]["shared_entry_id"], 2)
        self.assertEqual(counts["issues"]["repeated_row"], 2)
        self.assertEqual(counts["import_candidates"], 0)

    def test_one_source_scope_and_competing_options(self):
        path = self.add("a.csv", LEDGER)
        one = intake.scan(path, detail=True)
        self.assertEqual(one, intake.scan(self.root, detail=True))
        self.add("b.csv", LEDGER)
        self.assertNotEqual(one["manifest_sha256"], intake.scan(self.root)["manifest_sha256"])
        self.assertEqual(one, intake.scan(path, detail=True))
        error = self.run_cli("--unit", "EUR", "--unit=USD", exit_code=2)
        self.assertIn("declare --unit only once", error["message"])
        error = self.run_cli("--detial", exit_code=2)
        self.assertIn("--detail", error["message"])

    def test_selector_recovery_without_guessing_bank_direction(self):
        self.add("book.csv", LEDGER)
        for args, expected in [
            (["--detial"], "--detail"),
            (["--entry", "J1", "--detail"], "--entry=ID"),
            (["--cursor", "bad"], "next_argv"),
            (["--date-order", "DM"], "MDY|DMY"),
            (["--entry", "missing"], "sample_entry_ids"),
            (["--file", "missing"], "files[].path"),
            (["--group", "bad"], "group_argv"),
            (["--unit", "usd"], "--unit CODE"),
        ]:
            with self.subTest(args=args):
                error = self.run_cli(*args, exit_code=2)
                self.assertIn(expected, error["fix"])
        # argparse's fuzzy suggestion of debit for "deposit" would reverse cash.
        error = self.run_cli("--bank-positive", "deposit", exit_code=2)
        self.assertNotIn("meant", error["message"])
        self.assertIn("credit|debit", error["fix"])
        self.assertIn("credit = inflow", error["fix"])

    def test_manifest_syntax_is_usage_before_io_and_drift_is_verification(self):
        # A missing file must not obscure a malformed expectation.
        for invalid in ("abc", "A" * 64, "0" * 63 + "g", ""):
            with self.subTest(invalid=invalid):
                result = subprocess.run([sys.executable, "-B", intake.__file__, str(self.root / "missing"),
                                         "--expect-manifest", invalid], capture_output=True, timeout=15, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr, b"")
                error = json.loads(result.stdout)
                self.assertEqual(error["message"], "invalid --expect-manifest")
                self.assertIn("manifest_sha256", error["fix"])
        self.add("book.csv", LEDGER)
        error = self.run_cli("--expect-manifest", "0" * 64, exit_code=8)
        self.assertEqual(error["code"], "manifest_mismatch")

    def test_invoice_reference_is_evidence_not_cash(self):
        ledger = ("Entry ID,Date,Account,Amount,Currency,Party,Invoice Number\n"
                  "J1,2026-01-07,1100,9.23,USD,P1,Inv1\n"
                  "J1,2026-01-07,4000,-9.23,USD,P1,Inv1\n")
        self.add("book.csv", ledger)
        self.add("billing.csv", "Invoice ID,Invoice Date,Customer,Invoice Total,Currency\n"
                 "Inv1,2026-01-07,P1,9.23,USD\nInv2,2026-01-07,P1,9.23,USD\n")
        result = intake.scan(self.root, cash_account="1100", bank_positive="credit")
        link, = result["invoice_candidates"]
        self.assertEqual(link["entry_id"], "J1")
        self.assertEqual([r["row"] for r in link["ledger"]], [2, 3])
        self.assertEqual(link["invoice"]["row"], 2)
        self.assertEqual(result["match_candidates"], [])
        self.assertEqual(result["counts"]["issues"], {"unresolved_invoice": 1})
        selected = self.run_cli("--entry", "J1")
        self.assertEqual(selected["invoice_candidates"], [link])
        self.assertEqual(set(selected["sources"]), {"billing.csv", "book.csv"})
        self.assertEqual(selected["selector_argv"]["sources"]["billing.csv"], ["--file=billing.csv"])
        for target in selected["sources"]:
            self.assertEqual(self.run_cli("--file", target)["invoice_candidates"], [link])

    def test_invoice_pages_reach_every_reference_and_pin_review_scope(self):
        self.add("--billing.csv", "Invoice Number,Date,Amount,Currency,Party\n" + "".join(
            f"--ref={i},2026-01-07,{i}.23,USD,P\n" for i in range(25)))
        self.add("ledger.csv", "Entry ID,Date,Account,Amount,Currency,Party,Reference\n" + "".join(
            f"--entry={i},2026-01-07,{account},{sign}{i}.23,USD,P,--ref={i}\n"
            for i in range(24) for account, sign in (("ar", ""), ("sales", "-"))))
        inventory = self.run_cli()
        self.assertEqual(len(inventory["invoice_candidates"]), 3)
        self.assertEqual(inventory["counts"]["invoice_candidates"], 24)
        self.assertIn("invoices_argv", inventory)
        missing = self.follow_intake(inventory["invoices_argv"])
        self.assertEqual((missing["view"], missing["total"]), ("unresolved", 1))
        bill, = missing["rows"]
        self.assertEqual((bill["reference"], bill["invoice_review"]["ledger_legs"]), ("--ref=24", 0))
        issue, = self.follow_intake(inventory["issues_argv"])["issues"]
        self.assertEqual(issue["group_selector_argv"], bill["invoice_review"]["group_selector_argv"])
        alone = self.follow_intake(inventory["read_argv"] + issue["group_selector_argv"])
        self.assertEqual(alone["rows"], [bill])
        page = self.run_cli("--invoices=all")
        self.assertEqual(page["event"], "forensic_invoices")
        cursor = page["next_cursor"]
        found = []
        for offset, count in ((0, 12), (12, 12), (24, 1)):
            self.assertEqual((page["offset"], len(page["rows"]), page["total"]), (offset, count, 25))
            found.extend(page["rows"])
            if page["next_argv"]:
                page = self.follow_intake(page["next_argv"])
        self.assertIsNone(page["next_argv"])
        self.assertEqual([r["reference"] for r in found], [f"--ref={i}" for i in range(25)])
        self.assertEqual(self.run_cli("--invoices=unresolved", "--cursor", cursor,
                                      exit_code=8)["code"], "cursor_mismatch")
        selector = found[23]["invoice_review"]["group_selector_argv"]
        group = self.follow_intake(page["read_argv"] + selector)
        self.assertEqual(group["event"], "forensic_invoice_group")
        self.assertEqual(group, self.run_cli("--invoice=--ref=23"))
        self.assertEqual(self.run_cli("--invoice=--Ref=23", exit_code=2)["event"], "error")
        self.assertEqual([r["side"] for r in group["rows"]], ["invoice", "ledger", "ledger"])
        self.assertEqual([r["signed_minor"] for r in group["rows"]], ["2323", "2323", "-2323"])
        self.assertEqual(set(group["sources"]), {"--billing.csv", "ledger.csv"})
        leg = group["rows"][1]
        self.assertEqual(leg["selector_argv"], ["--entry=--entry=23"])
        entry = self.follow_intake(group["read_argv"] + leg["selector_argv"])
        self.assertEqual(entry["groups"][0]["legs"][0]["invoice_review"]["group_selector_argv"], selector)
        self.assertEqual(self.run_cli("--unit=USD", *selector, exit_code=8)["code"], "invoice_group_mismatch")
        self.assertEqual(self.run_cli("--invoice-group=bad", exit_code=2)["event"], "error")
        self.assertEqual(self.run_cli("--entry=x", "--invoices=all", exit_code=2)["event"], "error")
        self.add("later.txt", "changed inventory")
        self.assertEqual(self.follow_intake(page["read_argv"] + selector, 8)["code"], "manifest_mismatch")

    def test_invoice_comparisons_distinguish_leg_evidence_from_group_status(self):
        self.add("bills.csv", "Invoice ID,Date,Amount,Currency,Party,Entity\n"
                 "open,2026-03-01,22.00,USD,A,East\n"
                 "missing,2026-03-01,5.00,USD,,East\n"
                 "item,2026-03-01,22.00,USD,A,East\n")
        self.add("gl.csv", "Journal ID,Date,Account,Amount,Currency,Party,Entity,Reference\n"
                 "J1,2026-02-28,Cash,22.01,USD,B,West,open\n"
                 "J1,2026-02-28,Sales,-22.01,USD,A,West,open\n"
                 "J1,2026-02-28,Cash,22,JPY,A,East,open\n"
                 "J1,2026-02-28,Sales,-22,JPY,A,East,open\n"
                 "J2,2026-03-01,Cash,5.00,USD,,East,missing\n"
                 "J2,2026-03-01,Sales,-5.00,USD,,East,missing\n"
                 "J3,2026-03-01,Cash,22.00,USD,A,East,item\n"
                 "J3,2026-03-01,Sales,-22.00,USD,B,East,item\n")
        self.add("broken.csv", "Invoice ID,Date,Amount,Currency\nitem,2026-03-01,5.001,USD\n")
        inventory = self.run_cli("--cash-account=Cash")
        summary = inventory["invoice_review"]
        self.assertEqual(summary["by_status"], {"candidate": 1, "unresolved": 2})
        self.assertEqual(summary["excluded"], {"invoice_candidate_tables": 1})
        link, = inventory["invoice_candidates"]
        self.assertEqual(link["ledger"], [{"path": "gl.csv", "row": 8, "table": "csv"}])
        page = self.follow_intake(inventory["invoices_argv"])
        self.assertEqual([r["reference"] for r in page["rows"]], ["open", "missing"])
        open_bill, missing = (self.follow_intake(page["read_argv"] + r["invoice_review"]["group_selector_argv"])
                              for r in page["rows"])
        comparisons = [r["invoice_review"] for r in open_bill["rows"][1:]]
        self.assertEqual([r["differences"] for r in comparisons], [
            ["party", "date", "legal_entity", "magnitude"], ["date", "legal_entity", "magnitude"],
            ["date", "unit"], ["date", "unit"]])
        self.assertTrue(all(not c["candidate_leg"] for c in comparisons))
        self.assertEqual(missing["rows"][1]["invoice_review"]["differences"], ["party"])
        cash = self.follow_intake(inventory["reconcile_argv"])
        leg, = [r for r in cash["movements"] if r.get("reference") == "item"]
        marker = leg["invoice_review"]["group_selector_argv"]
        group = self.follow_intake(cash["read_argv"] + marker)
        self.assertEqual([r["invoice_review"]["candidate_leg"] for r in group["rows"][1:]], [True, False])
        self.assertEqual(group["rows"][2]["invoice_review"]["differences"], ["party"])
        account = self.follow_intake(inventory["read_argv"] + ["--account=Cash"])
        cell, = [c for c in account["cells"] if c["unit"] == "USD" and c["legal_entity"] == "East"]
        legs = self.follow_intake(account["read_argv"] + cell["selector_argv"])["legs"]
        self.assertEqual(legs[-1]["invoice_review"]["group_selector_argv"], marker)

    def test_reused_invoice_numbers_page_competing_entries_and_preserve_every_citation(self):
        self.add("a.tsv", "Invoice Number\tDate\tAmount\tCurrency\tCustomer\n"
                 "R\t2025-03-01\t5.00\tUSD\tP\nS\t2025-03-01\t5.00\tUSD\tP\n")
        self.add("b.csv", "Invoice Number,Date,Amount,Currency,Customer\nR,2025-03-01,5.00,USD,P\n")
        self.add("book.csv", "Journal ID,Date,Account,Amount,Currency,Party,Reference\n" + "".join(
            f"{ref}{i},2025-03-01,{account},{sign}5.00,USD,P,{ref}\n"
            for ref in ("R", "S") for i in range(12) for account, sign in (("cash", ""), ("other", "-"))))
        inventory = self.run_cli()
        self.assertEqual(inventory["invoice_candidates"], [])
        self.assertEqual(inventory["counts"]["issues"], {"ambiguous_invoice": 3})
        issues = self.follow_intake(inventory["issues_argv"])["issues"]
        r, s, other = [i["group_selector_argv"] for i in issues]
        self.assertEqual(r, other)
        self.assertNotEqual(r, s)
        first = self.follow_intake(inventory["read_argv"] + r)
        self.assertEqual(first["group"]["ledger_entries"], 12)
        self.assertEqual(first["group"]["ledger_legs"], 24)
        self.assertEqual(first["group"]["invoice_rows"], 2)
        self.assertEqual(first["group"]["status"], "ambiguous")
        rows = []
        page = first
        for offset in (0, 12, 24):
            self.assertEqual((page["offset"], page["total"]), (offset, 26))
            self.assertEqual(page["group"], first["group"])
            self.assertEqual(set(page["sources"]), {r["path"] for r in page["rows"]})
            rows.extend(page["rows"])
            if page["next_argv"]:
                page = self.follow_intake(page["next_argv"])
        self.assertIsNone(page["next_argv"])
        self.assertEqual([(x["path"], x["row"]) for x in rows],
                         [("a.tsv", 2), ("b.csv", 2)] + [("book.csv", n) for n in range(2, 26)])
        self.assertTrue(all(x["invoice_review"]["differences"] is None for x in rows[2:]))
        self.assertTrue(all(not x["invoice_review"]["candidate_leg"] for x in rows[2:]))
        single = self.follow_intake(inventory["read_argv"] + s)
        self.assertEqual(single["rows"][1]["invoice_review"]["differences"], [])
        self.assertFalse(single["rows"][1]["invoice_review"]["candidate_leg"])
        self.assertEqual(self.run_cli(*s, "--cursor", first["next_cursor"], exit_code=8)["code"], "cursor_mismatch")
        self.assertEqual(self.run_cli("--invoice=R", "--cursor", first["next_cursor"])["offset"], 12)
        self.assertEqual(self.run_cli("--source-system=elsewhere", *r, exit_code=8)["code"], "invoice_group_mismatch")
        self.assertEqual(self.run_cli("--invoices", "all", "--invoice=R", exit_code=2)["event"], "error")

    def test_invoice_inventory_bounds_large_evidence_and_keeps_full_detail(self):
        self.add("bill.csv", "Invoice ID,Date,Amount,Currency,Party\nT,2026-01-07,1.00,USD,P\n")
        self.add("lines.csv", "Entry ID,Date,Account,Amount,Currency,Party,Reference\n" + "".join(
            f"entry,2026-01-07,{n},{'-' if n % 2 else ''}1.00,USD,P,T\n" for n in range(30)))
        inventory = self.run_cli()
        sample, = inventory["invoice_candidates"]
        self.assertEqual((len(sample["ledger"]), sample["ledger_total"]), (3, 30))
        page = self.follow_intake(inventory["read_argv"] + sample["group_selector_argv"])
        self.assertEqual(page["total"], 31)
        self.assertEqual(len(page["rows"]), 12)
        self.assertEqual(self.follow_intake(inventory["invoices_argv"])["view"], "all")
        complete, = self.run_cli("--detail")["invoice_candidates"]
        self.assertEqual([ref["row"] for ref in complete["ledger"]], list(range(2, 32)))

    def test_no_match_for_competing_legs_or_bank_discrepancies(self):
        self.add("book.csv", LEDGER + LEDGER[len(HEADER):].replace("J1", "J2"))
        self.add("bank.tsv", BANK)
        args = {"unit": "USD", "cash_account": "1000", "bank_positive": "credit"}
        report = intake.scan(self.root, **args)
        self.assertEqual(report["match_candidates"], [])
        self.assertEqual(report["counts"]["issues"]["ambiguous_match"], 1)
        self.add("gap.csv", "Booking Date;Credit;Debit;Balance\n2025-03-01;20;;22\n2025-03-02;;10;13\n")
        report = intake.scan(self.root, **args)
        self.assertEqual(report["counts"]["issues"]["balance_gap"], 1)
        self.assertEqual(report["match_candidates"], [])

    def test_newest_first_reconciliation_retains_physical_rows_and_localizes_a_missing_cent(self):
        self.add("book.csv", LEDGER)
        header = "Booking Date,Payee,Amount,Currency,Running Balance\n"
        rows = ("2025-03-03,P3,-5.00,USD,195.12\n"
                "2025-03-01,P4,1.00,EUR,1.00\n"
                "2025-03-01,P1,19.46,USD,200.12\n"
                "2025-03-02,P5,2.00,EUR,3.00\n"
                "2025-02-28,P2,0.66,USD,180.66\n")
        path = self.add("bank.csv", header + rows)
        opts = ["--cash-account=1000", "--bank-positive=credit"]
        report = self.run_cli(*opts)
        checks = report["files"][0]["tables"][0]["balance_checks"]
        self.assertEqual(checks["USD"], dict(order="newest_first", first_row=6, last_row=2, transitions=2))
        self.assertEqual(checks["EUR"], dict(order="oldest_first", first_row=3, last_row=5, transitions=1))
        self.assertNotIn("balance_gap", report["counts"]["issues"])
        self.assertEqual(report["match_candidates"][0]["bank"]["row"], 4)
        movements = self.run_cli(*opts, "--reconcile=all")["movements"]
        self.assertEqual([m["row"] for m in movements if m["side"] == "bank"], [2, 3, 4, 5, 6])
        self.assertEqual(movements[2]["balance_minor"], "20012")
        self.assertIn("unknown_direction", self.run_cli("--cash-account=1000")["counts"]["issues"])
        path.write_text(header + rows.replace("195.12", "195.11"))
        gap = self.run_cli(*opts, "--issues=balance_gap")
        problem, = gap["issues"]
        self.assertEqual((problem["previous_row"], problem["row"], problem["difference_minor"]), (4, 2, "-1"))
        self.assertEqual(problem["balance_check"], dict(
            basis="running", order="newest_first", scale=2, previous_date="2025-03-01", date="2025-03-03",
            previous_minor="20012", signed_minor="-500", expected_minor="19512", observed_minor="19511"))
        self.assertEqual(gap["counts"]["match_candidates"], 0)
        path.write_text(header + rows.replace("2025-02-28", "2025-03-07"))
        mixed = self.run_cli(*opts)
        self.assertEqual(mixed["counts"]["issues"]["inconsistent_balance_order"], 1)
        self.assertEqual(mixed["match_candidates"], [])

    def test_balance_evidence_obeys_local_sign_decimal_and_physical_rows_across_pages(self):
        path = self.add("--bank.csv", 'sep=;\nDate;Amount;Balance;Memo\n2025-03-01;1,00;100,00;"private\nmemo"\n'
                        + "".join(f"2025-03-01;1,01;{100-i},00;secret-{i}\n" for i in range(1, 14)))
        source = hashlib.sha256(path.read_bytes()).hexdigest()
        choice = dict(sha256=source, table="delimited", fields={},
                      options=dict(bank_positive="debit", bank_decimal="comma", unit="EUR"))
        args = ["--cash-account=1000", "--bank-positive=credit", "--unit=USD", "--columns", json.dumps(choice)]
        inventory = self.run_cli(*args, "--triage")
        self.assertEqual(inventory["counts"]["issues"], {"balance_gap": 13})
        self.assertEqual(inventory["reconciliation"]["movements"], 0)
        first = self.follow_intake(inventory["read_argv"] + ["--issues=balance_gap"])
        last = self.follow_intake(first["next_argv"])
        self.assertIsNone(last["next_argv"])
        self.assertEqual([len(p["issues"]) for p in (first, last)], [12, 1])
        for page in (first, last):
            self.assertEqual(page["sources"], {"--bank.csv": source})
            self.assertNotIn("private", json.dumps(page))
            self.assertNotIn("secret-", json.dumps(page))
        for i, problem in enumerate(first["issues"] + last["issues"], 1):
            self.assertEqual((problem["previous_row"], problem["row"]), (3 if i == 1 else i+3, i+4))
            self.assertEqual((problem["unit"], problem["difference_minor"]), ("EUR", "1"))
            self.assertEqual(problem["balance_check"], dict(
                basis="running", order="source_order", scale=2, previous_date="2025-03-01", date="2025-03-01",
                previous_minor=str(10100-100*i), signed_minor="-101", expected_minor=str(9999-100*i),
                observed_minor=str(10000-100*i)))

    def test_statement_gap_reports_gross_sides_and_physical_span_without_private_details(self):
        self.add("incorrect.csv", STATEMENT.replace("214.46", "214.45").replace("P1", '"private\nparty"'))
        gap = self.run_cli("--issues=balance_gap", "--bank-positive=debit")
        problem, = gap["issues"]
        self.assertEqual(problem["difference_minor"], "-1")
        self.assertEqual(problem["balance_check"], dict(
            basis="statement", scale=2, first_row=2, last_row=4, movements=2, opening_minor="20000",
            inflows_minor="1946", outflows_minor="500", signed_minor="1446",
            expected_minor="21446", observed_minor="21445"))
        self.assertNotIn("private", json.dumps(gap))
        self.assertNotIn("Bank, Inc.", json.dumps(gap))

    def follow_intake(self, argv, status=0):
        self.assertEqual(argv[:4], [sys.executable, "-B", str(Path(intake.__file__).resolve()), str(self.root)])
        return self.run_cli(*argv[4:], exit_code=status)

    def test_issue_pages_cover_all_exceptions_without_expanding_every_entry(self):
        bad = HEADER + "".join(f"--entry{i},2025-03-01,1000,{i}.00,,USD,P1,missing credit\n"
                               for i in range(1, 26))
        path = self.add("--ledger.csv", bad)
        self.add("note.txt", "insufficient")
        inventory = self.run_cli("--unit=USD")
        self.assertEqual(len(inventory["files"][0]["tables"][0]["issues"]), 3)
        first = self.follow_intake(inventory["issues_argv"])
        self.assertEqual(first["total"], 26)
        self.assertEqual(len(first["issues"]), 12)
        selected = self.run_cli("--unit=USD", "--issues=unbalanced_entry")
        self.assertEqual(selected["total"], 25)
        self.assertEqual(selected["issues"], first["issues"])
        self.assertNotEqual(first["next_cursor"], selected["next_cursor"])
        for args in (["--unit=USD", "--issues=all"], ["--unit=USD"], ["--issues=unbalanced_entry"]):
            refused = self.run_cli(*args, "--cursor", selected["next_cursor"], exit_code=8)
            self.assertEqual(refused["code"], "cursor_mismatch")
        found = []
        page = selected
        while True:
            self.assertEqual(page["offset"], len(found))
            self.assertEqual(page["sources"], {path.name: hashlib.sha256(path.read_bytes()).hexdigest()})
            found.extend(page["issues"])
            if page["next_argv"] is None:
                break
            page = self.follow_intake(page["next_argv"])
        self.assertEqual([x["difference_minor"] for x in found], [str(100 * i) for i in range(1, 26)])
        entry = self.follow_intake(page["read_argv"] + found[-1]["selector_argv"])
        self.assertEqual(entry["entry_id"], "--entry25")
        self.assertEqual(entry["groups"][0]["legs"][0]["row"], 26)
        self.assertIn("counts.issues", self.run_cli("--issues=missing_code", exit_code=2)["fix"])
        self.run_cli("--issues=all", "--detail", exit_code=2)
        self.run_cli("--issues=all", "--accounts", exit_code=2)
        self.add("changed.pdf", b"%PDF-1.7")
        drift = self.follow_intake(selected["next_argv"], 8)
        self.assertEqual(drift["code"], "manifest_mismatch")

    def test_issue_gross_amounts_stay_inside_one_entity_and_unit(self):
        self.add("cross.csv", "Journal ID,Posting Date,Entity,Account,Amount,Currency\n"
                 "A,2025-01-01,X,cash,90071992547409.93,USD\n"
                 "A,2025-01-01,Y,cash,-0.01,USD\n"
                 "A,2025-01-01,X,sales,-90071992547409.92,USD\n"
                 "A,2025-01-01,X,cash,-0.001,KWD\n")
        result = self.run_cli("--issues=unbalanced_entry")
        self.assertEqual(result["total"], 3)
        self.assertEqual({(i["legal_entity"], i["unit"], i["scale"]):
                          (i["debit_minor"], i["credit_minor"], i["difference_minor"], i["rows"])
                          for i in result["issues"]}, {
                              ("X", "USD", 2): ("9007199254740993", "9007199254740992", "1", [2, 4]),
                              ("Y", "USD", 2): ("0", "1", "-1", [3]),
                              ("X", "KWD", 3): ("0", "1", "-1", [5])})

    def test_issue_sources_and_large_entry_citations_remain_navigable(self):
        content = HEADER + "".join(f"J1,2025-03-01,1000,{i}.00,,USD,P1,line\n" for i in range(1, 101))
        self.add("a.csv", content)
        self.add("other.csv", content)
        for code in ("shared_entry_id", "duplicate_file"):
            result = self.run_cli("--issues=" + code)
            self.assertEqual(set(result["sources"]), {"a.csv", "other.csv"})
            self.assertEqual(set(result["selector_argv"]["sources"]), set(result["sources"]))
        result = self.run_cli("--issues=unbalanced_entry")
        issue = result["issues"][0]
        self.assertEqual((issue["rows"], issue["row_count"]), ([2, 3, 4], 100))
        self.assertEqual((issue["unit"], issue["scale"], issue["debit_minor"], issue["credit_minor"],
                          issue["difference_minor"]), ("USD", 2, "505000", "0", "505000"))
        for flag, rows in (([], [2, 3, 4]), (["--detail"], list(range(2, 102)))):
            table = self.run_cli(*flag)["files"][0]["tables"][0]
            problem, = [i for i in table["issues"] if i["code"] == "unbalanced_entry"]
            self.assertEqual(problem["rows"], rows)
        entry = self.follow_intake(result["read_argv"] + issue["selector_argv"])
        self.assertEqual([len(g["legs"]) for g in entry["groups"]], [100, 100])

    def test_statement_actions_use_content_and_never_turn_recognition_into_cash_matches(self):
        sources = {
            "--flag ; $(untrusted).qfx": ("ofx", "OFXHEADER:100\r\n\r\n<OFX>"),
            "intraday.xml": ("camt052", '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">'),
            "closing.xml": ("camt053", '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">'),
            "swift.txt": ("mt940", ":20:STATEMENT\r\n:25:ACCT\r\n:28C:1/1\r\n"),
            "cash.txt": ("bai2", "01,BANKID,CUSTID,260305,0600,7,,,2/\n02,CUSTID,BANKID,1,260305,2359,USD,2/\n"),
            "cash.iso": ("bai2", "02,OWNER,BANK,1,2026-03-05,2359,USD,1/\n03,ACCT,USD,010,0,015,12500/\n"),
            "real.csv": ("csv", STATEMENT),
        }
        for path, (_, content) in sources.items():
            self.add(path, content)
        self.add("not-a-feed.ofx", "just a note")
        self.add("ledger.csv", LEDGER)
        self.add("ordinary.tsv", BANK)
        result = self.run_cli("--unit", "USD", "--cash-account", "1000", "--source-system", "Case7")
        self.assertEqual(result["reconciliation"]["excluded"]["unparsed_statements"], 6)
        self.assertEqual(result["counts"]["match_candidates"], 1)
        for item in result["files"]:
            if item["path"] not in sources:
                self.assertNotIn("bank_preview", item)
                continue
            fmt, content = sources[item["path"]]
            action = item["bank_preview"]
            self.assertEqual(action["bank_format"], fmt)
            self.assertEqual(action["required"], ["--book", "--token", "--draft", "--instrument"])
            prefix = action["argv_prefix"]
            self.assertEqual(prefix[-3:], ["--expect-source", hashlib.sha256(content.encode()).hexdigest(),
                                          "--bank-preview"])
            self.assertIn("--cash-account=1000", prefix)
            self.assertIn("--source-system=Case7", prefix)
            self.assertIn(result["manifest_sha256"], prefix)
            self.assertIn(result["units_sha256"], prefix)
            self.assertNotIn(item["path"], prefix)
            self.assertFalse(set(prefix) & {"--fa", "--book", "--token", "--draft", "--expect-proposal"})
            expanded = self.run_cli("--file=" + item["path"], "--unit", "USD", "--cash-account", "1000",
                                    "--source-system", "Case7")
            self.assertEqual(expanded["files"][0]["bank_preview"], action)

    def test_mixed_bank_conventions_replay_one_manifest_only_after_review(self):
        us = self.add("us.csv", "Date,Reference,Amount,Running Balance\n"
                      "03/07/2026,U1,18.10,118.10\n03/08/2026,U2,-5.24,112.86\n03/09/2026,U3,2.00,114.86\n")
        eu = self.add("eu.csv", "Date;Reference;Amount;Running Balance\n"
                      "09/03/2026;E3;8,90;58,00\n08/03/2026;E2;-12,34;66,90\n07/03/2026;E1;1,20;54,56\n")
        legs = [("U1", 1810, "USD"), ("U2", -524, "USD"), ("U3", 200, "USD"),
                ("E1", -120, "EUR"), ("E2", 1234, "EUR"), ("E3", -890, "EUR")]
        ledger = "Journal ID,Date,Account,Amount,Currency,Reference\n"
        for index, (ref, amount, code) in enumerate(legs):
            for account, value in (("1000", amount), ("4000", -amount)):
                whole, fraction = divmod(abs(value), 100)
                money = ("-" if value < 0 else "") + f"{whole}.{fraction:02}"
                ledger += f"{ref},2026-03-{7 + index % 3:02},{account},{money},{code},{ref}\n"
        self.add("ledger.csv", ledger)
        cold = self.run_cli("--cash-account=1000")
        self.assertEqual(cold["counts"]["issues"], {"ambiguous_dates": 2, "unknown_direction": 2})
        self.assertEqual(cold["counts"]["match_candidates"], 0)
        declarations = []
        for item in cold["files"]:
            if item["path"] == "ledger.csv":
                continue
            table, = item["tables"]
            self.assertNotIn("direction_check", table)
            template = dict(table["columns_template"])
            self.assertEqual(template["options"], dict(unit=None, date_order=None, bank_positive=None))
            template["options"] = (dict(unit="USD", date_order="MDY") if item["path"] == us.name
                                   else dict(unit="EUR", date_order="DMY"))
            declarations.append("--columns=" + json.dumps(template))
        scan = self.follow_intake(cold["read_argv"] + declarations)
        self.assertEqual(scan["counts"]["issues"], {"unknown_direction": 2})
        self.assertEqual(scan["counts"]["match_candidates"], 0)
        compact = self.follow_intake(scan["read_argv"] + ["--triage"])
        reviewed = []
        for item, short in zip(scan["files"], compact["files"], strict=True):
            if item["path"] == "ledger.csv":
                continue
            self.assertNotIn("bank_layout", item)
            table, = item["tables"]
            check = table["direction_check"]
            self.assertEqual(short["tables"][0]["direction_check"], check)
            self.assertEqual(short["tables"][0]["columns_template"], table["columns_template"])
            self.assertEqual(check["transitions"], 2)
            self.assertEqual((check["order"], check["previous_row"], check["row"],
                              check["amount_minor"], check["balance_change_minor"]),
                             ("newest_first", 4, 3, "-1234", "1234") if item["path"] == eu.name else
                             ("oldest_first", 2, 3, "-524", "-524"))
            reviewed.append("--columns=" + json.dumps(table["columns_template"]))
        result = self.follow_intake(cold["read_argv"] + reviewed)
        self.assertEqual(result["counts"]["issues"], {})
        self.assertEqual(result["counts"]["match_candidates"], 6)
        self.assertEqual(result["manifest_sha256"], cold["manifest_sha256"])
        units = result["reconciliation"]["by_unit"]
        for code, total in (("EUR", "224"), ("USD", "1486")):
            self.assertEqual(units[code], dict(bank_minor=total, ledger_minor=total, bank_minus_ledger_minor="0"))
        actions = {f["path"]: f["bank_layout"] for f in result["files"] if "bank_layout" in f}
        for path, code, order, sign, mark in ((us, "USD", "MM/DD/YYYY", "credit", "."),
                                              (eu, "EUR", "DD/MM/YYYY", "debit", ",")):
            action = actions[path.name]
            layout = action["layout"]
            self.assertEqual((action["currency"], layout["date_format"], layout["amount"]["positive"],
                              layout["decimal_separator"]), (code, order, sign, mark))
            self.assertEqual(sum(arg.startswith("--columns=") for arg in action["argv_prefix"]), 2)
        page = self.follow_intake(result["read_argv"] + ["--reconcile=all"])
        banks = [(r["row"], r["date"], r["unit"], int(r["signed_minor"]))
                 for r in page["movements"] if r["side"] == "bank"]
        self.assertEqual(banks, [(2, "2026-03-09", "EUR", -890), (3, "2026-03-08", "EUR", 1234),
                                 (4, "2026-03-07", "EUR", -120), (2, "2026-03-07", "USD", 1810),
                                 (3, "2026-03-08", "USD", -524), (4, "2026-03-09", "USD", 200)])
        self.assertEqual(self.follow_intake(cold["read_argv"]), cold)
        eu.write_text(eu.read_text().replace("58,00", "58,01"))
        self.assertEqual(self.run_cli(*reviewed, exit_code=8)["code"], "columns_mismatch")

    def test_grouped_amounts_require_review_then_link_ledger_invoice_and_bank(self):
        ledger = self.add("ledger.csv", 'Entry ID,Date,Account,Amount,Currency,Party,Invoice Number\n'
                          'J1,2026-01-07,1100,"1,234.56",USD,P1,Inv1\n'
                          'J1,2026-01-07,4000,"(1,234.56)",USD,P1,Inv1\n')
        self.add("invoice.csv", "Invoice ID;Invoice Date;Customer;Invoice Total;Currency\n"
                 "Inv1;2026-01-07;P1;1.234,56;USD\n")
        self.add("bank.csv", "Date;Amount;Balance;Currency;Reference;Party\n"
                 "2026-01-07;1.234,56;2.000,00;USD;Inv1;P1\n"
                 "2026-01-08;(1.000,09);999,91;USD;Inv2;P2\n")
        cold = self.run_cli("--triage", "--cash-account=1100")
        self.assertEqual(cold["counts"]["issues"], {"unknown_direction": 1, "invalid_amount": 3})
        self.assertEqual(cold["counts"]["match_candidates"], 0)
        declarations = []
        for item in cold["files"]:
            table, = item["tables"]
            fmt = "1,234.56" if item["path"] == "ledger.csv" else "1.234,56"
            self.assertEqual(table["number_formats"], [fmt])
            choice = table["columns_template"]
            self.assertEqual(choice["options"]["number_format"], fmt)
            if item["path"] == "bank.csv":
                self.assertEqual(choice["options"]["bank_positive"], "credit")
                self.assertEqual(table["direction_check"]["balance_change_minor"], "-100009")
                self.assertNotIn("bank_decimal", choice["options"])
            declarations.append("--columns=" + json.dumps(choice))
        reviewed = self.follow_intake(cold["read_argv"] + declarations)
        self.assertEqual(reviewed["manifest_sha256"], cold["manifest_sha256"])
        self.assertEqual(reviewed["counts"]["import_candidates"], 0)
        self.assertEqual(reviewed["counts"]["issues"], {"requires_export": 1, "unmatched_bank_line": 1})
        bank, _, book = reviewed["files"]
        self.assertNotIn("bank_layout", bank)
        self.assertNotIn("bank_preview", bank)
        self.assertNotIn("import_fields_argv", book)
        group = self.follow_intake(book["tables"][0]["group_argv"])
        self.assertEqual(group["number_format"], "1,234.56")
        self.assertEqual([r["signed_minor"] for r in group["rows"]], ["123456", "-123456"])
        self.assertEqual(group["match_candidates"][0]["bank"]["row"], 2)
        self.assertEqual(group["invoice_candidates"][0]["entry_id"], "J1")
        page = self.follow_intake(reviewed["read_argv"] + ["--reconcile=all"])
        self.assertEqual([(m["signed_minor"], m["balance_minor"]) for m in page["movements"]
                          if m["side"] == "bank"], [("123456", "200000"), ("-100009", "99991")])
        self.assertEqual(cold, self.run_cli("--triage", "--cash-account=1100"))
        ledger.write_bytes(ledger.read_bytes() + b"\n")
        self.assertEqual(self.run_cli(*declarations, exit_code=8)["code"], "columns_mismatch")

    def test_grouped_ambiguous_scale_requires_choice_and_binds_group(self):
        self.add("book.csv", 'Entry ID,Date,Account,Debit,Credit,Currency\n'
                 'J,2026-03-01,1000,"1,234",,KWD\nJ,2026-03-01,4000,,"1,234",KWD\n')
        table = self.run_cli("--triage")["files"][0]["tables"][0]
        self.assertEqual(table["number_formats"], ["1,234.56", "1.234,56"])
        self.assertEqual(table["number_example"], dict(row=2, field="debit", unit="KWD", scale=3,
                                                      minor={"1,234.56": "1234000", "1.234,56": "1234"}))
        choice = table["columns_template"]
        self.assertIsNone(choice["options"]["number_format"])
        self.run_cli("--columns", json.dumps(choice), exit_code=2)
        for fmt, amount in (("1,234.56", "1234000"), ("1.234,56", "1234")):
            choice["options"]["number_format"] = fmt
            item, = self.run_cli("--columns", json.dumps(choice))["files"]
            group = item["tables"][0]["group_argv"]
            self.assertEqual([r["signed_minor"] for r in self.follow_intake(group)["rows"]], [amount, "-" + amount])
            other = "1.234,56" if fmt == "1,234.56" else "1,234.56"
            changed = [v.replace(fmt, other) if v.startswith("--columns=") else v for v in group]
            self.assertEqual(self.follow_intake(changed, 8)["code"], "group_mismatch")

    def test_grouped_amounts_fail_closed_on_malformed_cells_and_conflicting_choices(self):
        bad = ["(-1)", "(+1)", "+(1)", "((1))", "(1", "1)", "1,23", "1,,234", "1234,567",
               "1,234.567", "1.23,456", "1.234,56", "$1,234", "1e3", "1 000", "١,٢٣٤", "9" * 39]
        source = self.add("bank.csv", "Date;Amount;Balance;Currency\n2026-01-01;1,000.00;2,000.00;USD\n" +
                          "".join(f"2026-01-02;{v};1,000.00;USD\n" for v in bad) +
                          "2026-01-03;1,000.00;2,00.00;USD\n")
        cold = self.run_cli("--bank-positive=credit")
        self.assertEqual(cold["counts"]["issues"], {"invalid_amount": len(bad) + 2})
        self.assertNotIn("number_formats", cold["files"][0]["tables"][0])
        choice = dict(sha256=hashlib.sha256(source.read_bytes()).hexdigest(), table="delimited", fields={},
                      options=dict(number_format="1,234.56", bank_positive="credit"))
        result = self.run_cli("--columns", json.dumps(choice))
        self.assertEqual(result["counts"]["issues"], {"invalid_amount": len(bad) + 1})
        self.assertNotIn("bank_layout", result["files"][0])
        self.assertEqual(result["files"][0]["tables"][0]["columns_template"], choice)
        page = self.follow_intake(result["read_argv"] + ["--issues=invalid_amount"])
        errors = page["issues"] + self.follow_intake(page["next_argv"])["issues"]
        self.assertEqual([e["row"] for e in errors], list(range(3, len(bad) + 4)))
        self.assertEqual([e["cells"]["amount"]["untrusted_content"] for e in errors[:-1]], bad)
        self.assertEqual(errors[-1]["cells"]["balance"]["untrusted_content"], "2,00.00")
        for options in (dict(number_format="auto"), dict(number_format="1,234.56", bank_decimal="dot")):
            self.run_cli("--columns", json.dumps(dict(choice, options=options)), exit_code=2)
        self.run_cli("--columns", json.dumps(dict(choice, table="xl/worksheets/sheet1.xml")), exit_code=2)

    def test_grouped_bank_scale_cannot_be_set_by_a_balancing_sign_check(self):
        path = self.add("ambiguous.csv", "Date;Amount;Balance;Currency\n"
                        "2026-01-01;1,234;2,468;KWD\n2026-01-02;1,234;3,702;KWD\n")
        table = self.run_cli("--triage")["files"][0]["tables"][0]
        self.assertNotIn("direction_check", table)
        self.assertEqual(table["columns_template"]["options"], dict(bank_positive=None, number_format=None))
        self.assertEqual(table["number_example"]["minor"], {"1,234.56": "1234000", "1.234,56": "1234"})
        for fmt, amount in (("1,234.56", "1234000"), ("1.234,56", "1234")):
            choice = dict(table["columns_template"], options=dict(number_format=fmt))
            check = self.run_cli("--columns", json.dumps(choice))["files"][0]["tables"][0]["direction_check"]
            self.assertEqual((check["bank_positive"], check["amount_minor"], check["number_format"]),
                             ("credit", amount, fmt))
        path.write_text(path.read_text().replace("KWD", "USD"))
        only = self.run_cli("--triage")["files"][0]["tables"][0]
        self.assertEqual(only["columns_template"]["options"], dict(number_format="1,234.56", bank_positive="credit"))
        self.assertEqual(only["direction_check"]["amount_minor"], "123400")
        issue = self.run_cli("--bank-positive=credit", "--issues=invalid_amount")["issues"][0]
        self.assertEqual(issue["number_formats"], ["1,234.56"])
        self.assertEqual(issue["cells"]["amount"]["untrusted_content"], "1,234")
        # A plain comma-decimal download retains the existing native preview.
        path.write_text("Date;Amount;Balance;Currency\n2026-01-01;1,23;2,46;USD\n2026-01-02;1,23;3,69;USD\n")
        item, = self.run_cli("--bank-positive=credit")["files"]
        self.assertNotIn("number_formats", item["tables"][0])
        self.assertIn("bank_layout", self.run_cli("--bank-positive=credit", "--bank-decimal=comma")["files"][0])

    def test_grouped_unsigned_sides_still_require_agreement_and_positive_magnitudes(self):
        raw = ("Journal ID;Date;Account;Debit;Credit;Amount;Dr/Cr;Currency\n"
               "J;2026-02-03;1000;1.023,45;;1.023,45;D;USD\n"
               "J;2026-02-03;4000;;1.023,45;1.023,45;C;USD\n")
        path = self.add("sides.csv", raw)
        choice = self.run_cli("--triage")["files"][0]["tables"][0]["columns_template"]
        self.assertEqual(choice["options"]["number_format"], "1.234,56")
        item, = self.run_cli("--columns", json.dumps(choice))["files"]
        group = self.follow_intake(item["tables"][0]["group_argv"])
        self.assertEqual([r["signed_minor"] for r in group["rows"]], ["102345", "-102345"])
        for bad in ("(1.023,45)", "1.023,44", "0"):
            path.write_text(raw.replace("1.023,45;C;", bad + ";C;"))
            choice["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            bad_table = self.run_cli("--columns", json.dumps(choice))["files"][0]["tables"][0]
            self.assertIn("invalid_amount", {i["code"] for i in bad_table["issues"]})
            self.assertNotIn("group_argv", bad_table)

    def test_direction_check_refuses_insufficient_or_contradictory_balances(self):
        header = "Date,Amount,Currency,Balance\n"
        one = "2026-03-01,10,USD,110\n"
        two = "2026-03-02,-3,USD,107\n"
        path = self.add("statement.csv", header + one)
        for rows in (one, one + two.replace("107", "107.01"), one + two.replace("USD", "CAD"),
                     one + two.replace("03-02", "03-01"), one + two.replace("-3", "0"),
                     one + two.replace("-3", "bad"), one + two + "2026-03-03,1,USD,106\n",
                     one + two + "2026-02-28,1,USD,108\n"):
            with self.subTest(rows=rows):
                path.write_text(header + rows)
                item, = self.run_cli()["files"]
                self.assertNotIn("bank_layout", item)
                table, = item["tables"]
                self.assertNotIn("direction_check", table)
                self.assertIsNone(table["columns_template"]["options"]["bank_positive"])
        path.write_text(header + one + two)
        table = self.run_cli()["files"][0]["tables"][0]
        self.assertNotIn("bank_decimal", table["direction_check"])
        choice = table["columns_template"]
        self.assertEqual(choice["options"], {"bank_positive": "credit"})
        choice["options"]["bank_positive"] = "debit"
        contrary = self.run_cli("--columns", json.dumps(choice))
        self.assertEqual(contrary["counts"]["issues"], {"balance_gap": 1})
        self.assertNotIn("bank_layout", contrary["files"][0])
        wrong_default = self.run_cli("--bank-positive=debit")["files"][0]["tables"][0]
        self.assertEqual(wrong_default["columns_template"]["options"], dict(bank_positive=None))
        self.add("duplicate.csv", header + one + two)
        self.assertEqual(self.run_cli("--columns", json.dumps(choice), exit_code=8)["code"], "columns_mismatch")

    def test_local_options_keep_currency_evidence_and_refuse_misplaced_switches(self):
        raw = "Journal ID,Date,Account,Amount,Currency\nA,06/07/2025,1000,2,CAD\nA,06/07/2025,4000,-2,CAD\n"
        self.add("one.csv", raw)
        template = self.run_cli()["files"][0]["tables"][0]["columns_template"]
        for opts in (None, {}, {"date_order": "YMD"}, {"bank_positive": "credit"}, {"bank_decimal": "dot"},
                     {"bank_positive": []}, {"unit": "fake"}, {"unit": None}, {"source_system": "Archive"}):
            self.run_cli("--columns", json.dumps(dict(template, options=opts)), exit_code=2)
        reviewed = dict(template, options=dict(unit="USD", date_order="DMY"))
        result = self.run_cli("--date-order=MDY", "--unit=EUR", "--columns", json.dumps(reviewed))
        table, = result["files"][0]["tables"]
        self.assertEqual(table["declared_options"], reviewed["options"])
        self.assertEqual(table["units"], ["CAD"])
        legs = self.follow_intake(result["read_argv"] + ["--entry=A"])["groups"][0]["legs"]
        self.assertEqual([(r["date"], r["unit"]) for r in legs], [("2025-07-06", "CAD")] * 2)

    def test_download_layout_preserves_exact_headers_and_mixed_directory_semantics(self):
        raw = ('\ufeff Booking Date ;Value Date;Payee;Reference;Amount;Currency;Running Balance\r\n'
               '01/03/2025;02/03/2025;P1;X;19,46;USD;200,12\r\n'
               '02/03/2025;03/03/2025;"A\r\nB";Y;-5,00;USD;195,12\r\n')
        source = self.add("march.csv", raw)
        self.add("book.csv", LEDGER)
        self.add("invoice.csv", "Invoice ID,Invoice Date,Amount,Currency\nX,2025-03-01,19.46,USD\n")
        self.add("other.csv", STATEMENT)
        options = ("--date-order=DMY", "--bank-positive=credit", "--bank-decimal=comma")
        result = self.run_cli(*options)
        files = {item["path"]: item for item in result["files"]}
        action = files["march.csv"]["bank_layout"]
        self.assertEqual(action["layout"], dict(
            version=1, name="intake-v1", headers=raw[1:].split("\r\n")[0].split(";"), delimiter=";",
            decimal_separator=",", date_format="DD/MM/YYYY", booking_date=" Booking Date ",
            value_date="Value Date", counterparty="Payee", reference="Reference",
            amount={"column": "Amount", "positive": "credit"}))
        self.assertEqual(action["currency"], "USD")
        self.assertEqual(action["required"], ["--book", "--token", "--draft", "--instrument", "--statement"])
        self.assertNotIn("statement", action["layout"])
        self.assertNotIn("bank_preview", files["march.csv"])
        self.assertEqual(action["argv_prefix"][-2:], ["--expect-layout", action["layout_sha256"]])
        self.assertIn(hashlib.sha256(raw.encode()).hexdigest(), action["argv_prefix"])
        for flag in options:
            self.assertIn(flag, action["argv_prefix"])
        expanded = self.follow_intake(result["read_argv"] + ["--file=march.csv"])["files"][0]
        self.assertEqual(expanded["bank_layout"], action)
        table, = expanded["tables"]
        self.assertEqual(table["columns"]["value_date"], "Value Date")
        self.assertNotIn("Value Date", table["unmapped"])
        self.assertEqual([(r["signed_minor"], r["balance_minor"], r["value_date"]) for r in table["rows"]],
                         [("1946", "20012", "2025-03-02"), ("-500", "19512", "2025-03-03")])
        self.assertTrue(files["book.csv"]["tables"][0]["import_candidate"])
        self.assertEqual([i["code"] for i in files["invoice.csv"]["tables"][0]["issues"]], ["unresolved_invoice"])
        invoice = self.follow_intake(result["read_argv"] + ["--file=invoice.csv"])["files"][0]
        self.assertEqual(invoice["tables"][0]["rows"][0]["signed_minor"], "1946")
        self.assertEqual(files["other.csv"]["bank_preview"]["bank_format"], "csv")
        self.assertEqual(source.read_bytes(), raw.encode())

    def test_split_download_and_native_record_limit_include_header(self):
        header = "Date\tMoney Out\tMoney In\tRef\n"
        lines = [f"03/21/2026\t\t{i},01\tR{i}\n" for i in range(1, 1022)]
        raw = header + "03/21/2026\t1,23\t\tFee\n" + "".join(lines)
        source = self.add("full.tsv", raw)
        item, = intake.scan(source, unit="USD", bank_decimal="comma", detail=True)["files"]
        layout = item["bank_layout"]["layout"]
        self.assertEqual(layout["amount"], {"debit": "Money Out", "credit": "Money In"})
        self.assertEqual((layout["date_format"], layout["delimiter"], layout["reference"]),
                         ("MM/DD/YYYY", "\t", "Ref"))
        rows = item["tables"][0]["rows"]
        self.assertEqual([rows[i]["signed_minor"] for i in (0, 1, -1)], ["-123", "101", "102101"])
        over = self.add("over.tsv", raw + "03/22/2026\t3,00\t\tLate\n")
        item, = intake.scan(over, unit="USD", bank_decimal="comma")["files"]
        self.assertNotIn("bank_layout", item)
        self.assertEqual([i["code"] for i in item["tables"][0]["issues"]], ["cash_scope"])

    def test_download_layout_withheld_on_unsupported_ambiguous_or_unbalanced_inputs(self):
        data = "Date;Amount;Currency\n2026-03-01;2,00;USD\n"
        cases = [
            data.encode("utf-16"), "sep=;\n" + data, "# Bank\n" + data, data.replace(";", "|"),
            data.replace("2026-03-01", "2026/03/01"), data.replace("2026-03-01", "02/03/2026"),
            data.replace("2026-03-01", "3/21/2026"), data + "2026-03-02;3,40;EUR\n",
            data + "2026-03-01;2,00;USD\n", data + "2026-03-02;3,20;USD;extra\n",
            data.replace("2,00", "2.00"), data.replace("2,00", "1.002,00"), data.replace("2,00", "2,001"),
            "Date;Amount;Running Balance\n2026-03-01;2;3\n2026-03-02;4;6\n",
            "Date;Amount;Debit;Credit\n2026-03-01;2;;2\n",
            "Date;Amount;Value Date\n2026-03-01;2;invalid\n",
            "Date;Amount;Opening Balance\n2026-03-01;2;500\n",
            "Date;Amount;Reference\n2026-03-01;2;" + "é" * 257 + "\n",
        ]
        for i, text in enumerate(cases):
            with self.subTest(case=i):
                item, = intake.scan(self.add(f"bad{i}.csv", text), unit="USD", bank_positive="credit",
                                    bank_decimal="comma")["files"]
                self.assertNotIn("bank_layout", item)
                self.assertNotIn("preview_format", item)
        first = self.add("copies/one.csv", data)
        self.assertNotIn("bank_layout", intake.scan(first, bank_decimal="comma")["files"][0])
        self.add("copies/two.csv", data)
        for item in intake.scan(first.parent, bank_decimal="comma", bank_positive="credit")["files"]:
            self.assertNotIn("bank_layout", item)

    def test_statement_preview_excludes_duplicates_bad_balances_and_broken_sequences(self):
        self.add("copy1.ofx", "<OFX>same</OFX>")
        self.add("copy2.qfx", "<OFX>same</OFX>")
        self.add("first.csv", STATEMENT)
        self.add("later.csv", STATEMENT.replace("7,CHECKING", "9,CHECKING"))
        self.add("gap.csv", STATEMENT.replace("CHECKING", "OTHER").replace("214.46", "214.47"))
        result = self.run_cli()
        for item in result["files"]:
            self.assertNotIn("bank_preview", item)
        self.assertEqual(result["counts"]["issues"]["duplicate_file"], 2)
        self.assertEqual(result["counts"]["issues"]["statement_discontinuity"], 2)
        self.assertEqual(result["counts"]["issues"]["balance_gap"], 1)
        gap = next(item for item in result["files"] if item["path"] == "gap.csv")
        table, = gap["tables"]
        self.assertEqual(table["issues"][0]["difference_minor"], "1")
        self.assertNotIn("columns_template", table)
        override = dict(sha256=gap["sha256"], table=table["name"], fields={}, options=dict(bank_positive="debit"))
        self.assertEqual(self.run_cli("--columns", json.dumps(override), exit_code=8)["code"], "columns_mismatch")

    def test_issue_cells_limit_untrusted_values_and_never_include_unrelated_columns(self):
        long_date = "9" * 500
        self.add("dates.csv", HEADER + f"J,{long_date},1000,19.46,,USD,P1,private memo\n")
        self.add("money.csv", HEADER + 'J,2025-03-01,1000,19.46,=1+1,USD,P1,private memo\n')
        self.add("balance.tsv", BANK.replace("200.12", "200.123"))
        result = self.run_cli("--issues=all", "--bank-positive=credit")
        self.assertNotIn("private memo", json.dumps(result))
        self.assertNotIn(long_date, json.dumps(result))
        problems = {p["path"]: p for p in result["issues"] if "cells" in p}
        self.assertEqual(problems["dates.csv"]["cells"], {"date": {
            "column": 2, "characters": 500, "sha256": hashlib.sha256(long_date.encode()).hexdigest()}})
        self.assertEqual(problems["money.csv"]["cells"], {
            "debit": {"column": 4, "untrusted_content": "19.46"},
            "credit": {"column": 5, "untrusted_content": "=1+1"}})
        self.assertEqual(problems["balance.tsv"]["cells"]["balance"],
                         {"column": 5, "untrusted_content": "200.123"})

    def test_workbook_and_document_evidence(self):
        self.add("sheet.xlsx", sheet(
            '<worksheet xmlns="urn:test"><sheetData><row r="1">'
            '<c r="A1" t="s"><v>0</v></c><c r="B1" t="inlineStr"><is><t>Reference</t></is></c>'
            '<c r="C1" t="inlineStr"><is><t>Amount</t></is></c>'
            '</row><row r="4"><c r="A4" t="inlineStr"><is><t>2025-03-01</t></is></c>'
            '<c r="C4"><v>19.46</v></c></row></sheetData></worksheet>',
            '<sst xmlns="urn:test"><si><t>Date</t></si></sst>'))
        self.add("invoice.bin", b"%PDF-1.7\n")
        self.add("feed.dat", b"OFXHEADER:100\r\n")
        self.add("bank.xml", '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02">')
        self.add("ledger.csv", LEDGER)
        result = intake.scan(self.root, unit="USD", cash_account="1000", bank_positive="credit", detail=True)
        self.assertEqual(result["match_candidates"][0]["bank"],
                         {"path": "sheet.xlsx", "table": "xl/worksheets/sheet1.xml", "row": 4})
        files = {item["path"]: item for item in result["files"]}
        self.assertEqual(files["invoice.bin"]["kind"], "pdf")
        self.assertEqual(files["feed.dat"]["bank_format"], "ofx")
        self.assertEqual(files["bank.xml"]["bank_format"], "camt053")
        self.assertEqual(result["counts"]["issues"], {"bank_source": 2, "unparsed_document": 1})

    def test_pdf_selection_requires_original_inventory_and_explicit_local_extraction(self):
        self.add("invoice.pdf", b"%PDF-1.7\n")
        self.add("bills.csv", "Invoice Number,Date,Amount,Currency\n--literal,2025-03-01,9.00,USD\n")
        scan = self.run_cli()
        self.assertEqual(scan["counts"]["issues"]["unparsed_document"], 1)
        pdf = next(item for item in scan["files"] if item["kind"] == "pdf")
        self.assertNotIn("scan_argv", pdf)
        self.run_cli("--pdf-text=invoice.pdf", exit_code=2)
        self.run_cli("--page=1", exit_code=2)
        self.run_cli(*pdf["text_argv"][4:], "--detail", exit_code=2)
        self.run_cli(*pdf["text_argv"][4:], "--find=", exit_code=2)
        self.run_cli(*scan["read_argv"][4:], "--pdf-text=bills.csv", exit_code=2)
        invoice = self.run_cli(*scan["read_argv"][4:], "--invoice=--literal")
        self.assertEqual(invoice["pdf_search"]["selectors"], [["--pdf-text=invoice.pdf", "--find=--literal"]])
        missing = subprocess.run([*invoice["read_argv"], *invoice["pdf_search"]["selectors"][0]],
                                 env={"PATH": str(self.root)}, capture_output=True, timeout=10)
        self.assertEqual(missing.returncode, 4)
        self.assertEqual(json.loads(missing.stdout)["code"], "pdf_extractor_unavailable")
        self.add("additional.pdf", b"%PDF-1.4\n")
        self.assertEqual(self.run_cli(*pdf["text_argv"][4:], exit_code=8)["code"], "manifest_mismatch")

    def test_hostile_or_invalid_sources_are_not_evaluated(self):
        self.add("formulas.xlsx", sheet('<worksheet><sheetData><row r="1"><c r="A1">'
                                        '<f>1+2</f><v>3</v></c></row></sheetData></worksheet>'))
        self.add("entity.xlsx", sheet('<!DOCTYPE A [<!ENTITY x "bad">]><worksheet>&x;</worksheet>'))
        self.add("broken.xlsx", b"not a workbook")
        self.add("encoding.csv", b"x,y\n\xff,2\n")
        self.assertEqual(intake.scan(self.root)["counts"]["issues"]["unreadable_table"], 4)
        (self.root / "linked").symlink_to("formulas.xlsx")
        self.assertIn("without links", self.run_cli(exit_code=2)["message"])

    def test_excel_date_calendar_and_nonexistent_day(self):
        header = ('<worksheet><sheetData><row r="1">'
                  '<c r="A1" t="inlineStr"><is><t>Date</t></is></c>'
                  '<c r="B1" t="inlineStr"><is><t>Amount</t></is></c></row>')
        for i, (calendar, serial, want) in enumerate((("false", "59", "1900-02-28"), ("0", "61", "1900-03-01"),
                                                     ("true", "0", "1904-01-01"), ("0", "60", None),
                                                     ("1", "50.1", None))):
            row = (f'<row r="2"><c r="A2" s="1"><v>{serial}</v></c>'
                   '<c r="B2"><v>12</v></c></row></sheetData></worksheet>')
            path = self.add(f"{i}.xlsx", sheet(header + row, calendar=calendar))
            item = intake.scan(path, unit="USD", bank_positive="credit", detail=True)["files"][0]
            if want:
                self.assertEqual(item["tables"][0]["rows"][0]["date"], want)
            else:
                self.assertEqual(item["issues"][0]["code"], "unreadable_table")


if __name__ == "__main__":
    unittest.main()
