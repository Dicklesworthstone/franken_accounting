"""Source binding, balanced translation and an opt-in native issued-token round trip."""

from collections import Counter
import csv
from decimal import Decimal
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
import zipfile
from contextlib import redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import forensic_book as book
import blmis_source


CSV = (b"Journal ID,Posting Date,Account Code,Debit,Credit,Currency\n"
       b"one,2026-03-01,1000,1.02,,USD\none,2026-03-01,4000,,1.02,USD\n"
       b"two,2026-03-02,4000,0.03,,USD\ntwo,2026-03-02,1000,,0.03,USD\n")


def ledger_workbook(*, state="visible", second_target="worksheets/sheet2.xml", formula=False, statement=False,
                    other_amount="72.03", titles=False):
    """Two sparse worksheets, with tab order deliberately different from part order."""
    stream = io.BytesIO()
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("xl/workbook.xml", f'<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets>'
                         f'<sheet name="Other" sheetId="2" r:id="b" state="{state}"/>'
                         '<sheet name="Receipts" sheetId="1" r:id="a"/></sheets></workbook>')
        archive.writestr("xl/_rels/workbook.xml.rels",
                         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                         f'<Relationship Id="a" Target="/xl/worksheets/sheet1.xml" Type="{rel}/worksheet"/>'
                         f'<Relationship Id="b" Target="{second_target}" Type="{rel}/worksheet"/></Relationships>')
        for number, journal, amount in ((1, "R", "19.46"), (2, "S", other_amount)):
            records = [(2, ["Journal ID", "Date", "Account", "Amount", "Currency"]),
                       (4, [journal, "2026-03-15", "1000", amount, "USD"]),
                       (9, [journal, "2026-03-15", "4000", "-" + amount, "USD"])]
            if statement and number == 2:
                records = [(2, ["Reference", "Date", "Payee", "Amount", "Currency"]),
                           (4, ["R", "2026-03-15", "P", "19.46", "USD"])]
            rows = []
            if titles:
                rows.append(f'<row r="1"><c r="B1" t="inlineStr"><is><t>Journal {number}</t></is></c></row>')
            for idx, fields in records:
                cells = []
                for col, value in zip("ABCDE", fields, strict=True):
                    if col == "D" and idx > 2:
                        expr = "<f>1+1</f>" if formula and number == 2 else ""
                        cells.append(f'<c r="D{idx}">{expr}<v>{value}</v></c>')
                    else:
                        cells.append(f'<c r="{col}{idx}" t="inlineStr"><is><t>{value}</t></is></c>')
                rows.append(f'<row r="{idx}">{"".join(cells)}</row>')
            archive.writestr(f"xl/worksheets/sheet{number}.xml",
                             f'<worksheet xmlns="{ns}"><sheetData>{"".join(rows)}</sheetData></worksheet>')
    return stream.getvalue()


class ForensicBook(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "ledger.csv"
        self.source.write_bytes(CSV)
        self.scan = book.intake.scan(self.source, detail=True)

    def test_preamble_review_is_scoped_to_one_visible_worksheet(self):
        path = self.root / "journal.xlsx"
        path.write_bytes(ledger_workbook(titles=True))
        scan = book.intake.scan(path, detail=True)
        self.assertEqual(scan["counts"]["issues"].get("header_review"), 2)
        item, = scan["files"]
        first, other = item["tables"]
        self.assertEqual(first["preamble"], [dict(row=1, column=2, text="Journal 1")])
        self.assertEqual(other["preamble"], [dict(row=1, column=2, text="Journal 2")])
        choice = dict(sha256=item["sha256"], table=first["name"], fields={}, header_row=2)
        reviewed = book.intake.scan(path, detail=True, columns=[json.dumps(choice)])
        selected, untouched = reviewed["files"][0]["tables"]
        self.assertEqual((selected["worksheet"], selected["header_row"]), ("Receipts", 2))
        self.assertTrue(selected["draft_candidate"])
        self.assertEqual([r["row"] for r in selected["rows"]], [4, 9])
        self.assertEqual(untouched, other)
        path.write_bytes(ledger_workbook(titles=True, state="hidden"))
        self.assertEqual(book.intake.scan(path, columns=[json.dumps(choice)])["code"], "columns_mismatch")
        blocked = book.intake.scan(path, detail=True)
        issues = book.intake.issue_page(blocked, path, "header_review", None)["issues"]
        self.assertEqual(issues[0]["preamble"][0]["text"], "Journal 1")
        self.assertNotIn("columns_template", issues[1])
        self.assertNotIn("Journal 2", json.dumps(issues))
        hidden = dict(choice, table=other["name"], sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(book.intake.scan(path, columns=[json.dumps(hidden)])["code"], "columns_mismatch")
        path.write_bytes(ledger_workbook(titles=True, formula=True))
        refused, = book.intake.scan(path, detail=True)["files"]
        self.assertIn("formula", str(refused["issues"]))
        self.assertFalse(any(t["draft_candidate"] or t["movement_candidate"] for t in refused["tables"]))
        rebound = dict(choice, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(book.intake.scan(path, columns=[json.dumps(rebound)])["code"], "columns_mismatch")

    def test_columns_cannot_select_hidden_or_unrelated_sheets(self):
        path = self.root / "two.xlsx"
        path.write_bytes(ledger_workbook(state="hidden"))
        binding = dict(sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                       table="xl/worksheets/sheet2.xml", fields={"account": "Account"})
        rejected = book.intake.scan(path, columns=[json.dumps(binding)])
        self.assertEqual((rejected["exit"], rejected["code"]), (8, "columns_mismatch"))
        local = dict(binding, fields={}, options=dict(unit="CAD"))
        self.assertEqual(book.intake.scan(path, columns=[json.dumps(local)])["code"], "columns_mismatch")
        local["table"] = "xl/worksheets/sheet1.xml"
        scoped = book.intake.scan(path, unit="EUR", columns=[json.dumps(local)])
        self.assertEqual([t["default_unit"] for t in scoped["files"][0]["tables"]], ["CAD", "EUR"])
        binding["table"] = "xl/worksheets/sheet1.xml"
        visible = book.intake.scan(path, columns=[json.dumps(binding)])
        first, other = visible["files"][0]["tables"]
        self.assertEqual(first["declared_columns"], binding["fields"])
        self.assertNotIn("declared_columns", other)
        self.assertFalse(other["draft_candidate"])

    def test_refuse_competing_selectors_before_access(self):
        for option in ("--token", "--expect-manifest", "--expect-units", "--book", "--draft", "--expect-proposal",
                       "--compare-ledger", "--ledger-page", "--allow-duplicate"):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(book.main([option, "first", option + "=last"]), 2)
            error = json.loads(output.getvalue())
            self.assertIn(option + " only once", error["message"])
            self.assertNotIn("first", output.getvalue())

    def test_duplicate_reason_requires_a_pinned_append_before_access(self):
        base = [str(self.source), "--book", "absent", "--fa", "absent", "--token", "private-name",
                "--expect-manifest", "0" * 64]
        source = ["--document", "a" * 64]
        append = [*source, "--draft", "case1", "--expect-proposal", "b" * 64]
        for action, reason in [
            (source, "preview"), (["--bank-preview", "--draft", "case1"], "statement"),
            ([*source, "--draft", "case1", "--compare-ledger", "a" * 64], "comparison"),
            (append, "   "), (append, "line\nbreak"), (append, "é" * 257), (append, "--grant"),
        ]:
            output = io.StringIO()
            with self.subTest(action=action), redirect_stdout(output):
                self.assertEqual(book.main([*base, *action, "--allow-duplicate=" + reason]), 2)
            self.assertIn("--allow-duplicate", json.loads(output.getvalue())["message"])
            self.assertNotIn("private-name", output.getvalue())

    def test_intake_hands_off_only_pinned_interpretations_before_book_access(self):
        def inspect():
            args = [sys.executable, "-B", book.intake.__file__, self.root, "--date-order", "MDY",
                    "--unit", "USD", "--source-system", "Archive", "--bank-positive", "credit",
                    "--cash-account", "1000"]
            return json.loads(subprocess.check_output(args, timeout=15))

        inventory = inspect()
        handoff = inventory["rehearsal"]
        self.assertEqual(handoff["mode"], "dry-run")
        self.assertEqual(handoff["required"], ["--book", "--token", "--document"])
        prefix = handoff["argv_prefix"]
        self.assertEqual(prefix[:3], [sys.executable, "-B", str(Path(book.__file__).resolve())])
        self.assertEqual(prefix[3:], inventory["read_argv"][3:])
        self.assertFalse(set(prefix) & {"--fa", "--book", "--token", "--document", "--draft", "--expect-proposal"})
        for digest, code in [("invalid", 2), ("0" * 64, 8)]:
            args = [*prefix[3:], "--book", "absent", "--token", "private-name", "--fa", "absent",
                    "--document", "a" * 64]
            args[args.index("--expect-units") + 1] = digest
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(book.main(args), code)
            event = json.loads(output.getvalue())
            self.assertEqual(event["event"], "error")
            self.assertNotIn("private-name", output.getvalue())
            if code == 8:
                self.assertEqual(event["code"], "units_mismatch")
        (self.root / "duplicate.csv").write_bytes(CSV)
        self.assertNotIn("rehearsal", inspect())

    def test_native_envelope_and_recovery_never_mangle_the_token_flag(self):
        for value in (None, [], 1, "agent", {"profile": "agent"}):
            row = dict(v=1, data={}, book="B", authority=value)
            with self.assertRaises(book.Refused) as error:
                book.native_response(subprocess.CompletedProcess([], 0, json.dumps(row).encode()), Path("token"))
            self.assertIn("draft", error.exception.fix)
        for name in ("token", "a", "file", "/private/credentials", "max_extension_bytes"):
            data = {"message": f"--token {name}: cannot read the token file",
                    "fix": "fa --token <file> --book <dir> <command>"}
            result = subprocess.CompletedProcess([], 2, json.dumps({"data": data}).encode())
            with self.assertRaises(book.Refused) as error:
                book.native_response(result, Path(name))
            self.assertEqual(str(error.exception), "--token <token file>: cannot read the token file")
            self.assertEqual(error.exception.fix, data["fix"])
        data = {"message": "max_extension_bytes exceeded", "fix": "retry"}
        with self.assertRaises(book.Refused) as error:
            book.native_response(subprocess.CompletedProcess([], 3, json.dumps({"data": data}).encode()),
                                 Path("max_extension_bytes"))
        self.assertIn("--entry-limit", error.exception.fix)

    def test_a_refused_batch_names_the_members_that_one_reason_may_answer_for(self):
        said = "possible duplicates in the batch without a reason: member 0, 2-3. Member 0: ..."
        result = subprocess.CompletedProcess([], 3, json.dumps(
            {"data": {"refusal_id": "FA-REF-213", "message": said, "fix": "native"}}).encode())
        for verb, members in (("batch", True), ("post", False)):
            with self.subTest(verb=verb), self.assertRaises(book.Refused) as error:
                book.native_response(result, Path("token"), (verb, "--intent", "-", "--draft", "case1"))
            self.assertEqual((error.exception.refusal_id, error.exception.code), ("FA-REF-213", 3))
            self.assertIn("--allow-duplicate REASON", error.exception.fix)
            self.assertEqual("--duplicate-members LIST" in error.exception.fix, members)
        for text, named in (("0, 2-3", [0, 2, 3]), ("4", [4]), (" 3 ,0-1", [0, 1, 3])):
            self.assertEqual(book.member_numbers(text, 5), named)
        self.assertEqual(book.member_ranges([0, 2, 3]), "0, 2-3")
        self.assertEqual(book.member_ranges([1]), "1")
        for text in ("", "5", "3-1", "0,0", "0-2,1", "-1", "a", "1;2", "0-99999", "²"):
            with self.subTest(text=text), self.assertRaisesRegex(book.intake.Usage, "--duplicate-members"):
                book.member_numbers(text, 5)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(book.main([str(self.source), "--book", "absent", "--token", "private-name",
                                        "--document", "a" * 64, "--expect-manifest", "0" * 64,
                                        "--duplicate-members", "0"]), 2)
        self.assertIn("--allow-duplicate", json.loads(output.getvalue())["message"])
        self.assertNotIn("private-name", output.getvalue())

    def test_bank_preview_can_identify_an_old_fa_before_the_book_opens(self):
        for flag in ("--instrument", "--layout", "--as-known-at", "--expect-manifest"):
            row = dict(event="error", exit=2, v=1, fix="run fa --help", message=f"unknown flag {flag}")
            result = subprocess.CompletedProcess([], 2, json.dumps(row).encode())
            with self.assertRaises(book.Refused) as error:
                book.native_response(result, Path("token"), ("bank", "match", "-", flag, "value"))
            self.assertEqual(error.exception.code, 2)
            self.assertIn("--fa PATH", error.exception.fix)
            self.assertIn(f"bank match {flag}", error.exception.fix)
            for args in (("bank", "match", "-"), ("draft", "new", flag)):
                with self.assertRaisesRegex(book.Refused, "unexpected native response"):
                    book.native_response(result, Path("token"), args)

    def test_precise_input_recovery_never_echoes_sensitive_values(self):
        args = ["absent", "--token", "private-token-file", "--book", "B", "--document", "a" * 64,
                "--expect-manifest", "b" * 64]
        for argv, expect in [
            (["absent", "--tokne=private-token-file"], "--token"),
            (["absent", "--tokne", "private-token-file"], "--token"),
            ([*args, "--entry-offest=4"], "--entry-offset"),
            ([*args, "--entry-offset", "1"], "--entry-limit"),
            ([*args, "--entry-limit", "private-token-file"], "--entry-limit"),
            ([*args, "--entry-limit", "not allowed with argument private-token-file"], "--entry-limit"),
            ([*args, "arguments are required private-token-file"], "one source path"),
            ([*args, "--entry-limit", "0"], "--entry-offset 0"),
            ([*args, "--draft", "pending"], "proposal_sha256"),
            ([*args, "--draft", "pending", "--expect-proposal", "bad"], "64 lowercase"),
            ([*args, "--expect-source", "bad"], "file sha256"),
            ([*args, "--expect-source", "c" * 64, "--document", "d" * 64], "selected group"),
            ([*args[:-1], "bad"], "manifest_sha256"),
            ([*args, "--document", "D:" + "a" * 64], "fa document list"),
            ([*args, "private-token-file"], "one source path"),
            ([*args, "--bank-positive", "deposit"], "credit|debit"),
        ]:
            with self.subTest(expect=expect):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(book.main(argv), 2)
                error = json.loads(output.getvalue())
                self.assertIn(expect, error["fix"])
                self.assertNotIn("private-token-file", output.getvalue())

    def test_missing_source_and_executable_have_distinct_repairs(self):
        args = ["--token", "private-token-file", "--fa", str(self.root / "absent"),
                "--book", "B", "--document", "a" * 64, "--expect-manifest", self.scan["manifest_sha256"]]
        for path, expect in [(self.root / "missing.csv", "forensic_intake.py"), (self.source, "--fa PATH")]:
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(book.main([str(path), *args]), 4)
            self.assertIn(expect, json.loads(output.getvalue())["fix"])
            self.assertNotIn("private-token-file", output.getvalue())

    def test_bank_preview_rejects_ambiguous_inputs_and_writes_before_dispatch(self):
        statement = self.root / "--statement.qfx"
        statement.write_bytes(b"OFXHEADER:100\r\n\r\n<OFX>")
        scan = book.intake.inventory_page(book.intake.scan(self.root), self.root, None)
        item = next(f for f in scan["files"] if f["path"] == statement.name)
        prefix = item["bank_preview"]["argv_prefix"]
        access = ["--book", "absent", "--token", "private-token-file", "--fa", str(self.root / "absent")]
        select = ["--draft", "march", "--instrument", "OPERATING"]

        def run(argv, status):
            self.assertEqual(argv[:4], [sys.executable, "-B", str(Path(book.__file__).resolve()), str(self.root)])
            output = subprocess.run([sys.executable, "-B", book.__file__, self.root, *argv[4:], *access],
                                    capture_output=True, timeout=15)
            self.assertEqual(output.returncode, status, output.stdout)
            self.assertEqual(output.stderr, b"")
            self.assertNotIn(b"private-token-file", output.stdout)
            self.assertEqual(json.loads(output.stdout)["exit"], status)
            return json.loads(output.stdout)["fix"]

        self.assertIn("--fa PATH", run([*prefix, *select], 4))
        self.assertIn("compare.argv_prefix", run([*prefix, *select, "--compare-ledger", "a" * 64], 2))
        page = ["--ledger-page", "entries." + "1" * 64]
        self.assertIn("pages[].selector_argv", run([*prefix, *select, *page, "--compare-ledger", "a" * 64], 2))
        ledger = [*prefix[:4], "--expect-manifest", self.scan["manifest_sha256"], "--document", "a" * 64]
        self.assertIn("pages[].selector_argv", run([*ledger, *page], 2))
        self.assertIn("compare.argv_prefix", run([*ledger, "--ledger-all"], 2))
        self.assertIn("--instrument", run(prefix, 2))
        pin = "41." + "a" * 64 + "." + "b" * 64
        selector = book.entry_selector("b" * 64, "proposals", 12)
        for extra in ([], ["--bank-replay", pin, "--bank-page", "proposals"],
                      ["--bank-replay", pin, "--cursor", "other"]):
            run([*prefix, *select, *extra, "--bank-entry", selector], 2)
        for change in ("draft_entries.12.", "proposals.012.", "proposals.-1.", "proposals.99999999999."):
            run([*prefix, *select, "--bank-replay", pin, "--bank-entry", change + "f" * 64], 2)
        for change in (selector.replace("12.", "11."), selector.replace("proposals", "outstanding"),
                       book.entry_selector("c" * 64, "proposals", 12)):
            run([*prefix, *select, "--bank-replay", pin, "--bank-entry", change], 8)
        for option in (["--document", "d" * 64], ["--expect-proposal", "a" * 64], ["--entry-offset", "0"],
                       ["--entry-limit", "1"], ["--table", "csv"], ["--expect-group", "bad"],
                       ["--bank-page", "proposals"], ["--bank-replay", "HEAD"], ["--cursor", "invalid"]):
            run([*prefix, *select, *option], 2)
        for flag in ("--expect-source", "--expect-units"):
            i = prefix.index(flag)
            run([*prefix[:i], *prefix[i+2:], *select], 2)
            run([*prefix[:i+1], "1" * 64, *prefix[i+2:], *select], 8)
        wrong = book.intake.book_argv(scan, self.root, source=hashlib.sha256(CSV).hexdigest())
        run([*wrong, "--bank-preview", *select], 3)
        (self.root / "duplicate.dat").write_bytes(statement.read_bytes())
        self.assertIn("manifest", run([*prefix, *select], 8))
        duplicates = book.intake.scan(self.root)
        other = book.intake.book_argv(duplicates, self.root, source=item["sha256"])
        run([*other, "--bank-preview", *select], 3)
        statement.write_bytes(b"<OFX>different</OFX>")
        with self.assertRaisesRegex(book.Refused, "changed during review"):
            book.bank_preview(SimpleNamespace(directory=self.root), scan, [item])

    def test_download_requires_independent_controls_before_dispatch(self):
        path = self.root / "account.tsv"
        path.write_bytes(b"Date\tCredit\tDebit\tBalance\n2026-03-02\t\t7,25\t-1,25\n2026-03-01\t4,00\t\t6,00\n")
        scan = book.intake.scan(path, bank_decimal="comma", unit="USD", detail=True)
        item, = book.intake.inventory_page(scan, path, None)["files"]
        prefix = item["bank_layout"]["argv_prefix"]
        self.assertEqual(prefix[:4], [sys.executable, "-B", str(Path(book.__file__).resolve()), str(path)])
        options = prefix[4:]
        control = dict(currency="USD", instrument_id="private-account", sequence_number=1,
                       statement_date="2026-03-31", opening_balance="2,00", closing_balance="-1,25")
        valid = json.dumps(control)

        def run(status, statement=valid, flags=options):
            output = io.StringIO()
            with redirect_stdout(output):
                rc = book.main([str(path), *flags, "--fa", str(self.root / "absent"), "--book", "absent",
                                "--token", "private-token", "--instrument", "BANK", "--draft", "march",
                                *(["--statement", statement] if statement is not None else [])])
            self.assertEqual(rc, status, output.getvalue())
            self.assertNotIn("private-token", output.getvalue())
            self.assertNotIn("private-account", output.getvalue())
            failure = json.loads(output.getvalue())
            self.assertEqual(failure["exit"], rc)
            self.assertTrue(failure["fix"])
            return failure["message"]

        self.assertEqual(run(4), "cannot launch fa")
        run(2, None)
        run(2, flags=options[:-2])
        run(8, flags=[*options[:-1], "a" * 64])
        run(8, flags=[*options, "--date-order=MDY"])
        run(2, '{"currency":"EUR",' + valid[1:])
        run(2, '{"instrument_id":"other",' + valid[1:])
        for extra in ({"column": "Credit"}, {"sequence_number": 0}, {"sequence_number": True},
                      {"sequence_number": 2**64}, {"instrument_id": "\ud800"}, {"opening_balance": 2.0},
                      {"closing_balance": "-1.25"}, {"opening_balance": "2,000"}, {"statement_date": "2026-02-29"}):
            with self.subTest(extra=extra):
                run(2, json.dumps({**control, **extra}))
        for extra in ({"currency": "EUR"}, {"statement_date": "2026-03-01"}, {"opening_balance": "0,00"}):
            run(3, json.dumps({**control, **extra}))
        shifted = dict(control, opening_balance="3,00", closing_balance="-0,25")
        self.assertIn("running balances", run(3, json.dumps(shifted)))

    def test_reviewed_downloads_require_independent_controls_for_each_layout(self):
        (self.root / "us.csv").write_text("Date,Amount,Balance\n03/07/2026,18.10,118.10\n03/08/2026,-5.24,112.86\n")
        (self.root / "eu.csv").write_text("Date;Amount;Balance\n08/03/2026;-12,34;66,90\n07/03/2026;1,20;54,56\n")
        def inventory(choices):
            scan = book.intake.scan(self.root, columns=choices)
            return book.intake.inventory_page(scan, self.root, None)["files"]

        choices = []
        for item in inventory([]):
            if item["path"] == self.source.name:
                continue
            template = item["tables"][0]["columns_template"]
            template["options"] = (dict(unit="USD", date_order="MDY") if item["path"] == "us.csv"
                                   else dict(unit="EUR", date_order="DMY"))
            choices.append(json.dumps(template))
        confirmed = [json.dumps(item["tables"][0]["columns_template"]) for item in inventory(choices)
                     if item["path"] != self.source.name]
        reviewed = book.intake.scan(self.root, columns=confirmed, detail=True)
        files = {item["path"]: item for item in reviewed["files"]}
        for name, code, opening, closing, shifted in (
                ("eu.csv", "EUR", "55,76", "66,90", ("55,77", "66,91")),
                ("us.csv", "USD", "100.00", "112.86", ("100.01", "112.87"))):
            item = files[name]
            control = dict(currency=code, instrument_id=name, sequence_number=1, statement_date="2026-03-31",
                           opening_balance=opening, closing_balance=closing)
            args = SimpleNamespace(expect_layout=item["bank_layout"]["layout_sha256"], statement=json.dumps(control))
            self.assertEqual(book.statement_layout(args, reviewed, item)["statement"], control)
            args.statement = json.dumps(dict(control, opening_balance=shifted[0], closing_balance=shifted[1]))
            with self.assertRaisesRegex(book.Refused, "running balances"):
                book.statement_layout(args, reviewed, item)
        args.expect_layout = files["eu.csv"]["bank_layout"]["layout_sha256"]
        with self.assertRaisesRegex(book.Refused, "layout changed"):
            book.statement_layout(args, reviewed, files["us.csv"])

    def test_download_sign_cannot_change_even_when_totals_and_bytes_match(self):
        path = self.root / "zero.csv"
        path.write_bytes(b"Date,Amount\n2026-03-01,20\n2026-03-02,-20\n")
        original, changed = (book.intake.scan(path, unit="USD", bank_positive=sign, detail=True)
                             for sign in ("credit", "debit"))
        self.assertEqual(original["manifest_sha256"], changed["manifest_sha256"])
        pin = original["files"][0]["bank_layout"]["layout_sha256"]
        control = dict(currency="USD", instrument_id="X", sequence_number=1, statement_date="2026-03-31",
                       opening_balance="0", closing_balance="0")
        args = SimpleNamespace(expect_layout=pin, statement=json.dumps(control))
        layout = book.statement_layout(args, original, original["files"][0])
        self.assertEqual(layout["amount"]["positive"], "credit")
        with self.assertRaisesRegex(book.Refused, "layout changed"):
            book.statement_layout(args, changed, changed["files"][0])

    def test_download_compares_native_lines_beyond_first_page_and_signed_closing(self):
        path = self.root / "download.csv"
        path.write_text("Date,Reference,Payee,Amount\n" + "".join(
            f"2026-03-{i:02},R{i},P{i},{i}.01\n" for i in range(1, 14)), encoding="utf-8")
        inventory = book.intake.scan(path, unit="USD", bank_positive="debit", detail=True)
        item, = inventory["files"]
        control = dict(currency="USD", instrument_id="X", sequence_number=1, statement_date="2026-03-31",
                       opening_balance="0.00", closing_balance="-91.13")
        args = SimpleNamespace(expect_layout=item["bank_layout"]["layout_sha256"], statement=json.dumps(control))
        layout = book.statement_layout(args, inventory, item)
        lines = [dict(line_ordinal=i, booking_date=f"2026-03-{i:02}", value_date=f"2026-03-{i:02}",
                      counterparty={"untrusted_content": f"P{i}"}, reference={"untrusted_content": f"R{i}"},
                      direction="outflow", amount=f"{i}.01 USD") for i in range(1, 14)]
        data = dict(proposals=lines, unit="USD", statement_closing_balance="-91.13 USD", statement_date="2026-03-31")

        def compare(**changes):
            book.verify_bank_rows(dict(data, **changes), item["tables"][0], inventory["unit_scales"], layout)

        compare()
        for change in ({"statement_closing_balance": "91.13 USD"}, {"unit": "EUR"},
                       {"statement_date": "2026-04-01"}, {"proposals": lines[:-1]}):
            with self.assertRaisesRegex(book.Refused, "native statement"):
                compare(**change)
        for change in ({"amount": "13.00 USD"}, {"direction": "inflow"}, {"line_ordinal": 14},
                       {"booking_date": "2026-03-14"}, {"value_date": "2026-03-14"},
                       {"counterparty": None}, {"reference": {"untrusted_content": "R12"}}):
            with self.subTest(change=change), self.assertRaisesRegex(book.Refused, "source row 14"):
                compare(proposals=[*lines[:-1], dict(lines[-1], **change)])

    def test_fixed_csv_compares_statement_controls_and_preserves_literal_reference(self):
        path = self.root / "bank.csv"
        path.write_bytes(b"sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,"
                         b"booking_date,value_date,side,amount,counterparty,reference\n"
                         b"1,BANK,USD,2026-03-31,0.00,1.02,2026-03-01,2026-03-02,CRDT,1.02,, Ref \n")
        inventory = book.intake.scan(self.root, cash_account="1000", detail=True)
        item = next(f for f in inventory["files"] if f["path"] == "bank.csv")
        table, = item["tables"]
        line = dict(line_ordinal=1, booking_date="2026-03-01", value_date="2026-03-02",
                    counterparty=None, reference={"untrusted_content": "Ref"}, direction="inflow", amount="1.02 USD")
        data = dict(proposals=[line], unit="USD", statement_closing_balance="1.02 USD", statement_date="2026-03-31")
        book.verify_bank_rows(data, table, inventory["unit_scales"], None)
        self.assertEqual(table["rows"][0]["cash_review"]["selector_argv"], ["--entry=one"])
        with self.assertRaisesRegex(book.Refused, "native statement"):
            book.verify_bank_rows(dict(data, statement_closing_balance="1.03 USD"), table,
                                  inventory["unit_scales"], None)

    def test_bank_preview_binds_decisions_outside_the_requested_page(self):
        # The bank integration target exercises the actual parser and issued token.
        item = dict(path="original.ofx", preview_format="ofx", sha256="1" * 64)
        args = SimpleNamespace(draft="march", instrument="BANK", directory=self.root, cash_account="1000",
                               bank_page=None, bank_replay=None, bank_entry=None, cursor=None)
        decisions = [dict(line_ordinal=i, decision_card=f"{i:02x}", ambiguous=i == 13,
                          confirmation_command=None, status="unmatched", entry_ref=None, leg_ordinal=None)
                     for i in range(1, 26)]
        data = dict(continuity="unretained_preview", draft_source=None, confirmed=False, manifest_oid="2" * 64,
                    name="march", instrument="BANK", account="1000", known_at=41,
                    line_count=25, proposed_count=0, unmatched_count=25, occupied_count=0, confirmed_count=0,
                    outstanding_count=0, ambiguous_count=1, proposals=decisions,
                    outstanding=[], date_suggestions=[], draft_entries=[], unchanged_exact_lines=[],
                    added_exact_lines=[], lost_exact_lines=[])

        def project():
            return book.bank_result(args, self.scan, item, dict(
                book="review", event="bank_draft_matches_proposed", data=data,
                coordinate=dict(branch="trunk", known_at=41)))

        summary = project()
        self.assertNotIn("proposals", summary["native"])
        self.assertNotIn("decision_card", json.dumps(summary))
        self.assertEqual(summary["pages"][0]["count"], 25)
        prefix = summary["replay"]["argv_prefix"]
        self.assertFalse(set(prefix) & {"--token", "--book", "--fa", "--expect-proposal"})
        args.bank_replay = prefix[prefix.index("--bank-replay") + 1]
        self.assertEqual(summary, project())
        args.bank_page = "proposals"
        selected, cursors = [], []
        for index in (0, 12, 24):
            page = project()["page"]
            self.assertEqual(page["offset"], index)
            selected.extend(page["rows"])
            if follow := page["next_selector_argv"]:
                self.assertEqual(follow[:3], ["--bank-page", "proposals", "--cursor"])
                args.cursor = follow[3]
                cursors.append(args.cursor)
        self.assertIsNone(page["next_selector_argv"])
        self.assertEqual(selected, decisions)
        self.assertEqual(len(set(cursors)), 2)
        args.cursor, args.bank_page = cursors[0], "outstanding"
        self.assertEqual(project()["exit"], 8)
        args.bank_page, args.cursor = "proposals", None
        decisions[24]["decision_card"] = "ff"
        with self.assertRaisesRegex(book.Refused, "preview changed"):
            project()
        decisions[24]["decision_card"] = "19"
        for field, replacement in (("confirmed", True), ("continuity", "draft_only"), ("instrument", "OTHER"),
                                   ("name", "other"), ("line_count", 24), ("ambiguous_count", 0),
                                   ("outstanding_count", 1), ("unmatched_count", 23), ("draft_source", {})):
            original = data[field]
            data[field] = replacement
            with self.assertRaises(book.Refused) as error:
                project()
            self.assertEqual(error.exception.code, 5)
            data[field] = original
        args.cash_account = "1001"
        with self.assertRaisesRegex(book.Refused, "cash account"):
            project()
        args.cash_account = "1000"
        decisions[0]["confirmation_command"] = "forbidden"
        with self.assertRaisesRegex(book.Refused, "inconsistent"):
            project()

    def test_posted_selectors_use_absolute_rows_and_never_resolve_scratch_entries(self):
        item = dict(path="march.ofx", preview_format="ofx", sha256="1" * 64)
        args = SimpleNamespace(draft="march", instrument="BANK", directory=self.root, cash_account=None,
                               bank_page=None, bank_replay=None, bank_entry=None, cursor=None)
        refs = [dict(vid=f"{i:032x}", entry_digest=f"{i:064x}") for i in range(1, 15)]
        decisions = [dict(line_ordinal=i, entry_ref=ref, leg_ordinal=1, status="proposed",
                          ambiguous=i == 13, confirmation_command=None) for i, ref in enumerate(refs, 1)]
        data = dict(continuity="unretained_preview", draft_source=None, confirmed=False, manifest_oid="2" * 64,
                    name="march", instrument="BANK", account="1000", known_at=41, rehearsal_known_at=55,
                    line_count=14, proposed_count=14, unmatched_count=0, occupied_count=0, confirmed_count=0,
                    outstanding_count=0, ambiguous_count=1, proposals=decisions, outstanding=[],
                    date_suggestions=[], draft_entries=[refs[-1]], unchanged_exact_lines=[],
                    added_exact_lines=[14], lost_exact_lines=[])
        native = dict(book="review", event="bank_draft_matches_proposed", data=data,
                      coordinate=dict(branch="trunk", known_at=41))

        def project():
            return book.bank_result(args, self.scan, item, native)

        initial = book.digest(native)
        review = project()
        args.bank_replay = review["replay"]["argv_prefix"][-1]
        args.bank_page = "proposals"
        args.cursor = project()["page"]["next_selector_argv"][-1]
        real, scratch = project()["page"]["rows"]
        self.assertEqual(real["entry_scope"], "posted")
        self.assertTrue(real["ambiguous"])
        flag, selector = real["entry_selector_argv"]
        self.assertEqual(flag, "--bank-entry")
        self.assertTrue(selector.startswith("proposals.12."))
        self.assertEqual(scratch["entry_scope"], "draft")
        self.assertNotIn("entry_selector_argv", scratch)
        self.assertEqual(initial, book.digest(native))
        args.bank_page, args.cursor = None, None
        for index in (13, 14, 900):
            args.bank_entry = book.entry_selector(review["review_sha256"], "proposals", index)
            with self.assertRaisesRegex(book.Refused, "no posted entry"):
                project()
        args.bank_entry = None
        for field, value in (("known_at", 55), ("branch", "draft:march")):
            with self.assertRaisesRegex(book.Refused, "inconsistent"):
                book.bank_result(args, self.scan, item, dict(native, coordinate=dict(native["coordinate"], **{field: value})))

    def test_bank_targets_reject_inconsistent_refs_even_across_sections(self):
        posted = dict(vid="b" * 32, entry_digest="a" * 64)
        scratch = dict(vid="c" * 32, entry_digest="d" * 64)
        row = dict(entry_ref=posted, leg_ordinal=1, status="proposed")
        raw = dict(proposals=[row], outstanding=[], date_suggestions=[], draft_entries=[scratch])
        invalid = book.Refused("invalid target", "check preview")
        self.assertEqual(book.bank_targets(raw, invalid), {scratch["vid"]})
        for change in (dict(leg_ordinal=True), dict(leg_ordinal=-1), dict(leg_ordinal=65536),
                       dict(entry_ref=None), dict(entry_ref=dict(posted, vid="E:abc")),
                       dict(entry_ref=dict(posted, entry_digest="a" * 63)), dict(status="occupied"),
                       dict(entry_ref=scratch, status="confirmed")):
            with self.subTest(change=change), self.assertRaises(book.Refused):
                book.bank_targets(dict(raw, proposals=[dict(row, **change)]), invalid)
        for change in (dict(draft_entries=[scratch, scratch]),
                       dict(outstanding=[dict(row, entry_ref=dict(scratch, entry_digest="f" * 64))]),
                       dict(date_suggestions=[dict(row, entry_ref=dict(posted, entry_digest="e" * 64))])):
            with self.assertRaises(book.Refused):
                book.bank_targets(dict(raw, **change), invalid)

    def test_posted_leg_binds_authority_prefix_original_entry_and_exact_leg(self):
        ref = dict(vid="b" * 32, entry_digest="a" * 64)
        line = dict(line_ordinal=9, booking_date="2026-03-05", amount="5.00 USD", direction="outflow",
                    ambiguous=True, status="proposed", entry_ref=ref, leg_ordinal=1)
        native = dict(book="A", authority=dict(principal="reviewer"),
                      data=dict(known_at=41, account="1000", account_ref="c" * 32,
                                date_window=3, proposals=[line]))
        cash = dict(ordinal=1, account="1000", account_vid="c" * 32, amount="5.00 USD", side="credit")
        other = dict(ordinal=0, account="6000", account_vid="d" * 32, amount="5.00 USD", side="debit")
        entry = dict(**ref, legs=[other, cash], recorded_at=39, effective_date="2026-03-04",
                     evidence=[dict(document_oid="e" * 64)], supersedes=[], superseded_by=[])
        receipt = dict(event="entry_explained", book="A", authority=native["authority"],
                       coordinate=dict(branch="trunk", known_at=41), data=entry)

        def check(rows):
            return book.posted_leg(native, "proposals", line, rows)

        self.assertEqual(check([receipt]), (entry, line))
        for response in ([], [receipt, receipt], [dict(receipt, event="entry_read")], [dict(receipt, book="B")],
                         [dict(receipt, authority=dict(principal="other"))],
                         [dict(receipt, coordinate=dict(branch="draft:march", known_at=41))],
                         [dict(receipt, coordinate=dict(branch="trunk", known_at=42))]):
            with self.assertRaises(book.Refused):
                check(response)
        for change in (dict(vid="e" * 32), dict(entry_digest="f" * 64), dict(recorded_at=42),
                       dict(recorded_at=True), dict(legs=[cash, other]), dict(effective_date="2026-03-01"),
                       dict(evidence=None), dict(superseded_by=None)):
            with self.subTest(change=change), self.assertRaises(book.Refused):
                check([dict(receipt, data=dict(entry, **change))])
        for change in (dict(account="1001"), dict(account_vid="f" * 32), dict(ordinal=True), dict(ordinal=0),
                       dict(side="debit"), dict(amount="5.01 USD"), dict(amount="5.00 EUR")):
            with self.subTest(change=change), self.assertRaises(book.Refused):
                check([dict(receipt, data=dict(entry, legs=[other, dict(cash, **change)]))])
        advice = dict(line_ordinal=9, entry_ref=ref, leg_ordinal=1, date_delta_days=1)
        self.assertEqual(book.posted_leg(native, "date_suggestions", advice, [receipt]), (entry, line))
        for change in (dict(line_ordinal=10), dict(date_delta_days=0)):
            with self.assertRaises(book.Refused):
                book.posted_leg(native, "date_suggestions", dict(advice, **change), [receipt])
        extra = dict(entry_ref=ref, leg_ordinal=1, amount="5.00 USD", effective_date="2026-03-04", side="Credit")
        self.assertEqual(book.posted_leg(native, "outstanding", extra, [receipt]), (entry, extra))
        for change in (dict(side="Debit"), dict(effective_date="2026-03-05")):
            with self.assertRaises(book.Refused):
                book.posted_leg(native, "outstanding", dict(extra, **change), [receipt])

    def test_proposal_retains_exact_rows_and_units(self):
        original, = self.scan["files"]
        oid = "b" * 64
        payload, sources, totals = book.proposal(self.scan, [(original, oid)])
        self.assertEqual(totals, {"USD": "1.05 USD"})
        self.assertEqual(sources[0]["sha256"], hashlib.sha256(CSV).hexdigest())
        self.assertEqual(sources[0]["entries"], 2)
        self.assertEqual(payload["intents"][0]["evidence"], [oid])
        self.assertEqual(payload["intents"][1]["legs"][-1],
                         dict(side="credit", account="1000", amount="0.03 USD", memo="source row 5"))
        with self.assertRaisesRegex(book.Refused, "duplicate"):
            book.proposal(self.scan, [(original, oid), (original, "a" * 64)])
        self.assertEqual(book.amount(-44, 0, "JPY"), "44 JPY")
        self.assertEqual(book.amount(19, 3, "KWD"), "0.019 KWD")

    def test_refuse_substituted_or_redacted_evidence(self):
        oid = "a" * 64
        for content, view, identity in [(CSV + b" ", "full", oid), (CSV, "redacted", oid),
                                        (CSV, "full", "b" * 64)]:
            doc = dict(event="document_read", data=dict(oid=identity, view=view, bytes_hex=content.hex(),
                                                         size=len(content)))
            with self.assertRaises(book.Refused):
                book.checked_source(self.scan, doc, oid)

    def test_rehearsal_checks_each_ordered_leg_even_when_totals_agree(self):
        payload, _, _ = book.proposal(self.scan, [(self.scan["files"][0], "b" * 64)])
        head = dict(document_oid="b" * 64, doc_commit="c" * 64, role=1)
        documents = {head["document_oid"]: head}
        first, second = payload["intents"]
        plan = dict(idempotency_key=payload["idempotency_key"].encode().hex(), members=[])
        for index, intent in enumerate((first, second)):
            plan["members"].append(dict(index=index, idempotency_key=intent["idempotency_key"].encode().hex(),
                                        evidence=[head], effective_date=intent["effective_date"], legs=[
                                            dict(leg, ordinal=i) for i, leg in enumerate(intent["legs"])]))
        book.verify_plan(payload, plan, documents)
        a, b = plan["members"]
        book.verify_plan(first, a, documents)
        debit, credit = a["legs"]
        for replacement in (dict(a, index=True), dict(a, effective_date=b["effective_date"]),
                            dict(a, evidence=[dict(head, role=True)]), dict(a, evidence=[dict(head, role=2)]),
                            dict(a, evidence=[dict(head, doc_commit="d" * 64)]),
                            dict(a, evidence=[dict(head, document_oid="a" * 64)]),
                            dict(a, evidence=[]), dict(a, evidence=[head, head]), dict(a, evidence=None),
                            dict(a, idempotency_key=b["idempotency_key"]), dict(a, legs=[credit, debit]),
                            dict(a, legs=[debit]), dict(a, legs=[dict(debit, ordinal=False), credit]),
                            dict(a, legs=[dict(debit, account="4000"), dict(credit, account="1000")]),
                            dict(a, legs=[dict(debit, side="credit"), dict(credit, side="debit")]),
                            dict(a, legs=[dict(debit, amount="1.03 USD"), dict(credit, amount="1.03 USD")])):
            with self.subTest(member=replacement), self.assertRaises(book.Refused):
                book.verify_plan(payload, dict(plan, members=[replacement, b]), documents)
        for members in ([a], [b, a], [a, a], [a, b, b]):
            with self.assertRaises(book.Refused):
                book.verify_plan(payload, dict(plan, members=members), documents)
        with self.assertRaises(book.Refused):
            book.verify_plan(second, a, documents)

    def test_only_the_bound_robot_schema_can_enable_draft_citation_readback(self):
        authority = dict(profile="agent", posture="issued-token", principal="p")
        shapes = json.loads((Path(book.__file__).resolve().parents[1] / "registries" /
                             "robot_schema" / "1.jsonl").read_bytes())["data"]["shapes"]
        draft, = [shape for shape in shapes if shape["name"] == "draft_intent"]
        envelope = dict(event="robot_schema", v=1, book=None, data=dict(shapes=[draft]), authority=authority)
        response = subprocess.CompletedProcess([], 0, json.dumps(envelope).encode())
        rows = book.native_response(response, Path("token"), book.DRAFT_SCHEMA)
        book.require_citation_readback(rows, authority)
        with self.assertRaisesRegex(book.Refused, "unexpected native envelope"):
            book.native_response(response, Path("token"), ("draft", "show", "case1"))
        old = dict(draft, fields=[f for f in draft["fields"] if f["name"] != "evidence"])
        for changed in (dict(envelope, data=dict(shapes=[old])), dict(envelope, event="draft_detail"),
                        dict(envelope, authority=dict(authority, principal="other")), dict(envelope, data={})):
            with self.assertRaises(book.Refused) as error:
                book.require_citation_readback([changed], authority)
            self.assertEqual(error.exception.code, 4)
            self.assertIn("--fa PATH", error.exception.fix)
        detail = dict(draft=dict(name="case1", draft="1" * 32), intents=[], evidence_visible=True)
        show = dict(envelope, event="draft_detail", book="B", data=detail, warnings=[])
        self.assertEqual(book.visible_draft([show], "B", authority, "case1"), detail)
        for changed, code in [(dict(show, book="C"), 8), (dict(show, authority={}), 8),
                              (dict(show, warnings=["partial"]), 8),
                              (dict(show, data=dict(detail, evidence_visible=False)), 7),
                              (dict(show, data=dict(detail, evidence_visible=1)), 4),
                              (dict(show, data=dict(draft=detail["draft"], intents=[])), 4)]:
            with self.assertRaises(book.Refused) as error:
                book.visible_draft([changed], "B", authority, "case1")
            self.assertEqual(error.exception.code, code)

    def test_source_ledger_never_changes_an_account_selector_or_omits_a_unit(self):
        raw = ("Entry ID,Date,Account,Amount,Currency\n"
               "j1,2026-08-18,B,1.01,USD\nj1,2026-08-18,A,-1.01,USD\n"
               "j2,2025-04-10,A,1.001,KWD\nj2,2025-04-10,C,-1.001,KWD\n")
        source = self.root / "multi.csv"

        def actions(data):
            source.write_text(data)
            item, = book.intake.scan(source, detail=True)["files"]
            return book.source_ledger("case1", [(item, "b" * 64)])

        pair = actions(raw)
        expected = ["gl", "detail", "--account", "A,B,C", "--unit", "KWD,USD",
                    "--from", "2025-04-10", "--to", "2026-08-18"]
        self.assertEqual(pair["source_rows"], 4)
        self.assertEqual(pair["draft_argv"], [*expected, "--branch", "draft:case1", "--json"])
        self.assertEqual(pair["trunk_argv"], [*expected, "--branch", "trunk", "--json"])
        self.assertIn("other entries", pair["scope"])
        for account in ('"A,B"', '--book', '"A\nB"'):
            withheld = actions(raw.replace(",C,", f",{account},"))
            self.assertNotIn("draft_argv", withheld)
            self.assertNotIn("trunk_argv", withheld)
            self.assertIn("inspect_argv", withheld["fix"])
        wide = raw.splitlines()[0] + "\n" + "".join(
            f"J{i},2026-08-18,{i:04}{'a' * 94},1.00,USD\nJ{i},2026-08-18,A,-1.00,USD\n"
            for i in range(350))
        limited = actions(wide)
        self.assertEqual(set(limited), {"fix"})
        self.assertIn("split gl detail", limited["fix"])

    def test_comparison_preserves_entry_boundaries_positions_and_duplicate_amounts(self):
        def line(account, amount):
            return ("2026-03-01", account, "USD", amount, "Original")

        a, b, c, d = line("a", 117), line("b", -117), line("c", 117), line("d", -117)
        source = {"one": [a, b], "two": [c, d], "three": [a, b]}
        trunk = {"prior": {4: c}}
        draft = dict(trunk, first={1: b, 0: a}, second={0: c, 1: d}, third={0: a, 1: b})
        self.assertEqual(book.ledger_difference(source, trunk, draft), ([], []))
        # With either digest ordering, only the unlinked sale is extra.
        for keep, other in (("first", "third"), ("third", "first")):
            self.assertEqual(book.ledger_difference({"one": [a, b], "two": [c, d]}, trunk, draft,
                                                    {"one": keep, "two": "second"}), ([], [other]))
        # Swapping both credits preserves every per-account total, and both
        # resulting entries still balance. Missing indices cannot be filled in.
        crossed = dict(draft, first={0: a, 1: d}, second={0: c, 1: b})
        missing, extra = book.ledger_difference(source, trunk, crossed)
        self.assertEqual(len(missing), 2)
        self.assertIn("two", missing)
        self.assertCountEqual(extra, ["first", "second"])
        for wrong in ({0: b, 1: a}, {0: a, 2: b}, {0: a, 1: b, 2: a},
                      {0: a, 1: ("2026-03-02", *b[1:])}, {0: a, 1: (b[0], b[1], "CAD", *b[3:])}):
            self.assertEqual(book.ledger_difference(source, trunk, dict(draft, third=wrong)),
                             (["three"], ["third"]))
        for stale in ({"prior": {4: a}}, {"absent": {4: c}}):
            with self.assertRaisesRegex(book.Refused, "trunk lines"):
                book.ledger_difference(source, stale, draft)

    def test_draft_review_binds_every_intent_once_at_the_requested_trunk_prefix(self):
        period = "FY2026-P03"
        march = dict(code=period, kind="Normal", start="2026-03-01", end="2026-04-01")
        feb = dict(march, code="FY2026-P02", start="2026-02-01", end="2026-03-01")

        def choose(*periods):
            return book.review_period(dict(data=dict(periods=list(periods))), "2026-03-01")

        self.assertEqual(choose(feb, march, dict(march, kind="Adjustment")), period)
        for periods in ((feb,), (march, march), (dict(march, code="--bad"),), (dict(march, end="2026-04-99"),)):
            with self.assertRaisesRegex(book.Refused, "normal review period"):
                choose(*periods)

        first = dict(vid="1" * 32, digest="a" * 64)
        second = dict(vid="2" * 32, digest="b" * 64)
        draft = dict(draft="3" * 32, name="case1", owner="reviewer")
        history = dict(draft=draft, intents=[dict(entry=e["vid"]) for e in (first, second)])
        data = dict(draft, period=period, plans=2, source_known_at=1, rehearsal_known_at=2,
                    entries=[second, first])
        coord = dict(branch="trunk", effective="period:" + period, known_at=1)

        def check(coordinate=coord, **changes):
            return book.draft_digests(dict(coordinate=coordinate, data=dict(data, **changes)), history, period, 1)

        self.assertEqual(check(), {e["vid"]: e["digest"] for e in (first, second)})
        for changes in (dict(period="FY2026-P04"), dict(draft="4" * 32), dict(name="changed"),
                        dict(owner="elsewhere"), dict(source_known_at=True), dict(rehearsal_known_at=3),
                        dict(coordinate=dict(coord, known_at=2)), dict(coordinate=dict(coord, branch="draft:case1")),
                        dict(coordinate=dict(coord, effective="all")), dict(plans=1), dict(entries=[first]),
                        dict(entries=[first, first]), dict(entries=[first, dict(second, vid="4" * 32)]),
                        dict(entries=[first, dict(second, digest=first["digest"])]),
                        dict(entries=[first, dict(second, digest="a" * 63)])):
            with self.subTest(changes=changes), self.assertRaisesRegex(book.Refused, "draft review"):
                check(**changes)

    def test_ledger_read_checks_cells_exact_scale_and_native_leg_references(self):
        start, end = "2026-03-01", "2026-03-31"
        coord = dict(branch="trunk", effective=f"between:{start}..{end}", known_at=19)
        leg = dict(account="cash", unit="KWD", effective_date=start, entry_digest="a" * 64, leg_index=1,
                   debits="20000000000000.001 KWD", credits="0.000 KWD", recorded_at=6, **{"class": "Original"})
        cell = dict(account="cash", unit="KWD", debits=leg["debits"], credits=leg["credits"], line_count=1)
        data = dict(effective_from=start, effective_through=end, known_at=19, cells=[cell], lines=[leg])

        def check(coordinate=coord, **changes):
            return book.ledger_entries(dict(coordinate=coordinate, data=dict(data, **changes)),
                                       "trunk", start, end, {"cash"}, {"KWD"}, {"KWD": 3})

        self.assertEqual(check()["a" * 64][1][3], 20000000000000001)
        for bad in (dict(branch="draft:x"), dict(known_at=18), dict(effective="all")):
            with self.assertRaises(book.Refused):
                check(dict(coord, **bad))
        for bad in (dict(leg_index=True), dict(entry_digest="0"), dict(recorded_at=20), dict(unit="USD"),
                    dict(debits="20000000000000.000 KWD"), dict(credits="0.001 KWD"), dict(account="other"),
                    dict(effective_date="2026-03-32"), dict(debits="20000000000000.0010 KWD")):
            with self.assertRaises(book.Refused):
                check(lines=[dict(leg, **bad)])
        for bad in (dict(cells=[]), dict(cells=[cell, cell]), dict(lines=[leg, leg]), dict(lines=[]),
                    dict(cells=[dict(cell, line_count=True)]), dict(effective_from=end)):
            with self.assertRaises(book.Refused):
                check(**bad)

    def test_draft_control_covers_original_members_in_order_even_on_retry(self):
        payload, _, _ = book.proposal(self.scan, [(self.scan["files"][0], "b" * 64)])
        head = dict(document_oid="b" * 64, doc_commit="f" * 64, role=1)
        documents = {head["document_oid"]: head}
        control, draft, owner = "c" * 32, "d" * 32, "e" * 32
        receipts, rows = [], []
        for i, intent in enumerate(payload["intents"]):
            vid = f"{i+1:032x}"
            receipts.append(dict(name="case1", draft=draft, entry=vid, control_entry=control,
                                 recorded_at=4, already_recorded=True, plan_digest=None))
            rows.append(dict(record=control, recorded_at=4, entry=vid, principal=owner,
                             idempotency_key=intent["idempotency_key"].encode().hex(),
                             effective_date=intent["effective_date"], legs=2, evidence=[head]))
        first, last = rows
        other = dict(first, record="9" * 32, recorded_at=6, entry="3" * 32, idempotency_key="ab")
        header = dict(name="case1", draft=draft, owner=owner, intents=3)

        def check(members, replies=receipts, info=header):
            return book.verify_control("case1", payload, replies, dict(draft=info, intents=members), documents)

        confirmed = check([first, last, other])
        self.assertEqual(confirmed["members"], 2)
        self.assertEqual(confirmed["inspect_argv"], ["draft", "show", "case1", "--json"])
        for changed in (dict(last, entry=first["entry"]), dict(last, recorded_at=6), dict(last, legs=3),
                        dict(last, evidence=None), dict(last, evidence=[]), dict(last, evidence=[head, head]),
                        dict(last, evidence=[dict(head, role=2)]), dict(last, evidence=[dict(head, role=True)]),
                        dict(last, evidence=[dict(head, doc_commit="c" * 64)]),
                        dict(last, evidence=[dict(head, document_oid="d" * 64)]),
                        dict(last, principal="f"*32), dict(last, effective_date=first["effective_date"]),
                        dict(last, idempotency_key=first["idempotency_key"]), other):
            with self.subTest(row=changed), self.assertRaises(book.Refused):
                check([first, changed, other])
        for replies in (receipts[::-1], receipts[:1], receipts[:1] * 2,
                        [receipts[0], dict(receipts[1], recorded_at=5)],
                        [receipts[0], dict(receipts[1], draft="5" * 32)],
                        [receipts[0], dict(receipts[1], already_recorded=False)]):
            with self.assertRaises(book.Refused):
                check([first, last, other], replies)
        with self.assertRaises(book.Refused):
            check([last, first, other], receipts[::-1])
        with self.assertRaises(book.Refused):
            check([first, last, other], info=dict(header, name="case2"))
        with self.assertRaises(book.Refused):
            check([first, last, first])

    def test_issue_cells_cite_sparse_visible_sheet_without_rounding_or_draft_eligibility(self):
        amount = "83533.03999999999"
        for state in ("visible", "hidden"):
            path = self.root / (state + ".xlsx")
            path.write_bytes(ledger_workbook(state=state, other_amount=amount))
            action = [sys.executable, "-B", book.intake.__file__, str(path)]
            original = subprocess.run(action, capture_output=True, check=True, timeout=15)
            self.assertNotIn(amount.encode(), original.stdout)
            scan = json.loads(original.stdout)
            other = scan["files"][0]["tables"][1]
            self.assertFalse(other["draft_candidate"])
            self.assertNotIn("group_argv", other)
            self.assertEqual(scan["read_argv"][:4], action)
            result = subprocess.run([*action, *scan["read_argv"][4:], "--issues=invalid_amount"],
                                    capture_output=True, check=True, timeout=15)
            issues = json.loads(result.stdout)["issues"]
            self.assertEqual([i["row"] for i in issues], [4, 9])
            if state == "hidden":
                self.assertNotIn(amount.encode(), result.stdout)
                self.assertTrue(all("cells" not in issue for issue in issues))
                continue
            for issue, ref, value in zip(issues, ["D4", "D9"], [amount, "-" + amount], strict=True):
                self.assertEqual(issue["worksheet"], "Other")
                self.assertEqual(issue["table"], "xl/worksheets/sheet2.xml")
                self.assertEqual((issue["unit"], issue["scale"]), ("USD", 2))
                self.assertEqual(issue["cells"], {"amount": {"column": 4, "a1": ref, "untrusted_content": value}})

    def test_worksheet_identity_and_range_survive_rehearsal_without_trusting_the_tab_order(self):
        original = self.root / "--token=not-a-token.xlsx"
        raw = ledger_workbook()
        original.write_bytes(raw)

        def read(command, status=0):
            p = subprocess.run(command, cwd=self.root, capture_output=True, timeout=15, check=False)
            self.assertEqual((p.returncode, p.stderr), (status, b""), p.stdout)
            return json.loads(p.stdout)

        scan = read([sys.executable, "-B", book.intake.__file__, original])
        self.assertEqual(scan["counts"]["import_candidates"], 0)
        self.assertNotIn("rehearsal", scan)
        first, other = scan["files"][0]["tables"]
        self.assertEqual((first["worksheet"], other["worksheet"]), ("Receipts", "Other"))
        movements = read([*scan["read_argv"], "--account=1000"])
        self.assertEqual([(c["worksheet"], c["table"], c["debit_minor"]) for c in movements["cells"]],
                         [("Receipts", first["name"], "1946"), ("Other", other["name"], "7203")])
        receipt = read([*movements["read_argv"], *movements["cells"][0]["selector_argv"]])
        leg, = receipt["legs"]
        self.assertEqual((receipt["worksheet"], leg["row"], leg["entry_id"]), ("Receipts", 4, "R"))
        page = read(first["group_argv"])
        self.assertEqual(page["entry_ids"], ["R"])
        detail = read([*scan["read_argv"], *scan["files"][0]["selector_argv"]["file"]])
        self.assertEqual(detail["files"][0]["tables"][0]["group_argv"], first["group_argv"])
        drill = read([*scan["read_argv"], "--entry=R"])["groups"][0]
        self.assertEqual(drill["worksheet"], "Receipts")
        self.assertEqual(read(drill["group_argv"])["rows"], page["rows"])
        self.assertEqual(read(other["group_argv"])["entry_ids"], ["S"])
        self.assertEqual(page["table"], first["name"])
        self.assertEqual(page["excluded_tables"], 1)
        self.assertEqual([r["row"] for r in page["rows"]], [4, 9])
        altered = ["--table=" + other["name"] if a.startswith("--table=") else a for a in first["group_argv"]]
        self.assertEqual(read(altered, 8)["code"], "group_mismatch")
        prefix = page["rehearsal"]["argv_prefix"]
        access = ["--document", "d" * 64, "--book", "absent", "--fa", "absent", "--token", "private-token"]
        for old, new in [("--table=" + first["name"], "--table=" + other["name"]), ("8", "7"),
                         ("--source-system=legacy-csv", "--source-system=alternative")]:
            self.assertIn(old, prefix)
            rejected = read([*(new if a == old else a for a in prefix), *access], 8)
            self.assertIn("group_argv", rejected["fix"])
            self.assertNotIn("private-token", json.dumps(rejected))
        self.assertIn("group_argv", read([*prefix[:-2], *access], 2)["fix"])
        detail = book.intake.scan(original, detail=True)
        oid = "d" * 64
        doc = dict(event="document_read", data=dict(oid=oid, view="full", bytes_hex=raw.hex(), size=len(raw)))
        with self.assertRaises(book.Refused):
            book.checked_source(detail, doc, oid)
        selected = book.checked_source(detail, doc, oid, first["name"])
        intent, sources, totals = book.proposal(detail, [(selected, oid)])
        self.assertEqual(intent["evidence"], [oid])
        self.assertEqual(totals, {"USD": "19.46 USD"})
        self.assertEqual(sources[0]["worksheet"], "Receipts")
        self.assertEqual(sources[0]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual([leg["memo"] for leg in intent["legs"]],
                         ["source xl/worksheets/sheet1.xml row 4", "source xl/worksheets/sheet1.xml row 9"])
        self.assertEqual(original.read_bytes(), raw)

    def test_untrusted_worksheet_bindings_and_late_formula_caches_never_offer_drafts(self):
        for index, (changes, available) in enumerate((
                ({"state": "veryHidden"}, ["Receipts"]),
                ({"second_target": "https://example.invalid/worksheet"}, ["Receipts"]),
                ({"second_target": "worksheets/sheet1.xml"}, []),
                ({"formula": True}, []))):
            path = self.root / f"review{index}.xlsx"
            path.write_bytes(ledger_workbook(**changes))
            scan = json.loads(subprocess.check_output([sys.executable, "-B", book.intake.__file__, path],
                                                      timeout=15))
            item, = scan["files"]
            self.assertEqual([t["worksheet"] for t in item["tables"] if "group_argv" in t], available)
            if available:
                movements = json.loads(subprocess.check_output(scan["accounts_argv"], timeout=15))
                self.assertEqual([(c["worksheet"], c["net_minor"]) for c in movements["cells"]],
                                 [("Receipts", "1946"), ("Receipts", "-1946")])
            else:
                self.assertNotIn("accounts_argv", scan)
            self.assertNotIn("rehearsal", scan)
            self.assertNotIn("group_argv", item)
            self.assertFalse(any(t["import_candidate"] for t in item["tables"]))

    def test_only_the_visible_statement_can_propose_a_counterpart(self):
        for state in ("visible", "hidden"):
            path = self.root / f"{state}.xlsx"
            path.write_bytes(ledger_workbook(state=state, statement=True))
            scan = book.intake.scan(path, cash_account="1000", bank_positive="credit", detail=True)
            review = scan["reconciliation"]
            if state == "visible":
                candidate, = scan["match_candidates"]
                self.assertEqual(candidate["bank"]["table"], "xl/worksheets/sheet2.xml")
                self.assertEqual(review["unresolved"], 0)
            else:
                self.assertEqual(scan["match_candidates"], [])
                self.assertEqual(review["excluded"], {"bank_candidate_tables": 1})
                self.assertEqual(review["by_side"]["ledger"], {"ledger_only": 1})

    def test_entry_ranges_keep_interleaved_legs_and_rows(self):
        lines = CSV.splitlines(keepends=True)
        file = self.root / "interleaved.csv"
        file.write_bytes(b"".join(lines[i] for i in (0, 1, 3, 2, 4)))
        scan = book.intake.scan(file, detail=True)
        item, = scan["files"]
        selected = [(item, "b" * 64)]
        first, info, gross = book.proposal(scan, selected, offset=0, limit=1)
        self.assertEqual([leg["memo"] for leg in first["legs"]], ["source row 2", "source row 4"])
        self.assertEqual(info[0]["next_offset"], 1)
        self.assertEqual(gross, {"USD": "1.02 USD"})
        second, info, gross = book.proposal(scan, selected, offset=1, limit=3)
        self.assertEqual([leg["memo"] for leg in second["legs"]], ["source row 3", "source row 5"])
        self.assertIsNone(info[0]["next_offset"])
        self.assertEqual(gross, {"USD": "0.03 USD"})
        self.assertNotEqual(first["idempotency_key"], second["idempotency_key"])
        for offset, limit in [(2, 1), (0, 0), (-1, 1), (1, None)]:
            with self.assertRaises(ValueError):
                book.proposal(scan, selected, offset=offset, limit=limit)
        with self.assertRaises(ValueError):
            book.proposal(scan, selected * 2, limit=1)

    def test_group_replay_retains_interleaved_rows_and_refuses_drift(self):
        lines = CSV.splitlines(keepends=True)
        path = self.root / "--token=not-an-option.csv"
        path.write_bytes(b"".join(lines[i] for i in (0, 1, 3, 2, 4)))
        scan = book.intake.scan(path, unit="USD", detail=True)
        options = book.intake.group_actions(scan, path, path.name, 0, 1, 1)

        def read(argv, expected=0):
            process = subprocess.run(argv, cwd=self.root, capture_output=True, timeout=15, check=False)
            self.assertEqual(process.returncode, expected, process)
            self.assertEqual(process.stderr, b"")
            return json.loads(process.stdout)

        first = read(options["group_argv"])
        self.assertEqual(first["entry_ids"], ["one"])
        self.assertEqual([r["row"] for r in first["rows"]], [2, 4])
        self.assertEqual(first["next_argv"], options["next_argv"])
        second = read(first["next_argv"])
        self.assertEqual(second["entry_ids"], ["two"])
        self.assertEqual([r["row"] for r in second["rows"]], [3, 5])
        self.assertIsNone(second["next_argv"])
        self.assertEqual(second["group_argv"], first["next_argv"])
        handoff = second["rehearsal"]
        self.assertEqual(handoff["required"], ["--book", "--token", "--document"])
        self.assertEqual(handoff["mode"], "dry-run")
        prefix = handoff["argv_prefix"]
        self.assertEqual(prefix[-6:], ["--expect-source", hashlib.sha256(path.read_bytes()).hexdigest(),
                                      "--entry-offset", "1", "--entry-limit", "1"])
        refused = read([*prefix[:-5], "0" * 64, *prefix[-4:], "--token", "never-read", "--fa", "absent",
                        "--book", "absent", "--document", "a" * 64], 8)
        self.assertEqual(refused["message"], "selected source absent")
        for old, new in [("--unit=USD", "--unit=EUR"), ("--file=" + path.name, "--file=other.csv")]:
            altered = [new if word == old else word for word in first["next_argv"]]
            self.assertEqual(read(altered, 8)["code"], "group_mismatch")
        changed = first["next_argv"].copy()
        changed[-1] = "0" + changed[-1][1:]
        self.assertEqual(read(changed, 8)["code"], "group_mismatch")
        with path.open("ab") as more:
            more.write(b"\n")
        self.assertEqual(read(first["next_argv"], 8)["code"], "manifest_mismatch")

    def native_session(self, *, create=True, name="analysis"):
        # Exercise this workspace's build even with an RCH-specific target directory.
        meta = subprocess.check_output(["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"],
                                       cwd=Path(__file__).resolve().parents[2], timeout=30)
        fa = str((Path(json.loads(meta)["target_directory"]) / "debug/fa").resolve(strict=True))
        path = self.root / name
        token = self.root / "test-agent.token"
        # No access to the developer's default book, credentials or configuration.
        env = {"PATH": os.defpath, "HOME": str(self.root), "LANG": "C"}

        def run(argv, expected=0):
            p = subprocess.run(argv, capture_output=True, timeout=60, env=env, check=False)
            self.assertEqual(p.returncode, expected, (p.stdout[:700], p.stderr[:200]))
            return json.loads(p.stdout)

        def native(*argv):
            return run([fa, "--book", path, "--json", *argv])["data"]

        if create:
            native("book", "create", "--name", "Forensic draft test")
        return run, native, fa, path, token

    def reviewed_document(self, native, document):
        # The two roles here are local fixture principals, never independent review.
        oid = native("document", "add", document, "--kind", "Spreadsheet",
                     "--grade", "AgentUpload", "--as", "test-uploader")["oid"]
        native("document", "attest", "review", "--document", oid, "--as", "test-reviewer", "--grant", "approve")
        return oid

    def retain_and_issue(self, native, document, token):
        oid = self.reviewed_document(native, document)
        native("capability", "issue", "--holder", "test-agent", "--profile", "agent", "--op", "read",
               "--op", "post", "--out", token, "--grant", "issue_capability", "--grant", "read", "--grant", "post")
        native("--token", token, "draft", "new", "case1")
        return oid

    def controlled_history(self, session, source, view, chart, controls, periods, *, swapped=None, altered=None):
        """Prepare and read back a historical package. Leave the run unstaged."""
        run, native, fa, path, _ = session

        def save(name, data):
            target = self.root / f"{path.name}-{name}.json"
            target.write_text(json.dumps(data))
            return target

        years = sorted({int(period[2:6]) for period in controls})
        opening = f"{years[-1] + 1}-01-01"
        native("book", "create", "--name", "Legacy intake", "--opening-date", opening)
        native("chart", "import", save("chart", chart))
        for year in years:
            native("period", "create", "--fiscal-year", str(year))
        oid = self.reviewed_document(native, source)
        statement = self.reviewed_document(native, save("controls", controls))
        body = dict(run_key="test-legacy", source_system=view["source_system"], mode="FullDetail",
                    opening_date=opening, trial_balance=self.reviewed_document(native, save("opening", {"lines": []})),
                    lines=[], detail_base=[], sole_opening_source=True,
                    periods=[dict(period=p, lines=v, trial_balance=statement) for p, v in controls.items()])
        vid = native("migrate", "open", "--intent", save("run", body))["run_vid"]
        request = dict(view["import_fields"], run="MR:" + vid, source="D:" + oid, entry_periods=periods)
        prepare = ["migrate", "import", "--action", "prepare", "--bind-source", "--intent"]
        if swapped is not None or altered is not None:
            changed = (dict(request, account_map=swapped) if swapped is not None
                       else dict(request, source="D:" + self.reviewed_document(native, altered)))
            before = native("migrate", "show", vid)
            bad = run([fa, "--book", path, "--json", *prepare, save("changed", changed)], 2)
            self.assertIn("does not tie exactly", json.dumps(bad))
            self.assertEqual(native("migrate", "show", vid), before)
        package = native(*prepare, save("proposal", request))
        self.assertEqual(package["source_oid"], oid)
        replay = native("migrate", "import", "--action", "show", "--package", package["package_oid"])
        self.assertEqual(replay["chunks"], package["chunks"])
        self.assertEqual(native("migrate", "show", vid)["chunk_count"], 0)
        return package

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_intake_fields_prepare_exact_native_legacy_packages_from_original_bytes(self):
        cases = {
            "quickbooks-csv": ("Transaction ID,Date,Account,Debit,Credit,Currency,Memo/Description,Created By",
                               "100.01,,USD,deposit,Pat", ",100.01,USD,sale,Pat"),
            "xero-csv": ("JournalNumber,JournalDate,AccountCode,Gross,Currency,Reference",
                         "100.01,USD,INV-9", "-100.01,USD,INV-9"),
            "netsuite-csv": ("Internal ID,Date,Account,Debit,Credit,Currency,Document Number",
                             "100.01,,USD,INV-9", ",100.01,USD,INV-9"),
            "sage-intacct-csv": ("Journal Entry,Entry Date,Account Number,Debit Amount,Credit Amount,Currency",
                                 "100.01,,USD", ",100.01,USD"),
            "sage-50-csv": ("Reference,Date,G/L Account,Amount,Currency,Description",
                            "100.01,USD,deposit", "-100.01,USD,sale"),
            "csv": ("Journal ID,Date,Account,Amount,Currency,Dr/Cr", "100.01,USD,Dr", "100.01,USD,CR"),
        }
        # The two test principals simulate custody only. Original bytes are
        # parsed by fa, and the independent balances below are never computed from intake.
        for fmt, (header, left, right) in cases.items():
            with self.subTest(fmt=fmt):
                session = self.native_session(create=False, name=fmt)
                run = session[0]
                source = self.root / (fmt + ".csv")
                raw = (header + "\nJ1,2026-03-22,1000," + left + "\nJ1,2026-03-22,4000," + right + "\n").encode()
                source.write_bytes(raw)
                scan = run([sys.executable, "-B", book.intake.__file__, source])
                if fmt == "csv":
                    template = scan["files"][0]["tables"][0]["columns_template"]
                    scan = run([*scan["read_argv"], "--columns", json.dumps(template)])
                action = "import_fields_argv" if fmt == "csv" else "native_fields_argv"
                view = run(scan["files"][0][action])
                fields = view["import_fields"]
                self.assertEqual((fields["format"], view["sha256"]), (fmt, hashlib.sha256(raw).hexdigest()))
                self.assertEqual(view["source_system"], "legacy-csv" if fmt == "csv" else fmt)

                chart = {"accounts": [
                    dict(code="1000", name="Cash", type="Asset", unit="USD"),
                    dict(code="4000", name="Sales", type="Revenue", unit="USD")]}
                lines = [dict(account="1000", unit="USD", net="100.01"), dict(account="4000", unit="USD", net="-100.01")]
                # One March entry, then no further activity through the fiscal year end.
                controls = {f"FY2026-P{month:02}": lines for month in range(3, 13)}
                swapped = {"1000": "4000", "4000": "1000"} if fmt in ("csv", "xero-csv") else None
                package = self.controlled_history(session, source, view, chart, controls, {"J1": "FY2026-P03"},
                                                  swapped=swapped)
                self.assertEqual((package["row_count"], package["chunk_count"]), (2, 1))
                chunk, = package["chunks"]
                self.assertEqual((chunk["effective_date"], chunk["effective_period"]), ("2026-03-22", "FY2026-P03"))
                self.assertEqual([(leg["account"], leg["side"], leg["amount"]) for leg in chunk["legs"]],
                                 [("1000", "debit", "100.01 USD"), ("4000", "credit", "100.01 USD")])
                self.assertEqual(source.read_bytes(), raw)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_glantz_side_mapping_replays_193_months_and_rejects_balanced_one_cent_change(self):
        # Generate the re-export from the existing analysis. Derive the
        # controls and expected legs separately from the original exhibit cells.
        _, payload = blmis_source.package_payloads(blmis_source.FIXTURE_DIR)
        source = self.root / "glantz.csv"
        with source.open("x", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["Entry ID", "Effective Date", "Account Code", "Side", "Amount", "Currency", "Memo"])
            for row in csv.DictReader(io.StringIO(payload["legacy.csv"].decode("utf-8"))):
                value = Decimal(row["signed_amount"])
                writer.writerow([row["entry_id"], row["effective_date"], row["account_code"],
                                 "DR" if value > 0 else "CR", abs(value), "USD", row["memo"]])
        raw = source.read_bytes()
        altered = self.root / "altered.csv"
        self.assertEqual(raw.count(b",383000.00,"), 2)
        altered.write_bytes(raw.replace(b",383000.00,", b",383000.01,"))

        def dollars(cell):
            if cell == "-":
                return 0
            return int(cell.strip("()").replace(",", "")) * (-1 if cell.startswith("(") else 1)

        controls, periods, expected = {}, {}, []
        observations = list(csv.DictReader(io.StringIO(payload["rows.csv"].decode("utf-8"))))
        self.assertEqual(len(observations), 75)
        cash = transfer = seen = 0
        for year in range(1992, 2009):
            for month in range(1, 13):
                period = f"FY{year}-P{month:02}"
                while seen < len(observations):
                    row = observations[seen]
                    m, day, y = map(int, row["date_literal"].split("/"))
                    if (y, m) != (year, month):
                        break
                    seen += 1
                    c = dollars(row["deposits_literal"]) + dollars(row["withdrawals_literal"])
                    t = dollars(row["transfers_in_literal"]) + dollars(row["transfers_out_literal"])
                    self.assertFalse(c and t)
                    cash += c
                    transfer += t
                    if c or t:
                        periods[row["row_id"]] = period
                        legs = [("BLMIS-1ZA192", -c - t), ("BLMIS-CASH" if c else "BLMIS-TRANSFER", c + t)]
                        expected.append((f"{y:04}-{m:02}-{day:02}", period, legs))
                if seen:
                    printed = dollars(observations[seen - 1]["printed_balance_literal"])
                    self.assertEqual(cash + transfer, printed, period)
                    balance = {"BLMIS-1ZA192": -printed, "BLMIS-CASH": cash, "BLMIS-TRANSFER": transfer}
                    controls[period] = [dict(account=k, unit="USD", net=f"{v}.00")
                                        for k, v in sorted(balance.items()) if v]
        self.assertEqual((seen, len(controls), len(periods), len(expected)), (75, 193, 74, 74))
        session = self.native_session(create=False)
        run = session[0]
        first = run([sys.executable, "-B", book.intake.__file__, source, "--source-system=public-reencoding"])
        template = first["files"][0]["tables"][0]["columns_template"]
        scan = run([*first["read_argv"], "--columns", json.dumps(template)])
        view = run(scan["files"][0]["import_fields_argv"])
        self.assertEqual(view["sha256"], hashlib.sha256(raw).hexdigest())
        package = self.controlled_history(session, source, view, json.loads(payload["chart.json"]), controls, periods,
                                          altered=altered)
        self.assertEqual((package["row_count"], package["chunk_count"]), (148, 74))
        for chunk, (date, period, legs) in zip(package["chunks"], expected, strict=True):
            self.assertEqual((chunk["effective_date"], chunk["effective_period"]), (date, period))
            self.assertEqual([(r["account"], r["side"], r["amount"]) for r in chunk["legs"]],
                             [(account, "debit" if n > 0 else "credit", f"{abs(n)}.00 USD") for account, n in legs])
        self.assertEqual(source.read_bytes(), raw)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_original_worksheet_and_utf16_draft_readback_excludes_other_sheet_and_trunk(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        sources = self.root / "originals"
        sources.mkdir()
        workbook, text = sources / "activity.xlsx", sources / "checks.tsv"
        workbook.write_bytes(ledger_workbook())
        rows = CSV.decode().replace(",", "\t").splitlines(keepends=True)
        text.write_bytes(b"\xff\xfe" + "".join(rows[i] for i in (0, 1, 3, 2, 4)).encode("utf-16-le"))
        original = {f.name: f.read_bytes() for f in (workbook, text)}
        other_oid = native("document", "add", text, "--kind", "Spreadsheet",
                           "--grade", "AgentUpload", "--as", "test-uploader")["oid"]
        native("document", "attest", "review", "--document", other_oid, "--as", "test-reviewer", "--grant", "approve")
        oid = self.retain_and_issue(native, workbook, token)
        access = ["--fa", fa, "--book", path, "--token", token]
        inventory = run([sys.executable, "-B", book.intake.__file__, sources])
        self.assertEqual(inventory["counts"]["import_candidates"], 0)
        self.assertNotIn("rehearsal", inventory)
        sheets, export = inventory["files"]
        first, omitted = (run(t["group_argv"]) for t in sheets["tables"])
        checks = run(export["tables"][0]["group_argv"])
        self.assertEqual([r["row"] for r in checks["rows"]], [2, 3, 4, 5])
        one = run(checks["smaller_argv"])
        self.assertEqual([r["row"] for r in one["rows"]], [2, 4])
        self.assertNotIn("smaller_argv", one)
        two = run(one["next_argv"])
        self.assertEqual([r["row"] for r in two["rows"]], [3, 5])
        self.assertIsNone(two["next_argv"])
        by_id = run([*inventory["read_argv"], "--entry=two"])["groups"][0]
        self.assertEqual(by_id["group_argv"], two["group_argv"])

        def rehearse(group, doc, status=0):
            return run([*group["rehearsal"]["argv_prefix"], *access, "--document", doc], status)

        self.assertIn("different source", rehearse(first, other_oid, 8)["message"])
        reviewed = rehearse(first, oid)
        for group, doc, approved in ((omitted, oid, reviewed), (one, other_oid, rehearse(checks, other_oid))):
            refused = run([*group["rehearsal"]["argv_prefix"], *access, "--document", doc, "--draft", "case1",
                           "--expect-proposal", approved["proposal_sha256"]], 8)
            self.assertEqual(refused["message"], "analysis proposal changed")
        original_readback = None
        for group, receipt in ((first, reviewed), (one, rehearse(one, other_oid)), (two, rehearse(two, other_oid))):
            self.assertEqual(receipt["group_argv"], group["group_argv"])
            self.assertNotIn(str(token), json.dumps(receipt))
            source, = receipt["sources"]
            self.assertEqual(source["sha256"], hashlib.sha256(original[source["path"]]).hexdigest())
            accepted = run([*receipt["append"]["argv_prefix"], *access, "--draft", "case1"])
            self.assertEqual(accepted["event"], "analysis_draft")
            self.assertEqual(accepted["sources"], [source])
            self.assertEqual(accepted["next_argv"], group["next_argv"])
            self.assertEqual(accepted["readback"]["members"], len(group["entry_ids"]))
            if group["next_argv"]:
                self.assertNotIn("source_ledger", accepted["readback"])
            else:
                self.assertEqual(accepted["readback"]["source_ledger"]["source_rows"], source["source_rows"])
            if group is first:
                original_readback = accepted["readback"]
        # A retry of the first control must not select the most recent draft entries.
        retry = run([*reviewed["append"]["argv_prefix"], *access, "--draft", "case1"])
        self.assertTrue(retry["native"]["already_recorded"])
        self.assertEqual(retry["readback"], original_readback)
        args = ["--token", token, "tb", "--period", "FY2026-P03", "--activity"]
        trunk = native(*args)
        self.assertTrue(all(Decimal(row[k].split()[0]) == 0 for row in trunk["rows"] for k in ("debits", "credits")))
        draft = native(*args, "--branch", "draft:case1")
        self.assertTrue(draft["balanced"])
        self.assertEqual({row["code"]: (row["debits"], row["credits"]) for row in draft["rows"]},
                         {"1000": ("20.48 USD", "0.03 USD"), "4000": ("0.03 USD", "20.48 USD")})
        self.assertEqual({f.name: f.read_bytes() for f in sources.iterdir()}, original)

    def test_bank_preview_cash_reference_opens_local_split_without_changing_native_decisions(self):
        # Exercise projection and follow the actual local action. The issued-token
        # bank integration test runs the native parser on a conflicting proposal.
        sources = self.root / "originals"
        sources.mkdir()
        (sources / "bank.csv").write_text(
            "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,"
            "booking_date,value_date,side,amount,counterparty,reference\n"
            "1,BANK,USD,2026-03-31,0.00,100.00,2026-03-05,2026-03-05,CRDT,100.00,,SPLIT\n")
        (sources / "ledger.csv").write_text(
            "Entry ID,Date,Account,Amount,Currency,Reference\n"
            "a,2026-03-01,1000,60,USD,SPLIT\na,2026-03-01,4000,-60,USD,SPLIT\n"
            "b,2026-03-02,1000,40,USD,SPLIT\nb,2026-03-02,4000,-40,USD,SPLIT\n")
        inventory = book.intake.scan(sources, detail=True, cash_account="1000")
        item = inventory["files"][0]
        original = book.digest(item["tables"][0]["rows"])
        args = SimpleNamespace(draft="march", instrument="OPERATING", directory=sources, cash_account="1000",
                               bank_page=None, bank_replay=None, bank_entry=None, cursor=None)
        line = dict(line_ordinal=1, booking_date="2026-03-05", value_date="2026-03-05", direction="inflow",
                    amount="100.00 USD", counterparty=None, reference={"untrusted_content": "SPLIT"},
                    status="unmatched", ambiguous=False, entry_ref=None, leg_ordinal=None, confirmation_command=None)
        data = dict(continuity="unretained_preview", draft_source=None, confirmed=False, manifest_oid="2" * 64,
                    name="march", instrument="OPERATING", account="1000", known_at=41,
                    unit="USD", statement_closing_balance="100.00 USD", statement_date="2026-03-31",
                    line_count=1, proposed_count=0, unmatched_count=1, occupied_count=0, confirmed_count=0,
                    outstanding_count=0, ambiguous_count=0, proposals=[line], outstanding=[], date_suggestions=[],
                    draft_entries=[], unchanged_exact_lines=[], added_exact_lines=[], lost_exact_lines=[])
        native = dict(book="review", event="bank_draft_matches_proposed", data=data,
                      coordinate=dict(branch="trunk", known_at=41))
        summary = book.bank_result(args, inventory, item, native)
        args.bank_replay = summary["replay"]["argv_prefix"][-1]
        args.bank_page = "proposals"
        page = book.bank_result(args, inventory, item, native)
        self.assertEqual(page["review_sha256"], summary["review_sha256"])
        proposal, = page["page"]["rows"]
        self.assertEqual((proposal["source_row"], proposal["status"], proposal["confirmation_command"]),
                         (2, "unmatched", None))
        local = proposal["local_cash_review"]
        self.assertEqual(local["status"], "bank_only")
        self.assertNotIn("selector_argv", local)
        driver = str(Path(book.intake.__file__).resolve())
        self.assertEqual(page["read_argv"][:4], [sys.executable, "-B", driver, str(sources)])
        selector, = local["reference_selector_argv"]
        self.assertRegex(selector, r"^--cash-reference=[0-9a-f]{64}$")
        cash = json.loads(subprocess.check_output(
            [sys.executable, "-B", driver, sources, *page["read_argv"][4:], selector], timeout=15))
        self.assertEqual(cash["group"]["by_unit"]["USD"]["bank_minus_ledger_minor"], "0")
        self.assertEqual([r.get("entry_id") for r in cash["movements"]], [None, "a", "b"])
        self.assertEqual(cash["sources"]["bank.csv"], summary["source"]["sha256"])
        self.assertEqual(book.digest(item["tables"][0]["rows"]), original)
        args.bank_page = None
        self.assertEqual(book.bank_result(args, inventory, item, native), summary)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_bank_demo_export_pages_agree_with_the_native_trial_balance(self):
        run, native, _, _, _ = self.native_session(create=False)
        demo = native("demo", "init", "--scenario", "bank", "--seed", "7")
        select = ["--as-of", "2026-12-31", "--as-known-at", str(demo["head_seq"])]
        original = self.root / "native export"
        exported = native("export", "csv-gl", *select, "--out", original)
        tb = native("tb", *select)
        scan = run([sys.executable, "-B", book.intake.__file__, original])
        self.assertEqual(scan["counts"]["issues"], {})
        self.assertEqual(scan["counts"]["import_candidates"], 0)
        item, = scan["files"]
        cursor = item["group_argv"]
        seen, totals = set(), Counter()
        while cursor:
            page = run(cursor)
            self.assertNotIn("rehearsal", page)
            at = page["native_export"]["declared_coordinate"]
            for field in ("known_at", "effective_through", "content_digest", "certificate_digest", "entries"):
                self.assertEqual(at[field], str(exported[field]))
            self.assertTrue(seen.isdisjoint(page["entry_ids"]))
            seen.update(page["entry_ids"])
            for row in page["rows"]:
                amount = int(row["signed_minor"])
                totals[row["account"], row["unit"], "debits" if amount > 0 else "credits"] += abs(amount)
            cursor = page["next_argv"]
        self.assertGreater(len(seen), 8)
        self.assertEqual(len(seen), exported["entries"])
        expected = Counter()
        for row in tb["rows"]:
            for side in ("debits", "credits"):
                value, currency = row[side].split()
                self.assertEqual(currency, "USD")
                expected[row["code"], currency, side] += Decimal(value) * 100
        self.assertEqual(totals, expected)
        cursor = scan["accounts_argv"]
        observed = {}
        while cursor:
            index = run(cursor)
            for cell in index["cells"]:
                key = cell["account"], cell["unit"]
                self.assertNotIn(key, observed)
                self.assertEqual(cell["scale"], 2)
                observed[key] = (int(cell["debit_minor"]), int(cell["credit_minor"]), int(cell["net_minor"]))
            cursor = index["next_argv"]
        self.assertEqual(observed, {(code, unit): (expected[code, unit, "debits"], expected[code, unit, "credits"],
                                                   expected[code, unit, "debits"] - expected[code, unit, "credits"])
                                    for code, unit, _ in expected if expected[code, unit, "debits"]
                                    or expected[code, unit, "credits"]})

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_omes_group_handoffs_reproduce_all_period_account_cells_on_a_draft(self):
        run, native, fa, path, token = self.native_session()
        original = Path(__file__).resolve().parents[2] / "crates/fa-oracles/data/oklahoma/source.csv"
        expected = Counter()
        with original.open(encoding="cp1252", newline="") as stream:
            for row in csv.DictReader(stream):
                month = int(row["ACCOUNTING_PERIOD"]) - 6
                value = Decimal(row["SUM(L.POSTED_TOTAL_AMT)"])
                expected[month, row["ACCOUNT"], "debits" if value > 0 else "credits"] += abs(value)
        package = self.root / "activity"
        raw = run([sys.executable, "-B", book.intake.__file__, original])
        result = run([*raw["files"][0]["prepare"]["argv_prefix"], "--output", package])
        ledger = run(result["intake_argv"])
        native("chart", "import", package / "chart.json")
        native("period", "create", "--fiscal-year", "2024")
        for month in (4, 5, 6):
            native("period", "open", f"FY2024-P{month:02}")
        oid = self.retain_and_issue(native, package / "legacy.csv", token)
        access = ["--fa", fa, "--book", path, "--token", token]
        cursor = ledger["files"][0]["group_argv"]
        groups = set()
        controls = []
        first_append = None
        while cursor:
            group = run(cursor)
            self.assertTrue(groups.isdisjoint(group["entry_ids"]))
            groups.update(group["entry_ids"])
            rehearsal = run([*group["rehearsal"]["argv_prefix"], *access, "--document", oid])
            self.assertEqual(rehearsal["group_argv"], cursor)
            self.assertEqual(rehearsal["next_argv"], group["next_argv"])
            append = [*rehearsal["append"]["argv_prefix"], *access, "--draft", "case1"]
            if not controls:
                self.assertEqual(native("--token", token, "draft", "show", "case1")["intents"], [])
                first_append = append
            elif len(controls) == 1:
                # Try two individually valid pins from the wrong stage or group.
                # Neither refusal may add a member or disturb the accepted prefix.
                before = native("--token", token, "draft", "show", "case1")["intents"]
                self.assertEqual([i["record"] for i in before], [controls[0]] * 8)
                for flag, other, reason in (
                    ("--expect-manifest", raw["manifest_sha256"], "source inventory changed"),
                    ("--expect-proposal", first_append[first_append.index("--expect-proposal") + 1],
                     "analysis proposal changed"),
                ):
                    crossed = append.copy()
                    crossed[crossed.index(flag) + 1] = other
                    self.assertEqual(run(crossed, 8)["message"], reason)
                    self.assertEqual(native("--token", token, "draft", "show", "case1")["intents"], before)
            receipt = run(append)
            self.assertEqual(receipt["event"], "analysis_draft")
            self.assertEqual(receipt["entries"], len(group["entry_ids"]))
            self.assertEqual(receipt["readback"]["members"], len(group["entry_ids"]))
            controls.append(receipt["native"]["control_entry"])
            cursor = receipt["next_argv"]
        self.assertEqual(len(groups), 104)
        history = native("--token", token, *receipt["readback"]["inspect_argv"][:-1])
        self.assertEqual(len(history["intents"]), 104)
        self.assertEqual(list(dict.fromkeys(i["record"] for i in history["intents"])), controls)
        retained = native("--token", token, "document", "read", oid)
        self.assertEqual(bytes.fromhex(retained["bytes_hex"]), (package / "legacy.csv").read_bytes())
        citation = dict(document_oid=oid, doc_commit=retained["doc_commit"], role=1)
        self.assertEqual([i["evidence"] for i in history["intents"]], [[citation]] * 104)
        compare = receipt["readback"]["source_ledger"]["compare"]
        review = run([*compare["argv_prefix"], *access, *compare["all_rows_selector_argv"]])
        self.assertTrue(review["matched"])
        self.assertEqual((review["verified_entries"], review["evidence_mismatches"]), (104, 0))
        references = review["detail"]["entries"]
        self.assertEqual({r["entry_id"] for r in references}, groups)
        self.assertEqual({r["entry"] for r in references}, {i["entry"] for i in history["intents"]})
        self.assertEqual({(r["oid"], r["doc_commit"]) for r in references}, {(oid, retained["doc_commit"])})
        retry = run(first_append)
        self.assertTrue(retry["native"]["already_recorded"])
        self.assertEqual(retry["native"]["control_entry"], controls[0])
        self.assertEqual(native("--token", token, *retry["readback"]["inspect_argv"][:-1])["intents"],
                         history["intents"])
        observed = Counter()
        for month in (4, 5, 6):
            args = ["--token", token, "tb", "--period", f"FY2024-P{month:02}", "--activity"]
            trunk = native(*args)
            self.assertTrue(all(Decimal(r[k].split()[0]) == 0 for r in trunk["rows"] for k in ("debits", "credits")))
            draft = native(*args, "--branch", "draft:case1")
            self.assertTrue(draft["balanced"])
            for row in draft["rows"]:
                for side in ("debits", "credits"):
                    amount, unit = row[side].split()
                    self.assertEqual(unit, "USD")
                    observed[month, row["code"], side] += Decimal(amount)
        self.assertEqual(observed, expected)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_preamble_draft_requires_review_and_retains_the_complete_source(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        source = self.root / "report.csv"
        raw = (b'"March\nReceipts",,,,\r\nEntry ID,Date,Account,Amount,Currency\r\n'
               b'one,2026-03-01,1000,19.46,USD\r\none,2026-03-01,4000,-19.46,USD\r\n')
        source.write_bytes(raw)
        oid = self.retain_and_issue(native, source, token)
        access = ["--fa", fa, "--book", path, "--token", token]
        scan = run([sys.executable, "-B", book.intake.__file__, source, "--triage"])
        choice = scan["files"][0]["tables"][0]["columns_template"]
        self.assertEqual(choice["header_row"], 3)
        inventory = run([*scan["read_argv"], "--columns", json.dumps(choice)])
        group = run(inventory["files"][0]["tables"][0]["group_argv"])
        self.assertEqual([leg["row"] for leg in group["rows"]], [4, 5])
        plan = run([*group["rehearsal"]["argv_prefix"], *access, "--document", oid])
        self.assertEqual(plan["gross_each_side"], {"USD": "19.46 USD"})
        self.assertNotIn("readback", plan)
        reviewed, = plan["sources"]
        self.assertEqual((reviewed["header_row"], reviewed["header_reviewed"]), (3, True))
        self.assertEqual(reviewed["sha256"], hashlib.sha256(raw).hexdigest())
        append = [*plan["append"]["argv_prefix"], *access, "--draft", "case1"]
        draft = ["--token", token, "draft", "show", "case1"]
        before = native(*draft)
        changed = ["--columns=" + json.dumps(dict(choice, header_row=4)) if str(v).startswith("--columns=")
                   else v for v in append]
        self.assertEqual(run(changed, 8)["code"], "columns_mismatch")
        self.assertEqual(native(*draft), before)
        accepted = run(append)
        self.assertEqual(accepted["readback"]["members"], 1)
        self.assertEqual(run(append)["readback"], accepted["readback"])
        pair = accepted["readback"]["source_ledger"]
        self.assertNotIn(str(token), json.dumps(pair))
        compare = pair["compare"]
        self.assertEqual(compare["required"], ["--book", "--token"])
        self.assertEqual(compare["all_rows_selector_argv"], ["--ledger-all"])
        self.assertNotIn("--expect-proposal", compare["argv_prefix"])
        check = [*compare["argv_prefix"], *access]
        history = native(*draft)
        view = run(check)
        self.assertEqual(view["event"], "analysis_comparison")
        self.assertTrue(view["matched"])
        self.assertEqual((view["source_entries"], view["source_rows"], view["draft_lines"], view["trunk_lines"]),
                         (1, 2, 2, 0))
        self.assertIsInstance(view["draft"]["known_at"], int)
        self.assertIsInstance(view["trunk"]["known_at"], int)
        self.assertEqual(view["draft"]["effective"], view["trunk"]["effective"])
        self.assertEqual(view["draft"]["branch"], "draft:case1")
        self.assertEqual(view["trunk"]["branch"], "trunk")
        self.assertNotIn(str(token), json.dumps(view))
        self.assertNotIn("append", view)
        self.assertEqual((view["verified_entries"], view["entry_mismatches"], view["other_entries"]), (1, 0, 0))
        selector, = view["pages"]
        self.assertEqual(selector["name"], "entries")
        expanded = run([*check, *selector["selector_argv"]])
        self.assertNotIn(str(token), json.dumps(expanded))
        row, = expanded["page"]["rows"]
        self.assertTrue(row["matched"])
        self.assertEqual(row["entry"], history["intents"][0]["entry"])
        self.assertEqual(run([*expanded["read_argv"], *row["selector_argv"]])["event"], "forensic_entry")
        self.assertEqual(run([*check, "--expect-proposal", plan["proposal_sha256"]], 2)["event"], "error")
        changed = list(check)
        changed[changed.index("--compare-ledger") + 1] = "0" * 64
        self.assertIn("comparison", run(changed, 8)["message"])
        self.assertEqual(history, native(*draft))
        for branch, count in (("draft", 2), ("trunk", 0)):
            command = pair[branch + "_argv"]
            self.assertEqual(command[:2], ["gl", "detail"])
            response = run([fa, "--book", path, "--token", token, *command])
            self.assertEqual(response["event"], "general_ledger")
            self.assertEqual(response["coordinate"]["branch"], "draft:case1" if count else "trunk")
            lines = response["data"]["lines"]
            self.assertEqual(len(lines), count)
            if count:
                self.assertEqual({line["entry_digest"] for line in lines}, {row["entry_digest"]})
                self.assertEqual({line["effective_date"] for line in lines}, {"2026-03-01"})
                self.assertEqual({(line["account"], line["debits"], line["credits"]) for line in lines},
                                 {("1000", "19.46 USD", "0.00 USD"), ("4000", "0.00 USD", "19.46 USD")})
        tb = ["--token", token, "tb", "--period", "FY2026-P03"]
        self.assertIn("19.46 USD", json.dumps(native(*tb, "--branch", "draft:case1")["rows"]))
        self.assertNotIn("19.46 USD", json.dumps(native(*tb)["rows"]))
        self.assertEqual(source.read_bytes(), raw)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_comparison_checks_prior_groups_even_when_last_group_was_accepted(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        oid = self.retain_and_issue(native, self.source, token)
        access = ["--book", path, "--token", token, "--fa", fa]
        scan = run([sys.executable, "-B", book.intake.__file__, self.source])

        def append(offset):
            args = [*scan["rehearsal"]["argv_prefix"], *access, "--document", oid,
                    "--entry-limit", "1", "--entry-offset", str(offset)]
            receipt = run(args)
            return run([*receipt["append"]["argv_prefix"], *access, "--draft", "case1"])

        last = append(1)
        check = [*last["readback"]["source_ledger"]["compare"]["argv_prefix"], *access]
        partial = run(check, 8)
        self.assertFalse(partial["matched"])
        self.assertEqual((partial["source_rows"], partial["draft_lines"], partial["trunk_lines"]), (4, 2, 0))
        self.assertEqual(partial["missing_intents"], 1)
        self.assertEqual(partial["missing_entries"], 1)
        self.assertEqual(partial["missing_sample"][0]["first_row"], 2)
        self.assertEqual(partial["missing_sample"][0]["entry_id"], "one")
        resolved = run([*partial["read_argv"], *partial["missing_sample"][0]["selector_argv"]])
        self.assertEqual(resolved["event"], "forensic_entry")
        self.assertEqual([leg["row"] for leg in resolved["groups"][0]["legs"]], [2, 3])
        self.assertEqual(run(resolved["groups"][0]["group_argv"])["entry_ids"], ["one"])
        differences = next(p for p in partial["pages"] if p["name"] == "differences")["selector_argv"]
        missing, = run([*check, *differences], 8)["page"]["rows"]
        self.assertEqual((missing["entry_id"], missing["issue"]), ("one", "missing_intent"))
        self.assertNotIn("source_ledger", append(0)["readback"])
        self.assertIn("comparison changed", run([*check, *differences], 8)["message"])
        complete = run(check)
        self.assertTrue(complete["matched"])
        self.assertEqual(complete["source_entries"], 2)
        self.assertEqual(complete["draft_lines"], 4)
        self.assertEqual(complete["missing_intents"], 0)
        self.assertEqual(complete["extra_entries"], 0)
        self.assertEqual(native("--token", token, "draft", "show", "case1")["draft"]["intents"], 2)
        self.source.write_bytes(CSV.replace(b"1.02", b"1.20"))
        self.assertIn("inventory changed", run(check, 8)["message"])

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_comparison_rejects_identical_legs_citing_a_different_retained_export(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        other = self.root / "earlier.csv"
        other.write_bytes(CSV.replace(b"\n", b"\r\n"))
        previous = self.reviewed_document(native, other)
        selected = self.retain_and_issue(native, self.source, token)
        self.assertNotEqual(previous, selected)
        access = ["--book", path, "--token", token, "--fa", fa]

        def stage(source, document, start):
            scan = run([sys.executable, "-B", book.intake.__file__, source])
            preview = run([*scan["rehearsal"]["argv_prefix"], *access, "--document", document,
                           "--entry-limit", "1", "--entry-offset", str(start)])
            return run([*preview["append"]["argv_prefix"], *access, "--draft", "case1"])

        # Redaction contract 1 governs bank statements. This token can read
        # a spreadsheet in full but could never verify a retained citation.
        limited = self.root / "limited.token"
        native("capability", "issue", "--holder", "test-agent", "--profile", "agent", "--op", "read",
               "--op", "post", "--redaction", "1", "--out", limited, "--grant", "issue_capability",
               "--grant", "read", "--grant", "post")
        self.assertEqual(native("--token", limited, "document", "read", previous)["view"], "full")
        self.assertIs(native("--token", limited, "draft", "show", "case1")["evidence_visible"], False)
        empty = native("--token", token, "draft", "show", "case1")
        self.assertIs(empty["evidence_visible"], True)
        self.assertEqual(empty["intents"], [])
        scan = run([sys.executable, "-B", book.intake.__file__, other])
        plan = run([*scan["rehearsal"]["argv_prefix"], *access, "--document", previous,
                    "--entry-limit", "1", "--entry-offset", "0"])
        blocked = run([*plan["append"]["argv_prefix"], "--book", path, "--token", limited,
                       "--fa", fa, "--draft", "case1"], 7)
        self.assertIn("citations are withheld", blocked["message"])
        self.assertEqual(native("--token", token, "draft", "show", "case1"), empty)
        stage(other, previous, 0)
        last = stage(self.source, selected, 1)
        show = ["--token", token, "draft", "show", "case1"]
        before = native(*show)
        check = [*last["readback"]["source_ledger"]["compare"]["argv_prefix"], *access]
        result = run([*check, "--ledger-all"], 8)
        self.assertFalse(result["matched"])
        self.assertEqual((result["missing_entries"], result["extra_entries"], result["entry_mismatches"]),
                         (0, 0, 0))
        self.assertEqual((result["verified_entries"], result["evidence_mismatches"]), (1, 1))
        wrong, right = result["detail"]["entries"]
        self.assertTrue(right["matched"])
        self.assertEqual((wrong["entry_id"], wrong["issue"], wrong["oid"]), ("one", "evidence_mismatch", selected))
        self.assertEqual(result["entry_sample"], [wrong])
        self.assertEqual(wrong["draft_evidence"], before["intents"][0]["evidence"])
        self.assertEqual(wrong["draft_evidence"][0]["document_oid"], previous)
        self.assertEqual(right["doc_commit"], native("--token", token, "document", "read", selected)["doc_commit"])
        self.assertEqual(native(*show), before)
        # Preserve the permitted container details without disclosing any citations.
        for flag, value in [("--branch", before["draft"]["draft"]), ("--redaction", "1")]:
            with self.subTest(flag=flag):
                confined = self.root / (flag[2:] + ".token")
                native("capability", "issue", "--holder", "test-agent", "--profile", "agent", "--op", "read",
                       flag, value, "--out", confined, "--grant", "issue_capability", "--grant", "read")
                bounded = native("--token", confined, "draft", "show", "case1")
                self.assertIs(bounded["evidence_visible"], False)
                self.assertEqual(bounded["intents"], [dict(i, evidence=None) for i in before["intents"]])

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_comparison_detects_same_day_swaps_and_traces_every_mismatched_entry(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")

        def journal(amounts):
            return ("Entry ID,Date,Account,Amount,Currency\n" + "".join(
                f"sale{i},2026-03-01,1000,{n}.05,USD\nsale{i},2026-03-01,4000,-{n}.05,USD\n"
                for i, n in enumerate(amounts, 1)))

        crossed = self.root / "different.csv"
        crossed.write_text(journal([*range(2, 15), 1]))
        self.source.write_text(journal(range(1, 16)))
        old = self.reviewed_document(native, crossed)
        oid = self.retain_and_issue(native, self.source, token)
        access = ["--book", path, "--token", token, "--fa", fa]

        def stage(source, document, start):
            scan = run([sys.executable, "-B", book.intake.__file__, source])
            plan = run([*scan["rehearsal"]["argv_prefix"], *access, "--document", document,
                        "--entry-offset", str(start), "--entry-limit", "7"])
            return run([*plan["append"]["argv_prefix"], *access, "--draft", "case1"])

        stage(crossed, old, 0)
        stage(crossed, old, 7)
        last = stage(self.source, oid, 14)
        check = [*last["readback"]["source_ledger"]["compare"]["argv_prefix"], *access]
        before = native("--token", token, "draft", "show", "case1")
        summary = run(check, 8)
        self.assertFalse(summary["matched"])
        self.assertEqual((summary["missing_entries"], summary["extra_entries"], summary["missing_intents"]),
                         (0, 0, 0))
        self.assertEqual((summary["entry_mismatches"], summary["verified_entries"]), (14, 1))
        self.assertEqual(summary["evidence_mismatches"], 14)
        self.assertEqual(summary["entry_sample"][0]["draft_evidence"][0]["document_oid"], old)
        self.assertNotIn("detail", summary)
        self.assertEqual(len(summary["entry_sample"]), 3)
        first = summary["entry_sample"][0]
        self.assertEqual((first["entry_id"], first["entry"], first["difference"]["source_row"]),
                         ("sale1", before["intents"][0]["entry"], 2))
        self.assertEqual(first["difference"]["source"]["signed_minor"], "105")
        self.assertEqual(first["difference"]["draft"]["signed_minor"], "205")
        self.assertEqual(first["difference"]["leg_index"], 0)
        self.assertEqual(summary["review"]["period"], "FY2026-P03")
        self.assertEqual(summary["review"]["source_known_at"], summary["trunk"]["known_at"])
        pages = {page["name"]: page for page in summary["pages"]}
        self.assertEqual(pages["entries"]["count"], 15)
        self.assertEqual(pages["differences"]["count"], 14)
        start = run([*check, *pages["differences"]["selector_argv"]], 8)["page"]
        self.assertEqual(len(start["rows"]), 12)
        finish = run([*check, *start["next_selector_argv"]], 8)["page"]
        self.assertIsNone(finish["next_selector_argv"])
        rows = start["rows"] + finish["rows"]
        self.assertEqual([row["entry_id"] for row in rows], [f"sale{i}" for i in range(1, 15)])
        self.assertEqual(len({row["entry_digest"] for row in rows}), 14)
        self.assertEqual(rows[:3], summary["entry_sample"])
        all_rows = last["readback"]["source_ledger"]["compare"]["all_rows_selector_argv"]
        bulk = run([*check, *all_rows], 8)
        self.assertEqual(bulk["detail"]["other"], [])
        self.assertEqual([row for row in bulk["detail"]["entries"] if not row["matched"]], rows)
        self.assertEqual([row["entry_id"] for row in bulk["detail"]["entries"] if row["matched"]], ["sale15"])
        self.assertNotIn(str(token), json.dumps(bulk))
        self.assertIn("--ledger-all", run([*check, *all_rows, *start["next_selector_argv"]], 2)["message"])
        self.assertNotIn(str(token), json.dumps(summary))
        detail = run([*summary["read_argv"], *rows[-1]["selector_argv"]])
        self.assertEqual([leg["row"] for leg in detail["groups"][0]["legs"]], [28, 29])
        wrong = [*pages["entries"]["selector_argv"], *start["next_selector_argv"][-2:]]
        self.assertEqual(run([*check, *wrong], 8)["code"], "cursor_mismatch")
        self.assertEqual(native("--token", token, "draft", "show", "case1"), before)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_comparison_excludes_existing_trunk_and_detects_equal_amount_substitution(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        # Both the prior trunk entry and the unrelated draft entry look like
        # source entry one. Neither owns its journal identity.
        other = self.root / "other.csv"
        other.write_bytes(b"".join(CSV.splitlines(keepends=True)[:3]).replace(b"one,", b"other,"))
        evidence = self.reviewed_document(native, other)
        prior = self.root / "prior.json"
        prior.write_text(json.dumps(dict(idempotency_key="existing", effective_date="2026-03-01", legs=[
            dict(account="1000", side="debit", amount="1.02 USD"),
            dict(account="4000", side="credit", amount="1.02 USD")])))
        native("post", "--intent", prior, "--evidence", evidence)
        oid = self.retain_and_issue(native, self.source, token)
        access = ["--book", path, "--token", token, "--fa", fa]

        def append(source, doc, offset, *, distinct=None):
            scan = run([sys.executable, "-B", book.intake.__file__, source])
            args = [*scan["rehearsal"]["argv_prefix"], *access, "--document", doc,
                    "--entry-limit", "1", "--entry-offset", str(offset)]
            planned = run(args)
            command = [*planned["append"]["argv_prefix"], *access, "--draft", "case1"]
            if distinct is None:
                return run(command)
            before = native("--token", token, "draft", "show", "case1")
            refusal = run(command, 3)
            self.assertEqual(refusal["refusal_id"], "FA-REF-213")
            self.assertIn("--allow-duplicate", refusal["fix"])
            self.assertIn("append.argv_prefix", refusal["fix"])
            self.assertNotIn(str(token), json.dumps(refusal))
            self.assertEqual(native("--token", token, "draft", "show", "case1"), before)
            result = run([*command, "--allow-duplicate", distinct])
            self.assertEqual(result["proposal_sha256"], planned["proposal_sha256"])
            self.assertEqual(result["duplicate_reason_sha256"], hashlib.sha256(distinct.encode()).hexdigest())
            self.assertNotIn(distinct, json.dumps(result))
            self.assertNotIn("--allow-duplicate", json.dumps(result))
            return result

        initial = native("--token", token, "draft", "show", "case1")
        scan = run([sys.executable, "-B", book.intake.__file__, self.source])
        both = run([*scan["rehearsal"]["argv_prefix"], *access, "--document", oid])
        batch = [*both["append"]["argv_prefix"], *access, "--draft", "case1"]
        self.assertIn("batch", run([*batch, "--allow-duplicate", "two sales"], 2)["message"])
        self.assertEqual(native("--token", token, "draft", "show", "case1"), initial)
        other_result = append(other, evidence, 0, distinct="Separate test sale other from the prior order")
        other_action = other_result["readback"]["source_ledger"]["compare"]
        match = run([*other_action["argv_prefix"], *access])
        self.assertTrue(match["matched"])
        self.assertEqual((match["draft_lines"], match["trunk_lines"]), (4, 2))
        last = append(self.source, oid, 1)
        check = [*last["readback"]["source_ledger"]["compare"]["argv_prefix"], *access]
        substituted = run(check, 8)
        self.assertFalse(substituted["matched"])
        self.assertEqual((substituted["missing_entries"], substituted["extra_entries"]), (0, 0))
        self.assertEqual(substituted["intent_sample"][0]["entry_id"], "one")
        append(self.source, oid, 0, distinct="Separate test sale one from other and the prior order")
        extra = run(check, 8)
        self.assertEqual(extra["missing_intents"], 0)
        self.assertEqual(extra["extra_entries"], 1)
        self.assertRegex(extra["extra_sample"][0], r"^[a-f0-9]{64}$")
        self.assertEqual((extra["verified_entries"], extra["other_entries"]), (2, 1))
        selector = next(p for p in extra["pages"] if p["name"] == "other")["selector_argv"]
        row, = run([*check, *selector], 8)["page"]["rows"]
        intents = native("--token", token, "draft", "show", "case1")["intents"]
        self.assertEqual(row["entry"], intents[0]["entry"])
        self.assertEqual(row["entry_digest"], extra["extra_sample"][0])
        self.assertEqual((row["scoped_legs"], row["first_leg"]["signed_minor"]), (2, "102"))
        self.assertEqual(run([*check, "--ledger-all"], 8)["detail"]["other"], [row])

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_a_ledger_that_lists_two_equal_sales_enters_the_draft_with_one_stated_reason(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        self.source.write_bytes(CSV + b"".join(CSV.splitlines(keepends=True)[1:3]).replace(b"one,", b"three,"))
        oid = self.retain_and_issue(native, self.source, token)
        access = ["--book", path, "--token", token, "--fa", fa]
        scan = run([sys.executable, "-B", book.intake.__file__, self.source])
        planned = run([*scan["rehearsal"]["argv_prefix"], *access, "--document", oid])
        append = [*planned["append"]["argv_prefix"], *access, "--draft", "case1"]
        show = ["--token", token, "draft", "show", "case1"]
        before = native(*show)
        refusal = run(append, 3)
        self.assertEqual(refusal["refusal_id"], "FA-REF-213")
        self.assertIn("member 2. Member 2: member 0 of this batch", refusal["message"])
        self.assertIn("--duplicate-members LIST", refusal["fix"])
        reason = "The ledger lists two sales under two journal numbers"
        # A reason for another member answers nothing.
        self.assertEqual(run([*append, "--allow-duplicate", reason, "--duplicate-members", "0"], 3)["refusal_id"],
                         "FA-REF-213")
        self.assertEqual(run([*append, "--allow-duplicate", reason, "--duplicate-members", "3"], 2)["event"], "error")
        self.assertEqual(native(*show), before)
        answered = [*append, "--allow-duplicate", reason, "--duplicate-members", "2"]
        accepted = run(answered)
        self.assertEqual(accepted["proposal_sha256"], planned["proposal_sha256"])
        self.assertEqual(accepted["duplicate_reason_sha256"], hashlib.sha256(reason.encode()).hexdigest())
        self.assertEqual(accepted["readback"]["members"], 3)
        retry = run(answered)
        self.assertTrue(retry["native"]["already_recorded"])
        self.assertEqual(retry["readback"], accepted["readback"])
        check = run([*accepted["readback"]["source_ledger"]["compare"]["argv_prefix"], *access])
        self.assertTrue(check["matched"])

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_grouped_csv_rehearsal_pins_format_original_and_draft_readback(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        source = self.root / "receipts.csv"
        raw = (b'Entry ID,Date,Account,Amount,Currency\n'
               b'one,2026-03-01,1000,"1.234,56",USD\none,2026-03-01,4000,"(1.234,56)",USD\n')
        source.write_bytes(raw)
        oid = self.retain_and_issue(native, source, token)
        access = ["--fa", fa, "--book", path, "--token", token]
        scan = run([sys.executable, "-B", book.intake.__file__, source, "--triage"])
        choice = scan["files"][0]["tables"][0]["columns_template"]
        self.assertEqual(choice["options"], {"number_format": "1.234,56"})
        inventory = run([*scan["read_argv"], "--columns", json.dumps(choice)])
        self.assertNotIn("rehearsal", inventory)
        group = run(inventory["files"][0]["tables"][0]["group_argv"])
        plan = run([*group["rehearsal"]["argv_prefix"], *access, "--document", oid])
        self.assertEqual(plan["gross_each_side"], {"USD": "1234.56 USD"})
        self.assertEqual(plan["sources"][0]["number_format"], "1.234,56")
        self.assertEqual(plan["sources"][0]["sha256"], hashlib.sha256(raw).hexdigest())
        append = [*plan["append"]["argv_prefix"], *access, "--draft", "case1"]
        draft = ["--token", token, "draft", "show", "case1"]
        before = native(*draft)
        crossed = [v.replace("1.234,56", "1,234.56") if str(v).startswith("--columns=") else v for v in append]
        self.assertEqual(run(crossed, 8)["message"], "ledger table or interpretation changed")
        self.assertEqual(native(*draft), before)
        accepted = run(append)
        self.assertEqual(accepted["readback"]["members"], 1)
        self.assertEqual(run(append)["readback"], accepted["readback"])
        tb = ["--token", token, "tb", "--period", "FY2026-P03"]
        self.assertIn("1234.56 USD", json.dumps(native(*tb, "--branch", "draft:case1")["rows"]))
        self.assertNotIn("1234.56 USD", json.dumps(native(*tb)["rows"]))
        self.assertEqual(source.read_bytes(), raw)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_columns_survive_native_rehearsal_and_changed_choice_cannot_append(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        native("period", "open", "FY2026-P03")
        source = self.root / "legacy.csv"
        raw = (b"Voucher Key,Posting Date,First,Second,Debit,Credit,Currency\n"
               b"one,2026-03-01,1000,4000,1.02,,USD\none,2026-03-01,4000,1000,,1.02,USD\n"
               b"two,2026-03-02,4000,1000,0.03,,USD\ntwo,2026-03-02,1000,4000,,0.03,USD\n")
        source.write_bytes(raw)
        oid = self.retain_and_issue(native, source, token)
        access = ["--fa", fa, "--book", path, "--token", token]
        draft = ["--token", token, "draft", "show", "case1"]
        before = native(*draft)
        scan = run([sys.executable, "-B", book.intake.__file__, source])
        self.assertNotIn("rehearsal", scan)
        mapping = scan["files"][0]["tables"][0]["columns_template"]
        mapping["fields"] = {"entry_id": "Voucher Key", "account": "First"}
        reviewed = run([*scan["read_argv"], "--columns", json.dumps(mapping)])
        page = run(reviewed["files"][0]["group_argv"])
        plan = run([*page["rehearsal"]["argv_prefix"], *access, "--document", oid])
        self.assertEqual(plan["gross_each_side"], {"USD": "1.05 USD"})
        self.assertEqual(plan["options"]["columns"], [mapping])
        append = [*plan["append"]["argv_prefix"], *access, "--draft", "case1"]
        # The alternate chart also balances. Only the reviewed proposal can authorize this append.
        crossed = [arg.replace("First", "Second") if str(arg).startswith("--columns=") else arg for arg in append]
        self.assertEqual(run(crossed, 8)["message"], "analysis proposal changed")
        self.assertEqual(native(*draft), before)
        accepted = run(append)
        self.assertEqual(accepted["readback"]["members"], 2)
        self.assertEqual(run(append)["readback"], accepted["readback"])
        tb = ["--token", token, "tb", "--period", "FY2026-P03"]
        self.assertIn("0.99 USD", json.dumps(native(*tb, "--branch", "draft:case1")["rows"]))
        self.assertNotIn("0.99 USD", json.dumps(native(*tb)["rows"]))
        self.assertEqual(source.read_bytes(), raw)

    @unittest.skipUnless(os.getenv("FA_FORENSIC_NATIVE") == "1", "set FA_FORENSIC_NATIVE=1 after building fa")
    def test_agent_rehearses_then_appends_without_touching_trunk(self):
        run, native, fa, path, token = self.native_session()
        chart = self.root / "chart.json"
        chart.write_text(json.dumps({"accounts": [
            dict(code="1000", name="Cash", type="Asset", unit="USD"),
            dict(code="4000", name="Sales", type="Revenue", unit="USD")]}))
        native("chart", "import", chart)
        native("period", "create", "--fiscal-year", "2026")
        period = "FY2026-P03"
        native("period", "open", period)
        oid = self.retain_and_issue(native, self.source, token)
        args = [sys.executable, "-B", book.__file__, self.source, "--fa", fa, "--token", token,
                "--book", path, "--document", oid, "--expect-manifest", self.scan["manifest_sha256"]]
        self.assertEqual(run([*args[:-1], "0" * 64], 8)["event"], "error")
        receipt = run(args)
        inventory = run([sys.executable, "-B", book.intake.__file__, self.source])
        prefix = inventory["rehearsal"]["argv_prefix"]
        self.assertEqual(prefix[:3], [sys.executable, "-B", str(Path(book.__file__).resolve())])
        resumed = run([*prefix, "--book", path, "--token", token, "--document", oid, "--fa", fa])
        self.assertEqual(resumed["proposal_sha256"], receipt["proposal_sha256"])
        self.assertEqual(resumed["units_sha256"], inventory["units_sha256"])
        self.assertEqual(resumed["event"], "analysis_rehearsal")
        self.assertEqual(receipt["event"], "analysis_rehearsal")
        self.assertEqual(receipt["gross_each_side"], {"USD": "1.05 USD"})
        self.assertNotIn("next_argv", receipt)
        group = run([*args, "--entry-limit", "1"])
        self.assertNotIn(str(token), json.dumps(group))
        for key, entry_id in [("group_argv", "one"), ("next_argv", "two")]:
            self.assertFalse(set(group[key]) & {"--fa", "--token", "--book", "--draft", "--expect-proposal"})
            result = run(group[key])
            self.assertEqual(result["event"], "forensic_entry_group")
            self.assertEqual(result["entry_ids"], [entry_id])
            self.assertEqual(result["sha256"], group["sources"][0]["sha256"])
            resumed = run([*result["rehearsal"]["argv_prefix"], "--book", path, "--token", token,
                           "--document", oid, "--fa", fa])
            self.assertEqual(resumed["sources"][0]["first_entry"], entry_id)
            self.assertEqual(resumed["entries"], 1)
            self.assertEqual(resumed["group_argv"], group[key])
            self.assertNotIn(str(token), json.dumps(resumed))
            if key == "group_argv":
                self.assertEqual(resumed["proposal_sha256"], group["proposal_sha256"])
        # Both exports are eligible in one inventory. A valid document from the wrong file must fail.
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "one.csv").write_bytes(CSV)
        (exports / "other.csv").write_bytes(CSV.replace(b"one,", b"three,").replace(b"two,", b"four,"))
        multiple = run([sys.executable, "-B", book.intake.__file__, exports])
        self.assertEqual(multiple["counts"]["import_candidates"], 2)
        other = run(multiple["files"][1]["group_argv"])
        crossed = run([*other["rehearsal"]["argv_prefix"], "--book", path, "--token", token,
                       "--document", oid, "--fa", fa], 8)
        self.assertEqual(crossed["message"], "document belongs to a different source")
        append = [*args, "--draft", "case1", "--expect-proposal"]
        crossed = run([*append, receipt["proposal_sha256"], "--entry-limit", "1"], 8)
        self.assertEqual(crossed["message"], "analysis proposal changed")
        self.assertEqual(run([*append, "0" * 64], 8)["event"], "error")
        action = receipt["append"]
        self.assertEqual(action["mode"], "draft-only")
        self.assertEqual(action["required"], ["--book", "--token", "--draft"])
        self.assertFalse(set(action["argv_prefix"]) & {"--fa", "--token", "--book", "--draft"})
        self.assertEqual(action["argv_prefix"][-2:], ["--expect-proposal", receipt["proposal_sha256"]])
        accepted = run([*action["argv_prefix"], "--book", path, "--token", token, "--fa", fa, "--draft", "case1"])
        self.assertEqual(accepted["event"], "analysis_draft")
        self.assertNotIn("append", accepted)
        self.assertEqual(accepted["entries"], 2)
        self.assertEqual(accepted["readback"]["members"], 2)
        self.assertNotIn(str(token), json.dumps(accepted))
        retry = run([*action["argv_prefix"], "--book", path, "--token", token, "--fa", fa, "--draft", "case1"])
        self.assertTrue(retry["native"]["already_recorded"])
        self.assertEqual(retry["readback"], accepted["readback"])
        self.assertEqual(retry["native"]["control_entry"], accepted["native"]["control_entry"])
        live = native("--token", token, "tb", "--period", period)
        preview = native("--token", token, "tb", "--period", period, "--branch", "draft:case1")
        self.assertTrue(preview["balanced"])
        self.assertIn("0.99 USD", json.dumps(preview["rows"]))
        self.assertNotIn("0.99 USD", json.dumps(live["rows"]))


if __name__ == "__main__":
    unittest.main()
