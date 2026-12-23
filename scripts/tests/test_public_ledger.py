"""Offline reconciliation against authentic, pinned OMES agency extracts.

Decimal is deliberately used only in this independent test oracle. Production
normalization uses integer parsing, so their arithmetic implementations differ.
"""

from collections import defaultdict
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import csv
from decimal import Decimal, localcontext
from email.message import Message
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import public_ledger as replay
import public_ledger_source as source


PINNED = {
    "20400": {
        "sha256": "020b4591235d3aa6fdaed89924b6c7bd59792ca49b528df11ee4c54bca900341",
        "rows": 125, "accounts": 43, "zero_rows": 4,
        "positive_cents": {"10": 7025554, "11": 8910103, "12": 10143723},
    },
    "31500": {
        "sha256": "2d60b56cd29ef0e426054cd6107962286b2ad92b1633d29d91bb32a139cd4249",
        "rows": 137, "accounts": 51, "zero_rows": 6,
        "positive_cents": {"10": 8101289584, "11": 11732456136, "12": 6432209691},
    },
    "66000": {
        "sha256": "d8a7eb93c8e45f5a190d96d9bb07bed0230a2db994f4881474e33f26701cb537",
        "rows": 1055, "accounts": 223, "zero_rows": 4,
        "positive_cents": {"10": 1894043633, "11": 2720307270, "12": 1994217923},
    },
}
DATES = {"10": "2024-04-30", "11": "2024-05-31", "12": "2024-06-30"}
SOURCE_DIMENSIONS = {
    "department": ("DEPTID", "DEPTDESCR", 3),
    "project": ("PROJECT_ID", "PROJDESCR", 4),
    "product": ("PRODUCT", "PRODUCTDESCR", 5),
    "fund": ("FUND_CODE", "FUNDDESCR", 7),
}


def fixture_dimension_values(originals):
    return {kind: {
        code: {"dimension": dimension, "value": f"{dimension * 10000 + index + 1:032x}"}
        for index, code in enumerate(sorted({row[column] for row in originals if row[column].strip()}))
    } for kind, (column, _, dimension) in SOURCE_DIMENSIONS.items()}


def original_dimensions(case, row):
    return [dict(case["dimension_values"][kind][row[column]])
            for kind, (column, _, _) in SOURCE_DIMENSIONS.items() if row[column].strip()]


def cents(text):
    with localcontext() as context:
        context.prec = 100
        result = Decimal(text) * 100
        if result != result.to_integral_exact():
            raise AssertionError(f"test oracle encountered noncent amount {text!r}")
        return int(result)


def read_csv(path, encoding):
    with path.open(encoding=encoding, newline="") as stream:
        return list(csv.DictReader(stream, strict=True))


def native_package(case, run):
    """Native-shaped proposal output built from the original CSV, not mapping.

    This deliberately uses Decimal for the amounts and original record order.
    It is an offline assertion fixture, not a replacement for running fa.
    """
    chunks = []
    for index, entry_id in enumerate(run["entry_ids"]):
        _, agency, year, period, ledger, *boundary = entry_id.split(":")
        selected = [row for row in case["originals"] if (
            row["BUSINESS_UNIT"], row["FISCAL_YEAR"], row["ACCOUNTING_PERIOD"], row["LEDGER"],
        ) == (agency, year, period, ledger)
            and (boundary == ["agency-period"] or [row["FUND_CODE"], row["CLASS_FLD"]] == boundary)
            and cents(row[source.AMOUNT_COLUMN]) != 0]
        legs = []
        for ordinal, row in enumerate(selected):
            amount = Decimal(row[source.AMOUNT_COLUMN])
            legs.append({"index": ordinal, "account": row["ACCOUNT"],
                         "side": "credit" if amount.is_signed() else "debit",
                         "amount": f"{abs(amount):.2f} USD",
                         "dimensions": original_dimensions(case, row)})
        chunks.append({"index": index, "effective_date": DATES[period],
                       "document_date": DATES[period],
                       "effective_period": f"FY{year}-P{int(period):02}",
                       "counts_after_finalize": True, "leg_count": len(legs),
                       "legs": legs})
    return {"row_count": sum(len(chunk["legs"]) for chunk in chunks),
            "chunk_count": len(chunks), "chunks": chunks}


def write_export_fixture(case, path, format_name, transform=None, *, balance_boundary="fund-class"):
    """An export-shaped assertion fixture built only from original source rows.

    Neither the normalized run files nor manifest row mappings supply amounts,
    group membership or department codes. Identities stand in for native
    registrations; this fixture makes no claim that the real exporter ran.
    """
    grouped = defaultdict(list)
    for row in case["originals"]:
        if cents(row[source.AMOUNT_COLUMN]) == 0:
            continue
        boundary = ["agency-period"] if balance_boundary == "agency-period" else [row["FUND_CODE"], row["CLASS_FLD"]]
        key = ":".join(["OK", row["BUSINESS_UNIT"], row["FISCAL_YEAR"],
                        row["ACCOUNTING_PERIOD"], row["LEDGER"], *boundary])
        grouped[key].append(row)
    entry_ids = {key: f"{index + 1000:032x}" for index, key in enumerate(sorted(grouped))}
    rows = []
    for index, (key, originals) in enumerate(sorted(grouped.items())):
        for ordinal, row in enumerate(originals, 1):
            amount = Decimal(row[source.AMOUNT_COLUMN])
            dimensions = ";".join(f"{value['dimension']}:{value['value']}"
                                  for value in original_dimensions(case, row))
            rows.append([
                entry_ids[key], str(ordinal), DATES[row["ACCOUNTING_PERIOD"]],
                str(index + 100), "12", row["ACCOUNT"], "C" if amount < 0 else "D",
                f"{abs(amount):.2f}", "USD", "2", 'Source, "quoted"\nperiod activity'
                if format_name == "csv-gl" else "Source\\pquoted\\nperiod activity",
                key, "", dimensions,
            ])
    if transform is not None:
        transform(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    if format_name == "csv-gl":
        with path.open("w", encoding="utf-8", newline="") as stream:
            stream.write("# fa_csv_gl_v1|book=original-source-oracle|dimension_encoding=fa-dimension-ids-v1\n")
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(replay.CSV_GL_COLUMNS)
            writer.writerows(rows)
    else:
        (path.parent / "ADS_Coordinate_Certificate.toml").write_text(
            'schema_version = 1\nformat = "aicpa_ads_gl_v3"\n'
            'dimension_encoding = "fa-dimension-ids-v1"\n', encoding="utf-8")
        path.write_text("|".join(replay.ADS_GL_COLUMNS) + "\n"
                        + "".join("|".join(row) + "\n" for row in rows), encoding="utf-8")
    return entry_ids


class AgencyPeriodNormalizationTests(unittest.TestCase):
    """Authentic interfund source population; no mocked run claims native PASS."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root = Path(cls.directory.name)
        cls.fixture = replay.FIXTURES / "omes-fy2024-q4-80700.csv"
        cls.originals = read_csv(cls.fixture, "cp1252")
        cls.provenance = json.loads(cls.fixture.with_suffix(".json").read_text(encoding="utf-8"))
        cls.output = cls.root / "prepared"
        cls.manifest = replay.normalize(cls.fixture, "80700", cls.output, balance_boundary="agency-period")
        cls.values = fixture_dimension_values(cls.originals)
        cls.case = {"originals": cls.originals, "dimension_values": cls.values}

    def test_health_authority_source_pin_and_declared_boundary_are_exact(self):
        self.assertEqual(hashlib.sha256(self.fixture.read_bytes()).hexdigest(),
                         "275781485e5e0a1744cad43912af2d048a8b4538b4de815fd23fadf30d599d28")
        self.assertEqual(self.fixture.stat().st_size, 432290)
        self.assertEqual(self.provenance["rows"], 1440)
        self.assertEqual(self.provenance["source_sha256"], source.SOURCE_SHA256)
        self.assertEqual((self.output / "original-agency.csv").read_bytes(), self.fixture.read_bytes())
        with self.assertRaisesRegex(source.SourceError, "unbalanced source group"):
            replay.preparation_artifacts(self.fixture, "80700")
        self.assertEqual(self.manifest["balance_boundary"], "agency-period")
        self.assertEqual(len(self.manifest["runs"]), 1)
        self.assertEqual(self.manifest["runs"][0]["entry_ids"], [
            f"OK:80700:2024:{period}:ACTUALS:agency-period" for period in (10, 11, 12)
        ])
        self.assertEqual(self.manifest["monetary_rows"], 1405)
        self.assertEqual(len(self.manifest["zero_rows"]), 35)
        self.assertEqual(self.manifest["account_count"], 118)

    def test_every_original_chartfield_and_zero_row_survives_agency_period_grouping(self):
        record_ids = [r["record_index"] for r in self.provenance["source_records"]]
        originals = dict(zip(record_ids, self.originals, strict=True))
        normalized = read_csv(self.output / self.manifest["runs"][0]["source"], "utf-8")
        expected_ids = [i for period in ("10", "11", "12") for i, row in originals.items()
                        if row["ACCOUNTING_PERIOD"] == period and cents(row[source.AMOUNT_COLUMN])]
        self.assertEqual([int(r["source_record"]) for r in normalized], expected_ids)
        self.assertEqual(len(normalized), len(set(expected_ids)))
        for row in normalized:
            original = originals[int(row["source_record"])]
            self.assertEqual({column: row[f"original_{column}"] for column in source.HEADERS}, original)
            self.assertEqual(cents(row["signed_amount"]), cents(original[source.AMOUNT_COLUMN]))
            self.assertEqual(row["account_code"], original["ACCOUNT"])
            self.assertEqual(row["effective_date"], DATES[original["ACCOUNTING_PERIOD"]])
        self.assertEqual(self.manifest["zero_rows"],
                         [i for i, row in originals.items() if not cents(row[source.AMOUNT_COLUMN])])

    def test_original_monthly_gross_and_unbalanced_class_controls_are_preserved(self):
        gross = defaultdict(int)
        controls = defaultdict(lambda: {"rows": 0, "net_mills": 0})
        for row in self.originals:
            amount = cents(row[source.AMOUNT_COLUMN])
            gross[row["ACCOUNTING_PERIOD"]] += max(amount, 0)
            key = tuple(row[column] for column in source.GROUP_COLUMNS)
            controls[key]["rows"] += 1
            controls[key]["net_mills"] += amount * 10
        self.assertEqual(dict(gross), {"10": 163371647239, "11": 100874726295, "12": 109174206133})
        actual = {tuple(row["key"]): {k: row[k] for k in ("rows", "net_mills")}
                  for row in self.manifest["source_group_controls"]}
        self.assertEqual(actual, dict(controls))
        self.assertEqual({key: row["net_mills"] for key, row in actual.items() if row["net_mills"]}, {
            ("2024", "10", "ACTUALS", "1000", "20000"): -479860,
            ("2024", "10", "ACTUALS", "1000", "99400"): 479860,
        })
        chart = json.loads((self.output / "chart.json").read_text())["accounts"]
        self.assertEqual(next(row for row in chart if row["code"] == "621000"), {
            "code": "621000", "name": "Appropriated Transfers Out", "type": "Equity", "unit": "USD",
        })
        self.assertIn("621000 Appropriated Transfers Out -> Equity", self.manifest["chart_policy"])
        with self.assertRaisesRegex(replay.ReplayError, "unreviewed source description"):
            replay.account_spec("621000", "Different semantics")

    def test_native_proposal_and_export_oracles_cover_all_1405_original_legs(self):
        run = self.manifest["runs"][0]
        package = native_package(self.case, run)
        self.assertEqual([chunk["leg_count"] for chunk in package["chunks"]], [453, 465, 487])
        replay.verify_prepared_legs(self.manifest, run, package, self.values)
        for format_name in ("csv-gl", "ads"):
            path = self.root / f"agency-period-{format_name}" / "gl.txt"
            ids = write_export_fixture(self.case, path, format_name, balance_boundary="agency-period")
            result = replay.verify_exported_legs(self.manifest, ids, self.values, path, format_name)
            self.assertEqual(result["rows"], 1405)
        changed = deepcopy(package)
        changed["chunks"][0]["legs"][0]["dimensions"] = []
        with self.assertRaisesRegex(replay.ReplayError, "differs from original source record"):
            replay.verify_prepared_legs(self.manifest, run, changed, self.values)

    def test_oversized_month_is_refused_before_creating_outputs_or_splitting_rows(self):
        records = [r["record_index"] for r in self.provenance["source_records"]]
        selected = source.prepare_agency(self.fixture, "80700", source_records=records,
                                          balance_boundary="agency-period")
        limit = next(row["value"] for row in tomllib.loads((replay.ROOT / "registries/limits.toml").read_text())["limit"]
                     if row["name"] == "max_legs_per_entry")
        # Keep the true, balanced population and add a cancelling pair enough
        # times to exceed the actual native limit. Every added row remains a
        # monetary leg; a net-zero optimization must not erase the overflow.
        example = next(row for row in selected["groups"][0]["rows"] if row["amount_mills"])
        positive, negative = deepcopy(example), deepcopy(example)
        positive["amount_mills"], negative["amount_mills"] = 10, -10
        selected["groups"][0]["rows"].extend([positive, negative] * (limit // 2 + 1))
        output = self.root / "oversized"
        with mock.patch.object(source, "prepare_agency", return_value=selected):
            with self.assertRaisesRegex(replay.ReplayError, "Entry limit.*without splitting or netting"):
                replay.normalize(self.fixture, "80700", output, balance_boundary="agency-period")
        self.assertFalse(output.exists())

    def test_recovery_pins_the_explicit_boundary_and_refuses_a_changed_choice(self):
        output = self.root / "recovery-boundary"
        binary = Path(sys.executable)
        first = replay.ReplayRecovery(output, self.fixture, "80700", binary, binary,
                                      resume=False, balance_boundary="agency-period")
        first.restore_inputs()
        first.close()
        self.assertEqual(replay.read_fact(output / "recovery/pins.json")["balance_boundary"], "agency-period")
        resumed = replay.ReplayRecovery(output, self.fixture, "80700", binary, binary,
                                        resume=True, balance_boundary="agency-period")
        self.assertEqual(resumed.manifest, self.manifest)
        resumed.close()
        before = {str(p.relative_to(output)): p.read_bytes() for p in output.rglob("*") if p.is_file()}
        with self.assertRaises(source.SourceError):
            replay.ReplayRecovery(output, self.fixture, "80700", binary, binary,
                                  resume=True, balance_boundary="fund-class")
        self.assertEqual(before, {str(p.relative_to(output)): p.read_bytes()
                                  for p in output.rglob("*") if p.is_file()})


class PinnedAgencyNormalizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.cases = {}
        for agency in PINNED:
            fixture = replay.FIXTURES / f"omes-fy2024-q4-{agency}.csv"
            provenance = json.loads(fixture.with_suffix(".json").read_text(encoding="utf-8"))
            out = Path(cls.directory.name) / agency
            manifest = replay.normalize(fixture, agency, out)
            originals = read_csv(fixture, "cp1252")
            dimension_values = fixture_dimension_values(originals)
            source_rows = {
                position["record_index"]: row
                for position, row in zip(provenance["source_records"], originals, strict=True)
            }
            normalized = [
                (run, row)
                for run in manifest["runs"]
                for row in read_csv(out / run["source"], "utf-8")
            ]
            cls.cases[agency] = {
                "fixture": fixture, "provenance": provenance, "out": out,
                "manifest": manifest, "originals": originals,
                "source_rows": source_rows, "normalized": normalized,
                "dimension_values": dimension_values,
            }

    def test_original_byte_extracts_match_independently_pinned_distribution_slices(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                raw = case["fixture"].read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), PINNED[agency]["sha256"])
                self.assertEqual(raw, (case["out"] / "original-agency.csv").read_bytes())
                self.assertEqual(case["provenance"]["subset_sha256"], PINNED[agency]["sha256"])
                self.assertEqual(case["provenance"]["source_sha256"], source.SOURCE_SHA256)
                self.assertEqual(case["manifest"]["original_selection_sha256"], PINNED[agency]["sha256"])
                self.assertEqual(len(raw), case["provenance"]["subset_bytes"])
                self.assertEqual(len(case["originals"]), PINNED[agency]["rows"])

    def test_native_source_intake_preserves_windows1252_bytes_and_admitted_mime(self):
        # Stop at the real driver's intake boundary. This checks its request,
        # not a simulated migration result; the separate native workload must
        # still prove that Docket accepts and retains the source.
        class IntakeObserved(Exception):
            pass

        with tempfile.TemporaryDirectory() as directory:
            fixture = self.cases["31500"]["fixture"]
            output = Path(directory) / "replay"
            recovery = replay.ReplayRecovery(output, fixture, "31500", Path(sys.executable),
                                             Path(sys.executable), resume=False)
            self.addCleanup(recovery.close)
            manifest = recovery.manifest
            observed = {}

            def capture(path, kind="Spreadsheet", mime="text/csv"):
                observed.update(path=path, kind=kind, mime=mime, raw=path.read_bytes())
                raise IntakeObserved

            info = {"book_id": "a" * 32, "base_unit": "USD", "calendar": "monthly", "entities": []}
            with mock.patch.object(replay.Native, "call", return_value={"data": info}), \
                    mock.patch.object(replay.Native, "register_dimension", return_value={}), \
                    mock.patch.object(replay.Native, "document", side_effect=capture):
                with self.assertRaises(IntakeObserved):
                    replay.run_native(Path(sys.executable), Path(sys.executable), output, manifest, recovery=recovery)
            self.assertEqual(observed["path"], output / "original-agency.csv")
            self.assertEqual(observed["raw"], fixture.read_bytes())
            self.assertEqual(hashlib.sha256(observed["raw"]).hexdigest(), PINNED["31500"]["sha256"])
            # Independently check both the native printable-token restriction
            # and MIME parameter semantics. Dropping the charset would also fail.
            self.assertTrue(observed["mime"] and all(33 <= ord(c) <= 126 for c in observed["mime"]))
            media = Message()
            media["Content-Type"] = observed["mime"]
            self.assertEqual(media.get_content_type(), "text/csv")
            self.assertEqual(media.get_content_charset(), "windows-1252")
            self.assertEqual(observed["raw"].decode(media.get_content_charset()),
                             observed["raw"].decode(source.SOURCE_ENCODING))
            self.assertEqual(manifest["source_encoding"], "cp1252")
            self.assertEqual(manifest["normalized_encoding"], "utf-8")
            self.assertEqual(manifest["original_selection_mime"], observed["mime"])

    def test_every_original_record_is_accounted_for_once_including_zeros(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                manifest, original = case["manifest"], case["source_rows"]
                mapped = [row["source_record"] for row in manifest["row_mapping"]]
                expected_zeros = sorted(n for n, r in original.items() if cents(r[source.AMOUNT_COLUMN]) == 0)
                self.assertEqual(len(set(mapped)), len(mapped))
                self.assertEqual(manifest["zero_rows"], expected_zeros)
                self.assertEqual(len(expected_zeros), PINNED[agency]["zero_rows"])
                self.assertFalse(set(mapped) & set(expected_zeros))
                self.assertEqual(set(mapped) | set(expected_zeros), set(original))
                self.assertEqual(manifest["source_rows"], PINNED[agency]["rows"])
                self.assertEqual(manifest["monetary_rows"], PINNED[agency]["rows"] - PINNED[agency]["zero_rows"])
                normalized_ordinals = [int(row["source_record"]) for _, row in case["normalized"]]
                self.assertEqual(sorted(normalized_ordinals), sorted(mapped))

    def test_each_normalized_leg_preserves_original_account_sign_amount_and_all_fields(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                expected_columns = {f"original_{name}" for name in source.HEADERS}
                mapping = {row["source_record"]: row for row in case["manifest"]["row_mapping"]}
                for run, normalized in case["normalized"]:
                    ordinal = int(normalized["source_record"])
                    original = case["source_rows"][ordinal]
                    self.assertEqual({k for k in normalized if k.startswith("original_")}, expected_columns)
                    restored = {name: normalized[f"original_{name}"] for name in source.HEADERS}
                    self.assertEqual(restored, original, f"agency {agency}, source record {ordinal}")
                    expected = cents(original[source.AMOUNT_COLUMN])
                    self.assertNotEqual(expected, 0)
                    self.assertEqual(cents(normalized["signed_amount"]), expected)
                    self.assertEqual(normalized["account_code"], original["ACCOUNT"])
                    self.assertEqual(normalized["effective_date"], DATES[original["ACCOUNTING_PERIOD"]])
                    self.assertEqual(mapping[ordinal]["cents"], expected)
                    self.assertEqual(mapping[ordinal]["account"], original["ACCOUNT"])
                    self.assertEqual(mapping[ordinal]["entry_id"], normalized["entry_id"])
                    self.assertEqual(mapping[ordinal]["run"], run["name"])
                    expected_id = ":".join([
                        "OK", agency, original["FISCAL_YEAR"], original["ACCOUNTING_PERIOD"],
                        original["LEDGER"], original["FUND_CODE"], original["CLASS_FLD"],
                    ])
                    self.assertEqual(normalized["entry_id"], expected_id)

    def test_every_natural_group_balances_and_no_row_is_split_into_synthetic_legs(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                groups = defaultdict(list)
                for run, row in case["normalized"]:
                    groups[row["entry_id"]].append(row)
                for entry_id, rows in groups.items():
                    self.assertGreaterEqual(len(rows), 2, entry_id)
                    self.assertEqual(sum(cents(r["signed_amount"]) for r in rows), 0, entry_id)
                    matching = [r for r in case["manifest"]["row_mapping"] if r["entry_id"] == entry_id]
                    self.assertEqual([r["leg"] for r in matching], list(range(1, len(rows) + 1)))
                declared = [entry_id for run in case["manifest"]["runs"] for entry_id in run["entry_ids"]]
                self.assertEqual(sorted(declared), sorted(groups))
                for run in case["manifest"]["runs"]:
                    self.assertEqual(hashlib.sha256((case["out"] / run["source"]).read_bytes()).hexdigest(), run["sha256"])

    def test_period_gross_totals_equal_independent_pinned_source_observations(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                gross = defaultdict(lambda: {"positive": 0, "negative": 0})
                for _, row in case["normalized"]:
                    period = row["original_ACCOUNTING_PERIOD"]
                    amount = cents(row["signed_amount"])
                    gross[period]["positive" if amount > 0 else "negative"] += amount
                for observed in case["provenance"]["periods"]:
                    period = observed["period"]
                    expected = PINNED[agency]["positive_cents"][period]
                    self.assertEqual(gross[period]["positive"], expected)
                    self.assertEqual(gross[period]["negative"], -expected)
                    self.assertEqual(cents(observed["positive"]), expected)
                    self.assertEqual(cents(observed["negative"]), -expected)

    def test_each_account_period_oracle_matches_independent_provenance(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                expected = {p: {} for p in replay.PERIODS}
                for row in case["provenance"]["account_totals"]:
                    expected[f"FY2024-P{row['period']}"][row["account"]] = cents(row["net"])
                self.assertEqual(case["manifest"]["activity_cents"], expected)
                for run in case["manifest"]["runs"]:
                    actual = {p: defaultdict(int) for p in replay.PERIODS}
                    for current_run, row in case["normalized"]:
                        if current_run["name"] == run["name"]:
                            period = f"FY2024-P{row['original_ACCOUNTING_PERIOD']}"
                            actual[period][row["account_code"]] += cents(row["signed_amount"])
                    self.assertEqual(run["activity_cents"], {p: dict(v) for p, v in actual.items()})

    def test_gross_oracle_matches_decimal_fold_of_every_original_account_and_period(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                expected = {period: defaultdict(int) for period in replay.PERIODS}
                for row in case["originals"]:
                    value = cents(row[source.AMOUNT_COLUMN])
                    period = f"FY2024-P{row['ACCOUNTING_PERIOD']}"
                    side = "credit" if value < 0 else "debit"
                    expected[period][f"{row['ACCOUNT']}:{side}"] += abs(value)
                expected = {period: dict(cells) for period, cells in expected.items()}
                self.assertEqual(case["manifest"]["activity_gross_cents"], expected)
                rows = [{"fields": row} for row in case["originals"]]
                self.assertEqual(replay.gross_oracle(rows), expected)
                for period, cells in expected.items():
                    debit = sum(value for key, value in cells.items() if key.endswith(":debit"))
                    credit = sum(value for key, value in cells.items() if key.endswith(":credit"))
                    self.assertEqual(debit, PINNED[agency]["positive_cents"][period[-2:]])
                    self.assertEqual(credit, debit)

    def test_native_leg_assertion_accepts_exact_original_rows_for_every_complete_fixture(self):
        for agency, case in self.cases.items():
            for run in case["manifest"]["runs"]:
                with self.subTest(agency=agency, run=run["name"]):
                    replay.verify_prepared_legs(case["manifest"], run, native_package(case, run), case["dimension_values"])

    def test_native_leg_assertion_rejects_same_account_opposing_mutations_that_preserve_net(self):
        case = self.cases["31500"]
        run = next(run for run in case["manifest"]["runs"] if run["key"][2] == "8315A")
        package = native_package(case, run)
        before = deepcopy(package)
        legs = package["chunks"][0]["legs"]
        debit = next(leg for leg in legs if leg["account"] == "101000" and leg["side"] == "debit")
        credit = next(leg for leg in legs if leg["account"] == "101000" and leg["side"] == "credit")
        for leg in (debit, credit):
            amount = Decimal(leg["amount"].removesuffix(" USD")) + Decimal("0.01")
            leg["amount"] = f"{amount:.2f} USD"

        def net_by_account(current):
            result = defaultdict(int)
            for chunk in current["chunks"]:
                for leg in chunk["legs"]:
                    amount = cents(leg["amount"].removesuffix(" USD"))
                    result[leg["account"]] += amount if leg["side"] == "debit" else -amount
            return dict(result)

        self.assertEqual(net_by_account(package), net_by_account(before))
        self.assertEqual(package["row_count"], before["row_count"])
        with self.assertRaisesRegex(replay.ReplayError, "differs from original source record"):
            replay.verify_prepared_legs(case["manifest"], run, package, case["dimension_values"])

    def test_native_leg_assertion_rejects_substitution_drop_duplicate_and_reorder(self):
        case = self.cases["31500"]
        run = case["manifest"]["runs"][0]
        original = native_package(case, run)
        for mutation in ("account", "side", "drop", "duplicate", "swap"):
            with self.subTest(mutation=mutation):
                package = deepcopy(original)
                chunk = package["chunks"][0]
                legs = chunk["legs"]
                if mutation == "account":
                    legs[0]["account"] = next(leg["account"] for leg in legs
                                              if leg["account"] != legs[0]["account"])
                elif mutation == "side":
                    legs[0]["side"] = "credit" if legs[0]["side"] == "debit" else "debit"
                elif mutation == "drop":
                    legs.pop()
                    chunk["leg_count"] -= 1
                elif mutation == "duplicate":
                    legs[1] = deepcopy(legs[0])
                    legs[1]["index"] = 1
                else:
                    legs[0], legs[1] = legs[1], legs[0]
                    # Keep native indices consistent, so this actually tests
                    # original row order rather than an invalid index alone.
                    legs[0]["index"], legs[1]["index"] = 0, 1
                with self.assertRaises(replay.ReplayError):
                    replay.verify_prepared_legs(case["manifest"], run, package, case["dimension_values"])

    def test_native_leg_assertion_rejects_wrong_scope_dates_and_counts(self):
        case = self.cases["31500"]
        run = case["manifest"]["runs"][0]
        original = native_package(case, run)
        changes = [
            ("effective_date", "2024-04-29"),
            ("document_date", "2024-04-29"),
            ("effective_period", "FY2024-P11"),
            ("counts_after_finalize", False),
            ("index", 1),
            ("leg_count", original["chunks"][0]["leg_count"] + 1),
        ]
        for field, changed in changes:
            with self.subTest(field=field):
                package = deepcopy(original)
                package["chunks"][0][field] = changed
                with self.assertRaises(replay.ReplayError):
                    replay.verify_prepared_legs(case["manifest"], run, package, case["dimension_values"])
        for field in ("row_count", "chunk_count"):
            with self.subTest(field=field):
                package = deepcopy(original)
                package[field] += 1
                with self.assertRaises(replay.ReplayError):
                    replay.verify_prepared_legs(case["manifest"], run, package, case["dimension_values"])
        package = deepcopy(original)
        package["chunks"].pop()
        with self.assertRaisesRegex(replay.ReplayError, "omitted a chunk"):
            replay.verify_prepared_legs(case["manifest"], run, package, case["dimension_values"])

    def test_every_department_account_month_matches_independent_decimal_source_fold(self):
        for agency, case in self.cases.items():
            with self.subTest(agency=agency):
                expected = {period: {} for period in replay.PERIODS}
                names = {}
                for row in case["originals"]:
                    department = row["DEPTID"] if row["DEPTID"].strip() else ""
                    if department:
                        names[department] = row["DEPTDESCR"]
                    period = f"FY2024-P{row['ACCOUNTING_PERIOD']}"
                    bucket = expected[period].setdefault(department, {
                        "rows": 0, "monetary_rows": 0, "account_nets": {}, "gross_cents": {},
                    })
                    amount = cents(row[source.AMOUNT_COLUMN])
                    account = row["ACCOUNT"]
                    side = "credit" if amount < 0 else "debit"
                    bucket["rows"] += 1
                    bucket["monetary_rows"] += int(amount != 0)
                    bucket["account_nets"][account] = bucket["account_nets"].get(account, 0) + amount
                    key = f"{account}:{side}"
                    bucket["gross_cents"][key] = bucket["gross_cents"].get(key, 0) + abs(amount)
                manifest = case["manifest"]
                self.assertEqual(manifest["department_activity"], expected)
                self.assertEqual(manifest["departments"], [{"code": code, "name": name} for code, name in sorted(names.items())])
                for mapped in manifest["row_mapping"]:
                    raw = case["source_rows"][mapped["source_record"]]["DEPTID"]
                    self.assertEqual(mapped["department"], raw if raw.strip() else None)
                for period, departments in expected.items():
                    net, gross = defaultdict(int), defaultdict(int)
                    for bucket in departments.values():
                        for account, value in bucket["account_nets"].items():
                            net[account] += value
                        for key, value in bucket["gross_cents"].items():
                            gross[key] += value
                    self.assertEqual(dict(net), manifest["activity_cents"][period])
                    self.assertEqual(dict(gross), manifest["activity_gross_cents"][period])
                mapping = tomllib.loads((case["out"] / "column_map.toml").read_text())
                self.assertEqual(mapping["dimension_columns"], {
                    "department": "original_DEPTID", "project": "original_PROJECT_ID",
                    "product": "original_PRODUCT", "fund": "original_FUND_CODE",
                })
        pension = self.cases["31500"]["manifest"]
        self.assertIn("0100001", {row["code"] for row in pension["departments"]})
        self.assertNotIn("100001", {row["code"] for row in pension["departments"]})
        self.assertEqual(len(self.cases["66000"]["manifest"]["departments"]), 8)
        # A department and untagged cash can legitimately be opposite sides.
        self.assertTrue(any(sum(bucket["account_nets"].values()) != 0
                            for period in pension["department_activity"].values()
                            for bucket in period.values()))

    def test_native_leg_assertion_rejects_dimension_only_changes_to_balanced_money(self):
        case = self.cases["31500"]
        run = next(run for run in case["manifest"]["runs"] if run["key"][2] == "8315A")
        original = native_package(case, run)
        source_legs = original["chunks"][0]["legs"]
        tagged = next(i for i, leg in enumerate(source_legs) if any(v["dimension"] == 3 for v in leg["dimensions"]))
        untagged = next(i for i, leg in enumerate(source_legs) if not any(v["dimension"] == 3 for v in leg["dimensions"]))
        for mutation in ("substitute", "drop", "invent_for_blank", "wrong_kind"):
            with self.subTest(mutation=mutation):
                changed = deepcopy(original)
                legs = changed["chunks"][0]["legs"]
                if mutation == "substitute":
                    legs[tagged]["dimensions"][0]["value"] = "f" * 32
                elif mutation == "drop":
                    legs[tagged]["dimensions"] = [v for v in legs[tagged]["dimensions"] if v["dimension"] != 3]
                elif mutation == "invent_for_blank":
                    legs[untagged]["dimensions"] = deepcopy(legs[tagged]["dimensions"])
                else:
                    legs[tagged]["dimensions"][0]["dimension"] += 1
                self.assertEqual([(r["account"], r["side"], r["amount"]) for r in source_legs],
                                 [(r["account"], r["side"], r["amount"]) for r in legs])
                with self.assertRaisesRegex(replay.ReplayError, "differs from original source record"):
                    replay.verify_prepared_legs(case["manifest"], run, changed, case["dimension_values"])

    def test_every_fund_product_project_cell_matches_the_original_decimal_fold(self):
        for agency, case in self.cases.items():
            for kind, (column, label, _) in SOURCE_DIMENSIONS.items():
                with self.subTest(agency=agency, kind=kind):
                    expected = {period: {} for period in replay.PERIODS}
                    names = {}
                    for row in case["originals"]:
                        code = row[column] if row[column].strip() else ""
                        if code:
                            names[code] = row[label] if row[label].strip() else f"OMES {kind} {code}"
                        period = f"FY2024-P{row['ACCOUNTING_PERIOD']}"
                        bucket = expected[period].setdefault(code, {
                            "rows": 0, "monetary_rows": 0, "account_nets": {}, "gross_cents": {},
                        })
                        amount = cents(row[source.AMOUNT_COLUMN])
                        account = row["ACCOUNT"]
                        side = "credit" if amount < 0 else "debit"
                        bucket["rows"] += 1
                        bucket["monetary_rows"] += int(amount != 0)
                        bucket["account_nets"][account] = bucket["account_nets"].get(account, 0) + amount
                        key = f"{account}:{side}"
                        bucket["gross_cents"][key] = bucket["gross_cents"].get(key, 0) + abs(amount)
                    manifest = case["manifest"]
                    self.assertEqual(manifest["dimension_activity"][kind], expected)
                    self.assertEqual(manifest["dimensions"][kind], [
                        {"code": code, "name": name} for code, name in sorted(names.items())])
                    for mapped in manifest["row_mapping"]:
                        raw = case["source_rows"][mapped["source_record"]][column]
                        self.assertEqual(mapped["dimensions"].get(kind), raw if raw.strip() else None)
                    for period, groups in expected.items():
                        net, gross = defaultdict(int), defaultdict(int)
                        for bucket in groups.values():
                            for account, amount in bucket["account_nets"].items():
                                net[account] += amount
                            for account_side, amount in bucket["gross_cents"].items():
                                gross[account_side] += amount
                        self.assertEqual(dict(net), manifest["activity_cents"][period])
                        self.assertEqual(dict(gross), manifest["activity_gross_cents"][period])
        university = self.cases["66000"]["manifest"]
        self.assertEqual([v["code"] for v in university["dimensions"]["product"]],
                         [f"{n:02}" for n in range(1, 10)])
        self.assertEqual(university["dimensions"]["project"], [])
        self.assertEqual(university["dimensions"]["fund"][0]["code"], "9000")
        self.assertNotIn("class_funding", university["dimensions"])
        self.assertNotIn("segment", university["dimensions"])

    def test_fund_and_product_changes_fail_with_department_money_and_row_order_unchanged(self):
        case = self.cases["66000"]
        for kind, dimension_id in (("fund", 7), ("product", 5)):
            run = next(run for run in case["manifest"]["runs"]
                       if any(kind in row["dimensions"] for row in case["manifest"]["row_mapping"]
                              if row["run"] == run["name"]))
            for mutation in ("substitute", "drop", "wrong_kind"):
                with self.subTest(kind=kind, mutation=mutation):
                    original = native_package(case, run)
                    changed = deepcopy(original)
                    leg = next(leg for chunk in changed["chunks"] for leg in chunk["legs"]
                               if any(value["dimension"] == dimension_id for value in leg["dimensions"]))
                    value = next(value for value in leg["dimensions"] if value["dimension"] == dimension_id)
                    if mutation == "drop":
                        leg["dimensions"].remove(value)
                    elif mutation == "substitute":
                        value["value"] = "f" * 32
                    else:
                        value["dimension"] += 1
                    self.assertEqual([[{k: v for k, v in leg.items() if k != "dimensions"}
                                       for leg in chunk["legs"]] for chunk in original["chunks"]],
                                     [[{k: v for k, v in leg.items() if k != "dimensions"}
                                       for leg in chunk["legs"]] for chunk in changed["chunks"]])
                    with self.assertRaisesRegex(replay.ReplayError, "differs from original source record"):
                        replay.verify_prepared_legs(case["manifest"], run, changed, case["dimension_values"])
                    for format_name in ("csv-gl", "ads"):
                        def change(rows):
                            target = next(row for row in rows if any(
                                tag.startswith(f"{dimension_id}:") for tag in row[13].split(";")))
                            tags = target[13].split(";")
                            tag = next(tag for tag in tags if tag.startswith(f"{dimension_id}:"))
                            if mutation == "drop":
                                tags.remove(tag)
                            else:
                                replacement = (f"{dimension_id}:" + "f" * 32 if mutation == "substitute"
                                               else f"{dimension_id + 1}:{tag.split(':')[1]}")
                                tags[tags.index(tag)] = replacement
                            target[13] = ";".join(tags)
                        path = Path(self.directory.name) / "kind-tampered" / kind / mutation / format_name / "GL_Detail.txt"
                        identities = write_export_fixture(case, path, format_name, change)
                        with self.assertRaisesRegex(replay.ReplayError, "changed dimension attribution"):
                            replay.verify_exported_legs(case["manifest"], identities,
                                                       case["dimension_values"], path, format_name)

    def test_project_mapping_retains_declared_codes_and_refuses_conflicting_source_names(self):
        # The pinned agencies have no projects. These are explicit boundary
        # probes on source-shaped records, not claims about the real corpus.
        rows = [{"fields": {**self.cases["66000"]["originals"][0],
                            "PROJECT_ID": "0001-A", "PROJDESCR": "Published project label"}}]
        self.assertEqual(replay.dimension_specs(rows, "project"), [
            {"code": "0001-A", "name": "Published project label"}])
        changed = deepcopy(rows[0])
        changed["fields"]["PROJDESCR"] = "Conflicting label"
        with self.assertRaisesRegex(replay.ReplayError, "conflicting source descriptions"):
            replay.dimension_specs([*rows, changed], "project")
        for value in (" 0001-A", "0001-A ", "0001 A"):
            with self.subTest(value=value), self.assertRaises(replay.ReplayError):
                replay.dimension_code(value, "project")
        self.assertIsNone(replay.dimension_code("   ", "project"))
        with self.assertRaisesRegex(replay.ReplayError, "no declared native mapping"):
            replay.dimension_code("8315A", "class_funding")

    def test_export_oracles_match_every_original_agency_row_in_csv_and_ads(self):
        for agency, case in self.cases.items():
            for format_name in ("csv-gl", "ads"):
                with self.subTest(agency=agency, format=format_name):
                    path = Path(self.directory.name) / "exports" / agency / format_name / "GL_Detail.txt"
                    identities = write_export_fixture(case, path, format_name)
                    checked = replay.verify_exported_legs(
                        case["manifest"], identities, case["dimension_values"], path, format_name)
                    source_rows = [r for r in case["originals"] if cents(r[source.AMOUNT_COLUMN])]
                    tagged = sum(any(r[column].strip() for column, _, _ in SOURCE_DIMENSIONS.values())
                                 for r in source_rows)
                    self.assertEqual(checked, {
                        "format": format_name, "rows": len(source_rows), "tagged_rows": tagged,
                        "untagged_rows": len(source_rows) - tagged,
                        "dimension_encoding": "fa-dimension-ids-v1",
                    })

    def test_export_oracles_refuse_dimension_only_changes_with_every_amount_unchanged(self):
        case = self.cases["31500"]
        for format_name in ("csv-gl", "ads"):
            for mutation in ("substitute", "drop", "invent_for_blank", "wrong_kind"):
                with self.subTest(format=format_name, mutation=mutation):
                    def change(rows):
                        original_money = [row[:13] for row in rows]
                        tagged = next(row for row in rows if row[13].startswith("3:"))
                        untagged = next(row for row in rows if not row[13].startswith("3:"))
                        first, *other = tagged[13].split(";")
                        kind, value = first.split(":")
                        if mutation == "substitute":
                            tagged[13] = ";".join([f"{kind}:{int(value, 16) ^ 1:032x}", *other])
                        elif mutation == "drop":
                            tagged[13] = ";".join(other)
                        elif mutation == "invent_for_blank":
                            untagged[13] = tagged[13]
                        else:
                            tagged[13] = ";".join([f"{int(kind) + 1}:{value}", *other])
                        self.assertEqual([row[:13] for row in rows], original_money)
                    path = Path(self.directory.name) / "mutated-exports" / format_name / mutation / "GL_Detail.txt"
                    identities = write_export_fixture(case, path, format_name, change)
                    with self.assertRaisesRegex(replay.ReplayError, "changed dimension attribution"):
                        replay.verify_exported_legs(
                            case["manifest"], identities, case["dimension_values"], path, format_name)

    def test_export_oracles_refuse_lost_duplicate_reordered_and_monetarily_changed_legs(self):
        case = self.cases["31500"]
        for format_name in ("csv-gl", "ads"):
            for mutation in ("omit", "duplicate", "reorder", "amount"):
                with self.subTest(format=format_name, mutation=mutation):
                    def change(rows):
                        if mutation == "omit":
                            rows.pop()
                        elif mutation == "duplicate":
                            rows.append(list(rows[-1]))
                        elif mutation == "reorder":
                            self.assertEqual(rows[0][0], rows[1][0])
                            rows[0], rows[1] = rows[1], rows[0]
                        else:
                            rows[0][7] = f"{Decimal(rows[0][7]) + Decimal('0.01'):.2f}"
                    path = Path(self.directory.name) / "changed-exports" / format_name / mutation / "GL_Detail.txt"
                    identities = write_export_fixture(case, path, format_name, change)
                    with self.assertRaises(replay.ReplayError):
                        replay.verify_exported_legs(
                            case["manifest"], identities, case["dimension_values"], path, format_name)

    def test_export_oracles_require_explicit_dimension_metadata_and_complete_schema(self):
        case = self.cases["31500"]
        for format_name in ("csv-gl", "ads"):
            for mutation in ("marker", "column"):
                with self.subTest(format=format_name, mutation=mutation):
                    path = Path(self.directory.name) / "downgraded-exports" / format_name / mutation / "GL_Detail.txt"
                    identities = write_export_fixture(case, path, format_name)
                    if mutation == "marker" and format_name == "ads":
                        certificate = path.parent / "ADS_Coordinate_Certificate.toml"
                        certificate.write_text('schema_version = 1\nformat = "aicpa_ads_gl_v3"\n', encoding="utf-8")
                    elif mutation == "marker":
                        path.write_text(path.read_text(encoding="utf-8").replace(
                            "|dimension_encoding=fa-dimension-ids-v1", "", 1), encoding="utf-8")
                    else:
                        column = ",dimension_set_v1\n" if format_name == "csv-gl" else "|FA_Dimension_Set_V1\n"
                        path.write_text(path.read_text(encoding="utf-8").replace(column, "\n", 1), encoding="utf-8")
                    with self.assertRaises(replay.ReplayError):
                        replay.verify_exported_legs(
                            case["manifest"], identities, case["dimension_values"], path, format_name)

    def test_chartfields_remain_distinct_and_codes_are_not_numeric_coercions(self):
        case = self.cases["66000"]
        for column, expected_count in [("CLASS_FLD", 9), ("DEPTID", 9), ("PRODUCT", 10), ("CHARTFIELD1", 11)]:
            originals = {r[column] for r in case["originals"]}
            retained = {r[f"original_{column}"] for _, r in case["normalized"]}
            retained |= {case["source_rows"][i][column] for i in case["manifest"]["zero_rows"]}
            self.assertEqual(len(originals), expected_count)
            self.assertEqual(retained, originals)
        self.assertIn("8315A", {r["original_CLASS_FLD"] for _, r in self.cases["31500"]["normalized"]})
        for agency, case in self.cases.items():
            chart = json.loads((case["out"] / "chart.json").read_text())["accounts"]
            self.assertEqual(len(chart), PINNED[agency]["accounts"])
            self.assertEqual({r["code"] for r in chart}, {r["ACCOUNT"] for r in case["originals"]})
            self.assertTrue(all(isinstance(r["code"], str) and len(r["code"]) == 6 for r in chart))


class ReplayRefusalTests(unittest.TestCase):
    def test_grouped_staging_checks_all_receipts_and_finalized_retry_identity(self):
        package = {"package_oid": "package", "chunks": [
            {"entry_vid": "first", "proposal_digest": "reviewed-first"},
            {"entry_vid": "second", "proposal_digest": "reviewed-second"},
        ]}
        good = {"event": "migration_import_group_staged", "data": {
            "package_oid": "package", "run_vid": "run", "atomic": False,
            "selected_count": 2, "completed_count": 2, "recorded_count": 2, "chunk_count": 2,
            "run_state": "Open", "ready_to_finalize": True,
            "chunks": [{"chunk_index": index, **chunk, "recorded_at": 30 + index,
                        "already_recorded": False} for index, chunk in enumerate(package["chunks"])],
        }}
        self.assertEqual(len(replay.verify_staged_group(good, package, "run")), 2)
        for mutate in [
            lambda data: data.update(atomic=True),
            lambda data: data.update(run_vid="different-run"),
            lambda data: data.update(recorded_count=1),
            lambda data: data["chunks"].reverse(),
            lambda data: data["chunks"][1].update(proposal_digest="not-approved"),
            lambda data: data["chunks"][1].update(recorded_at=30),
            lambda data: data["chunks"][1].update(already_recorded=True),
        ]:
            wrong = deepcopy(good)
            mutate(wrong["data"])
            with self.assertRaises(replay.ReplayError):
                replay.verify_staged_group(wrong, package, "run")
        retried = deepcopy(good)
        retried["data"].update(run_state="Finalized", ready_to_finalize=False)
        for receipt in retried["data"]["chunks"]:
            receipt["already_recorded"] = True
        result = replay.verify_staged_group(retried, package, "run", retry=True)
        self.assertEqual([row["recorded_at"] for row in result], [30, 31])

    def test_source_attachment_requires_every_ordered_native_receipt(self):
        staged = [{"entry_vid": digit * 32, "recorded_at": sequence}
                  for digit, sequence in (("1", 10), ("2", 11))]
        citations = {("a" * 64, "c" * 64, "Source"), ("b" * 64, "d" * 64, "Source")}
        book, principal = "3" * 32, "operator"
        events = [{
            "event": "evidence_attached", "book": book, "authority": {"principal": principal},
            "coordinate": {"branch": "trunk", "known_at": 12 + index},
            "data": {"entry": target["entry_vid"], "entry_digest": "6" * 64, "body_digest": "7" * 64,
                     "supplement_vid": str(8 + index) * 32, "recorded_at": 12 + index,
                     "already_recorded": False, "documents": [
                         {"document_oid": oid, "doc_commit": commit, "role": role}
                         for oid, commit, role in sorted(citations)
                     ]},
        } for index, target in enumerate(staged)]

        def verify(values, *, recovering=False):
            replay.verify_source_attachment_group(values, staged, citations, book_id=book,
                                                  principal=principal, recovering=recovering)

        verify(events)
        changes = {
            "missing": lambda values: values.pop(),
            "reordered": lambda values: values.reverse(),
            "wrong book": lambda values: values[0].update(book="4" * 32),
            "wrong principal": lambda values: values[0]["authority"].update(principal="someone-else"),
            "reused supplement": lambda values: values[1]["data"].update(supplement_vid="8" * 32),
            "sequence before staged Entry": lambda values: values[1]["data"].update(recorded_at=10),
            "future publication": lambda values: values[1]["data"].update(recorded_at=14),
            "wrong original bytes": lambda values: values[0]["data"]["documents"][0].update(doc_commit="e" * 64),
            "wrong citation role": lambda values: values[0]["data"]["documents"][0].update(role="Support"),
        }
        for label, change in changes.items():
            with self.subTest(label):
                wrong = deepcopy(events)
                change(wrong)
                with self.assertRaises(replay.ReplayError):
                    verify(wrong)
        resumed = deepcopy(events)
        resumed[0]["data"]["already_recorded"] = True
        with self.assertRaisesRegex(replay.ReplayError, "fresh source attachment returned an existing supplement"):
            verify(resumed)
        verify(resumed, recovering=True)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_modified_source_and_self_supplied_manifest_cannot_replace_committed_pin(self):
        fixture = replay.FIXTURES / "omes-fy2024-q4-31500.csv"
        changed = self.root / fixture.name
        changed.write_bytes(fixture.read_bytes() + b"\r\n")
        # An attacker-provided adjacent sidecar claims the changed bytes are
        # authentic. input_provenance must consult the committed pin instead.
        adjacent = json.loads(fixture.with_suffix(".json").read_text())
        adjacent["subset_sha256"] = hashlib.sha256(changed.read_bytes()).hexdigest()
        adjacent["subset_bytes"] = changed.stat().st_size
        changed.with_suffix(".json").write_text(json.dumps(adjacent))
        output = self.root / "prepared"
        with self.assertRaisesRegex(replay.ReplayError, "SHA-256 differs"):
            replay.normalize(changed, "31500", output)
        self.assertFalse(output.exists())

    def test_wrong_agency_cannot_be_claimed_for_an_authentic_fixture(self):
        fixture = replay.FIXTURES / "omes-fy2024-q4-31500.csv"
        with self.assertRaises(replay.ReplayError):
            replay.normalize(fixture, "66000", self.root / "prepared")

    def test_existing_run_is_unchanged_on_prepare_or_run_refusal(self):
        output = self.root / "previous-success"
        output.mkdir()
        (output / "report.json").write_bytes(b'{"status":"PASS"}\n')
        (output / "retained-evidence.bin").write_bytes(b"the original proof bytes")
        before = {p.name: p.read_bytes() for p in output.iterdir()}
        for action in ("prepare", "run"):
            argv = [action, "--agency", "31500", "--out", str(output)]
            if action == "run":
                argv += ["--fa", sys.executable, "--fa-verify", sys.executable]
            with self.subTest(action=action), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with mock.patch.object(replay, "run_native") as native:
                    self.assertNotEqual(replay.main(argv), 0)
                    native.assert_not_called()
            self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()}, before)

    def test_native_documents_use_agent_provenance_and_distinct_local_review(self):
        # These are boundary contract tests, not a claim that native admission
        # ran. Both genuine bytes and driver-created workpapers use the honest
        # upload grade; Generated requires a receipt the uploader cannot claim.
        native = replay.Native(Path(sys.executable), Path(sys.executable), self.root)
        oid = "a" * 64
        added = {"event": "document", "data": {
            "oid": oid, "grade": "AgentUpload", "self_sourced": True,
            "doc_commit": "c" * 64, "recorded_at": 1,
        }}
        reviewed = {"event": "attestation_recorded", "data": {
            "claim": "Reviewed", "subject": oid, "attestation_vid": "b" * 32,
            "recorded_at": 2,
        }}
        for filename, kind, mime in (
            ("original-agency.csv", "Spreadsheet", "text/csv;charset=windows-1252"),
            ("manifest.json", "Workpaper", "application/json"),
        ):
            with self.subTest(filename=filename), mock.patch.object(
                    native, "call", side_effect=[added, reviewed]) as call:
                path = self.root / filename
                self.assertEqual(native.document(path, kind, mime), oid)
                self.assertEqual(call.call_args_list, [
                    mock.call("document", "add", path, "--kind", kind, "--mime", mime,
                              "--grade", "AgentUpload", "--as", "public-data-source-uploader"),
                    mock.call("document", "attest", "review", "--document", oid,
                              "--as", "public-data-source-reviewer", "--grant", "approve"),
                ])

    def test_native_documents_refuse_misgraded_receipts_before_review(self):
        native = object.__new__(replay.Native)
        for grade, self_sourced in (("HumanUpload", False), ("Generated", True),
                                    ("AgentUpload", False), ("AgentUpload", None)):
            added = {"event": "document", "data": {
                "oid": "a" * 64, "grade": grade, "self_sourced": self_sourced,
            }}
            with self.subTest(grade=grade, self_sourced=self_sourced), mock.patch.object(
                    native, "call", return_value=added) as call:
                with self.assertRaisesRegex(replay.ReplayError, "self-sourced AgentUpload provenance"):
                    native.document(self.root / "source.csv")
                self.assertEqual(call.call_count, 1)

    def test_native_documents_refuse_unbound_or_failed_reviews(self):
        native = object.__new__(replay.Native)
        oid = "a" * 64
        added = {"event": "document", "data": {
            "oid": oid, "grade": "AgentUpload", "self_sourced": True,
        }}
        for claim, subject in (("Reviewed", "b" * 64), ("RegisterEquals", oid)):
            reviewed = {"event": "attestation_recorded", "data": {"claim": claim, "subject": subject}}
            with self.subTest(claim=claim, subject=subject), mock.patch.object(
                    native, "call", side_effect=[added, reviewed]):
                with self.assertRaisesRegex(replay.ReplayError, "did not attest the retained document"):
                    native.document(self.root / "source.csv")
        with mock.patch.object(native, "call", side_effect=[added, replay.ReplayError("native review refused")]):
            with self.assertRaisesRegex(replay.ReplayError, "native review refused"):
                native.document(self.root / "source.csv")

    def test_amount_comparison_rejects_cent_change_missing_or_extraneous_nonzero_cell(self):
        expected = {"101000": 123456, "431000": -123456}
        replay.same_cells(dict(expected), expected, "unchanged")
        for actual in [
            {"101000": 123457, "431000": -123456},
            {"101000": 123456},
            {**expected, "999999": 1},
            {"101000": 123455, "431000": -123455},
        ]:
            with self.subTest(actual=actual), self.assertRaisesRegex(replay.ReplayError, "account-cell mismatch"):
                replay.same_cells(actual, expected, "mutated")
        # Zero suppression in a sparse native TB is not a monetary difference.
        replay.same_cells({**expected, "511000": 0}, expected, "sparse zeros")

    def test_native_tb_gross_assertion_catches_canceling_changes_hidden_by_net(self):
        native = object.__new__(replay.Native)
        expected_gross = {"101000:debit": 10000, "101000:credit": 10000}
        row = {"code": "101000", "debits": "100.00 USD", "credits": "100.00 USD", "net": "0.00 USD"}
        with mock.patch.object(native, "call", return_value={"data": {"rows": [row]}}):
            self.assertEqual(native.tb("FY2024-P10", expected_gross=expected_gross), {"101000": 0})
        row.update(debits="100.01 USD", credits="100.01 USD")
        with mock.patch.object(native, "call", return_value={"data": {"rows": [row]}}):
            # An unchanged net cannot hide a change in either gross side.
            self.assertEqual(native.tb("FY2024-P10"), {"101000": 0})
            with self.assertRaisesRegex(replay.ReplayError, "gross debit/credit activity"):
                native.tb("FY2024-P10", expected_gross=expected_gross)

    def test_native_document_preserves_automated_custody_and_binds_its_fixture_review(self):
        native = replay.Native(Path(sys.executable), Path(sys.executable), self.root)
        oid = "ab" * 32
        added = {"oid": oid, "grade": "AgentUpload", "self_sourced": True,
                 "doc_commit": "cd" * 32, "recorded_at": 1}
        reviewed = {"claim": "Reviewed", "subject": oid,
                    "attestation_vid": "ef" * 16, "recorded_at": 2}
        with mock.patch.object(native, "call", side_effect=[
                {"event": "document", "data": added},
                {"event": "attestation_recorded", "data": reviewed}]) as call:
            self.assertEqual(native.document(self.root / "source.csv"), oid)
            self.assertEqual(call.call_args_list[0].args, (
                "document", "add", self.root / "source.csv", "--kind", "Spreadsheet",
                "--mime", "text/csv", "--grade", "AgentUpload", "--as", "public-data-source-uploader",
            ))
            self.assertEqual(call.call_args_list[1].args, (
                "document", "attest", "review", "--document", oid,
                "--as", "public-data-source-reviewer", "--grant", "approve",
            ))
        self.assertEqual(native.document_custody, [{
            "file": "source.csv", "oid": oid, "doc_commit": added["doc_commit"],
            "intake_grade": "AgentUpload", "self_sourced": True, "intake_recorded_at": 1,
            "review_principal": "public-data-source-reviewer", "review_claim": "Reviewed",
            "review_attestation_vid": reviewed["attestation_vid"], "review_recorded_at": 2,
        }])
        for grade, self_sourced in [("HumanUpload", False), ("AgentUpload", False)]:
            with self.subTest(grade=grade, self_sourced=self_sourced):
                wrong = dict(added, grade=grade, self_sourced=self_sourced)
                with mock.patch.object(native, "call", return_value={"event": "document", "data": wrong}) as call:
                    with self.assertRaisesRegex(replay.ReplayError, "self-sourced AgentUpload"):
                        native.document(self.root / "source.csv")
                    self.assertEqual(call.call_count, 1)
        for wrong in [dict(reviewed, subject="00" * 32), dict(reviewed, claim="Confirmed")]:
            with mock.patch.object(native, "call", side_effect=[
                    {"event": "document", "data": added},
                    {"event": "attestation_recorded", "data": wrong}]):
                with self.assertRaisesRegex(replay.ReplayError, "did not attest the retained document"):
                    native.document(self.root / "source.csv")
        self.assertEqual(len(native.document_custody), 1)

    def test_department_missing_values_leading_zeros_and_ambiguous_metadata(self):
        for value in ("", " ", "\t \r\n"):
            self.assertIsNone(replay.department_code(value))
        self.assertEqual(replay.department_code("0100001"), "0100001")
        for value in (" 0100001", "0100001 ", "01 001", "\x00", "é", "A" * 65, 100001):
            with self.subTest(value=value), self.assertRaises(replay.ReplayError):
                replay.department_code(value)
        rows = [{"fields": {"DEPTID": "0100001", "DEPTDESCR": "General Administration"}},
                {"fields": {"DEPTID": " ", "DEPTDESCR": ""}}]
        self.assertEqual(replay.department_specs(rows), [{"code": "0100001", "name": "General Administration"}])
        rows.append({"fields": {"DEPTID": "0100001", "DEPTDESCR": "Another department"}})
        with self.assertRaisesRegex(replay.ReplayError, "conflicting source descriptions"):
            replay.department_specs(rows)

    def test_department_oracle_retains_zero_net_nonzero_gross_and_unbalanced_slices(self):
        def row(code, amount):
            return {"fields": {"FISCAL_YEAR": "2024", "ACCOUNTING_PERIOD": "10", "DEPTID": code,
                               "ACCOUNT": "101000", source.AMOUNT_COLUMN: amount}}
        actual = replay.department_oracle([row("0100001", "100.00"), row("0100001", "-100.00"),
                                           row("0100001", "3.00"), row(" ", "-3.00"), row(" ", "0")])
        self.assertEqual(actual["FY2024-P10"]["0100001"], {
            "rows": 3, "monetary_rows": 3, "account_nets": {"101000": 300},
            "gross_cents": {"101000:debit": 10300, "101000:credit": 10000},
        })
        self.assertEqual(actual["FY2024-P10"][""]["account_nets"], {"101000": -300})
        self.assertEqual(actual["FY2024-P10"][""]["rows"], 2)
        canceling = replay.department_oracle([row("0100001", "100.00"), row("0100001", "-100.00")])
        self.assertEqual(canceling["FY2024-P10"]["0100001"]["account_nets"], {"101000": 0})
        self.assertEqual(canceling["FY2024-P10"]["0100001"]["gross_cents"],
                         {"101000:debit": 10000, "101000:credit": 10000})

    def test_native_department_registration_keeps_exact_codes_and_refuses_identity_aliases(self):
        native = object.__new__(replay.Native)
        specs = [{"code": "0100001", "name": "General Administration"}, {"code": "100001", "name": "Distinct code"}]
        responses = [{"data": {"value": {"dimension": "department", "code": spec["code"],
                       "dimension_id": 3, "vid": f"{index + 1:032x}"}}} for index, spec in enumerate(specs)]
        with mock.patch.object(native, "call", side_effect=responses) as call:
            values = native.register_departments(specs)
        self.assertEqual(set(values), {"0100001", "100001"})
        self.assertNotEqual(values["0100001"], values["100001"])
        self.assertEqual(call.call_args_list[0].args,
                         ("dimension", "add", "department", "0100001", "--name", "General Administration"))
        changed = deepcopy(responses)
        changed[1]["data"]["value"]["vid"] = changed[0]["data"]["value"]["vid"]
        with mock.patch.object(native, "call", side_effect=changed):
            with self.assertRaisesRegex(replay.ReplayError, "share a native value identity"):
                native.register_departments(specs)
        changed = deepcopy(responses)
        changed[0]["data"]["value"]["code"] = "100001"
        with mock.patch.object(native, "call", side_effect=changed):
            with self.assertRaisesRegex(replay.ReplayError, "changed source code"):
                native.register_departments(specs)

    def test_department_tb_checks_scope_and_both_gross_sides_even_when_net_is_zero(self):
        native = object.__new__(replay.Native)
        gross = {"101000:debit": 10000, "101000:credit": 10000}
        row = {"code": "101000", "debits": "100.00 USD", "credits": "100.00 USD", "net": "0.00 USD"}
        data = {"dimension": {"dimension": "department", "value": "0100001", "values": ["0100001"]}, "rows": [row]}
        with mock.patch.object(native, "call", return_value={"data": data}) as call:
            self.assertEqual(native.tb("FY2024-P10", department="0100001", expected_gross=gross), {"101000": 0})
            self.assertEqual(call.call_args.args, ("tb", "--period", "FY2024-P10", "--dimension", "department=0100001"))
        changed = deepcopy(data)
        changed["dimension"]["value"] = "100001"
        with mock.patch.object(native, "call", return_value={"data": changed}):
            with self.assertRaisesRegex(replay.ReplayError, "different department scope"):
                native.tb("FY2024-P10", department="0100001", expected_gross=gross)
        changed = deepcopy(data)
        changed["rows"] = []
        with mock.patch.object(native, "call", return_value={"data": changed}):
            with self.assertRaisesRegex(replay.ReplayError, "gross debit/credit activity"):
                native.tb("FY2024-P10", department="0100001", expected_gross=gross)

    def test_department_certificate_requires_exact_robot_replay_and_matching_scope(self):
        native = object.__new__(replay.Native)
        native.binary, native.book = Path("fa"), self.root / "book"
        oid = "a" * 64
        data = {"dimension": {"dimension": "department", "value": "0100001", "values": ["0100001"]},
                "rows": [{"code": "101000", "debits": "100.00 USD", "credits": "100.00 USD", "net": "0.00 USD"}]}
        report = {"event": "trial_balance", "certificate": oid, "data": data}
        certificate = {"event": "report_certificate", "data": {"oid": oid, "output_format": "fa:dimension-trial-balance:v1"}}
        first = json.dumps(report) + "\n"
        original = first + json.dumps(certificate) + "\n"
        gross = {"101000:debit": 10000, "101000:credit": 10000}
        with mock.patch.object(native, "execute_events", side_effect=[([report, certificate], original), ([report], first)]) as execute:
            self.assertEqual(native.certified_department_tb("FY2024-P12", "0100001", gross), ({"101000": 0}, oid))
            self.assertIn("department=0100001", execute.call_args_list[0].args[0])
            self.assertIn(f"C:{oid}", execute.call_args_list[1].args[0])
        # Parsed JSON is unchanged; changing its robot bytes still fails replay.
        with mock.patch.object(native, "execute_events", side_effect=[([report, certificate], original), ([report], " " + first)]):
            with self.assertRaisesRegex(replay.ReplayError, "exact robot report"):
                native.certified_department_tb("FY2024-P12", "0100001", gross)
        changed = deepcopy(certificate)
        changed["data"]["output_format"] = "fa:trial-balance:v1"
        with mock.patch.object(native, "execute_events", return_value=([report, changed], original)):
            with self.assertRaisesRegex(replay.ReplayError, "another report format"):
                native.certified_department_tb("FY2024-P12", "0100001", gross)

    def test_native_multi_event_reader_preserves_single_event_contract_and_failures(self):
        native = replay.Native(Path(sys.executable), Path(sys.executable), self.root)
        raw = '{"event":"trial_balance","data":{}}\n{"event":"report_certificate","data":{}}\n'
        result = replay.subprocess.CompletedProcess(["fa"], 0, stdout=raw, stderr="")
        with mock.patch.object(replay.subprocess, "run", return_value=result):
            events, observed = native.execute_events(native.command("tb", "--certify"))
            self.assertEqual(observed, raw)
            self.assertEqual([event["event"] for event in events], ["trial_balance", "report_certificate"])
            with self.assertRaisesRegex(replay.ReplayError, "one robot envelope"):
                native.execute(native.command("book", "info"))
        result = replay.subprocess.CompletedProcess(["fa"], 8, stdout=raw, stderr="verification failed")
        with mock.patch.object(replay.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(replay.ReplayError, "exited 8, expected 0"):
                native.execute_events(native.command("replay"))
        result = replay.subprocess.CompletedProcess(["fa"], 0, stdout='{"event":"trial_balance"}\nnot-json\n', stderr="")
        with mock.patch.object(replay.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(replay.ReplayError, "invalid native JSON"):
                native.execute_events(native.command("tb", "--certify"))

    def test_money_round_trip_above_binary_float_exact_integer_range(self):
        self.assertEqual(replay.money(2**53 + 1), "90071992547409.93")
        self.assertEqual(replay.money(-(2**53 + 1)), "-90071992547409.93")
        self.assertEqual(replay.money(0), "0.00")
        for value in [2**53 - 1, 2**53 + 1, 10**30 + 17, -(10**30 + 17)]:
            with self.subTest(value=value):
                self.assertEqual(cents(replay.money(value)), value)

    def test_period_assignment_and_other_sources_crosswalk_are_explicit(self):
        for period, date in DATES.items():
            self.assertEqual(replay.period_end(int(period)), date)
        for period in (0, 1, 9, 13):
            with self.subTest(period=period), self.assertRaises(replay.ReplayError):
                replay.period_end(period)
        self.assertEqual(replay.account_spec("631100", "Appropriated Transfers In")["type"], "Equity")
        with self.assertRaisesRegex(replay.ReplayError, "explicit classification"):
            replay.account_spec("633110", "Payroll Withholding")

    def test_export_dimension_wire_accepts_only_bounded_canonical_native_identities(self):
        first, second = "0" * 31 + "a", "f" * 32
        self.assertEqual(replay.parse_dimension_set(""), [])
        self.assertEqual(replay.parse_dimension_set(f"0:{first};4294967295:{second}"), [
            {"dimension": 0, "value": first}, {"dimension": 4294967295, "value": second},
        ])
        maximum = ";".join(f"{kind}:{first}" for kind in range(64))
        self.assertEqual(len(replay.parse_dimension_set(maximum)), 64)
        for wire in [f"03:{first}", f"3:{first.upper()}", f"3:{first};3:{second}",
                     f"7:{first};3:{second}", f"4294967296:{first}", f"-1:{first}",
                     f"3:{first} ", f" 3:{first}", f"3:{first[:-1]}",
                     f"3:{first};", maximum + f";64:{first}"]:
            with self.subTest(wire=wire), self.assertRaises(replay.ReplayError):
                replay.parse_dimension_set(wire)

    def test_ads_proof_requires_independent_dimension_coverage_for_every_source_row(self):
        verified = {"tool": "fa-verify", "command": "ads", "verdict": "verified", "checks": [
            {"check": "ads_extract", "result": "pass", "detail": {"rows": 131, "dimension_rows": 131}},
        ]}
        replay.require_ads_dimension_proof(verified, 131)
        for coverage in (None, 0, 130, 132, True, "131"):
            with self.subTest(coverage=coverage):
                changed = deepcopy(verified)
                changed["checks"][0]["detail"]["dimension_rows"] = coverage
                with self.assertRaisesRegex(replay.ReplayError, "did not authenticate dimensions"):
                    replay.require_ads_dimension_proof(changed, 131)
        for mutation in ("missing", "wrong_rows", "failed", "duplicate", "different_check", "unverified"):
            with self.subTest(mutation=mutation):
                changed = deepcopy(verified)
                if mutation == "missing":
                    del changed["checks"][0]["detail"]["dimension_rows"]
                elif mutation == "wrong_rows":
                    changed["checks"][0]["detail"]["rows"] = 130
                elif mutation == "failed":
                    changed["checks"][0]["result"] = "fail"
                elif mutation == "duplicate":
                    changed["checks"].append(deepcopy(changed["checks"][0]))
                elif mutation == "different_check":
                    changed["checks"][0]["check"] = "bundle"
                else:
                    changed["verdict"] = "unverified"
                with self.assertRaises(replay.ReplayError):
                    replay.require_ads_dimension_proof(changed, 131)

    def test_a_valid_ads_extract_still_requires_the_recipient_checkpoint_and_cutoff(self):
        scope = {"account_scope": None, "effective_through": "2024-06-30", "checkpoint_oid": "a" * 64}
        selection = {**scope, "through_seq": 151, "state_oid": "b" * 64, "checkpoint_public_key": "c" * 64}
        extract = {"check": "ads_extract", "result": "pass", "detail": {
            "rows": 121, "dimension_rows": 121, "known_at_seq": 151,
            "effective_through": selection["effective_through"], "account_scope": None,
        }}
        selected = {"check": "recipient_selection", "result": "pass", "detail": dict(scope)}
        verified = {"tool": "fa-verify", "command": "ads", "verdict": "verified", "checks": [extract, selected]}
        replay.require_ads_recipient_proof(verified, 121, selection=selection)
        wrong_selection = {
            "missing check": [],
            "duplicate check": [selected, selected],
            "unrun check": [{**selected, "result": "unrun"}],
            "different checkpoint": [{**selected, "detail": {**scope, "checkpoint_oid": "b" * 64}}],
            "different cutoff": [{**selected, "detail": {**scope, "effective_through": "2024-05-31"}}],
            "one account": [{**selected, "detail": {**scope, "account_scope": "100000"}}],
        }
        for label, receipts in wrong_selection.items():
            with self.subTest(label=label), self.assertRaisesRegex(replay.ReplayError, "recipient scope and checkpoint"):
                replay.require_ads_recipient_proof({**verified, "checks": [extract, *receipts]}, 121,
                                                   selection=selection)
        for changes in ({"known_at_seq": 152}, {"effective_through": "2024-05-31"}, {"account_scope": "100000"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(replay.ReplayError, "effective or recorded coordinate"):
                different_extract = {**extract, "detail": {**extract["detail"], **changes}}
                replay.require_ads_recipient_proof({**verified, "checks": [different_extract, selected]}, 121,
                                                   selection=selection)

    def test_ads_dimension_tamper_preserves_money_other_tags_text_and_newlines(self):
        header = "|".join(replay.ADS_GL_COLUMNS) + "\r\n"
        fields = ["a" * 32, "1", "2024-04-30", "43", "12", "101000", "D",
                  "90071992547409.93", "USD", "2", "Source\\pdescription – unchanged",
                  "source-entry", "source\\nmemo", ""]
        untagged = "|".join(fields) + "\n"
        fields[1] = "2"
        fields[-1] = "3:" + "0" * 31 + "2;7:" + "e" * 32
        path = self.root / "GL_Detail.txt"
        for ending in ("\r\n", "\n", ""):
            with self.subTest(ending=repr(ending)):
                path.write_bytes((header + untagged + "|".join(fields) + ending).encode("utf-8"))
                mutation = replay.tamper_ads_dimension(path)
                lines = path.read_bytes().decode("utf-8").splitlines(keepends=True)
                self.assertEqual(lines[:2], [header, untagged])
                changed = lines[2].rstrip("\r\n").split("|")
                self.assertEqual(changed[:13], fields[:13])
                self.assertEqual(changed[-1], "3:" + "0" * 31 + "3;7:" + "e" * 32)
                self.assertEqual(lines[2], "|".join(changed) + ending)
                self.assertEqual(mutation, {"line": 3, "entry_id": "a" * 32, "leg": 2,
                                          "dimension": 3, "old_value": "0" * 31 + "2",
                                          "new_value": "0" * 31 + "3"})

    def test_ads_dimension_tamper_refuses_absent_or_malformed_tags_without_writing(self):
        path = self.root / "GL_Detail.txt"
        fields = ["a" * 32, "1", "2024-04-30", "43", "12", "101000", "D",
                  "100.00", "USD", "2", "Source", "source-entry", "", ""]
        for mutation in ("untagged", "legacy", "ragged", "noncanonical"):
            with self.subTest(mutation=mutation):
                header = list(replay.ADS_GL_COLUMNS)
                changed = list(fields)
                if mutation == "legacy":
                    header.pop()
                    changed.pop()
                elif mutation == "ragged":
                    changed.pop()
                elif mutation == "noncanonical":
                    changed[-1] = "03:" + "a" * 32
                raw = ("|".join(header) + "\r\n" + "|".join(changed) + "\r\n").encode("utf-8")
                path.write_bytes(raw)
                with self.assertRaises(replay.ReplayError):
                    replay.tamper_ads_dimension(path)
                self.assertEqual(path.read_bytes(), raw)

    def test_targeted_dimension_tamper_changes_only_the_requested_fund_or_product(self):
        path = self.root / "targeted-GL_Detail.txt"
        fields = ["a" * 32, "1", "2024-04-30", "43", "12", "101000", "D",
                  "100.00", "USD", "2", "Source", "source-entry", "",
                  "3:" + "a" * 32 + ";5:" + "b" * 32 + ";7:" + "c" * 32]
        raw = ("|".join(replay.ADS_GL_COLUMNS) + "\r\n" + "|".join(fields) + "\r\n").encode()
        original = replay.parse_dimension_set(fields[-1])
        for dimension in (5, 7):
            with self.subTest(dimension=dimension):
                path.write_bytes(raw)
                result = replay.tamper_ads_dimension(path, dimension_id=dimension)
                changed = path.read_bytes().decode().splitlines()[1].split("|")
                self.assertEqual(changed[:13], fields[:13])
                tags = replay.parse_dimension_set(changed[-1])
                self.assertEqual([value for value in tags if value["dimension"] != dimension],
                                 [value for value in original if value["dimension"] != dimension])
                self.assertEqual(result["dimension"], dimension)
                self.assertEqual(int(result["old_value"], 16) ^ int(result["new_value"], 16), 1)
                self.assertTrue(path.read_bytes().endswith(b"\r\n"))
        path.write_bytes(raw)
        with self.assertRaisesRegex(replay.ReplayError, "no tagged row"):
            replay.tamper_ads_dimension(path, dimension_id=4)
        self.assertEqual(path.read_bytes(), raw)

    def test_ads_amount_tamper_preserves_the_dimension_extension(self):
        header = "|".join(replay.ADS_GL_COLUMNS) + "\n"
        fields = ["a" * 32, "1", "2024-04-30", "43", "12", "101000", "D",
                  "100.00", "USD", "2", "Source", "source-entry", "", "3:" + "f" * 32]
        path = self.root / "GL_Detail.txt"
        path.write_text(header + "|".join(fields) + "\n", encoding="utf-8")
        replay.tamper_ads_amount(path)
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], header.rstrip("\n"))
        changed = lines[1].split("|")
        self.assertEqual(changed[:7], fields[:7])
        self.assertEqual(changed[7], "100.01")
        self.assertEqual(changed[8:], fields[8:])

    def test_ads_tamper_changes_one_cent_preserving_schema_other_fields_and_newlines(self):
        header = (
            "Journal_ID|Journal_Entry_Line_Number|Effective_Date|Recorded_Seq|Entry_Class|"
            "GL_Account_Number|Debit_Credit_Indicator|Amount|Transaction_Currency|Unit_Scale|"
            "JE_Header_Description|Migrated_From|Line_Description\r\n"
        )
        other_unit = "J-1|1|2024-04-30|42|7|101000|D|100.00|EUR|2|Other currency|source-1|untouched\n"
        original_fields = [
            "J-2", "1", "2024-04-30", "43", "7", "101000", "D",
            "90071992547409.93", "USD", "2", "A description – unchanged",
            "source-2", "escaped\\pseparator",
        ]
        path = self.root / "GL_Detail.txt"
        for ending in ("\r\n", "\n", ""):
            with self.subTest(ending=repr(ending)):
                raw = (header + other_unit + "|".join(original_fields) + ending).encode("utf-8")
                path.write_bytes(raw)
                mutation = replay.tamper_ads_amount(path)
                lines = path.read_bytes().decode("utf-8").splitlines(keepends=True)
                self.assertEqual(len(lines), 3)
                self.assertEqual(lines[0], header)
                self.assertEqual(lines[1], other_unit)
                fields = lines[2].rstrip("\r\n").split("|")
                self.assertEqual(len(fields), 13)
                self.assertEqual(fields[:7], original_fields[:7])
                self.assertEqual(fields[8:], original_fields[8:])
                self.assertEqual(fields[7], "90071992547409.94")
                self.assertEqual(lines[2], "|".join(fields) + ending)
                self.assertEqual(mutation, {
                    "line": 3, "old_amount": "90071992547409.93",
                    "new_amount": "90071992547409.94", "delta_cents": 1,
                })

    def test_ads_tamper_refuses_without_a_qualifying_row_and_preserves_bytes(self):
        path = self.root / "GL_Detail.txt"
        raw = b"header\r\nJ-1|1|2024-04-30|42|7|101000|D|100.00|EUR|2|Other|source|untouched\r\n"
        path.write_bytes(raw)
        with self.assertRaisesRegex(replay.ReplayError, "no USD-cent monetary row"):
            replay.tamper_ads_amount(path)
        self.assertEqual(path.read_bytes(), raw)


class ReplayRecoveryTests(unittest.TestCase):
    """Workflow recovery unit contracts; no mock is native replay evidence."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.fixture = replay.FIXTURES / "omes-fy2024-q4-31500.csv"
        self.binary = Path(sys.executable)
        self.book_info = {"book_id": "a" * 32, "base_unit": "USD",
                          "calendar": "fixture-calendar", "entities": []}

    def new_recovery(self, name="run", *, bind_source=False):
        recovery = replay.ReplayRecovery(self.root / name, self.fixture, "31500",
                                         self.binary, self.binary, resume=False, bind_source=bind_source)
        self.addCleanup(recovery.close)
        recovery.restore_inputs()
        return recovery

    @staticmethod
    def files(root):
        return {str(path.relative_to(root)): path.read_bytes()
                for path in root.rglob("*") if path.is_file()}

    def native_inventory(self, recovery, *, recorded=False, packages=True):
        """Read-only native-shaped inventory, independently sourced leg values.

        IDs and receipts here are protocol fixtures. Tests of this inventory
        never call run_native, create a PASS report, or claim an actual journal.
        """
        manifest = recovery.manifest
        originals = read_csv(self.fixture, "cp1252")
        values = fixture_dimension_values(originals)
        case = {"originals": originals, "dimension_values": values}
        account_specs = json.loads(recovery.artifacts["chart.json"])["accounts"]
        inventory = {"runs": {}, "packages": {}, "documents": []}
        recovery.remember_book(self.book_info)
        (recovery.output / "book").mkdir()
        for run_index, run in enumerate(manifest["runs"]):
            key = replay.run_key(manifest, run)
            run_vid = f"{100 + run_index:032x}"
            package_oid = f"{1000 + run_index:064x}"
            source_oid = f"{2000 + run_index:064x}"
            recovery.input_json(f"{run['name']}-open.json", {
                "run_key": key, "source_system": replay.SOURCE_SYSTEM, "mode": "FullDetail",
                "trial_balance": "e" * 64, "opening_date": "2024-07-01",
            })
            package = native_package(case, run)
            package.update(package_oid=package_oid, run_vid=run_vid, run_key=key,
                           run_body_digest=f"{3000 + run_index:064x}", source_oid=source_oid,
                           source_commit=f"{5000 + run_index:064x}", package_commit=f"{6000 + run_index:064x}",
                           source_binding=None,
                           mode="FullDetail", run_state="Open",
                           recorded_count=len(package["chunks"]) if recorded else 0,
                           ties_out=recorded)
            for chunk_index, chunk in enumerate(package["chunks"]):
                chunk.update(entry_vid=f"{10000 + run_index * 100 + chunk_index:032x}",
                             proposal_digest=f"{20000 + run_index * 100 + chunk_index:064x}",
                             recorded_at=1000 + run_index * 100 + chunk_index if recorded else None)
            if recovery.bind_source:
                self.bind_package(package, run_index=run_index)
            inventory["runs"][key] = {
                "run_key": key, "run_vid": run_vid, "source_system": replay.SOURCE_SYSTEM,
                "mode": "FullDetail", "state": "Open", "opening_date": "2024-07-01",
                "trial_balance_oid": "e" * 64, "chunk_count": package["recorded_count"],
                "chunks": [{"vid": chunk["entry_vid"], "proposal_digest": chunk["proposal_digest"],
                            "recorded_at": chunk["recorded_at"]} for chunk in package["chunks"]
                           if chunk["recorded_at"] is not None],
                "tie_out_digest": f"{4000 + run_index:064x}", "ties_out": recorded,
            }
            if packages:
                recovery.input_json(f"{run['name']}-import.json", {
                    "run": f"MR:{run_vid}", "source": f"D:{source_oid}", "format": "csv",
                    "column_map": replay.COLUMN_MAP,
                    "entry_periods": {entry_id: f"FY2024-P{int(entry_id.split(':')[3]):02}"
                                     for entry_id in run["entry_ids"]},
                    "account_map": {row["code"]: row["code"] for row in account_specs},
                })
                inventory["packages"][package_oid] = package
                inventory["documents"].append({
                    "oid": package_oid,
                    "mime": "application/vnd.frankenaccounting.legacy-full-detail-import.v1",
                })

        def read(*args, **kwargs):
            if args == ("book", "info"):
                return {"data": self.book_info}
            if args == ("chart", "list"):
                return {"data": {"accounts": [{**row, "leaf": True, "lower_bound": None,
                                              "upper_bound": None, "limit_scope": None}
                                             for row in account_specs]}}
            if args[:2] == ("dimension", "list"):
                kind = args[2]
                return {"data": {"values": [{
                    **spec, "dimension": kind, "dimension_id": values[kind][spec["code"]]["dimension"],
                    "vid": values[kind][spec["code"]]["value"], "parent": None,
                    "valid_from": None, "valid_to": None,
                } for spec in manifest["dimensions"][kind]]}}
            if args[:2] == ("migrate", "show"):
                return {"event": "migration_run", "data": inventory["runs"][args[2]]}
            if args == ("document", "list"):
                return {"data": {"documents": inventory["documents"]}}
            if args[:4] == ("migrate", "import", "--action", "show"):
                return {"data": inventory["packages"][args[5]]}
            raise AssertionError(f"unexpected non-read native command: {args!r} {kwargs!r}")

        native = replay.Native(self.binary, self.binary, recovery.output)
        native.log_path = None
        native.call = mock.Mock(side_effect=read)
        native.head = mock.Mock(return_value=10000)
        native.tb = mock.Mock(return_value={})
        return native, inventory

    def bind_package(self, package, *, run_index=0):
        """Native-shaped binding, deliberately not a computed native proof."""
        package["source_binding"] = {
            "manifest_vid": f"{7000 + run_index:032x}",
            "manifest_digest": f"{8000 + run_index:064x}", "book_id": self.book_info["book_id"],
            **{key: package[key] for key in ("run_vid", "run_body_digest", "source_oid", "source_commit",
                                           "package_oid", "package_commit")},
            "source_rows": package["row_count"], "expected_chunks": package["chunk_count"],
            "recorded_chunks": package["recorded_count"],
            "missing_chunks": sorted(chunk["entry_vid"] for chunk in package["chunks"]
                                     if chunk["recorded_at"] is None),
            "unexpected_chunks": [], "complete": package["recorded_count"] == package["chunk_count"],
        }

    @staticmethod
    def plan(actual):
        # Deliberately only a call-contract fixture, not a real native proposal.
        return {"run_vid": actual["run_vid"], "action": "finalize",
                "proposal_digest": "b" * 64, "tie_out_digest": actual["tie_out_digest"],
                "chunk_count": actual["chunk_count"], "plan": None,
                "bytes": (b"FA-MIGRATE-PLAN\0" + b"unit-test-only").hex()}

    def test_preparation_can_be_recomputed_without_touching_existing_files(self):
        recovery = self.new_recovery()
        before = self.files(recovery.output)
        manifest, artifacts = replay.preparation_artifacts(self.fixture, "31500")
        self.assertEqual(manifest, recovery.manifest)
        self.assertEqual(artifacts, recovery.artifacts)
        self.assertEqual(self.files(recovery.output), before)

    def test_source_binding_mode_is_pinned_before_native_execution_and_inherited_on_resume(self):
        for flag, enabled in (([], False), (["--no-bind-source"], False), (["--bind-source"], True)):
            with self.subTest(flag=flag):
                output = self.root / ("default" if not flag else flag[0][2:])

                def reached_native(*args, recovery, **kwargs):
                    saved = replay.read_fact(recovery.directory / "pins.json")
                    self.assertEqual(saved["format"], "fa-public-ledger-recovery-v1")
                    self.assertIs(recovery.bind_source, enabled)
                    self.assertIs(saved.get("bind_source", False), enabled)
                    self.assertEqual("bind_source" in saved, enabled)
                    raise replay.ReplayError("stop before any native operation")

                with mock.patch.object(replay, "run_native", side_effect=reached_native) as execute, \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(replay.main([
                        "run", "--source", str(self.fixture), "--out", str(output),
                        "--fa", str(self.binary), "--fa-verify", str(self.binary), *flag,
                    ]), 1)
                    execute.assert_called_once()
                    before = self.files(output)
                    execute.reset_mock()
                    self.assertEqual(replay.main(["run", "--resume", "--out", str(output)]), 1)
                    execute.assert_called_once()
                    self.assertTrue(execute.call_args.kwargs["recovery"].resumed)
                    self.assertEqual(self.files(output), before)

    def test_resume_source_binding_mode_changes_refuse_before_native_or_any_write(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                recovery = self.new_recovery(str(enabled), bind_source=enabled)
                recovery.close()
                before = self.files(recovery.output)
                with mock.patch.object(replay, "run_native") as execute, \
                        mock.patch.object(replay, "Native") as native, \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
                    result = replay.main([
                        "run", "--resume", "--out", str(recovery.output),
                        "--no-bind-source" if enabled else "--bind-source",
                    ])
                self.assertEqual(result, 1)
                self.assertIn("source-binding mode differs", errors.getvalue())
                execute.assert_not_called()
                native.assert_not_called()
                self.assertEqual(self.files(recovery.output), before)

    def test_non_boolean_binding_pin_and_conflicting_mode_flags_refuse(self):
        recovery = self.new_recovery(bind_source=True)
        recovery.close()
        pins_path = recovery.directory / "pins.json"
        pins = replay.read_fact(pins_path)
        pins["bind_source"] = 1
        pins_path.write_bytes(replay.json_bytes({
            "sha256": hashlib.sha256(replay.json_bytes(pins)).hexdigest(), "value": pins,
        }))
        before = self.files(recovery.output)
        with mock.patch.object(replay, "run_native") as execute, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(replay.main(["run", "--resume", "--out", str(recovery.output)]), 1)
            with self.assertRaises(SystemExit) as refusal:
                replay.main(["run", "--out", str(self.root / "never-created"),
                             "--bind-source", "--no-bind-source"])
            self.assertEqual(refusal.exception.code, 2)
            execute.assert_not_called()
        self.assertEqual(self.files(recovery.output), before)
        self.assertFalse((self.root / "never-created").exists())

    def test_resume_pin_or_retained_input_mismatch_refuses_before_native_or_any_write(self):
        for change in ("source", "chart", "manifest", "column_map", "normalized", "original", "binary", "dynamic", "checkpoint"):
            with self.subTest(change=change):
                recovery = self.new_recovery(change)
                dynamic = recovery.input_json("run-999-import.json", {"source": "original"})
                recovery.close()
                args = ["run", "--resume", "--out", str(recovery.output)]
                if change == "source":
                    changed = self.root / "changed-source.csv"
                    changed.write_bytes(self.fixture.read_bytes() + b"\r\n")
                    args += ["--source", str(changed)]
                elif change == "binary":
                    changed = self.root / "changed-fa"
                    changed.write_bytes(b"not the pinned executable")
                    args += ["--fa", str(changed)]
                else:
                    names = {"chart": "chart.json", "manifest": "manifest.json",
                             "column_map": "column_map.toml",
                             "normalized": recovery.manifest["runs"][0]["source"],
                             "original": "original-agency.csv", "dynamic": dynamic.name,
                             "checkpoint": "recovery/input-run-999-import.json.json"}
                    target = recovery.output / names[change]
                    target.write_bytes(target.read_bytes() + b"modified")
                before = self.files(recovery.output)
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                        mock.patch.object(replay, "Native") as native:
                    self.assertNotEqual(replay.main(args), 0)
                    native.assert_not_called()
                self.assertEqual(self.files(recovery.output), before)

    def test_changed_driver_or_normalizer_pin_refuses_before_native(self):
        for module in (replay, source):
            with self.subTest(module=module.__name__):
                recovery = self.new_recovery(module.__name__)
                recovery.close()
                original_hash = replay.sha256
                changed_path = Path(module.__file__)

                def digest(path):
                    return "0" * 64 if path == changed_path else original_hash(path)

                before = self.files(recovery.output)
                with mock.patch.object(replay, "sha256", side_effect=digest), \
                        mock.patch.object(replay, "Native") as native, \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertNotEqual(replay.main(["run", "--resume", "--out", str(recovery.output)]), 0)
                    native.assert_not_called()
                self.assertEqual(self.files(recovery.output), before)

    def test_second_driver_cannot_hold_the_same_recovery_lock(self):
        first = self.new_recovery()
        before = self.files(first.output)
        with self.assertRaises(BlockingIOError):
            replay.ReplayRecovery(first.output, self.fixture, "31500",
                                  self.binary, self.binary, resume=True)
        self.assertEqual(self.files(first.output), before)
        first.close()
        resumed = replay.ReplayRecovery(first.output, self.fixture, "31500",
                                        self.binary, self.binary, resume=True)
        self.addCleanup(resumed.close)
        self.assertTrue(resumed.resumed)

    def test_executable_replaced_after_admission_refuses_before_native_preflight(self):
        binary = self.root / "fa"
        binary.write_bytes(b"admitted CLI")
        recovery = replay.ReplayRecovery(self.root / "run", self.fixture, "31500",
                                         binary, self.binary, resume=False)
        self.addCleanup(recovery.close)
        before = self.files(recovery.output)
        original = binary.rename(self.root / "original-fa")
        binary.write_bytes(b"rebuild with different bytes")
        with mock.patch.object(replay, "preflight_recovery") as preflight:
            with self.assertRaisesRegex(replay.ReplayError, "pinned runtime file changed"):
                replay.run_native(binary, self.binary, recovery.output,
                                  recovery.manifest, recovery=recovery)
            preflight.assert_not_called()
        self.assertEqual(self.files(recovery.output), before)
        recovery.close()
        resumed = replay.ReplayRecovery(recovery.output, self.fixture, "31500",
                                        original, self.binary, resume=True)
        self.addCleanup(resumed.close)
        self.assertEqual(resumed.runtime["fa"].digest, recovery.runtime["fa"].digest)
        self.assertEqual(resumed.runtime["fa"].path, original.resolve(strict=True))

    def test_native_call_refuses_verifier_replacement_and_retains_observed_result(self):
        verifier = self.root / "fa-verify"
        verifier.write_bytes(b"admitted verifier")
        native = replay.Native(self.binary, verifier, self.root)
        command = [str(native.verifier), "report", "example.fab", "--json"]
        stdout = '{"verdict":"verified"}\n'

        def rebuild(*args, **kwargs):
            verifier.rename(self.root / "original-verifier")
            verifier.write_bytes(b"replacement verifier")
            return replay.subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="retained diagnostic")

        with mock.patch.object(replay.subprocess, "run", side_effect=rebuild) as process:
            with self.assertRaisesRegex(replay.ReplayError, "pinned runtime file changed"):
                native.execute(command)
            with self.assertRaisesRegex(replay.ReplayError, "pinned runtime file changed"):
                native.execute(command)
            process.assert_called_once()
        log = json.loads(native.log_path.read_text())
        self.assertEqual(log, {"command": command, "exit": 0, "stdout": stdout,
                               "stderr": "retained diagnostic"})

    def test_runtime_change_after_native_checks_prevents_report_publication(self):
        binary = self.root / "fa"
        binary.write_bytes(b"admitted CLI")
        out = self.root / "run"
        receipt = {"status": "PASS", "agency": "31500", "source_rows": 1, "monetary_rows": 1,
                   "account_count": 1, "migration_entries": 1, "commands": 1}

        def observed(*args, recovery):
            recovery.begin_attempt()
            binary.rename(self.root / "original-fa")
            return receipt

        with mock.patch.object(replay, "run_native", side_effect=observed), \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(replay.main(["run", "--agency", "31500", "--source", str(self.fixture),
                                          "--fa", str(binary), "--fa-verify", str(self.binary),
                                          "--out", str(out)]), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("pinned runtime file became unavailable", errors.getvalue())
        self.assertFalse((out / "report.json").exists())
        attempt = out / "attempts/000001"
        self.assertFalse((attempt / "report.json").exists())
        self.assertEqual(json.loads((attempt / "failure.json").read_text())["status"], "FAIL")

    def test_incomplete_publication_keeps_temporary_and_never_exposes_a_partial_checkpoint(self):
        target = self.root / "durable.json"
        with mock.patch.object(replay.os, "link", side_effect=OSError("interrupted before publication")):
            with self.assertRaises(OSError):
                replay.publish_bytes(target, b'{"complete":true}\n')
        self.assertFalse(target.exists())
        pending = list(self.root.glob(".pending-*"))
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].read_bytes(), b'{"complete":true}\n')
        replay.publish_bytes(target, b'{"complete":true}\n')
        self.assertTrue(pending[0].exists())
        with self.assertRaisesRegex(replay.ReplayError, "retained file differs"):
            replay.publish_bytes(target, b'{"complete":false}\n')
        self.assertEqual(target.read_bytes(), b'{"complete":true}\n')

    def test_attempts_preserve_failed_exports_and_receipts(self):
        recovery = self.new_recovery()
        first = recovery.begin_attempt()
        (first / "gl.csv").write_bytes(b"incomplete export")
        (first / "commands.jsonl").write_bytes(b'{"lost_response":true}\n')
        before = self.files(first)
        second = recovery.begin_attempt()
        self.assertNotEqual(first, second)
        self.assertEqual(self.files(first), before)
        self.assertEqual(self.files(second), {})

    def test_missing_or_unidentified_native_book_is_never_recreated(self):
        for state in ("missing", "unidentified", "different"):
            with self.subTest(state=state):
                recovery = self.new_recovery(state)
                native = replay.Native(self.binary, self.binary, recovery.output)
                if state != "unidentified":
                    recovery.remember_book(self.book_info)
                if state != "missing":
                    native.book.mkdir()
                changed = {**self.book_info, "book_id": "f" * 32}
                before = self.files(recovery.output)
                with mock.patch.object(native, "call", return_value={"data": changed}) as call:
                    with self.assertRaises(replay.ReplayError):
                        replay.preflight_recovery(native, recovery)
                    if state == "different":
                        self.assertEqual(call.call_args_list, [mock.call("book", "info")])
                    else:
                        call.assert_not_called()
                self.assertEqual(self.files(recovery.output), before)

    def test_lost_open_and_prepare_responses_are_recovered_from_native_inventory(self):
        for has_package in (False, True):
            with self.subTest(has_package=has_package):
                recovery = self.new_recovery(str(has_package))
                native, inventory = self.native_inventory(recovery, packages=has_package)
                before = self.files(recovery.output)
                recovered = replay.preflight_recovery(native, recovery)
                self.assertEqual({value["package_oid"] for value in recovered.values()},
                                 set(inventory["packages"]))
                self.assertEqual(self.files(recovery.output), before)
                self.assertFalse(any(call.args[:2] in (("migrate", "open"), ("document", "add"))
                                     for call in native.call.call_args_list))

    def test_bound_preflight_validates_partial_source_coverage_without_writing(self):
        recovery = self.new_recovery(bind_source=True)
        native, inventory = self.native_inventory(recovery)
        key = next(iter(inventory["runs"]))
        package = next(iter(inventory["packages"].values()))
        first = package["chunks"][0]
        first["recorded_at"] = 73
        package["recorded_count"] = 1
        self.bind_package(package)
        inventory["runs"][key].update(chunk_count=1, chunks=[{
            "vid": first["entry_vid"], "proposal_digest": first["proposal_digest"], "recorded_at": 73,
        }])
        before = self.files(recovery.output)
        recovered = replay.preflight_recovery(native, recovery)
        self.assertEqual(recovered[key]["source_binding"]["recorded_chunks"], 1)
        self.assertEqual(recovered[key]["source_binding"]["missing_chunks"],
                         sorted(chunk["entry_vid"] for chunk in package["chunks"][1:]))
        self.assertEqual(self.files(recovery.output), before)

    def test_bound_preflight_refuses_mismatched_source_identity_and_coverage_before_writing(self):
        mutations = {
            "book_id": "b" * 32, "run_vid": "b" * 32, "run_body_digest": "b" * 64,
            "source_oid": "b" * 64, "source_commit": "b" * 64,
            "package_oid": "b" * 64, "package_commit": "b" * 64,
            "source_rows": 999999, "expected_chunks": 999999, "recorded_chunks": 1,
            "missing_chunks": [], "unexpected_chunks": ["b" * 32], "complete": True,
            "manifest_vid": "invalid", "manifest_digest": "B" * 64,
            "unrecognized_field": "value",
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                recovery = self.new_recovery(field, bind_source=True)
                native, inventory = self.native_inventory(recovery)
                package = next(iter(inventory["packages"].values()))
                package["source_binding"][field] = value
                before = self.files(recovery.output)
                with self.assertRaises(replay.ReplayError):
                    replay.preflight_recovery(native, recovery)
                self.assertEqual(self.files(recovery.output), before)

    def test_bound_preflight_allows_missing_binding_only_at_the_exact_unstaged_prepare_boundary(self):
        for state in ("pending", "staged", "finalized", "receipt_without_count"):
            with self.subTest(state=state):
                recovery = self.new_recovery(state, bind_source=True)
                native, inventory = self.native_inventory(recovery, recorded=state == "staged")
                key = next(iter(inventory["runs"]))
                package = next(iter(inventory["packages"].values()))
                package["source_binding"] = None
                if state == "finalized":
                    inventory["runs"][key]["state"] = package["run_state"] = "Finalized"
                if state == "receipt_without_count":
                    package["chunks"][0]["recorded_at"] = 53
                before = self.files(recovery.output)
                if state == "pending":
                    recovered = replay.preflight_recovery(native, recovery)
                    self.assertIsNone(recovered[key]["source_binding"])
                else:
                    with self.assertRaisesRegex(replay.ReplayError, "missing outside the unstaged"):
                        replay.preflight_recovery(native, recovery)
                self.assertEqual(self.files(recovery.output), before)

    def test_unbound_original_pins_cannot_adopt_wrapper_bound_native_packages(self):
        recovery = self.new_recovery()
        native, inventory = self.native_inventory(recovery)
        self.bind_package(next(iter(inventory["packages"].values())))
        before = self.files(recovery.output)
        with self.assertRaisesRegex(replay.ReplayError, "unbound recovery pin cannot adopt"):
            replay.preflight_recovery(native, recovery)
        self.assertEqual(self.files(recovery.output), before)

    def test_every_native_package_must_explicitly_report_its_binding_profile(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                recovery = self.new_recovery(str(enabled), bind_source=enabled)
                native, inventory = self.native_inventory(recovery)
                next(iter(inventory["packages"].values())).pop("source_binding")
                before = self.files(recovery.output)
                with self.assertRaisesRegex(replay.ReplayError, "omits its source-binding profile"):
                    replay.preflight_recovery(native, recovery)
                self.assertEqual(self.files(recovery.output), before)

    def test_preparation_completes_the_original_pending_binding_and_reuses_its_native_receipt(self):
        recovery = self.new_recovery(bind_source=True)
        native, inventory = self.native_inventory(recovery)
        run = recovery.manifest["runs"][0]
        package = next(iter(inventory["packages"].values()))
        pending = deepcopy(package)
        pending["source_binding"] = None
        receipt = {"control_entry": "d" * 32, "recorded_at": 41, "already_recorded": False}
        package.update(already_recorded=True, source_binding_receipt=receipt)
        prepared = deepcopy(package)
        retried = deepcopy(prepared)
        retried["source_binding_receipt"]["already_recorded"] = True
        native.call = mock.Mock(side_effect=[{"data": prepared}, {"data": retried}])
        values = fixture_dimension_values(read_csv(self.fixture, "cp1252"))
        intent_path = recovery.output / f"{run['name']}-import.json"
        first = replay.prepare_import(native, recovery, run, intent_path, values, previous=pending)
        again = replay.prepare_import(native, recovery, run, intent_path, values, previous=first)
        self.assertEqual(replay.package_identity(first), replay.package_identity(again))
        self.assertEqual(again["source_binding_receipt"], {**receipt, "already_recorded": True})
        self.assertEqual(native.call.call_args_list, [mock.call(
            "migrate", "import", "--action", "prepare", "--intent", intent_path, "--bind-source",
        )] * 2)

    def test_preparation_retry_refuses_changed_binding_or_original_publication(self):
        recovery = self.new_recovery(bind_source=True)
        native, inventory = self.native_inventory(recovery)
        run = recovery.manifest["runs"][0]
        original = next(iter(inventory["packages"].values()))
        original.update(already_recorded=True, source_binding_receipt={
            "control_entry": "d" * 32, "recorded_at": 41, "already_recorded": True,
        })
        values = fixture_dimension_values(read_csv(self.fixture, "cp1252"))
        intent_path = recovery.output / f"{run['name']}-import.json"
        for field in ("manifest_digest", "manifest_vid", "control_entry", "recorded_at", "already_recorded", "missing"):
            with self.subTest(field=field):
                changed = deepcopy(original)
                if field in ("manifest_digest", "manifest_vid"):
                    changed["source_binding"][field] = "b" * (64 if field == "manifest_digest" else 32)
                elif field == "missing":
                    changed["source_binding"] = None
                else:
                    changed["source_binding_receipt"][field] = {
                        "control_entry": "b" * 32, "recorded_at": 42, "already_recorded": False,
                    }[field]
                native.call = mock.Mock(return_value={"data": changed})
                with self.assertRaises(replay.ReplayError):
                    replay.prepare_import(native, recovery, run, intent_path, values, previous=original)
                native.call.assert_called_once()

    def test_unbound_preparation_never_adds_the_binding_switch(self):
        recovery = self.new_recovery()
        native, inventory = self.native_inventory(recovery)
        run = recovery.manifest["runs"][0]
        package = next(iter(inventory["packages"].values()))
        package["source_binding_receipt"] = None
        native.call = mock.Mock(return_value={"data": package})
        values = fixture_dimension_values(read_csv(self.fixture, "cp1252"))
        intent_path = recovery.output / f"{run['name']}-import.json"
        replay.prepare_import(native, recovery, run, intent_path, values, previous=package)
        native.call.assert_called_once_with("migrate", "import", "--action", "prepare", "--intent", intent_path)

    def test_activation_membership_retains_binding_identity_but_not_changing_coverage(self):
        recovery = self.new_recovery(bind_source=True)
        _, inventory = self.native_inventory(recovery)
        package = next(iter(inventory["packages"].values()))
        original = replay.package_identity(package)
        for index, chunk in enumerate(package["chunks"]):
            chunk["recorded_at"] = 100 + index
        package.update(recorded_count=len(package["chunks"]), ties_out=True)
        self.bind_package(package)
        self.assertEqual(replay.package_identity(package), original)
        membership = replay.activation_membership([{"name": "run-000", "package": package}])
        self.assertEqual(membership["run-000"]["source_binding"], original["source_binding"])
        self.assertEqual(membership["run-000"]["recorded_at"], list(range(100, 100 + len(package["chunks"]))))

    def test_finalized_bound_recovery_retains_original_binding_and_preactivation_identity(self):
        recovery = self.new_recovery(bind_source=True)
        native, inventory = self.native_inventory(recovery, recorded=True)
        first_key = next(iter(inventory["runs"]))
        first = inventory["runs"][first_key]
        package = next(iter(inventory["packages"].values()))
        first["state"] = package["run_state"] = "Finalized"
        prepared = [{"name": run["name"], "package": inventory["packages"][f"{1000 + i:064x}"]}
                    for i, run in enumerate(recovery.manifest["runs"])]
        recovery.save("preactivation", {"known_at": 9000, "packages": replay.activation_membership(prepared)})
        first_name = recovery.manifest["runs"][0]["name"]
        recovery.save(f"plan-{first_name}", {"plan": self.plan(first)})
        recovery.input_json(f"{first_name}-finalize-approvals.json",
                            {"proposal_digest": "b" * 64, "approvals": ["1" * 32, "2" * 32]})
        before = self.files(recovery.output)
        replay.preflight_recovery(native, recovery)
        self.assertEqual(replay.activation_prefix(native, recovery, prepared), 9000)
        self.assertEqual(self.files(recovery.output), before)
        package["source_binding"]["manifest_digest"] = "f" * 64
        with self.assertRaisesRegex(replay.ReplayError, "preactivation package membership differs"):
            replay.preflight_recovery(native, recovery)
        self.assertEqual(self.files(recovery.output), before)

    def test_native_abandonment_foreign_package_and_extra_chunk_refuse_without_writing(self):
        for change in ("abandoned", "foreign", "duplicate", "extra_chunk", "source_mapping"):
            with self.subTest(change=change):
                recovery = self.new_recovery(change)
                native, inventory = self.native_inventory(recovery)
                key = next(iter(inventory["runs"]))
                package = next(iter(inventory["packages"].values()))
                if change == "abandoned":
                    inventory["runs"][key]["state"] = "Abandoned"
                elif change == "foreign":
                    package["run_key"] = "a-different-source"
                elif change == "duplicate":
                    inventory["documents"].append(deepcopy(inventory["documents"][0]))
                elif change == "extra_chunk":
                    inventory["runs"][key]["chunk_count"] = 1
                    inventory["runs"][key]["chunks"] = [{"vid": "f" * 32, "proposal_digest": "f" * 64, "recorded_at": 99}]
                else:
                    name = f"input-{recovery.manifest['runs'][0]['name']}-import.json"
                    original = json.loads(bytes.fromhex(recovery.facts[name]["hex"]))
                    original["account_map"]["unused-extra-code"] = "101000"
                    recovery.facts[name]["hex"] = replay.json_bytes(original).hex()
                before = self.files(recovery.output)
                with self.assertRaises(replay.ReplayError):
                    replay.preflight_recovery(native, recovery)
                self.assertEqual(self.files(recovery.output), before)

    def test_resume_refuses_changed_fund_definitions_and_leg_attribution_before_writing(self):
        for change in ("code", "name", "dimension_id", "vid", "missing", "proposal"):
            with self.subTest(change=change):
                recovery = self.new_recovery(f"fund-{change}")
                native, inventory = self.native_inventory(recovery)
                original_read = native.call.side_effect

                def changed_read(*args, **kwargs):
                    response = original_read(*args, **kwargs)
                    if args == ("dimension", "list", "fund"):
                        response = deepcopy(response)
                        if change == "missing":
                            response["data"]["values"] = []
                        elif change != "proposal":
                            replacements = {"code": "06000", "name": "Different fund",
                                            "dimension_id": 5, "vid": "e" * 32}
                            response["data"]["values"][0][change] = replacements[change]
                    return response

                native.call.side_effect = changed_read
                if change == "proposal":
                    package = next(iter(inventory["packages"].values()))
                    leg = package["chunks"][0]["legs"][0]
                    next(value for value in leg["dimensions"] if value["dimension"] == 7)["value"] = "e" * 32
                before = self.files(recovery.output)
                with self.assertRaises(replay.ReplayError):
                    replay.preflight_recovery(native, recovery)
                self.assertEqual(self.files(recovery.output), before)

    def test_mixed_group_retry_preserves_recorded_receipt_and_stages_only_unrecorded_chunk(self):
        package = {"package_oid": "original", "run_state": "Open", "chunks": [
            {"entry_vid": "first", "proposal_digest": "reviewed-first", "recorded_at": 31},
            {"entry_vid": "second", "proposal_digest": "reviewed-second", "recorded_at": None},
        ]}
        event = {"event": "migration_import_group_staged", "data": {
            "package_oid": "original", "run_vid": "run", "atomic": False,
            "selected_count": 2, "completed_count": 2, "recorded_count": 2, "chunk_count": 2,
            "run_state": "Open", "ready_to_finalize": True,
            "chunks": [{"chunk_index": index, "entry_vid": chunk["entry_vid"],
                        "proposal_digest": chunk["proposal_digest"], "recorded_at": 31 + index,
                        "already_recorded": index == 0} for index, chunk in enumerate(package["chunks"])],
        }}
        receipts = replay.verify_staged_group(event, package, "run", recover=True)
        self.assertEqual([receipt["already_recorded"] for receipt in receipts], [True, False])
        for field, value in (("already_recorded", False), ("recorded_at", 40)):
            changed = deepcopy(event)
            changed["data"]["chunks"][0][field] = value
            with self.assertRaises(replay.ReplayError):
                replay.verify_staged_group(changed, package, "run", recover=True)

    def test_partial_finalization_uses_the_original_empty_snapshot_after_all_staged_receipts(self):
        recovery = self.new_recovery()
        native, inventory = self.native_inventory(recovery, recorded=True)
        first_key = next(iter(inventory["runs"]))
        first = inventory["runs"][first_key]
        first["state"] = "Finalized"
        first_package = next(iter(inventory["packages"].values()))
        first_package["run_state"] = "Finalized"
        first_name = recovery.manifest["runs"][0]["name"]
        with self.assertRaisesRegex(replay.ReplayError, "original plan or preactivation snapshot"):
            replay.preflight_recovery(native, recovery)
        prepared = [{"name": run["name"], "package": inventory["packages"][f"{1000 + i:064x}"]}
                    for i, run in enumerate(recovery.manifest["runs"])]
        prefix = {"known_at": 9000, "packages": replay.activation_membership(prepared)}
        recovery.save("preactivation", prefix)
        recovery.save(f"plan-{first_name}", {"plan": self.plan(first)})
        recovery.input_json(f"{first_name}-finalize-approvals.json",
                            {"proposal_digest": "b" * 64, "approvals": ["1" * 32, "2" * 32]})
        before = self.files(recovery.output)
        replay.preflight_recovery(native, recovery)
        self.assertEqual(replay.activation_prefix(native, recovery, prepared), 9000)
        self.assertEqual(self.files(recovery.output), before)
        for call in native.tb.call_args_list:
            self.assertEqual(call.kwargs["known_at"], 9000)
            self.assertEqual(call.kwargs["expected_gross"], {})
        recovery.facts["preactivation"]["known_at"] = 1
        with self.assertRaisesRegex(replay.ReplayError, "staged native history"):
            replay.preflight_recovery(native, recovery)

    def test_finalization_plan_is_durable_before_any_approval_and_reused_after_lost_response(self):
        recovery = self.new_recovery()
        recovery.save("preactivation", {"known_at": 9000, "packages": {}})
        actual = {"run_vid": "c" * 32, "state": "Open", "ties_out": True,
                  "tie_out_digest": "d" * 64, "chunk_count": 3}
        run = {"name": "run-000", "run_vid": actual["run_vid"]}
        proposed = self.plan(actual)
        native = replay.Native(self.binary, self.binary, recovery.output)
        native.head = mock.Mock(return_value=10000)
        native.approve = mock.Mock(return_value=["1" * 32, "2" * 32])
        submitted = []

        def command(*args, **kwargs):
            if args[:2] == ("migrate", "show"):
                return {"data": actual}
            if "--dry-run" in args:
                return {"data": proposed}
            saved = replay.read_fact(recovery.directory / "plan-run-000.json")
            self.assertEqual(saved["plan"], proposed)
            submitted.append(kwargs["input_text"])
            actual["state"] = "Finalized"
            raise replay.subprocess.TimeoutExpired("fa migrate finalize", 600)

        native.call = mock.Mock(side_effect=command)
        with self.assertRaises(replay.subprocess.TimeoutExpired):
            replay.finalize_recovered(native, recovery, run)
        self.assertEqual(submitted, [proposed["bytes"] + "\n"])
        recovery.close()
        resumed = replay.ReplayRecovery(recovery.output, self.fixture, "31500",
                                        self.binary, self.binary, resume=True)
        self.addCleanup(resumed.close)

        def repeat(*args, **kwargs):
            if args[:2] == ("migrate", "show"):
                return {"data": actual}
            self.assertNotIn("--dry-run", args)
            self.assertEqual(kwargs["input_text"], submitted[0])
            return {"data": {"run_vid": run["run_vid"], "to": "Finalized", "already_recorded": True}}

        native.call = mock.Mock(side_effect=repeat)
        replay.finalize_recovered(native, resumed, run)
        self.assertEqual(native.approve.call_args_list, [
            mock.call(proposed["proposal_digest"], "finalize-reviewer"),
        ])

    def test_failed_plan_checkpoint_never_reaches_approval(self):
        recovery = self.new_recovery()
        recovery.save("preactivation", {"known_at": 10, "packages": {}})
        actual = {"run_vid": "c" * 32, "state": "Open", "ties_out": True,
                  "tie_out_digest": "d" * 64, "chunk_count": 3}
        native = replay.Native(self.binary, self.binary, recovery.output)
        native.call = mock.Mock(side_effect=[{"data": actual}, {"data": self.plan(actual)}])
        native.approve = mock.Mock()
        with mock.patch.object(recovery, "save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                replay.finalize_recovered(native, recovery, {"name": "run-000", "run_vid": actual["run_vid"]})
        native.approve.assert_not_called()


    def test_output_creation_race_never_writes_failure_into_another_owners_directory(self):
        real_mkdir = Path.mkdir
        for action in ("prepare", "run"):
            with self.subTest(action=action):
                output = self.root / action

                def racing_mkdir(path, *args, **kwargs):
                    if path == output:
                        real_mkdir(path, parents=True, exist_ok=False)
                        (path / "other-owner.bin").write_bytes(b"must remain untouched")
                        raise FileExistsError("another process won directory creation")
                    return real_mkdir(path, *args, **kwargs)

                args = [action, "--out", str(output)]
                if action == "run":
                    args += ["--fa", str(self.binary), "--fa-verify", str(self.binary)]
                with mock.patch.object(Path, "mkdir", new=racing_mkdir), \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                        mock.patch.object(replay, "Native") as native:
                    self.assertNotEqual(replay.main(args), 0)
                    native.assert_not_called()
                self.assertEqual(self.files(output), {"other-owner.bin": b"must remain untouched"})

    def test_setup_retry_keeps_original_chart_requests_after_lost_period_acknowledgement(self):
        # Native calls are intercepted at the request boundary. No output from
        # this fixture is allowed to reach the reporting/verification phase.
        class IntakeObserved(Exception):
            pass

        recovery = self.new_recovery()
        chart = json.loads(recovery.artifacts["chart.json"])["accounts"]
        requests = []
        phase = [0]

        def command(native, *args, **kwargs):
            requests.append((phase[0], args))
            if args == ("book", "info"):
                return {"data": self.book_info}
            if args[:2] == ("book", "create"):
                native.book.mkdir()
                return {"data": self.book_info}
            if args[:2] == ("chart", "import"):
                self.assertEqual(json.loads(Path(args[2]).read_bytes())["accounts"],
                                 chart if len(chart) <= 32 else chart[:32]
                                 if Path(args[2]).name == "chart-000.json" else chart[32:64])
                return {"data": {}}
            if args == ("period", "create", "--fiscal-year", "2024"):
                if phase[0] == 0:
                    raise replay.subprocess.TimeoutExpired("fa period create", 600)
                return {"data": {}}
            if args == ("chart", "list"):
                return {"data": {"accounts": [{**row, "leaf": True} for row in chart]}}
            if args[:2] == ("dimension", "list"):
                return {"data": {"values": []}}
            if args[:2] == ("migrate", "show"):
                return {"event": "error", "data": {"exit": 3, "refusal_id": "FA-REF-132"}}
            if args == ("document", "list"):
                return {"data": {"documents": []}}
            raise AssertionError(f"unexpected request: {args}")

        with mock.patch.object(replay.Native, "call", autospec=True, side_effect=command), \
                mock.patch.object(replay.Native, "register_dimension", return_value={}), \
                mock.patch.object(replay.Native, "document", side_effect=IntakeObserved):
            with self.assertRaises(replay.subprocess.TimeoutExpired):
                replay.run_native(self.binary, self.binary, recovery.output,
                                  recovery.manifest, recovery=recovery)
            original_book = replay.read_fact(recovery.directory / "book.json")
            recovery.close()
            resumed = replay.ReplayRecovery(recovery.output, self.fixture, "31500",
                                            self.binary, self.binary, resume=True)
            self.addCleanup(resumed.close)
            phase[0] = 1
            with self.assertRaises(IntakeObserved):
                replay.run_native(self.binary, self.binary, resumed.output,
                                  resumed.manifest, recovery=resumed)
        first = [args for current, args in requests if current == 0 and args[:2] == ("chart", "import")]
        second = [args for current, args in requests if current == 1 and args[:2] == ("chart", "import")]
        self.assertEqual(first, second)
        self.assertEqual(sum(args[:2] == ("book", "create") for _, args in requests), 1)
        self.assertEqual(sum(args[:2] == ("period", "create") for _, args in requests), 2)
        self.assertEqual(replay.read_fact(resumed.directory / "book.json"), original_book)
        self.assertFalse((resumed.output / "report.json").exists())

    def test_lost_approval_acknowledgement_retries_the_same_native_principals_and_digest(self):
        native = replay.Native(self.binary, self.binary, self.root)
        native.signing_keys = {f"public-data-chunk-reviewer-{reviewer}": self.root / f"{reviewer}.key"
                               for reviewer in ("a", "b")}
        digest = "c" * 64
        with mock.patch.object(native, "call", side_effect=replay.subprocess.TimeoutExpired("fa approve", 600)) as first:
            with self.assertRaises(replay.subprocess.TimeoutExpired):
                native.approve(digest, "chunk-reviewer")
        original_request = first.call_args
        responses = [{"data": {"approval_vid": "1" * 32, "already_recorded": True}},
                     {"data": {"approval_vid": "2" * 32, "already_recorded": False}}]
        with mock.patch.object(native, "call", side_effect=responses) as retried:
            self.assertEqual(native.approve(digest, "chunk-reviewer"), ["1" * 32, "2" * 32])
        self.assertEqual(retried.call_args_list[0], original_request)
        self.assertEqual(retried.call_args_list[1], mock.call(
            "approve", "--proposal", digest, "--as", "public-data-chunk-reviewer-b",
            "--sign-key", self.root / "b.key"))

    def test_each_approver_signs_with_its_own_registered_key_and_a_resumed_run_keeps_it(self):
        principals = ["public-data-chunk-reviewer-a", "public-data-chunk-reviewer-b"]
        keys = [self.root / f"{principal}.key" for principal in principals]
        issued = iter(f"{index:032x}" for index in range(1, 9))

        def respond(*args, **_kwargs):
            if args[:3] == ("principal", "key", "new"):
                args[4].write_bytes(b"unit test key file")
            return {"data": {"approval_vid": next(issued)} if args[0] == "approve" else {}}

        def approvals(digest):
            return [("approve", "--proposal", digest, "--as", principal, "--sign-key", key)
                    for principal, key in zip(principals, keys, strict=True)]

        native = replay.Native(self.binary, self.binary, self.root)
        with mock.patch.object(native, "call", side_effect=respond) as call:
            native.approve("c" * 64, "chunk-reviewer")
            native.approve("d" * 64, "chunk-reviewer")
        requests = [request.args for request in call.call_args_list]
        self.assertEqual([request for request in requests if request[0] == "approve"],
                         approvals("c" * 64) + approvals("d" * 64))
        registrations = [("principal", "key", "add", "--sign-key", key, "--as", principal)
                         for principal, key in zip(principals, keys, strict=True)]
        for principal_requests, key, registration in zip((requests[:2], requests[3:5]), keys, registrations, strict=True):
            self.assertEqual(principal_requests, [("principal", "key", "new", "--out", key), registration])
        self.assertEqual(len(requests), 8)

        resumed = replay.Native(self.binary, self.binary, self.root)
        with mock.patch.object(resumed, "call", side_effect=respond) as call:
            resumed.approve("c" * 64, "chunk-reviewer")
        first, second = approvals("c" * 64)
        self.assertEqual([request.args for request in call.call_args_list],
                         [registrations[0], first, registrations[1], second])

    def test_recorded_stage_selection_reuses_exact_approval_identities_without_reapproving(self):
        recovery = self.new_recovery()
        run = {"name": "run-000", "package": {"chunks": [
            {"proposal_digest": "c" * 64}, {"proposal_digest": "d" * 64},
        ]}}
        selected = {"chunks": [{"index": 0, "approvals": ["1" * 32, "2" * 32]},
                               {"index": 1, "approvals": ["3" * 32, "4" * 32]}]}
        path = recovery.input_json("run-000-stage.json", selected)
        before = path.read_bytes()
        native = replay.Native(self.binary, self.binary, recovery.output)
        with mock.patch.object(native, "approve") as approve:
            self.assertEqual(replay.retained_stage_selection(native, recovery, run), path)
            approve.assert_not_called()
        self.assertEqual(path.read_bytes(), before)

    def test_native_read_only_preflight_and_plan_stdin_do_not_depend_on_command_logs(self):
        native = replay.Native(self.binary, self.binary, self.root)
        native.log_path = None
        result = replay.subprocess.CompletedProcess(["fa"], 3,
            stdout='{"event":"error","data":{"exit":3,"refusal_id":"FA-REF-132"}}\n', stderr="")
        with mock.patch.object(replay.subprocess, "run", return_value=result) as process:
            value = native.call("migrate", "show", "unopened-run", expect=(0, 3))
            self.assertEqual(value["data"]["refusal_id"], "FA-REF-132")
            native.call("migrate", "finalize", "--plan", "-", input_text="aabb\n", expect=3)
            self.assertEqual(process.call_args.kwargs["input"], "aabb\n")
        self.assertFalse((self.root / "commands.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
