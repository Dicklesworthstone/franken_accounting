"""Adversarial controls for the live harness's independently checked results."""
from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_live


EXPECTED = {
    "source_system": "test-source",
    "accounts": [
        {"account": "published-type", "debit_minor": "10500", "credit_minor": "500", "signed_minor": "10000"},
        {"account": "published-payment-offset", "debit_minor": "500", "credit_minor": "10500", "signed_minor": "-10000"},
    ],
    "entry_count": 1,
    "leg_count": 4,
}


def report() -> dict:
    return {"event": "trial_balance", "data": {"rows": [
        {"code": "published-type", "debits": "105.00 GBP", "credits": "5.00 GBP", "net": "100.00 GBP"},
        {"code": "published-payment-offset", "debits": "5.00 GBP", "credits": "105.00 GBP", "net": "-100.00 GBP"},
    ]}}


def reviewer_keys(out: Path) -> dict[str, Path]:
    """The key files that start_bulk registers for the two fixture reviewers."""
    return {who: out / f"{who}.key" for who in run_live.REVIEWERS}


def approval_events(principal: str, *, retry: bool = False) -> list[dict]:
    """Explicit unit fixtures, never reported as native execution evidence."""
    offset = run_live.REVIEWERS.index(principal) * 2
    return [{"event": "approved", "book": "c" * 32,
             "authority": {"principal": principal}, "coordinate": {"known_at": 50 + offset + index},
             "data": {"approved_digest": proposal, "approval_vid": f"{offset + index + 1:032x}",
                      "recorded_at": 50 + offset + index, "security_policy_epoch": None if retry else 0,
                      "already_recorded": retry}}
            for index, proposal in enumerate(["a" * 64, "b" * 64])]


EVIDENCE_DOCUMENTS = {"a" * 64: "1" * 64, "b" * 64: "2" * 64}
EVIDENCE_ENTRIES = [f"{index:032x}" for index in (1, 2)]
EVIDENCE_STAGED_AT = dict(zip(EVIDENCE_ENTRIES, (50, 51), strict=True))


def evidence_events(*, retry: bool = False) -> list[dict]:
    """Constructed transport fixtures, separate from native corpus receipts."""
    citations = [{"document_oid": oid, "doc_commit": commitment, "role": "Source"}
                 for oid, commitment in EVIDENCE_DOCUMENTS.items()]
    return [{"event": "evidence_attached", "book": "c" * 32,
             "authority": {"principal": "operator"}, "coordinate": {"known_at": 200 if retry else 70 + index},
             "data": {"entry": entry, "supplement_vid": f"{100 + index:032x}",
                      "entry_digest": f"{300 + index:064x}", "body_digest": f"{400 + index:064x}",
                      "recorded_at": 70 + index, "already_recorded": retry,
                      "documents": copy.deepcopy(citations)}}
            for index, entry in enumerate(EVIDENCE_ENTRIES)]


SOURCE_CHUNKS = [{"entry_vid": "00000000000000000000000000000009", "proposal_digest": "a" * 64},
                 {"entry_vid": "0102030405060708090a0b0c0d0e0f10", "proposal_digest": "b" * 64}]
SOURCE_INPUTS = {"book_id": "00112233445566778899aabbccddeeff", "run_vid": "102132435465768798a9bacbdcedfe0f",
                 "source_oid": "1" * 64, "source_commit": "2" * 64, "package_oid": "3" * 64,
                 "source_rows": 4, "chunks": SOURCE_CHUNKS}


def attributed_fixture():
    """Synthetic native observations for adversarial helper controls only."""
    from test_public_spend import fixture
    spec, raw = fixture()
    bundle = run_live.public_spend.build_bundle(spec, raw, native_attribution=True)
    attribution = json.loads(bundle["native_attribution.json"])
    cost_centers, parties = [], []
    created = {"cost_center": {}, "party": {}}
    for index, source in enumerate(attribution["cost_centers"]):
        row = {"dimension": "cost_center", "dimension_id": 2, "code": source["code"], "name": source["name"],
               "parent": None, "valid_from": None, "valid_to": None,
               "vid": f"{index + 100:032x}", "recorded_at": index + 10}
        cost_centers.append(row)
        created["cost_center"][row["code"]] = {"value": copy.deepcopy(row), "already_recorded": False}
    for index, source in enumerate(attribution["suppliers"]):
        vid = f"{index + 200:032x}"
        row = {"code": source["code"], "kind": "Counterparty", "dimension_id": 12,
               "vid": vid, "dimension_value_vid": f"{index + 300:032x}", "created_at": index + 20,
               "name": {"untrusted_content": source["name"], "source": "P:" + vid}}
        parties.append(row)
        created["party"][row["code"]] = {"target": vid, "recorded_at": index + 20, "already_recorded": False}
    identities = run_live.check_attribution_inventory(attribution, cost_centers, parties, created)
    return spec, raw, bundle, attribution, cost_centers, parties, created, identities


def attributed_export(path, bundle, identities):
    """Construct a labeled transport fixture; never an actual native export."""
    normalized = list(csv.DictReader(io.StringIO(bundle["legacy.csv"].decode())))
    expected = json.loads(bundle["expected_tb.json"])
    fieldnames = ["entry_id", "line_no", "effective_date", "recorded_seq", "entry_class", "account_code",
                  "side", "amount", "currency", "unit_scale", "description", "migrated_from", "memo", "dimension_set_v1"]
    identifiers, ordinals = {}, {}
    exported = []
    for original in normalized:
        source_id = original["entry_id"]
        identifier = identifiers.setdefault(source_id, f"{len(identifiers) + 500:032x}")
        ordinal = ordinals[source_id] = ordinals.get(source_id, 0) + 1
        exported.append({"entry_id": identifier, "line_no": str(ordinal), "effective_date": original["effective_date"],
                         "recorded_seq": "50", "entry_class": "12", "account_code": original["account_code"],
                         "side": original["side"], "amount": original["amount"], "currency": "GBP", "unit_scale": "2",
                         "description": original["description"], "migrated_from": expected["source_system"] + ":" + source_id,
                         "memo": original["memo"], "dimension_set_v1": ";".join(
                             f"{kind}:{vid}" for kind, vid in run_live.source_dimensions(original, identities))})
    with path.open("w", encoding="utf-8", newline="") as stream:
        stream.write("# synthetic transport fixture; not native evidence\n")
        writer = csv.DictWriter(stream, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(exported)
    return exported


class NativeAttributionControls(unittest.TestCase):
    def test_registration_uses_bounded_keys_without_shortening_source_identity(self):
        _, _, _, attribution, costs, parties, created, expected = attributed_fixture()
        keys = []
        with tempfile.TemporaryDirectory() as directory:
            native = mock.Mock(out=Path(directory), book_id="c" * 32, owner_principal="operator")

            def observed(args):
                if args == ["dimension", "list", "cost_center"]:
                    return {"data": {"values": costs}}
                if args == ["party", "list"]:
                    return {"data": {"parties": parties}}
                if args[:2] == ["dimension", "add"]:
                    kind, code = args[2:4]
                    self.assertEqual(args[args.index("--name") + 1], created[kind][code]["value"]["name"])
                    event, data = "dimension_value_recorded", copy.deepcopy(created[kind][code])
                    default_key = f"dimension:{kind}:{code}"
                else:
                    self.assertEqual(args[:2], ["party", "add"])
                    source = json.loads(Path(args[2]).read_bytes())
                    kind, code = "party", source["code"]
                    original = next(value for value in attribution["suppliers"] if value["code"] == code)
                    self.assertEqual(source, {"code": code, "kind": "Counterparty", "name": original["name"]})
                    event, data = "rea_recorded", {**created[kind][code], "object": "party", "code": code}
                    default_key = f"party:{code}"
                # Emulate the native key bound that rejected the complete HMRC
                # workload, while keeping the exact full SHA-256 identity.
                key = args[args.index("--key") + 1] if "--key" in args else default_key
                self.assertLessEqual(len(key.encode("utf-8")), 64)
                self.assertEqual(key, code)
                self.assertEqual(len(code), 64)
                self.assertNotIn(key, keys)
                keys.append(key)
                return {"event": event, "book": native.book_id,
                        "authority": {"principal": native.owner_principal}, "data": data}

            native.one.side_effect = observed
            self.assertEqual(run_live.register_attribution(native, attribution), expected)
            self.assertEqual(len(keys), len(attribution["cost_centers"]) + len(attribution["suppliers"]))
            self.assertEqual(json.loads((native.out / "native-attribution-identities.json").read_bytes()), expected)

    def test_prepared_profiles_refuse_a_switch_or_rehashed_attribution_map(self):
        spec, raw, bundle, *_ = attributed_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_live.public_spend.write_bundle(root, bundle)
            with mock.patch.object(run_live.public_spend, "load_sources", return_value={spec["id"]: spec}):
                _, expected = run_live.verify_prepared(root, spec["id"], native_attribution=True)
                self.assertEqual(expected["leg_count"], 10)
                with self.assertRaises(run_live.CheckError):
                    run_live.verify_prepared(root, spec["id"])
                changed = json.loads((root / "native_attribution.json").read_bytes())
                changed["suppliers"][0]["name"] = "another source label"
                (root / "native_attribution.json").write_bytes(run_live.json_bytes(changed))
                receipt = json.loads((root / "receipt.json").read_bytes())
                receipt["files"]["native_attribution.json"] = {
                    "sha256": run_live.digest((root / "native_attribution.json").read_bytes()),
                    "bytes": (root / "native_attribution.json").stat().st_size,
                }
                (root / "receipt.json").write_bytes(run_live.json_bytes(receipt))
                with self.assertRaises(run_live.CheckError):
                    run_live.verify_prepared(root, spec["id"], native_attribution=True)

    def test_inventory_binds_every_original_label_to_its_actual_native_value(self):
        _, _, _, attribution, cost_centers, parties, created, good = attributed_fixture()
        self.assertEqual(set(good), {"cost_center", "party"})
        self.assertEqual(len(good["cost_center"]), 2)
        self.assertEqual(len(good["party"]), 2)
        for label in ("cost-name", "cost-parent", "party-name", "party-name-envelope", "party-kind",
                      "party-object-instead-of-value", "party-value-alias", "party-created-at", "missing-party"):
            costs, people = copy.deepcopy(cost_centers), copy.deepcopy(parties)
            if label == "cost-name":
                costs[0]["name"] = "another area"
            elif label == "cost-parent":
                costs[0]["parent"] = costs[1]["code"]
            elif label == "party-name":
                people[0]["name"]["untrusted_content"] = "Another supplier"
            elif label == "party-name-envelope":
                people[0]["name"] = people[0]["name"]["untrusted_content"]
            elif label == "party-kind":
                people[0]["kind"] = "Company"
            elif label == "party-object-instead-of-value":
                people[0]["dimension_value_vid"] = people[0]["vid"]
            elif label == "party-value-alias":
                people[0]["dimension_value_vid"] = people[1]["dimension_value_vid"]
            elif label == "party-created-at":
                people[0]["created_at"] += 1
            else:
                people.pop()
            with self.subTest(label=label), self.assertRaises(run_live.CheckError):
                run_live.check_attribution_inventory(attribution, costs, people, created)

    def test_prepared_members_keep_exact_attribution_even_with_unchanged_money(self):
        _, _, bundle, _, _, _, _, identities = attributed_fixture()
        normalized = list(csv.DictReader(io.StringIO(bundle["legacy.csv"].decode())))
        groups = {}
        for original in normalized:
            chunk = groups.setdefault(original["entry_id"], {
                "index": len(groups), "effective_date": original["effective_date"], "legs": [], "leg_count": 0})
            chunk["legs"].append({"index": chunk["leg_count"], "account": original["account_code"],
                                  "side": {"D": "debit", "C": "credit"}[original["side"]],
                                  "amount": original["amount"] + " GBP", "dimensions": [
                                      {"dimension": kind, "value": vid}
                                      for kind, vid in run_live.source_dimensions(original, identities)]})
            chunk["leg_count"] += 1
        chunks = list(groups.values())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "legacy.csv").write_bytes(bundle["legacy.csv"])
            run_live.check_prepared_attribution(chunks, root, identities)
            for dimension_index in (0, 1):
                changed = copy.deepcopy(chunks)
                kind = "cost_center" if dimension_index == 0 else "party"
                old = changed[0]["legs"][0]["dimensions"][dimension_index]["value"]
                replacement = next(value["value"] for value in identities[kind].values() if value["value"] != old)
                changed[0]["legs"][0]["dimensions"][dimension_index]["value"] = replacement
                with self.subTest(kind=kind), self.assertRaises(run_live.CheckError):
                    run_live.check_prepared_attribution(changed, root, identities)
            changed = copy.deepcopy(chunks)
            changed[0]["legs"][1]["dimensions"] = []  # Losing only the modeled offset's tags still matters.
            with self.assertRaises(run_live.CheckError):
                run_live.check_prepared_attribution(changed, root, identities)

    def test_every_exported_tag_and_original_dimension_gross_cell_is_required(self):
        _, _, bundle, attribution, _, _, _, identities = attributed_fixture()
        expected = json.loads(bundle["expected_tb.json"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "legacy.csv").write_bytes(bundle["legacy.csv"])
            good = root / "native.csv"
            original = attributed_export(good, bundle, identities)
            self.assertEqual(run_live.check_export(good, root, expected, attribution=attribution, identities=identities),
                             {"entries": 3, "legs": 10})
            for kind in ("cost_center", "party"):
                path = root / f"wrong-{kind}.csv"
                mutation = run_live.tamper_export_attribution(good, path, kind, identities)
                self.assertEqual(mutation["changed_legs"], 1)
                modified = run_live.export_rows(path)
                self.assertEqual([{key: value for key, value in row.items() if key != "dimension_set_v1"}
                                  for row in original],
                                 [{key: value for key, value in row.items() if key != "dimension_set_v1"}
                                  for row in modified])
                with self.subTest(kind=kind), self.assertRaises(run_live.CheckError):
                    run_live.check_export(path, root, expected, attribution=attribution, identities=identities)
            changed = copy.deepcopy(attribution)
            for row in changed["cost_centers"][0]["accounts"]:
                row["debit_minor"] = str(int(row["debit_minor"]) + 1)
                row["credit_minor"] = str(int(row["credit_minor"]) + 1)
            with self.assertRaisesRegex(run_live.CheckError, "gross/net"):
                run_live.check_export(good, root, expected, attribution=changed, identities=identities)
            with self.assertRaises(run_live.CheckError):
                run_live.check_export(good, root, expected)

    def test_dimension_codec_rejects_ambiguous_or_noncanonical_native_tags(self):
        good = "2:" + "a" * 32 + ";12:" + "b" * 32
        self.assertEqual(run_live.dimension_set(good), ((2, "a" * 32), (12, "b" * 32)))
        for changed in (good.replace("2:", "02:", 1), good.upper(), good + ";", good + ";2:" + "c" * 32,
                        good.replace(";12:", ";2:"), "4294967296:" + "a" * 32, good + " "):
            with self.subTest(value=changed), self.assertRaises(run_live.CheckError):
                run_live.dimension_set(changed)

    def test_cost_center_scope_cannot_be_replaced_by_equal_aggregate_amounts(self):
        value = {**copy.deepcopy(EXPECTED), "code": "c" * 64}
        event = report()
        event["data"]["dimension"] = {"dimension": "cost_center", "value": value["code"], "values": [value["code"]]}
        run_live.check_cost_center_report(event, value)
        for dimension in ({"dimension": "party", "value": value["code"], "values": [value["code"]]},
                          {"dimension": "cost_center", "value": "d" * 64, "values": [value["code"]]},
                          {"dimension": "cost_center", "value": value["code"], "values": [value["code"], "d" * 64]}):
            changed = copy.deepcopy(event)
            changed["data"]["dimension"] = dimension
            with self.assertRaises(run_live.CheckError):
                run_live.check_cost_center_report(changed, value)


def source_binding_event(*, complete: bool = False, retry: bool = False) -> dict:
    """Constructed transport observations; no native acceptance is asserted."""
    binding = {key: value for key, value in SOURCE_INPUTS.items() if key != "chunks"}
    binding.update(manifest_vid="4" * 32, manifest_digest="5" * 64, run_body_digest="6" * 64,
                   package_commit="7" * 64, expected_chunks=2, recorded_chunks=2 if complete else 0,
                   missing_chunks=[] if complete else [chunk["entry_vid"] for chunk in SOURCE_CHUNKS],
                   unexpected_chunks=[], complete=complete)
    return {"event": "migration_import_prepared", "book": SOURCE_INPUTS["book_id"],
            "coordinate": {"known_at": 96 if retry else 41},
            "data": {"source_binding": binding, "recorded_at": 40, "already_recorded": retry,
                     "run_body_digest": "6" * 64, "package_commit": "7" * 64,
                     "source_binding_receipt": {"control_entry": "8" * 32, "recorded_at": 41,
                                                "already_recorded": retry}}}


def source_report_fixture() -> tuple[bytes, bytes]:
    # Deliberately only a container fixture: its placeholder certificate and
    # records cannot pass fa-verify. Native proof acceptance is tested separately.
    # These fixed non-palindromic VID bytes also catch the numeric-hex byte order.
    manifest = (b"FA-MIGRATION-SOURCE\0\x01\x00"
                + bytes.fromhex("00112233445566778899aabbccddeeff0ffeeddccbbaa9988776655443322110")
                + bytes.fromhex("66" * 32 + "11" * 32 + "22" * 32 + "33" * 32 + "77" * 32)
                + bytes.fromhex("04000000000000000200000009000000000000000000000000000000")
                + bytes.fromhex("aa" * 32 + "100f0e0d0c0b0a090807060504030201" + "bb" * 32))
    def blob(value: bytes) -> bytes:
        return len(value).to_bytes(4, "little") + value
    header = blob(b"fa:report-bundle:v1") + b"\x01\x00\x01\x00"
    records = b"\x01\x00\x00\x00\x01\x00\x00\x00" + blob(b"r")
    witnesses = b"\x00\x00\x00\x00\x01\x00\x00\x00" + bytes(8) + blob(manifest)
    return header + blob(b"c") + blob(b"s") + blob(b"p") + records + witnesses, manifest


class LiveOracleControls(unittest.TestCase):
    @staticmethod
    def native_fixture(root: Path, *, daemon: bool = False):
        paths = [root / name for name in ("fa", "fa-verify", "fad")]
        for path in paths:
            path.write_bytes(("test executable bytes: " + path.name).encode())
            path.chmod(0o755)
        out = root / "execution"
        out.mkdir()
        return run_live.Native(paths[0], paths[1], out, 10, paths[2] if daemon else None)

    def test_initial_executable_hash_is_retained_and_replacement_prevents_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            original = native.fa.read_bytes()
            self.assertEqual(native.identities["fa"]["sha256"], hashlib.sha256(original).hexdigest())
            native.fa.write_bytes(b"different executable")
            with mock.patch.object(run_live.subprocess, "run") as execute:
                with self.assertRaisesRegex(run_live.CheckError, "executable changed"):
                    native.execute(["book", "info"])
                execute.assert_not_called()
            self.assertEqual(native.calls, 0)
            self.assertFalse((native.out / "commands.jsonl").exists())
            self.assertEqual(native.identities["fa"]["sha256"], hashlib.sha256(original).hexdigest())

    def test_replacement_during_command_retains_completed_output_but_refuses_success(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            stdout = b'{"event":"book_info","data":{}}\n'
            def replace_during_command(*args, **kwargs):
                native.fa.write_bytes(b"replacement installed while native command ran")
                return run_live.subprocess.CompletedProcess(args[0], 0, stdout, b"")
            with mock.patch.object(run_live.subprocess, "run", side_effect=replace_during_command):
                with self.assertRaisesRegex(run_live.CheckError, "executable changed"):
                    native.execute(["book", "info"])
            records = [json.loads(line) for line in (native.out / "commands.jsonl").read_text().splitlines()]
            self.assertEqual([record["state"] for record in records], ["started", "completed"])
            self.assertEqual(records[-1]["exit"], 0)
            self.assertEqual((native.out / "transcript" / "00001.stdout.jsonl").read_bytes(), stdout)

    def test_changed_fa_does_not_prevent_cleanup_with_unchanged_fad(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory), daemon=True)
            native.fa.write_bytes(b"replacement fa")
            completed = run_live.subprocess.CompletedProcess([], 0, b'{"event":"fad_stopped"}\n', b"")
            with mock.patch.object(run_live.subprocess, "run", return_value=completed) as execute:
                self.assertEqual(native.execute(["stop"], daemon_control=True), [{"event": "fad_stopped"}])
                self.assertEqual(execute.call_args.args[0][0], str(native.fad))
            with self.assertRaisesRegex(run_live.CheckError, "executable changed"):
                native.check_executables()

    def test_timeout_keeps_exact_stdin_and_partial_receipts_without_confirming_completion(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            request = b'{"chunks":[{"index":0,"approvals":["A:exact-reference"]}]}\n'
            partial = b'{"event":"migration_import_progress","data":{"completed_count":1}}\n'
            timeout = run_live.subprocess.TimeoutExpired("fa", 10, output=partial, stderr=b"interrupted\n")
            with mock.patch.object(run_live.subprocess, "run", side_effect=timeout):
                with self.assertRaisesRegex(run_live.CheckError, "timed out"):
                    native.execute(["migrate", "import", "--action", "stage", "--intent", "-"], request_bytes=request)
            records = [json.loads(line) for line in (native.out / "commands.jsonl").read_text().splitlines()]
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["state"], "started")
            self.assertEqual((native.out / records[0]["stdin_path"]).read_bytes(), request)
            self.assertEqual(records[0]["stdin_sha256"], hashlib.sha256(request).hexdigest())
            self.assertEqual((native.out / "transcript" / "00001.stdout.jsonl").read_bytes(), partial)
            self.assertEqual((native.out / "transcript" / "00001.stderr.txt").read_bytes(), b"interrupted\n")

    def test_final_identity_check_prevents_pass_and_records_original_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fa, verifier = root / "fa", root / "fa-verify"
            for path in (fa, verifier):
                path.write_bytes(("initial " + path.name).encode())
                path.chmod(0o755)
            initial = hashlib.sha256(verifier.read_bytes()).hexdigest()
            out = root / "execution"
            def complete_then_replace(native, *_):
                verifier.write_bytes(b"new verifier installed before result publication")
                return {"status": "PASS", "checks": []}
            arguments = ["run_live.py", "--prepared", str(root), "--dataset", "fixture", "--out", str(out),
                         "--fa", str(fa), "--fa-verify", str(verifier)]
            with (mock.patch.object(sys, "argv", arguments),
                  mock.patch.object(run_live, "verify_prepared", return_value=({}, {})),
                  mock.patch.object(run_live, "run", side_effect=complete_then_replace),
                  mock.patch.object(sys, "stdout", io.StringIO())):
                self.assertEqual(run_live.main(), 1)
            result = json.loads((out / "result.json").read_bytes())
            self.assertEqual(result["status"], "FAIL")
            self.assertIn("executable changed", result["executable_identity_error"])
            self.assertEqual(result["fa_verify_sha256"], initial)
            self.assertNotIn("executable_identity_guards", result["checks"])

    def test_initial_identity_failure_records_no_native_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "fa"
            executable.write_bytes(b"fixture")
            executable.chmod(0o755)
            out = root / "execution"
            arguments = ["run_live.py", "--prepared", str(root), "--dataset", "fixture", "--out", str(out),
                         "--fa", str(executable), "--fa-verify", str(executable)]
            with (mock.patch.object(sys, "argv", arguments),
                  mock.patch.object(run_live, "verify_prepared", return_value=({}, {})),
                  mock.patch.object(run_live, "executable_identity", side_effect=run_live.CheckError("unstable initial executable")),
                  mock.patch.object(run_live, "run") as run,
                  mock.patch.object(sys, "stdout", io.StringIO())):
                self.assertEqual(run_live.main(), 1)
                run.assert_not_called()
            result = json.loads((out / "result.json").read_bytes())
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["native_calls"], 0)
            self.assertIn("may have committed", result["boundary"])

    def test_group_size_must_be_an_integer_before_any_execution(self):
        for invalid in (True, 1.0, 0, 4097):
            with self.subTest(size=invalid), self.assertRaisesRegex(run_live.CheckError, "must be an integer"):
                run_live.Native(Path("fa"), Path("verify"), Path("unused"), 10, stage_group_size=invalid)

    def test_approval_group_receipts_bind_every_digest_reviewer_book_and_publication(self):
        proposals = ["a" * 64, "b" * 64]
        principal = run_live.REVIEWERS[0]
        good = approval_events(principal)
        parameters = dict(principal=principal, book_id="c" * 32, previous={})
        self.assertEqual(run_live.check_approval_group(good, proposals, **parameters),
                         [event["data"] for event in good])
        mutations = [
            lambda events: events.pop(),
            lambda events: events.append(copy.deepcopy(events[0])),
            lambda events: events.reverse(),
            lambda events: events[1].update(event="unrelated"),
            lambda events: events[1].update(book="d" * 32),
            lambda events: events[1]["authority"].update(principal=run_live.REVIEWERS[1]),
            lambda events: events[1].update(authority=None),
            lambda events: events[1]["data"].update(approved_digest="d" * 64),
            lambda events: events[1]["data"].update(approval_vid=events[0]["data"]["approval_vid"]),
            lambda events: events[1]["data"].update(approval_vid="not-a-native-id"),
            lambda events: events[1]["data"].update(recorded_at=50),
            lambda events: events[1]["data"].update(recorded_at=True),
            lambda events: events[1]["data"].update(recorded_at=0),
            lambda events: events[1]["data"].update(security_policy_epoch=True),
            lambda events: events[1]["data"].update(security_policy_epoch=-1),
            lambda events: events[1]["data"].update(already_recorded=0),
            lambda events: events[1]["data"].update(already_recorded=True),
            lambda events: events[1]["coordinate"].update(known_at=50),
            lambda events: events[1]["coordinate"].update(known_at=True),
        ]
        for index, mutate in enumerate(mutations):
            wrong = copy.deepcopy(good)
            mutate(wrong)
            with self.subTest(mutation=index), self.assertRaises(run_live.CheckError):
                run_live.check_approval_group(wrong, proposals, **parameters)
        # A second reviewer must not reuse the first reviewer's native receipt.
        parameters["previous"] = {(principal, event["data"]["approved_digest"]): event["data"] for event in good}
        parameters["principal"] = run_live.REVIEWERS[1]
        second = approval_events(run_live.REVIEWERS[1])
        run_live.check_approval_group(second, proposals, **parameters)
        second[0]["data"]["approval_vid"] = good[0]["data"]["approval_vid"]
        with self.assertRaisesRegex(run_live.CheckError, "share a native identity"):
            run_live.check_approval_group(second, proposals, **parameters)

    def test_approval_group_retries_require_original_ids_sequences_and_retry_envelopes(self):
        principal = run_live.REVIEWERS[0]
        original = approval_events(principal)
        previous = {(principal, event["data"]["approved_digest"]): event["data"] for event in original}
        retry = approval_events(principal, retry=True)
        for event in retry:
            event["coordinate"]["known_at"] = 120  # Current head, original receipt sequence.
        proposals = ["a" * 64, "b" * 64]
        parameters = dict(principal=principal, book_id="c" * 32, previous=previous)
        run_live.check_approval_group(retry, proposals, **parameters)
        mutations = [
            lambda data: data.update(approval_vid="d" * 32),
            lambda data: data.update(recorded_at=49),
            lambda data: data.update(already_recorded=False),
            lambda data: data.update(security_policy_epoch=0),
            lambda data: data.pop("security_policy_epoch"),
        ]
        for index, mutate in enumerate(mutations):
            wrong = copy.deepcopy(retry)
            mutate(wrong[1]["data"])
            with self.subTest(mutation=index), self.assertRaises(run_live.CheckError):
                run_live.check_approval_group(wrong, proposals, **parameters)

    def test_two_approval_calls_preserve_exact_stdin_tokens_pairs_and_retry_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            native.batch_approvals, native.book_id = True, "c" * 32
            native.reviewer_tokens = [native.out / f"{principal}.token" for principal in run_live.REVIEWERS]
            native.reviewer_keys = reviewer_keys(native.out)
            proposals = ["a" * 64, "b" * 64]
            expected = [[f"{1:032x}", f"{3:032x}"], [f"{2:032x}", f"{4:032x}"]]
            observations = []
            def execute(command, **kwargs):
                token = Path(command[command.index("--token") + 1])
                index = native.reviewer_tokens.index(token)
                principal = run_live.REVIEWERS[index]
                retry = len(observations) >= 2
                observations.append((command, kwargs["input"]))
                stdout = ("".join(json.dumps(event) + "\n" for event in approval_events(principal, retry=retry))).encode()
                return run_live.subprocess.CompletedProcess(command, 0, stdout, b"")
            with mock.patch.object(run_live.subprocess, "run", side_effect=execute):
                self.assertEqual(native.approval_group(proposals), expected)
                self.assertEqual(native.approval_group(proposals), expected)
            self.assertEqual(native.approval_group_requests, 4)
            self.assertEqual(len(native.approval_receipts), 4)
            request = run_live.json_bytes(proposals)
            for index, (command, forwarded) in enumerate(observations):
                self.assertEqual(forwarded, request)
                self.assertEqual(command[command.index("--sign-key") + 1],
                                 str(native.reviewer_keys[run_live.REVIEWERS[index % 2]]))
                self.assertIn("--proposals", command)
                self.assertEqual(command[command.index("--proposals") + 1], "-")
                self.assertNotIn("--as", command)
                self.assertNotIn("--proposal", command)
            starts = [json.loads(line) for line in (native.out / "commands.jsonl").read_text().splitlines()
                      if json.loads(line)["state"] == "started"]
            self.assertEqual(len(starts), 4)
            for record in starts:
                self.assertEqual(record["stdin_sha256"], run_live.digest(request))
                self.assertEqual((native.out / record["stdin_path"]).read_bytes(), request)

    def test_partial_approval_failure_keeps_actual_prefix_and_never_approves_second_reviewer(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            native.batch_approvals, native.book_id = True, "c" * 32
            native.reviewer_tokens = [native.out / f"{principal}.token" for principal in run_live.REVIEWERS]
            native.reviewer_keys = reviewer_keys(native.out)
            prefix = json.dumps(approval_events(run_live.REVIEWERS[0])[0]).encode() + b"\n"
            stdout = prefix + b'{"event":"error","data":{"message":"capability expired"}}\n'
            completed = run_live.subprocess.CompletedProcess([], 6, stdout, b"authority refusal\n")
            with mock.patch.object(run_live.subprocess, "run", return_value=completed) as execute:
                with self.assertRaisesRegex(run_live.CheckError, "exited 6"):
                    native.approval_group(["a" * 64, "b" * 64])
                execute.assert_called_once()
            self.assertEqual(native.approval_receipts, {})
            self.assertEqual(native.approval_group_requests, 1)
            self.assertEqual((native.out / "transcript/00001.stdout.jsonl").read_bytes(), stdout)
            records = [json.loads(line) for line in (native.out / "commands.jsonl").read_text().splitlines()]
            self.assertEqual(records[-1]["exit"], 6)
            self.assertEqual(json.loads((native.out / records[0]["stdin_path"]).read_bytes()), ["a" * 64, "b" * 64])

    def test_second_reviewer_failure_and_expired_retry_never_use_cached_approvals_as_success(self):
        for fail_on_retry in (False, True):
            with self.subTest(retry=fail_on_retry), tempfile.TemporaryDirectory() as directory:
                native = self.native_fixture(Path(directory))
                native.batch_approvals, native.book_id = True, "c" * 32
                native.reviewer_tokens = [native.out / f"{principal}.token" for principal in run_live.REVIEWERS]
                native.reviewer_keys = reviewer_keys(native.out)
                calls = []
                def execute(command, **kwargs):
                    calls.append(command)
                    index = native.reviewer_tokens.index(Path(command[command.index("--token") + 1]))
                    refuse = len(calls) == (3 if fail_on_retry else 2)
                    events = approval_events(run_live.REVIEWERS[index])
                    stdout = ("".join(json.dumps(event) + "\n" for event in events[:1 if refuse else 2])).encode()
                    if refuse:
                        stdout += b'{"event":"error","data":{"message":"authority revoked"}}\n'
                    return run_live.subprocess.CompletedProcess(command, 6 if refuse else 0, stdout, b"")
                with mock.patch.object(run_live.subprocess, "run", side_effect=execute):
                    if fail_on_retry:
                        native.approval_group(["a" * 64, "b" * 64])
                    with self.assertRaisesRegex(run_live.CheckError, "exited 6"):
                        native.approval_group(["a" * 64, "b" * 64])
                self.assertEqual(len(calls), 3 if fail_on_retry else 2)
                self.assertEqual(len(native.approval_receipts), 4 if fail_on_retry else 2)
                retained = native.out / "transcript" / f"{len(calls):05d}.stdout.jsonl"
                self.assertIn(b'"authority revoked"', retained.read_bytes())
                self.assertTrue(all("--proposals" in command and "--token" in command
                                    and "--as" not in command and "--grant" not in command for command in calls))

    def test_batch_run_transposes_checked_reviewer_receipts_into_exact_native_stage_selection(self):
        for via_daemon in (False, True):
            with self.subTest(daemon=via_daemon), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                native = self.native_fixture(root, daemon=via_daemon)
                native.batch_approvals, native.stage_group_size = True, 2
                prepared = root / "prepared"
                prepared.mkdir()
                for name in ("raw.csv", "legacy.csv", "receipt.json", "provenance.jsonl",
                             "records.jsonl", "expected_tb.json", "columns.toml"):
                    (prepared / name).write_bytes(f"retained {name}\n".encode())
                (prepared / "account_map.json").write_text("{}", encoding="utf-8")
                expected = {**EXPECTED, "period_start": "2025-12-01", "entry_count": 2,
                            "entries": [{"entry_id": "first"}, {"entry_id": "second"}]}
                chunks = [{"entry_vid": "first", "proposal_digest": "a" * 64, "leg_count": 2},
                          {"entry_vid": "second", "proposal_digest": "b" * 64, "leg_count": 2}]
                real_one = native.one
                def setup_or_stage(args, **kwargs):
                    if args[:2] == ["book", "create"]:
                        return {"book": "c" * 32, "data": {"book_id": "c" * 32}}
                    if args[:2] == ["document", "read"]:
                        Path(args[args.index("--out") + 1]).write_bytes((prepared / args[2]).read_bytes())
                        return {"data": {"view": "full"}}
                    if args[:2] == ["migrate", "open"]:
                        return {"data": {"run_vid": "run"}}
                    if args[:4] == ["migrate", "import", "--action", "prepare"]:
                        return {"data": {"mode": "FullDetail", "sole_opening_source": True,
                                         "chunks": chunks, "package_oid": "package", "already_recorded": True}}
                    if args[:4] == ["migrate", "import", "--action", "stage"]:
                        return real_one(args, **kwargs)
                    if args[0] == "tb":
                        return {"data": {"rows": []}}
                    return {"data": {}}
                def start_bulk():
                    native.reviewer_tokens = [native.out / f"{principal}.token" for principal in run_live.REVIEWERS]
                    native.reviewer_keys = reviewer_keys(native.out)
                    if via_daemon:
                        native.daemon = mock.Mock()
                        native.daemon.poll.return_value = None
                observed = []
                def execute(command, **kwargs):
                    observed.append((command, kwargs["input"]))
                    if "--proposals" in command:
                        index = native.reviewer_tokens.index(Path(command[command.index("--token") + 1]))
                        events = approval_events(run_live.REVIEWERS[index], retry=len(observed) > 2)
                        stdout = ("".join(json.dumps(event) + "\n" for event in events)).encode()
                        return run_live.subprocess.CompletedProcess(command, 0, stdout, b"")
                    if "--proposal" in command:
                        index = native.reviewer_tokens.index(Path(command[command.index("--token") + 1]))
                        events = approval_events(run_live.REVIEWERS[index], retry=len(observed) > 4)
                        event = next(event for event in events if event["data"]["approved_digest"]
                                     == command[command.index("--proposal") + 1])
                        return run_live.subprocess.CompletedProcess(command, 0, json.dumps(event).encode() + b"\n", b"")
                    # Stop at the actual stage transport after its exact request
                    # has been written. This remains a constructed unit case.
                    return run_live.subprocess.CompletedProcess(command, 6, b'{"event":"error"}\n', b"stage boundary\n")
                with (
                    mock.patch.object(native, "one", side_effect=setup_or_stage),
                    mock.patch.object(native, "document", side_effect=lambda path, *_: path.name),
                    mock.patch.object(native, "head", return_value=200),
                    mock.patch.object(native, "start_bulk", side_effect=start_bulk),
                    mock.patch.object(run_live.subprocess, "run", side_effect=execute),
                    self.assertRaisesRegex(run_live.CheckError, "exited 6"),
                ):
                    run_live.run(native, prepared, "fixture", expected)
                keys = [str(native.reviewer_keys[who]) for who in run_live.REVIEWERS]
                signed = [command[command.index("--sign-key") + 1] for command, _ in observed[:-1]]
                if via_daemon:
                    # A daemon reads no client key, so each digest is signed
                    # by the client: A/A, B/B, the exact retry, stage.
                    self.assertEqual(len(observed), 9)
                    self.assertEqual(signed, [keys[0], keys[0], keys[1], keys[1]] * 2)
                    self.assertEqual([command[command.index("--proposal") + 1] for command, _ in observed[:-1]],
                                     ["a" * 64, "b" * 64] * 4)
                else:
                    self.assertEqual(len(observed), 5)  # A/B, exact A/B retry, stage.
                    self.assertEqual(signed, keys * 2)
                    for command, request in observed[:-1]:
                        self.assertEqual(request, run_live.json_bytes(["a" * 64, "b" * 64]))
                        self.assertEqual(command[command.index("--proposals") + 1], "-")
                for command, _ in observed[:-1]:
                    self.assertEqual("--via" in command, via_daemon)
                    self.assertNotIn("--as", command)
                selection = {"chunks": [{"index": 0, "approvals": [f"{1:032x}", f"{3:032x}"]},
                                         {"index": 1, "approvals": [f"{2:032x}", f"{4:032x}"]}]}
                self.assertEqual(json.loads(observed[-1][1]), selection)
                self.assertEqual((native.out / "stage-00000.json").read_bytes(), observed[-1][1])

    def test_bad_approval_selection_or_missing_independent_tokens_refuses_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            native.batch_approvals, native.book_id = True, "c" * 32
            native.reviewer_tokens = [native.out / "first.token", native.out / "second.token"]
            invalid = [[], ["a" * 64] * 2, ["a" * 64, "not-a-digest"], ["a" * 64, 12],
                       [f"{index:064x}" for index in range(4097)]]
            with mock.patch.object(run_live.subprocess, "run") as execute:
                for proposals in invalid:
                    with self.subTest(size=len(proposals)), self.assertRaises(run_live.CheckError):
                        native.approval_group(proposals)
                native.reviewer_tokens = [native.out / "first.token"] * 2
                with self.assertRaisesRegex(run_live.CheckError, "separately issued"):
                    native.approval_group(["a" * 64])
                native.reviewer_tokens = [native.out / "first.token", native.out / "second.token"]
                with self.assertRaisesRegex(run_live.CheckError, "registered signing keys"):
                    native.approval_group(["a" * 64])
                execute.assert_not_called()
            self.assertEqual(native.calls, 0)

    def test_single_approvals_and_later_attestations_use_each_reviewers_registered_key(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            keys = reviewer_keys(native.out.absolute())
            first, second = run_live.REVIEWERS
            answer = {"data": {"oid": "d" * 64, "approval_vid": "1" * 32}}
            with mock.patch.object(native, "one", return_value=answer) as one:
                native.document(Path("before.csv"), "Spreadsheet", "text/csv")
                native.approvals("a" * 64)
                native.document(Path("after.csv"), "Spreadsheet", "text/csv")
            calls = [call.args[0] for call in one.call_args_list]
            self.assertNotIn("--sign-key", calls[1])
            self.assertEqual(calls[2:6], [command for who in run_live.REVIEWERS for command in (
                ["principal", "key", "new", "--out", str(keys[who])],
                ["principal", "key", "add", "--sign-key", str(keys[who]), "--as", who])])
            self.assertEqual(calls[6:8], [["approve", "--proposal", "a" * 64, "--as", who, "--sign-key", str(keys[who])]
                                          for who in (first, second)])
            self.assertEqual(calls[9][-2:], ["--sign-key", str(keys[first])])
            self.assertEqual(len(calls), 10)

    def test_direct_batch_mode_issues_two_restricted_native_tokens_without_starting_daemon(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            native.batch_approvals = True
            with mock.patch.object(native, "one", return_value={}) as one:
                native.start_bulk()
            calls = [call.args[0] for call in one.call_args_list]
            keys = [str(native.reviewer_keys[who]) for who in run_live.REVIEWERS]
            self.assertEqual(len(set(keys)), 2)
            self.assertEqual(calls[:4], [command for who, key in zip(run_live.REVIEWERS, keys, strict=True)
                                         for command in (["principal", "key", "new", "--out", key],
                                                         ["principal", "key", "add", "--sign-key", key, "--as", who])])
            self.assertEqual(len(calls[4:]), 2)
            self.assertIsNone(native.daemon)
            self.assertEqual(len(set(native.reviewer_tokens)), 2)
            for principal, args in zip(run_live.REVIEWERS, calls[4:], strict=True):
                self.assertIn("--book-scope", args)
                self.assertEqual(args[:2], ["capability", "issue"])
                self.assertEqual(args[args.index("--holder") + 1], principal)
                self.assertEqual([args[index + 1] for index, value in enumerate(args) if value == "--op"],
                                 ["read", "approve"])
            with self.assertRaisesRegex(run_live.CheckError, "already been issued"):
                native.start_bulk()

    def test_evidence_group_binds_every_entry_to_exact_source_commitments_and_roles(self):
        good = evidence_events()
        parameters = dict(documents=EVIDENCE_DOCUMENTS, book_id="c" * 32, principal="operator",
                          staged_at=EVIDENCE_STAGED_AT, previous={})
        self.assertEqual(run_live.check_evidence_group(good, EVIDENCE_ENTRIES, **parameters),
                         [event["data"] for event in good])
        mutations = [
            lambda events: events.pop(),
            lambda events: events.append(copy.deepcopy(events[0])),
            lambda events: events.reverse(),
            lambda events: events[1].update(event="unrelated"),
            lambda events: events[1].update(book="d" * 32),
            lambda events: events[1]["authority"].update(principal="other"),
            lambda events: events[1]["data"].update(entry="9" * 32),
            lambda events: events[1]["data"].update(supplement_vid=events[0]["data"]["supplement_vid"]),
            lambda events: events[1]["data"].update(supplement_vid="malformed"),
            lambda events: events[1]["data"].update(recorded_at=True),
            lambda events: events[1]["data"].update(recorded_at=50),
            lambda events: events[1]["data"].update(recorded_at=70),
            lambda events: (events[1]["data"].update(recorded_at=65), events[1]["coordinate"].update(known_at=65)),
            lambda events: events[1]["data"].update(body_digest=None),
            lambda events: events[1]["data"].update(entry_digest="unknown"),
            lambda events: events[1]["data"].update(already_recorded=0),
            lambda events: events[1]["data"].update(already_recorded=True),
            lambda events: events[1]["coordinate"].update(known_at=70),
            lambda events: events[1]["coordinate"].update(known_at=200),
            lambda events: events[1]["data"]["documents"].pop(),
            lambda events: events[1]["data"]["documents"].append(copy.deepcopy(events[1]["data"]["documents"][0])),
            lambda events: events[1]["data"]["documents"][1].update(document_oid="e" * 64),
            lambda events: events[1]["data"]["documents"][1].update(doc_commit="f" * 64),
            lambda events: events[1]["data"]["documents"][1].update(role="Review"),
            lambda events: events[1]["data"]["documents"][1].update(doc_commit=None),
            lambda events: events[1]["data"]["documents"].__setitem__(1, copy.deepcopy(events[1]["data"]["documents"][0])),
        ]
        for index, mutate in enumerate(mutations):
            wrong = copy.deepcopy(good)
            mutate(wrong)
            with self.subTest(mutation=index), self.assertRaises(run_live.CheckError):
                run_live.check_evidence_group(wrong, EVIDENCE_ENTRIES, **parameters)
        later_stage = {EVIDENCE_ENTRIES[0]: 50, EVIDENCE_ENTRIES[1]: 70}
        with self.assertRaisesRegex(run_live.CheckError, "complete staged group"):
            run_live.check_evidence_group(good, EVIDENCE_ENTRIES, **{**parameters, "staged_at": later_stage})

    def test_evidence_retries_keep_original_supplement_and_source_commitments_at_later_head(self):
        original = evidence_events()
        previous = {event["data"]["entry"]: event["data"] for event in original}
        retry = evidence_events(retry=True)
        parameters = dict(documents=EVIDENCE_DOCUMENTS, book_id="c" * 32, principal="operator",
                          staged_at=EVIDENCE_STAGED_AT, previous=previous)
        run_live.check_evidence_group(retry, EVIDENCE_ENTRIES, **parameters)
        mutations = [
            lambda data: data.update(supplement_vid="d" * 32),
            lambda data: data.update(recorded_at=150),
            lambda data: data.update(entry_digest="e" * 64),
            lambda data: data.update(body_digest="f" * 64),
            lambda data: data.update(already_recorded=False),
        ]
        for index, mutate in enumerate(mutations):
            wrong = copy.deepcopy(retry)
            mutate(wrong[1]["data"])
            with self.subTest(mutation=index), self.assertRaises(run_live.CheckError):
                run_live.check_evidence_group(wrong, EVIDENCE_ENTRIES, **parameters)

    def test_evidence_group_uses_one_retained_stdin_request_and_reexecutes_exact_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            native.batch_evidence, native.book_id, native.owner_principal = True, "c" * 32, "operator"
            native.document_commitments = EVIDENCE_DOCUMENTS.copy()
            observed = []
            def execute(command, **kwargs):
                retry = bool(observed)
                observed.append((command, kwargs["input"]))
                stdout = ("".join(json.dumps(event) + "\n" for event in evidence_events(retry=retry))).encode()
                return run_live.subprocess.CompletedProcess(command, 0, stdout, b"")
            with mock.patch.object(run_live.subprocess, "run", side_effect=execute):
                for _ in range(2):
                    native.attach_sources(EVIDENCE_ENTRIES, list(EVIDENCE_DOCUMENTS), staged_at=EVIDENCE_STAGED_AT)
            self.assertEqual(native.evidence_group_requests, 2)
            self.assertEqual(len(native.evidence_receipts), 2)
            request = run_live.json_bytes(EVIDENCE_ENTRIES)
            for command, forwarded in observed:
                self.assertEqual(forwarded, request)
                self.assertEqual(command[command.index("--entries") + 1], "-")
                self.assertEqual([command[index + 1] for index, value in enumerate(command) if value == "--evidence"],
                                 list(EVIDENCE_DOCUMENTS))
            records = [json.loads(line) for line in (native.out / "commands.jsonl").read_text().splitlines()]
            for record in (record for record in records if record["state"] == "started"):
                self.assertEqual(record["stdin_sha256"], run_live.digest(request))
                self.assertEqual((native.out / record["stdin_path"]).read_bytes(), request)

    def test_evidence_prefix_refusal_or_invalid_last_receipt_is_retained_without_accepting_group(self):
        for refused in (False, True):
            with self.subTest(refusal=refused), tempfile.TemporaryDirectory() as directory:
                native = self.native_fixture(Path(directory))
                native.batch_evidence, native.book_id, native.owner_principal = True, "c" * 32, "operator"
                native.document_commitments = EVIDENCE_DOCUMENTS.copy()
                events = evidence_events()
                if refused:
                    events[1] = {"event": "error", "data": {"message": "post capability expired"}}
                else:
                    events[1]["data"]["documents"][1]["doc_commit"] = "f" * 64
                stdout = ("".join(json.dumps(event) + "\n" for event in events)).encode()
                completed = run_live.subprocess.CompletedProcess([], 6 if refused else 0, stdout, b"")
                with mock.patch.object(run_live.subprocess, "run", return_value=completed) as execute:
                    with self.assertRaises(run_live.CheckError):
                        native.attach_sources(EVIDENCE_ENTRIES, list(EVIDENCE_DOCUMENTS), staged_at=EVIDENCE_STAGED_AT)
                    execute.assert_called_once()
                self.assertEqual(native.evidence_receipts, {})
                self.assertEqual((native.out / "transcript/00001.stdout.jsonl").read_bytes(), stdout)

    def test_evidence_groups_require_complete_staging_and_uploaded_document_bindings_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            native.batch_evidence, native.book_id, native.owner_principal = True, "c" * 32, "operator"
            native.document_commitments = EVIDENCE_DOCUMENTS.copy()
            invalid = [([], list(EVIDENCE_DOCUMENTS), {}),
                       (EVIDENCE_ENTRIES * 2, list(EVIDENCE_DOCUMENTS), EVIDENCE_STAGED_AT),
                       (EVIDENCE_ENTRIES, ["e" * 64], EVIDENCE_STAGED_AT),
                       (EVIDENCE_ENTRIES, list(EVIDENCE_DOCUMENTS) * 2, EVIDENCE_STAGED_AT),
                       (EVIDENCE_ENTRIES, list(EVIDENCE_DOCUMENTS), {EVIDENCE_ENTRIES[0]: 50}),
                       (EVIDENCE_ENTRIES, list(EVIDENCE_DOCUMENTS), {key: True for key in EVIDENCE_ENTRIES})]
            many_entries = [f"{index:032x}" for index in range(4096)]
            documents = [f"{index:064x}" for index in range(5)]
            native.document_commitments.update({oid: "f" * 64 for oid in documents})
            invalid.append((many_entries, documents, {entry: index + 1 for index, entry in enumerate(many_entries)}))
            with mock.patch.object(run_live.subprocess, "run") as execute:
                for entries, documents, staged_at in invalid:
                    with self.subTest(entries=len(entries), documents=len(documents)), self.assertRaises(run_live.CheckError):
                        native.attach_sources(entries, documents, staged_at=staged_at)
                execute.assert_not_called()
            self.assertEqual(native.calls, 0)

    def test_default_evidence_path_keeps_legacy_individual_attachment_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            native = self.native_fixture(Path(directory))
            with mock.patch.object(native, "one", return_value={}) as attach:
                native.attach_sources(EVIDENCE_ENTRIES, list(EVIDENCE_DOCUMENTS), staged_at=EVIDENCE_STAGED_AT)
            self.assertEqual(attach.call_count, 2)
            for entry, call in zip(EVIDENCE_ENTRIES, attach.call_args_list, strict=True):
                self.assertEqual(call.args[0], ["document", "attach", entry, "--evidence", "a" * 64,
                                               "--evidence", "b" * 64])
            self.assertEqual(native.evidence_group_requests, 0)

    def test_source_binding_tracks_normalized_source_census_and_complete_membership(self):
        prepared = source_binding_event()
        original = run_live.check_source_binding(prepared, **SOURCE_INPUTS, recorded=set())
        self.assertFalse(original["complete"])
        complete = source_binding_event(complete=True)
        observed = run_live.check_source_binding(complete, **SOURCE_INPUTS,
                                                recorded={chunk["entry_vid"] for chunk in SOURCE_CHUNKS}, previous=original)
        self.assertTrue(observed["complete"])
        # A matching net trial balance would not excuse this omitted member.
        with self.assertRaisesRegex(run_live.CheckError, "census"):
            run_live.check_source_binding(complete, **SOURCE_INPUTS,
                                          recorded={SOURCE_CHUNKS[0]["entry_vid"]}, previous=original)

    def test_source_binding_refuses_wrong_source_run_population_and_false_completeness(self):
        original = source_binding_event()
        mutations = [("book_id", "f" * 32), ("run_vid", "f" * 32), ("source_oid", "f" * 64),
                     ("source_commit", "f" * 64), ("package_oid", "f" * 64), ("source_rows", 2),
                     ("source_rows", True), ("expected_chunks", 1), ("recorded_chunks", False),
                     ("missing_chunks", []), ("missing_chunks", [SOURCE_CHUNKS[0]["entry_vid"]] * 2),
                     ("unexpected_chunks", ["f" * 32]), ("complete", True), ("manifest_vid", "4" * 31),
                     ("manifest_digest", "G" * 64), ("package_commit", None),
                     ("run_body_digest", "f" * 64), ("package_commit", "f" * 64)]
        for name, value in mutations:
            event = copy.deepcopy(original)
            event["data"]["source_binding"][name] = value
            with self.subTest(field=name, value=value), self.assertRaises(run_live.CheckError):
                run_live.check_source_binding(event, **SOURCE_INPUTS, recorded=set())
        for value in (None, {}, False):
            event = copy.deepcopy(original)
            event["data"]["source_binding"] = value
            with self.subTest(binding=value), self.assertRaises(run_live.CheckError):
                run_live.check_source_binding(event, **SOURCE_INPUTS, recorded=set())
        event = copy.deepcopy(original)
        event["book"] = "f" * 32
        with self.assertRaisesRegex(run_live.CheckError, "different book"):
            run_live.check_source_binding(event, **SOURCE_INPUTS, recorded=set())

    def test_source_binding_retries_cannot_replace_immutable_manifest_or_package(self):
        original = run_live.check_source_binding(source_binding_event(), **SOURCE_INPUTS, recorded=set())
        for field, value in [("manifest_vid", "f" * 32), ("manifest_digest", "f" * 64),
                             ("run_body_digest", "f" * 64), ("package_commit", "f" * 64)]:
            retry = source_binding_event(retry=True)
            retry["data"]["source_binding"][field] = value
            if field in ("run_body_digest", "package_commit"):
                retry["data"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(run_live.CheckError, "immutable"):
                run_live.check_source_binding(retry, **SOURCE_INPUTS, recorded=set(), previous=original)

    def test_source_binding_receipts_preserve_separate_upload_and_control_retries(self):
        original = run_live.check_binding_receipt(source_binding_event())
        retry = source_binding_event(retry=True)
        self.assertEqual(run_live.check_binding_receipt(retry, previous=original)["recorded_at"], 41)
        mutations = [("receipt", "control_entry", "f" * 32), ("receipt", "recorded_at", 42),
                     ("receipt", "already_recorded", False), ("upload", "recorded_at", 41),
                     ("upload", "already_recorded", False), ("coordinate", "known_at", 40)]
        for section, name, value in mutations:
            event = copy.deepcopy(retry)
            target = (event["coordinate"] if section == "coordinate" else
                      event["data"]["source_binding_receipt"] if section == "receipt" else event["data"])
            target[name] = value
            with self.subTest(section=section, name=name), self.assertRaises(run_live.CheckError):
                run_live.check_binding_receipt(event, previous=original)
        event = source_binding_event()
        event["data"]["source_binding_receipt"] = None
        with self.assertRaises(run_live.CheckError):
            run_live.check_binding_receipt(event)
        for section, name, value in [("data", "recorded_at", 39), ("coordinate", "known_at", 42)]:
            event = source_binding_event()
            event[section][name] = value
            with self.subTest(section=section, name=name), self.assertRaisesRegex(run_live.CheckError, "fresh preparation"):
                run_live.check_binding_receipt(event)

    def test_source_report_binds_exact_witness_and_rejects_downgrade_or_substitution(self):
        binding = source_binding_event()["data"]["source_binding"]
        bundle, manifest = source_report_fixture()
        result = run_live.check_source_report_bundle(bundle, binding, SOURCE_CHUNKS)
        self.assertEqual(result, {"major": 1, "minor": 1, "source_witnesses": 1,
                                  "manifest_bytes": 322, "bind_leaf_index": 0})
        # Container recognition is not a verified certificate verdict.
        self.assertNotIn("verdict", result)
        for offset in (22, 38, 54, 86, 118, 150, 182, 214, 226, 274):
            changed = bytearray(manifest)
            changed[offset] ^= 1
            with self.subTest(manifest_offset=offset), self.assertRaisesRegex(run_live.CheckError, "exact prepared"):
                run_live.check_source_report_bundle(bundle[:-len(manifest)] + changed, binding, SOURCE_CHUNKS)
        downgraded = bytearray(bundle)
        downgraded[25:27] = bytes(2)
        with self.assertRaisesRegex(run_live.CheckError, "source-aware manifest"):
            run_live.check_source_report_bundle(downgraded, binding, SOURCE_CHUNKS)
        with self.assertRaisesRegex(run_live.CheckError, "exact prepared"):
            run_live.check_source_report_bundle(bundle, binding, list(reversed(SOURCE_CHUNKS)))

    def test_source_report_framing_refuses_truncation_unbounded_counts_and_extra_witnesses(self):
        binding = source_binding_event()["data"]["source_binding"]
        bundle, manifest = source_report_fixture()
        witness_count = len(bundle) - len(manifest) - 16
        witness_index = witness_count + 4
        cases = [bundle[:position] for position in (0, 3, 26, 42, len(bundle) - 1)]
        cases += [b"\xff\xff\xff\xff" + bundle[4:], bundle + b"unexpected"]
        bad_count = bytearray(bundle)
        bad_count[witness_count:witness_count + 4] = (2).to_bytes(4, "little")
        cases.append(bytes(bad_count))
        bad_index = bytearray(bundle)
        bad_index[witness_index:witness_index + 8] = (1).to_bytes(8, "little")
        cases.append(bytes(bad_index))
        for value in cases:
            with self.subTest(length=len(value)), self.assertRaises(run_live.CheckError):
                run_live.check_source_report_bundle(value, binding, SOURCE_CHUNKS)

    def test_group_selection_reaches_daemon_as_retained_stdin_and_failure_keeps_receipts(self):
        # Replace only the book setup and native subprocess. Exercise the actual
        # run loop, Native.one and Native.execute at the new transport boundary.
        # fad has no files root, so sending the saved selection's host path would
        # refuse before any stage operation; stdin must carry those exact bytes.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prepared, out = root / "prepared", root / "execution"
            prepared.mkdir()
            out.mkdir()
            for name in ("raw.csv", "legacy.csv", "receipt.json", "provenance.jsonl",
                         "records.jsonl", "expected_tb.json", "columns.toml"):
                (prepared / name).write_bytes(f"retained {name}\n".encode())
            (prepared / "account_map.json").write_text("{}", encoding="utf-8")
            expected = {**EXPECTED, "period_start": "2025-12-01", "entry_count": 2,
                        "entries": [{"entry_id": "first"}, {"entry_id": "second"}]}
            chunks = [{"entry_vid": "first", "proposal_digest": "a" * 64, "leg_count": 2},
                      {"entry_vid": "second", "proposal_digest": "b" * 64, "leg_count": 2}]
            for name in ("fa", "fa-verify", "fad"):
                (root / name).write_bytes(("test executable bytes: " + name).encode())
            native = run_live.Native(root / "fa", root / "fa-verify", out, 10,
                                     root / "fad", stage_group_size=2)
            daemon = mock.Mock()
            daemon.poll.return_value = None
            real_one = native.one

            def setup_or_stage(args, **kwargs):
                if args[:2] == ["document", "read"]:
                    Path(args[args.index("--out") + 1]).write_bytes((prepared / args[2]).read_bytes())
                    return {"data": {"view": "full"}}
                if args[:2] == ["migrate", "open"]:
                    return {"data": {"run_vid": "run"}}
                if args[:4] == ["migrate", "import", "--action", "prepare"]:
                    return {"data": {"mode": "FullDetail", "sole_opening_source": True,
                                     "chunks": chunks, "package_oid": "package", "already_recorded": True}}
                if args[:4] == ["migrate", "import", "--action", "stage"]:
                    return real_one(args, **kwargs)
                if args[0] == "tb":
                    return {"data": {"rows": []}}
                return {"data": {}}

            approvals = [["1" * 32, "2" * 32], ["3" * 32, "4" * 32]]
            progress = (json.dumps({"event": "migration_import_progress", "data": {
                "atomic": False, "selected_count": 2, "completed_count": 1,
                "chunks": [{"chunk_index": 0, "entry_vid": "first", "recorded_at": 42}],
            }}) + "\n").encode()
            refusal = b'{"event":"error","data":{"message":"second chunk refused"}}\n'
            stdout = progress + refusal
            completed = run_live.subprocess.CompletedProcess([], 6, stdout, b"native refusal\n")
            with (
                mock.patch.object(native, "one", side_effect=setup_or_stage),
                mock.patch.object(native, "document", side_effect=lambda path, *_: path.name),
                mock.patch.object(native, "head", return_value=41),
                mock.patch.object(native, "approvals", side_effect=approvals),
                mock.patch.object(native, "start_bulk", side_effect=lambda: setattr(native, "daemon", daemon)),
                mock.patch.object(run_live.subprocess, "run", return_value=completed) as execute,
                self.assertRaisesRegex(run_live.CheckError, "exited 6"),
            ):
                run_live.run(native, prepared, "fixture", expected)

            execute.assert_called_once()
            command = execute.call_args.args[0]
            self.assertEqual(command[command.index("--via") + 1], "fad")
            self.assertEqual(command[command.index("--intent") + 1], "-")
            saved = out / "stage-00000.json"
            self.assertNotIn(str(saved), command)
            request_bytes = saved.read_bytes()
            self.assertEqual(execute.call_args.kwargs["input"], request_bytes)
            self.assertEqual(json.loads(request_bytes), {"chunks": [
                {"index": index, "approvals": approved} for index, approved in enumerate(approvals)
            ]})
            calls = [json.loads(line) for line in (out / "commands.jsonl").read_text().splitlines()]
            self.assertEqual(calls[0]["stdin_sha256"], run_live.digest(request_bytes))
            self.assertEqual(calls[0]["stdin_bytes"], len(request_bytes))
            self.assertEqual((out / calls[0]["stdin_path"]).read_bytes(), request_bytes)
            self.assertEqual(calls[1]["exit"], 6)
            self.assertEqual((out / "transcript" / "00001.stdout.jsonl").read_bytes(), stdout)
            self.assertEqual((out / "transcript" / "00001.stderr.txt").read_bytes(), b"native refusal\n")

    def test_group_receipts_bind_exact_proposals_and_separate_publications(self):
        chunks = [{"entry_vid": "first", "proposal_digest": "approved-first"},
                  {"entry_vid": "second", "proposal_digest": "approved-second"}]
        good = {"event": "migration_import_group_staged", "data": {
            "package_oid": "package", "run_vid": "run", "atomic": False,
            "selected_count": 2, "completed_count": 2, "recorded_count": 5,
            "chunk_count": 5, "run_state": "Open", "ready_to_finalize": True,
            "chunks": [{"chunk_index": 3 + index, **chunk, "recorded_at": 91 + index,
                        "already_recorded": False} for index, chunk in enumerate(chunks)],
        }}
        parameters = dict(start=3, total=5, package="D:package", run_vid="run")
        self.assertEqual(len(run_live.check_staged_group(good, chunks, **parameters)), 2)
        mutations = [
            lambda data: data.update(package_oid="other"),
            lambda data: data.update(run_vid="other"),
            lambda data: data.update(atomic=True),
            lambda data: data.update(recorded_count=4),
            lambda data: data.update(completed_count=1),
            lambda data: data.update(ready_to_finalize=False),
            lambda data: data["chunks"].reverse(),
            lambda data: data["chunks"][1].update(proposal_digest="unapproved"),
            lambda data: data["chunks"][1].update(entry_vid="first"),
            lambda data: data["chunks"][1].update(recorded_at=91),
            lambda data: data["chunks"][1].update(recorded_at=True),
            lambda data: data["chunks"][1].update(already_recorded=True),
        ]
        for index, mutate in enumerate(mutations):
            wrong = copy.deepcopy(good)
            mutate(wrong["data"])
            with self.subTest(mutation=index), self.assertRaises(run_live.CheckError):
                run_live.check_staged_group(wrong, chunks, **parameters)
        retried = copy.deepcopy(good)
        for receipt in retried["data"]["chunks"]:
            receipt["already_recorded"] = True
        self.assertEqual(run_live.check_staged_group(retried, chunks, already_recorded=True, **parameters),
                         retried["data"]["chunks"])

    def test_gross_movements_are_checked_even_when_every_net_is_unchanged(self):
        good = report()
        run_live.check_tb(good, EXPECTED)
        wrong = copy.deepcopy(good)
        # Omitting an equal debit and credit preserves every account's net.
        wrong["data"]["rows"][0]["debits"] = "100.00 GBP"
        wrong["data"]["rows"][0]["credits"] = "0.00 GBP"
        with self.assertRaisesRegex(run_live.CheckError, "differs from source"):
            run_live.check_tb(wrong, EXPECTED)

    def test_account_and_duplicate_row_checks_cannot_be_replaced_by_balance_flag(self):
        wrong = report()
        wrong["data"]["balanced"] = True
        wrong["data"]["rows"][0]["code"] = "different-category"
        with self.assertRaisesRegex(run_live.CheckError, "differs from source"):
            run_live.check_tb(wrong, EXPECTED)
        wrong = report()
        wrong["data"]["rows"].append(copy.deepcopy(wrong["data"]["rows"][0]))
        with self.assertRaisesRegex(run_live.CheckError, "duplicate native"):
            run_live.check_tb(wrong, EXPECTED)

    def test_staged_rows_must_be_invisible_even_when_balanced(self):
        with self.assertRaisesRegex(run_live.CheckError, "differs from source"):
            run_live.check_tb(report(), EXPECTED, invisible=True)
        run_live.check_tb({"data": {"rows": []}}, EXPECTED, invisible=True)

    def test_pending_amounts_are_not_posted_source_activity(self):
        wrong = report()
        wrong["data"]["rows"][0]["credits_pending"] = "0.01 GBP"
        with self.assertRaisesRegex(run_live.CheckError, "unexpected pending"):
            run_live.check_tb(wrong, EXPECTED)

    def test_native_amounts_have_one_explicit_currency_and_exact_scale(self):
        self.assertEqual(run_live.money("-12345678901234567890.09 GBP"), -1234567890123456789009)
        for malformed in [1.0, "1.00 USD", "1e2 GBP", "1.000 GBP", "NaN GBP", "1.00", " 1.00 GBP"]:
            with self.subTest(malformed=malformed), self.assertRaises(run_live.CheckError):
                run_live.money(malformed)

    def test_every_exported_source_row_must_survive_not_only_aggregate_totals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = io.StringIO(newline="")
            writer = csv.writer(source, lineterminator="\n")
            writer.writerow(["entry_id", "effective_date", "account_code", "side", "amount", "currency", "description", "memo"])
            memo = 'source_row=hash:1; quoted "supplier", detail\n# second physical line\r\n'
            source_rows = [
                ["original", "2025-03-10", "published-type", "D", "105.00", "GBP", "model", memo],
                ["original", "2025-03-10", "published-payment-offset", "C", "105.00", "GBP", "model", memo],
                ["original", "2025-03-10", "published-type", "C", "5.00", "GBP", "model", "source_row=hash:2"],
                ["original", "2025-03-10", "published-payment-offset", "D", "5.00", "GBP", "model", "source_row=hash:2"],
            ]
            writer.writerows(source_rows)
            (root / "legacy.csv").write_bytes(source.getvalue().encode())

            def exported(rows, name):
                output = io.StringIO(newline="")
                output.write("# fa_csv_gl_v1|metadata\n")
                writer = csv.writer(output, lineterminator="\n")
                writer.writerow(["entry_id", "line_no", "effective_date", "recorded_seq", "entry_class", "account_code", "side",
                                 "amount", "currency", "unit_scale", "description", "migrated_from", "memo"])
                for index, row in enumerate(rows, 1):
                    _, day, account, side, amount, currency, description, line_memo = row
                    writer.writerow(["native-vid", index, day, "99", "12", account, side, amount, currency, "2", description, "test-source:original", line_memo])
                path = root / name
                path.write_bytes(output.getvalue().encode())
                return path

            good = exported(source_rows, "good.csv")
            self.assertEqual(run_live.check_export(good, root, EXPECTED), {"entries": 1, "legs": 4})
            wrong = copy.deepcopy(source_rows)
            wrong[0][-1] = wrong[1][-1] = "source_row=hash:3"
            with self.assertRaisesRegex(run_live.CheckError, "lost, duplicated or changed"):
                run_live.check_export(exported(wrong, "wrong-identity.csv"), root, EXPECTED)
            wrong = copy.deepcopy(source_rows)
            wrong[0][1] = wrong[1][1] = "2025-03-11"
            with self.assertRaisesRegex(run_live.CheckError, "lost, duplicated or changed"):
                run_live.check_export(exported(wrong, "wrong-date.csv"), root, EXPECTED)
            wrong_lineage = root / "wrong-lineage.csv"
            wrong_lineage.write_bytes(good.read_bytes().replace(b"test-source:original", b"test-source:wrong-journal"))
            with self.assertRaisesRegex(run_live.CheckError, "lost, duplicated or changed"):
                run_live.check_export(wrong_lineage, root, EXPECTED)

    def test_prepare_event_contract_refuses_missing_or_ambiguous_native_result(self):
        for events in [[], [{"event": "another_event"}], [{"event": "report_certificate"}] * 2]:
            with self.assertRaises(run_live.CheckError):
                run_live.event_named(events, "report_certificate")


if __name__ == "__main__":
    unittest.main()
