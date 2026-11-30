"""Write the forensics chapter's House extract, web/static/data/forensics/house-cao-2026q2-ap.json:
every accounts-payable (AP) record of the Chief Administrative Officer's April-June 2026 Statement of
Disbursements detail, from a directory that `tools/public-data/house_disbursements.py prepare` wrote.

    python3 tools/public-data/house_disbursements.py prepare ... --out <prepared>
    python3 web/tools/forensics/house_extract.py <prepared> \
        web/static/data/forensics/house-cao-2026q2-ap.json tools/public-data/house_disbursements.py

Payee names are replaced by stable labels in order of first appearance; the record ordinal in the
original publication (1-based, counted after the header row) is kept so any row can be found in
the source. Two flags describe a payee without naming it:
  card     the published name begins with CITI: a government charge-card payment;
  billing  a CITI name with no merchant after a dash (CITIBANK GOV CARD SERVICE, CITIBANK): a
           card account billed for many cardholders' charges, not one vendor.
"""

import collections
import datetime
import hashlib
import json
import sys

SOURCE_SHA256 = "948ea680f24c2f654263e91641df4e3a1d7b9f2b3568f701be8b62421a5c3e92"

prepared, out, helper_path = sys.argv[1], sys.argv[2], sys.argv[3]
receipt = json.load(open(prepared + "/receipt.json"))
records = [json.loads(line) for line in open(prepared + "/records.jsonl")]
detail = [r for r in records if r["control_kind"] == "detail"]
ap = [r for r in detail if r["raw_fields"]["DATA SOURCE"] == "AP"]
assert len(ap) == 2315, len(ap)
assert all(r["source_sha256"] == SOURCE_SHA256 for r in ap)
ap.sort(key=lambda r: r["record_ordinal"])

payees: dict[str, int] = {}
payee_rows: collections.Counter[str] = collections.Counter()
descs: dict[tuple[str, str], int] = {}
programs: dict[str, int] = {}
rows = []
for r in ap:
    f = r["raw_fields"]
    name = f["VENDOR NAME"].strip()
    if name not in payees:
        payees[name] = len(payees)
    payee_rows[name] += 1
    key = (f["BUDGET OBJECT CODE"].strip(), " ".join(f["DESCRIPTION"].split()))
    if key not in descs:
        descs[key] = len(descs)
    prog = " ".join(f["PROGRAM"].split())
    if prog not in programs:
        programs[prog] = len(programs)
    date = datetime.datetime.strptime(f["TRANSACTION DATE"], "%d-%b-%y").date().isoformat()
    assert "2026-04-01" <= date <= "2026-06-30", date
    amount = r["amount_minor"]
    assert int(amount) != 0
    rows.append([r["record_ordinal"], date, amount, payees[name], descs[key], programs[prog], f["DOCUMENT"].strip()])

names = sorted(payees, key=payees.get)
card = [n.startswith("CITI") for n in names]
billing = [n.startswith("CITI") and "-" not in n for n in names]
amounts = [int(r[2]) for r in rows]
controls = {
    "records": len(rows),
    "positive_records": sum(1 for a in amounts if a > 0),
    "negative_records": sum(1 for a in amounts if a < 0),
    "positive_cents": str(sum(a for a in amounts if a > 0)),
    "negative_cents": str(sum(a for a in amounts if a < 0)),
    "net_cents": str(sum(amounts)),
    "payees": len(names),
    "card_payees": sum(card),
    "card_records": sum(payee_rows[n] for n, c in zip(names, card) if c),
    "billing_payees": sum(billing),
    "billing_records": sum(payee_rows[n] for n, b in zip(names, billing) if b),
    "object_codes": len({k[0] for k in descs}),
    "documents": len({r[6] for r in rows if r[6]}),
}
helper = open(helper_path, "rb").read()
doc = {
    "source": {
        "publisher": "U.S. House of Representatives, Office of the Chief Administrative Officer",
        "title": "Statement of Disbursements, April 1 through June 30, 2026: detail grid",
        "publication_url": "https://www.house.gov/the-house-explained/open-government/statement-of-disbursements",
        "url": "https://www.house.gov/sites/default/files/2026-08/grids/APRIL-JUNE%202026%20SOD%20DETAIL%20GRID-FINAL.csv",
        "sha256": SOURCE_SHA256,
        "bytes": 26169448,
        "terms_url": "https://www.house.gov/terms-of-use",
        "terms": "Pursuant to federal law, government-produced materials appearing on this site are not copyright protected.",
        "organization": "FISCAL YEAR 2026 CHIEF ADMIN OFCR OF THE HOUSE",
        "selection": "Every detail record of that organization with DATA SOURCE = AP (accounts payable). The organization's 1,539 GL records (mostly payroll lines without a transaction date) and its one AR record are left out.",
        "retrieved": "2026-11-24",
        "prepared_by": "tools/public-data/house_disbursements.py prepare (pinned source hashes verified)",
        "extracted_by": "web/tools/forensics/house_extract.py",
        "helper_sha256": hashlib.sha256(helper).hexdigest(),
        "receipt_status": receipt.get("status"),
        "payees": "Payee names are replaced by stable labels, numbered in order of first appearance. A payee is marked card when its published name begins with CITI (government charge-card payments), and billing when that name carries no merchant after a dash (a card account billed for many cardholders' charges). Each row keeps its 1-based record ordinal in the original publication.",
    },
    "controls": controls,
    "payees": [{"card": c, "billing": b, "records": payee_rows[n]} for n, c, b in zip(names, card, billing)],
    "objects": [[code, desc] for (code, desc) in sorted(descs, key=descs.get)],
    "programs": sorted(programs, key=programs.get),
    "columns": ["record", "date", "cents", "payee", "object", "program", "document"],
    "rows": rows,
}
with open(out, "w") as fh:
    json.dump(doc, fh, separators=(",", ":"))
print(json.dumps(controls))
