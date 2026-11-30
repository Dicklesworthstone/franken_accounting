"""Copy the production runs on BLMIS account 1ZA192 that the repository's evidence records into
web/src/recorded/forensics-blmis.json, value for value, with the path each value came from.

    python3 web/tools/forensics/blmis_recorded.py . web/src/recorded/forensics-blmis.json
"""

import json
import sys

repo, out = sys.argv[1], sys.argv[2]
six_path = "evidence/blmis/glantz-six-current-native-2026-11-03.json"
silent_path = "evidence/blmis/record_silent_validation_2026-11-03.json"
six = json.load(open(f"{repo}/{six_path}"))
silent = json.load(open(f"{repo}/{silent_path}"))

pa = six["principal_analysis"]
with_role = pa["complete"]["source_accounts"]["1ZA192"]
without_role = pa["without_transfer_role"]["source_accounts"]["1ZA192"]
pairs = [p for p in six["recomputed_transfer_pairs"] if "1ZA192" in (p["origin"], p["recipient"])]

hosted = silent["runs"]["glantz_hosted_final_helper_complete_pipeline"]
single = hosted["additional_single_account_execution"]
helper = silent["final_analytics_helper"]

doc = {
    "net_investment": {
        "evidence": six_path,
        "recorded_utc": six["recorded_utc"],
        "commit": six["native_build"]["source_commit"],
        "workflow_url": six["native_build"]["workflow_url"],
        "status": six["status"],
        "procedure": pa["complete"]["procedure"],
        "version": pa["complete"]["version"],
        "rule": pa["complete"]["principal_rule"],
        "with_transfer_role": with_role,
        "without_transfer_role": without_role,
        "transfer_pairs": pairs,
        "scope": six["scope"]["principal_analysis_scope"],
        "trust_scope": six["scope"]["trust_scope"],
    },
    "procedures": {
        "evidence": silent_path,
        "at": "runs.glantz_hosted_final_helper_complete_pipeline.additional_single_account_execution",
        "recorded_date_utc": silent["recorded_date_utc"],
        "commit": hosted["native_binary_provenance"]["source_commit"],
        "workflow_url": hosted["workflow"]["url"],
        "status": single["status"],
        "source_observations": single["source_observations"],
        "monetary_entries": single["monetary_entries"],
        "native_legs": single["native_legs"],
        "finding_counts": single["finding_counts"],
        "parameters": {k: v["parameters"] for k, v in helper["procedures"].items()},
        "versions": {k: v["version"] for k, v in helper["procedures"].items()},
    },
}
with open(out, "w") as fh:
    json.dump(doc, fh, indent=1, sort_keys=True)
    fh.write("\n")
print(json.dumps(doc["procedures"]["finding_counts"]), doc["procedures"]["commit"], doc["net_investment"]["commit"])
