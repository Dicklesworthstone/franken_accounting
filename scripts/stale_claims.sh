#!/usr/bin/env bash
# =============================================================================
# scripts/stale_claims.sh — Stale claim & WIP limit report (bead fa-7dx)
# =============================================================================
# Reports:
#   1. `in_progress` beads with no git commit mentioning their ID in the last
#      `--hours` (default 24h).
#   2. Agents holding more than `--wip-limit` (default 2) `in_progress` beads.
#
# Usage:
#   bash scripts/stale_claims.sh [--repository DIR] [--hours 24] [--wip-limit 2]
#                                [--check-acceptance-blocks] [--json]
# =============================================================================

set -euo pipefail

# Use file-backed here-documents on macOS Bash 5.1+ to avoid pipe-backed stalls.
if [[ "$OSTYPE" == darwin* ]] && (( BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1 )); then
  export BASH_COMPAT=5.0
fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
hours=24
wip_limit=2
json_mode=0
check_acceptance=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repository) repo="$2"; shift 2 ;;
    --hours) hours="$2"; shift 2 ;;
    --wip-limit) wip_limit="$2"; shift 2 ;;
    --check-acceptance-blocks) check_acceptance=1; shift ;;
    --json) json_mode=1; shift ;;
    *) printf 'stale-claims: unknown argument %s\n' "$1" >&2; exit 2 ;;
  esac
done

jsonl="$repo/.beads/issues.jsonl"
[ -f "$jsonl" ] || { printf 'stale-claims: missing %s\n' "$jsonl" >&2; exit 2; }

recent_commits="$(git -C "$repo" log --since="${hours} hours ago" --format='%s %b' 2>/dev/null || true)"

python3 - "$jsonl" "$wip_limit" "$hours" "$json_mode" "$check_acceptance" "$recent_commits" <<'PY'
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone, timedelta

jsonl_path = sys.argv[1]
wip_limit = int(sys.argv[2])
hours = int(sys.argv[3])
json_mode = int(sys.argv[4]) == 1
check_acceptance = int(sys.argv[5]) == 1
recent_commits = sys.argv[6]

cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

def is_older_than_cutoff(ts_str: str) -> bool:
    if not ts_str:
        return True
    try:
        s = ts_str.rstrip("Z")
        if "." in s:
            head, frac = s.split(".", 1)
            s = f"{head}.{frac[:6]}"
        dt = datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        return dt < cutoff
    except Exception:
        return True

def parse_acceptance_block(text: str):
    lines = text.splitlines()
    in_block = False
    block_count = 0
    collected = []
    for line in lines:
        stripped = line.strip()
        if not in_block:
            if stripped == "```acceptance-tests":
                in_block = True
                block_count += 1
        else:
            if stripped == "```":
                in_block = False
            elif stripped and not stripped.startswith("#"):
                collected.append(stripped)
    if in_block:
        return ("invalid", ["unclosed acceptance-tests fence"])
    if block_count == 0:
        return ("missing", [])
    if block_count > 1:
        return ("invalid", [f"multiple acceptance-tests fences ({block_count})"])
    if not collected:
        return ("invalid", ["empty acceptance-tests block"])
    if len(collected) == 1 and collected[0].startswith("none:"):
        reason = collected[0][len("none:"):].strip()
        if not reason:
            return ("invalid", ["empty none: reason"])
        return ("none", [reason])
    if any(item.startswith("none:") for item in collected):
        return ("invalid", ["none: cannot be combined with test entries"])
    if len(collected) != len(set(collected)):
        return ("invalid", ["duplicate entries in acceptance-tests block"])
    return ("tests", collected)

in_progress = []
by_agent = defaultdict(list)
checked_non_closed = 0
missing_acceptance = []
invalid_acceptance = []
code_none_violations = []

with open(jsonl_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        status = row.get("status", "")
        bid = row.get("id", "")
        if status == "in_progress":
            assignee = row.get("assignee") or "unassigned"
            in_progress.append((bid, assignee, row.get("updated_at", "")))
            if assignee != "unassigned":
                by_agent[assignee].append(bid)
        if check_acceptance and status != "closed":
            checked_non_closed += 1
            desc = row.get("description") or ""
            title = row.get("title") or ""
            labels = row.get("labels") or []
            kind, items = parse_acceptance_block(desc)
            if kind == "missing":
                missing_acceptance.append({"id": bid, "status": status, "title": title})
            elif kind == "invalid":
                invalid_acceptance.append({"id": bid, "status": status, "error": items[0]})
            elif kind == "none":
                # Code beads whose title or labels target crates/, scripts/, or tools/
                # (outside explicit decision/process/epic records) must not dodge
                # verification with `none:`.
                title_and_labels = f"{title}\n{' '.join(labels)}"
                mentions_code = bool(re.search(r"\b(crates/[A-Za-z0-9_/-]+|scripts/[A-Za-z0-9_./-]+\.(?:sh|py)|tools/[A-Za-z0-9_/-]+)\b", title_and_labels))
                reason_lower = items[0].lower()
                is_governance_record = any(k in reason_lower for k in ("decision record", "process bead", "audit"))
                if mentions_code and row.get("issue_type") != "epic" and not is_governance_record:
                    code_none_violations.append({
                        "id": bid,
                        "status": status,
                        "reason": items[0],
                        "error": "code bead declares `none:` while targeting crates/, scripts/, or tools/",
                    })

stale = []
for bid, assignee, updated_at in in_progress:
    if bid and bid not in recent_commits and is_older_than_cutoff(updated_at):
        stale.append({"id": bid, "assignee": assignee, "updated_at": updated_at})

wip_violations = []
for agent, bids in sorted(by_agent.items()):
    if len(bids) > wip_limit:
        wip_violations.append({"agent": agent, "count": len(bids), "beads": sorted(bids)})

exit_code = 0
if check_acceptance and (missing_acceptance or invalid_acceptance or code_none_violations):
    exit_code = 1

if json_mode:
    payload = {
        "hours": hours,
        "wip_limit": wip_limit,
        "stale_claims": stale,
        "wip_violations": wip_violations,
    }
    if check_acceptance:
        payload.update({
            "checked_count": checked_non_closed,
            "missing_count": len(missing_acceptance),
            "invalid_count": len(invalid_acceptance),
            "code_none_violation_count": len(code_none_violations),
            "stale_in_progress_count": len(stale),
            "missing_acceptance": missing_acceptance,
            "invalid_acceptance": invalid_acceptance,
            "code_none_violations": code_none_violations,
        })
    print(json.dumps(payload))
else:
    for item in stale:
        print(f"STALE_CLAIM id={item['id']} assignee={item['assignee']} updated_at={item['updated_at']} (no commit in {hours}h)")
    for v in wip_violations:
        beads_csv = ",".join(v["beads"])
        print(f"WIP_LIMIT_EXCEEDED agent={v['agent']} count={v['count']} limit={wip_limit} beads={beads_csv}")
    if check_acceptance:
        for m in missing_acceptance:
            print(f"MISSING_ACCEPTANCE_TESTS id={m['id']} status={m['status']}")
        for inv in invalid_acceptance:
            print(f"INVALID_ACCEPTANCE_TESTS id={inv['id']} error={inv['error']}")
        for cn in code_none_violations:
            print(f"CODE_NONE_VIOLATION id={cn['id']} error={cn['error']}")
        print(
            f"ACCEPTANCE_SUMMARY checked={checked_non_closed} missing={len(missing_acceptance)} "
            f"invalid={len(invalid_acceptance)} code_none_violations={len(code_none_violations)}"
        )
    print(f"SUMMARY in_progress={len(in_progress)} stale_claims={len(stale)} wip_violations={len(wip_violations)}")

sys.exit(exit_code)
PY
