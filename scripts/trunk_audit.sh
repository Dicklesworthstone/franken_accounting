#!/usr/bin/env bash
# =============================================================================
# scripts/trunk_audit.sh — Trunk verdict & Tier-0 exact-tree audit (beads fa-7dx, fa-0hs4.3)
# =============================================================================
# Lists first-parent trunk commits since `--since <rev>`, or the last `--last N`
# first-parent commits (when neither `--since` nor `--last` is given, audits
# `--head` itself rather than emitting a vacuous 0-commit PASS) that lack a
# green verdict note (`verdicts`, `fa-verdict`, `merge-train`, or `owner-watch`)
# or, with `--tier0`, a `refs/notes/fa-tier0` PASS note on that commit whose
# recorded `tree=` matches the commit's exact tree hash. Selftest-only notes
# (`test_inventory_digest=none`) are never accepted as green verdict notes.
#
# In `--tier0` mode, logs per commit: sha, tree, note_tree, verdict, lane, host.
#
# Usage:
#   bash scripts/trunk_audit.sh [--repository DIR] [--since REV | --last N] [--head REV] [--tier0] [--json]
# =============================================================================

set -uo pipefail

# Use file-backed here-documents/here-strings on macOS Bash 5.1+ to avoid
# pipe-backed subshell stalls (matching scripts/docs_sync_check.sh).
if [[ "$OSTYPE" == darwin* ]] && (( BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1 )); then
  export BASH_COMPAT=5.0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

repo="$ROOT"
since_rev=""
last_n=""
head_rev="HEAD"
mode="verdict"
json_out=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repository)
      if [ "$#" -lt 2 ]; then
        gate_init "trunk-audit"
        gate_abort_unrun "trunk-audit — --repository requires a path"
      fi
      repo="$2"
      shift 2
      ;;
    --since)
      if [ "$#" -lt 2 ]; then
        gate_init "trunk-audit"
        gate_abort_unrun "trunk-audit — --since requires a revision"
      fi
      since_rev="$2"
      shift 2
      ;;
    --last)
      if [ "$#" -lt 2 ]; then
        gate_init "trunk-audit"
        gate_abort_unrun "trunk-audit — --last requires a positive integer"
      fi
      last_n="$2"
      shift 2
      ;;
    --head)
      if [ "$#" -lt 2 ]; then
        gate_init "trunk-audit"
        gate_abort_unrun "trunk-audit — --head requires a revision"
      fi
      head_rev="$2"
      shift 2
      ;;
    --tier0)
      mode="tier0"
      shift
      ;;
    --json)
      json_out=1
      shift
      ;;
    *)
      gate_init "trunk-audit"
      gate_abort_unrun "trunk-audit — unknown argument: $1"
      ;;
  esac
done

if [ -n "$since_rev" ] && [ -n "$last_n" ]; then
  gate_init "trunk-audit"
  gate_abort_unrun "trunk-audit — --since and --last are mutually exclusive"
fi

if [ -n "$last_n" ] && ! [[ "$last_n" =~ ^[1-9][0-9]*$ ]]; then
  gate_init "trunk-audit"
  gate_abort_unrun "trunk-audit — --last must be a positive integer, got: $last_n"
fi

if [ "$json_out" -eq 0 ]; then
  gate_init "trunk-audit"
fi

if ! head_sha="$(git -C "$repo" rev-parse --verify "${head_rev}^{commit}" 2>/dev/null)"; then
  [ "$json_out" -eq 0 ] || gate_init "trunk-audit"
  gate_abort_unrun "trunk-audit — cannot resolve head revision $head_rev in $repo"
fi

explicit_since=0
since_sha=""
if [ -n "$since_rev" ]; then
  explicit_since=1
  if ! since_sha="$(git -C "$repo" rev-parse --verify "${since_rev}^{commit}" 2>/dev/null)"; then
    [ "$json_out" -eq 0 ] || gate_init "trunk-audit"
    gate_abort_unrun "trunk-audit — cannot resolve --since $since_rev in $repo"
  fi
elif [ -z "$last_n" ]; then
  if parent_sha="$(git -C "$repo" rev-parse --verify "${head_sha}^1" 2>/dev/null)"; then
    since_sha="$parent_sha"
  else
    since_sha=""
  fi
fi

if [ "$mode" = "tier0" ]; then
  # Single-pass exact-tree refs/notes/fa-tier0 audit over the selected
  # first-parent commits (fa-0hs4.3). Every commit's own note must match its
  # exact tree hash and carry verdict=pass|PASS|GREEN.
  tier0_json="$(python3 - "$repo" "$head_sha" "$since_sha" "$explicit_since" "$last_n" <<'PY'
import json, re, subprocess, sys

repo, head_sha, since_sha, explicit_since, last_n = sys.argv[1:6]
rev_args = ["git", "-C", repo, "rev-list", "--first-parent", "--reverse"]
if last_n:
    rev_args.extend(["-n", last_n, head_sha])
elif explicit_since == "1":
    rev_args.append(f"{since_sha}..{head_sha}")
elif since_sha:
    rev_args.append(f"{since_sha}..{head_sha}")
else:
    rev_args.extend(["-n", "1", head_sha])

shas = [
    line.strip()
    for line in subprocess.check_output(rev_args, text=True).splitlines()
    if line.strip()
]

# Preload refs/notes/fa-tier0 keyed by target commit SHA in one cat-file pass.
notes_by_commit = {}
p_notes = subprocess.run(
    ["git", "-C", repo, "notes", "--ref=fa-tier0", "list"],
    capture_output=True,
    text=True,
)
pairs = []
for line in p_notes.stdout.splitlines():
    parts = line.split()
    if len(parts) == 2:
        pairs.append((parts[0], parts[1]))

if pairs:
    proc = subprocess.Popen(
        ["git", "-C", repo, "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    req = "".join(f"{blob}\n" for blob, _ in pairs).encode("utf-8")
    out, _ = proc.communicate(req)
    pos = 0
    n = len(out)
    for _, target_sha in pairs:
        nl = out.find(b"\n", pos)
        if nl < 0:
            break
        header = out[pos:nl].decode("utf-8", errors="replace").split()
        pos = nl + 1
        if len(header) >= 3 and header[1] == "blob":
            size = int(header[2])
            body = out[pos:pos + size].decode("utf-8", errors="replace")
            pos += size + 1
            notes_by_commit[target_sha] = body

def field(body: str, key: str, default: str) -> str:
    m = re.search(rf"^{re.escape(key)}=(.+)$", body, re.MULTILINE)
    return m.group(1).strip() if m and m.group(1).strip() else default

commits = []
unverified = []
for sha in shas:
    meta = subprocess.check_output(
        ["git", "-C", repo, "show", "-s", "--format=%T%x00%cs%x00%s", sha],
        text=True,
    ).rstrip("\n")
    tree, commit_date, subject = (meta.split("\x00", 2) + ["", ""])[:3]
    body = notes_by_commit.get(sha)
    if body is None:
        note_tree = "none"
        verdict = "missing"
        lane = "none"
        host = "none"
        covered = False
        reason = "missing_tier0_note"
    else:
        note_tree = field(body, "tree", "none")
        verdict = field(body, "verdict", "missing")
        lane = field(body, "lane", "unknown")
        host = field(body, "host", "unknown")
        if note_tree != tree:
            covered = False
            reason = "note_tree_mismatch"
        elif verdict not in ("pass", "PASS", "GREEN"):
            covered = False
            reason = "non_pass_verdict"
        else:
            covered = True
            reason = "ok"
    row = {
        "sha": sha,
        "tree": tree,
        "note_tree": note_tree,
        "verdict": verdict,
        "lane": lane,
        "host": host,
        "commit_date": commit_date,
        "subject": subject,
        "covered": covered,
        "reason": reason,
    }
    commits.append(row)
    if not covered:
        unverified.append({k: v for k, v in row.items() if k != "covered"})

since_display = since_sha if since_sha else (f"last:{last_n}" if last_n else "root")
checked = len(commits)
missing = len(unverified)
payload = {
    "event": "trunk_audit",
    "mode": "tier0",
    "since": since_display,
    "head": head_sha,
    "checked": checked,
    "covered": checked - missing,
    "missing": missing,
    "status": "PASS" if missing == 0 else "FAIL",
    "commits": commits,
    "unverified": unverified,
}
if last_n:
    payload["last"] = int(last_n)
print(json.dumps(payload, indent=2))
PY
)" || {
    [ "$json_out" -eq 0 ] || gate_init "trunk-audit"
    gate_abort_unrun "trunk-audit — failed to inspect refs/notes/fa-tier0 in $repo"
  }

  if [ "$json_out" -eq 1 ]; then
    printf '%s\n' "$tier0_json"
    tier0_missing="$(FA_AUDIT_JSON="$tier0_json" python3 - <<'PY'
import json, os
print(json.loads(os.environ["FA_AUDIT_JSON"])["missing"])
PY
)"
    [ "$tier0_missing" -eq 0 ] && exit 0 || exit 1
  fi

  tier0_rows="$(FA_AUDIT_JSON="$tier0_json" python3 - <<'PY'
import json, os
d = json.loads(os.environ["FA_AUDIT_JSON"])
for c in d["commits"]:
    cov = "1" if c["covered"] else "0"
    print(f'{cov}\t{c["sha"]}\t{c["tree"]}\t{c["note_tree"]}\t{c["verdict"]}\t{c["lane"]}\t{c["host"]}\t{c["reason"]}')
PY
)"
  checked=0
  while IFS=$'\t' read -r cov sha tree note_tree verdict lane host reason; do
    [ -n "$sha" ] || continue
    checked=$((checked + 1))
    if [ "$cov" = "1" ]; then
      gate_pass "trunk-audit sha=${sha} tree=${tree} note_tree=${note_tree} verdict=${verdict} lane=${lane} host=${host}"
    else
      gate_fail "trunk-audit sha=${sha} tree=${tree} note_tree=${note_tree} verdict=${verdict} lane=${lane} host=${host} reason=${reason}"
    fi
  done <<< "$tier0_rows"

  since_display="${since_sha:-${last_n:+last:$last_n}}"
  since_display="${since_display:-root}"
  if [ "$checked" -eq 0 ]; then
    gate_pass "trunk-audit range ${since_display:0:12}..${head_sha:0:12} has 0 unverified commits"
  fi
  gate_verdict
  exit $?
fi

has_verdict_note() {
  local sha="$1" tree_sha="$2" ref note
  for ref in verdicts fa-verdict merge-train owner-watch; do
    note="$(git -C "$repo" notes --ref="$ref" show "$sha" 2>/dev/null || true)"
    [ -n "$note" ] || continue
    if grep -Eqx 'verdict=(pass|GREEN)' <<< "$note" \
      && grep -Fxq "tree=$tree_sha" <<< "$note" \
      && ! grep -Fxq "test_inventory_digest=none" <<< "$note"; then
      return 0
    fi
  done
  return 1
}

missing=0
checked=0
unverified_shas=()
rev_list_args=(rev-list --first-parent --reverse)
if [ -n "$last_n" ]; then
  rev_list_args+=(-n "$last_n" "$head_sha")
elif [ "$explicit_since" -eq 1 ]; then
  rev_list_args+=("${since_sha}..${head_sha}")
elif [ -n "$since_sha" ]; then
  rev_list_args+=("${since_sha}..${head_sha}")
else
  rev_list_args+=(-n 1 "$head_sha")
fi

while IFS= read -r sha; do
  [ -n "$sha" ] || continue
  checked=$((checked + 1))
  tree_sha="$(git -C "$repo" rev-parse "${sha}^{tree}")"
  if has_verdict_note "$sha" "$tree_sha"; then
    if [ "$json_out" -eq 0 ]; then
      gate_pass "trunk-audit commit ${sha:0:12} (tree ${tree_sha:0:12}) has green verdict note"
    fi
  else
    unverified_shas+=("$sha")
    missing=$((missing + 1))
    if [ "$json_out" -eq 0 ]; then
      gate_fail "trunk-audit commit ${sha:0:12} (tree ${tree_sha:0:12}) lacks a green verdict note"
    fi
  fi
done < <(git -C "$repo" "${rev_list_args[@]}")

since_display="${since_sha:-${last_n:+last:$last_n}}"
since_display="${since_display:-root}"
if [ "$json_out" -eq 1 ]; then
  python3 - "$repo" "$mode" "$since_display" "$head_sha" "$checked" "$missing" ${unverified_shas[@]+"${unverified_shas[@]}"} <<'PY'
import json, subprocess, sys
repo, mode, since_sha, head_sha = sys.argv[1:5]
checked, missing = int(sys.argv[5]), int(sys.argv[6])
shas = sys.argv[7:]
items = []
for sha in shas:
    tree = subprocess.check_output(["git", "-C", repo, "rev-parse", f"{sha}^{{tree}}"], text=True).strip()
    meta = subprocess.check_output(["git", "-C", repo, "show", "-s", "--format=%cs%x00%s", sha], text=True).strip()
    commit_date, _, subject = meta.partition("\x00")
    items.append({"sha": sha, "tree": tree, "commit_date": commit_date, "subject": subject})
print(json.dumps({
    "event": "trunk_audit",
    "mode": mode,
    "since": since_sha,
    "head": head_sha,
    "checked": checked,
    "missing": missing,
    "status": "PASS" if missing == 0 else "FAIL",
    "unverified": items,
}, indent=2))
PY
  [ "$missing" -eq 0 ] && exit 0 || exit 1
fi

if [ "$checked" -eq 0 ]; then
  gate_pass "trunk-audit range ${since_display:0:12}..${head_sha:0:12} has 0 unverified commits"
fi

gate_verdict
