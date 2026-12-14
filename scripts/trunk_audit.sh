#!/usr/bin/env bash
# =============================================================================
# scripts/trunk_audit.sh — Trunk verdict note audit (bead fa-7dx)
# =============================================================================
# Lists trunk commits since `--since <rev>` (when `--since` is omitted, audits
# `--head` itself rather than emitting a vacuous 0-commit PASS) that lack a
# green verdict note (`verdicts`, `fa-verdict`, `merge-train`, or `owner-watch`)
# or, with `--tier0`, an exact-tree `refs/notes/fa-tier0` PASS note bound to
# their exact tree hash. Selftest-only notes (`test_inventory_digest=none`) are
# never accepted as green verdict notes.
#
# Usage:
#   bash scripts/trunk_audit.sh [--repository DIR] [--since REV] [--head REV] [--tier0] [--json]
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

if [ "$json_out" -eq 0 ]; then
  gate_init "trunk-audit"
fi

if ! head_sha="$(git -C "$repo" rev-parse --verify "${head_rev}^{commit}" 2>/dev/null)"; then
  [ "$json_out" -eq 0 ] || gate_init "trunk-audit"
  gate_abort_unrun "trunk-audit — cannot resolve head revision $head_rev in $repo"
fi

explicit_since=0
if [ -z "$since_rev" ]; then
  if parent_sha="$(git -C "$repo" rev-parse --verify "${head_sha}^1" 2>/dev/null)"; then
    since_sha="$parent_sha"
  else
    since_sha=""
  fi
else
  explicit_since=1
  if ! since_sha="$(git -C "$repo" rev-parse --verify "${since_rev}^{commit}" 2>/dev/null)"; then
    [ "$json_out" -eq 0 ] || gate_init "trunk-audit"
    gate_abort_unrun "trunk-audit — cannot resolve --since $since_rev in $repo"
  fi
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

# Preload all exact-tree tier0 PASS tree hashes in a single `git cat-file --batch`
# sweep so auditing long commit ranges is O(commits + notes) with no temp files
# or EXIT-trap interference with gate_verdict.sh.
tier0_trees="|"
if [ "$mode" = "tier0" ]; then
  tier0_trees="|$(python3 - "$repo" <<'PY'
import re, subprocess, sys
repo = sys.argv[1]
p = subprocess.run(["git", "-C", repo, "notes", "--ref=fa-tier0", "list"], capture_output=True, text=True)
blobs = [line.split()[0] for line in p.stdout.splitlines() if line.strip()]
seen = []
if blobs:
    proc = subprocess.Popen(
        ["git", "-C", repo, "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    out, _ = proc.communicate(("\n".join(blobs) + "\n").encode("utf-8"))
    pos = 0
    uniq = set()
    n = len(out)
    while pos < n:
        nl = out.find(b"\n", pos)
        if nl < 0:
            break
        header = out[pos:nl].decode("utf-8", errors="replace").split()
        pos = nl + 1
        if len(header) >= 3 and header[1] == "blob":
            size = int(header[2])
            body = out[pos:pos + size].decode("utf-8", errors="replace")
            pos += size + 1
            if re.search(r"^verdict=(pass|PASS|GREEN)$", body, re.MULTILINE):
                m_tree = re.search(r"^tree=([0-9a-f]{40})$", body, re.MULTILINE)
                if m_tree and m_tree.group(1) not in uniq:
                    uniq.add(m_tree.group(1))
                    seen.append(m_tree.group(1))
print("|".join(seen), end="")
PY
)|"
fi

has_tier0_note() {
  local _sha="$1" tree_sha="$2"
  [[ "$tier0_trees" == *"|$tree_sha|"* ]]
}

missing=0
checked=0
unverified_shas=()
rev_list_args=(rev-list --first-parent --reverse)
if [ "$explicit_since" -eq 1 ]; then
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
  if [ "$mode" = "tier0" ]; then
    if has_tier0_note "$sha" "$tree_sha"; then
      if [ "$json_out" -eq 0 ]; then
        gate_pass "trunk-audit commit ${sha:0:12} (tree ${tree_sha:0:12}) has exact-tree tier0 PASS note"
      fi
    else
      unverified_shas+=("$sha")
      missing=$((missing + 1))
      if [ "$json_out" -eq 0 ]; then
        gate_fail "trunk-audit commit ${sha:0:12} (tree ${tree_sha:0:12}) lacks an exact-tree refs/notes/fa-tier0 PASS note"
      fi
    fi
  else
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
  fi
done < <(git -C "$repo" "${rev_list_args[@]}")

since_display="${since_sha:-root}"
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
