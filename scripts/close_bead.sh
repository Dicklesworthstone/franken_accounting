#!/usr/bin/env bash
# =============================================================================
# scripts/close_bead.sh — Evidence-bound bead closure, acceptance-tests parser,
# closure-debt metric, and 30-day closure-regression runner (beads fa-u7u, fa-8jcr)
# =============================================================================
# Usage:
#   bash scripts/close_bead.sh <bead-id> --verdict <note-id|commit|proof-dir>
#       [--commit <landing-commit>] [--repository <dir>] [--no-tests "<reason>"]
#       --reason <reason>
#   bash scripts/close_bead.sh <bead-id> --manifest <proof-dir|manifest.txt>
#       [--commit <landing-commit>] [--repository <dir>] --reason <reason>
#   bash scripts/close_bead.sh --parse-block <file-or-bead-id> [--repository <dir>]
#   bash scripts/close_bead.sh --readiness [--repository <dir>] [--test-list <file>]
#       [--verdict <dir|note>] [--gate] [--json]
#   bash scripts/close_bead.sh --closure-debt [--repository <dir>] [--verdict <dir|note>] [--json]
#   bash scripts/close_bead.sh --regression-check [--days 30] [--repository <dir>] [--verdict <dir|note>]
# =============================================================================

set -euo pipefail

# As in docs_sync_check.sh, keep the embedded Python helper file-backed.
# A pipe-backed here-document can stall before Python starts on macOS.
if [[ "$OSTYPE" == darwin* ]] && (( BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1 )); then
  BASH_COMPAT=5.0
fi

fail() {
  printf 'close-bead: REFUSED — %s\n' "$*" >&2
  exit 2
}

usage() {
  cat <<'USAGE'
Usage:
  bash scripts/close_bead.sh <bead-id> --verdict <note-id|commit|proof-dir>
                             [--commit <landing-commit>] [--repository <dir>]
                             [--no-tests "<reason>"] --reason <reason>
  bash scripts/close_bead.sh <bead-id> --manifest <proof-dir|manifest.txt>
                             [--commit <landing-commit>] [--repository <dir>]
                             --reason <reason>
  bash scripts/close_bead.sh --parse-block <bead-id|file> [--repository <dir>]
  bash scripts/close_bead.sh --readiness [--repository <dir>] [--test-list <file>]
                             [--verdict <dir|note>] [--gate] [--json]
  bash scripts/close_bead.sh --closure-debt [--repository <dir>] [--verdict <dir|note>] [--json]
  bash scripts/close_bead.sh --regression-check [--days 30] [--repository <dir>] [--verdict <dir|note>]
USAGE
}

[ "$#" -ge 1 ] || { usage >&2; exit 2; }

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
bead_id=""
verdict_arg=""
manifest_arg=""
test_list_arg=""
landing_commit=""
repo_dir=""
reason=""
no_tests_reason=""
mode="close"
parse_target=""
days=30
json_out=0
gate_mode=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --verdict)
      [ "$#" -ge 2 ] || fail "--verdict requires a note id, commit, or proof directory"
      verdict_arg="$2"
      shift 2
      ;;
    --manifest)
      [ "$#" -ge 2 ] || fail "--manifest requires a path"
      manifest_arg="$2"
      shift 2
      ;;
    --test-list)
      [ "$#" -ge 2 ] || fail "--test-list requires a cargo test --list log path"
      test_list_arg="$2"
      shift 2
      ;;
    --commit)
      [ "$#" -ge 2 ] || fail "--commit requires a commit SHA"
      landing_commit="$2"
      shift 2
      ;;
    --repository)
      [ "$#" -ge 2 ] || fail "--repository requires a directory"
      repo_dir="$2"
      shift 2
      ;;
    --reason)
      [ "$#" -ge 2 ] || fail "--reason requires text"
      reason="$2"
      shift 2
      ;;
    --no-tests)
      [ "$#" -ge 2 ] || fail "--no-tests requires a reason string"
      no_tests_reason="$2"
      shift 2
      ;;
    --parse-block)
      [ "$#" -ge 2 ] || fail "--parse-block requires a bead id or file"
      mode="parse-block"
      parse_target="$2"
      shift 2
      ;;
    --readiness)
      mode="readiness"
      shift
      ;;
    --gate)
      gate_mode=1
      shift
      ;;
    --closure-debt)
      mode="closure-debt"
      shift
      ;;
    --regression-check)
      mode="regression-check"
      shift
      ;;
    --days)
      [ "$#" -ge 2 ] || fail "--days requires an integer"
      days="$2"
      shift 2
      ;;
    --json)
      json_out=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      fail "unknown flag: $1"
      ;;
    *)
      [ -z "$bead_id" ] || fail "only one bead id may be supplied"
      bead_id="$1"
      shift
      ;;
  esac
done

if [ -z "$repo_dir" ]; then
  repo_dir="$root"
fi
repo_dir="$(cd "$repo_dir" && pwd -P)"

# Delegate parsing, inventory extraction, readiness, closure-debt, and
# regression-check to the shared scripts/acceptance_tests.py module (fa-r8zg.30).
run_py_helper() {
  FA_CLOSE_VERIFIER="$root/scripts/local_proof_verify.sh" \
    python3 -B "$root/scripts/acceptance_tests.py" "$@"
}

if [ "$mode" = "parse-block" ]; then
  run_py_helper parse-block "$repo_dir" "$parse_target"
  exit 0
fi

if [ "$mode" = "readiness" ]; then
  run_py_helper readiness "$repo_dir" "$test_list_arg" "${verdict_arg:-$manifest_arg}" "$json_out" "$gate_mode"
  exit $?
fi

if [ "$mode" = "closure-debt" ]; then
  run_py_helper closure-debt "$repo_dir" "${verdict_arg:-$manifest_arg}" "$json_out"
  exit 0
fi

if [ "$mode" = "regression-check" ]; then
  run_py_helper regression-check "$repo_dir" "$days" "${verdict_arg:-$manifest_arg}" "${FA_BR_BIN:-br}"
  exit 0
fi

[ -n "$bead_id" ] || fail "missing <bead-id>"
[ -n "$verdict_arg" ] || [ -n "$manifest_arg" ] || fail "missing --verdict or --manifest (cannot close $bead_id without citing a verdict)"
[ -n "$reason" ] || fail "missing --reason"

spec="${verdict_arg:-$manifest_arg}"
require_block=1

# 1. Verify retained evidence; this does not authenticate the producer's identity.
if [ -d "$spec" ] || [ -f "$spec" ]; then
  if [ -d "$spec" ]; then
    proof_dir="$spec"
    manifest_file="$proof_dir/manifest.txt"
  else
    manifest_file="$spec"
    proof_dir="$(dirname "$spec")"
  fi
  [ -f "$manifest_file" ] || fail "manifest file not found: $manifest_file"
  bash "$root/scripts/local_proof_verify.sh" --repository "$repo_dir" --for-close "$proof_dir" >/dev/null \
    || fail "proof bundle at $proof_dir failed local_proof_verify.sh against $repo_dir"
  verdict="$(awk -F= '$1 == "verdict" { print $2 }' "$manifest_file")"
  stable="$(awk -F= '$1 == "tree_stable" { print $2 }' "$manifest_file")"
  manifest_commit="$(awk -F= '$1 == "commit" { print $2 }' "$manifest_file")"
  manifest_tree="$(awk -F= '$1 == "tree" { print $2 }' "$manifest_file")"
  verify_spec="$proof_dir"
else
  # Resolve note id or commit in repo_dir and verify with local_proof_verify.sh --note
  resolved_commit="$(python3 -B - "$repo_dir" "$spec" <<'PY'
import subprocess, sys
repo, target = sys.argv[1:3]
try:
    listing = subprocess.check_output(["git", "-C", repo, "notes", "--ref=fa-verdict", "list"], text=True, stderr=subprocess.DEVNULL).splitlines()
    exact = []
    prefix = []
    for line in listing:
        parts = line.split()
        if len(parts) != 2:
            continue
        if parts[0] == target or parts[1] == target:
            exact.append((parts[0], parts[1]))
        elif len(target) >= 4 and (parts[0].startswith(target) or parts[1].startswith(target)):
            prefix.append((parts[0], parts[1]))
    chosen = exact if exact else prefix
    commits = {c for _, c in chosen}
    if len(commits) > 1:
        print(f"ambiguous verdict reference `{target}` matches multiple notes in {repo}", file=sys.stderr)
        sys.exit(2)
    if len(chosen) >= 1:
        print(chosen[0][1])
        sys.exit(0)
except SystemExit:
    raise
except Exception:
    pass
try:
    c = subprocess.check_output(["git", "-C", repo, "rev-parse", "--verify", f"{target}^{{commit}}"], text=True, stderr=subprocess.DEVNULL).strip()
    print(c)
    sys.exit(0)
except Exception:
    sys.exit(1)
PY
)" || fail "cannot resolve unambiguous --verdict $spec in $repo_dir"
  verify_out="$(bash "$root/scripts/local_proof_verify.sh" --repository "$repo_dir" --for-close --note "$resolved_commit")" \
    || fail "verdict note for $spec ($resolved_commit) failed local_proof_verify.sh against $repo_dir"
  verdict="$(awk -F= '$1 == "verdict" { print $2 }' <<< "$verify_out")"
  stable="$(awk -F= '$1 == "tree_stable" { print $2 }' <<< "$verify_out")"
  manifest_commit="$(awk -F= '$1 == "commit" { print $2 }' <<< "$verify_out")"
  manifest_tree="$(awk -F= '$1 == "tree" { print $2 }' <<< "$verify_out")"
  verify_spec="$spec"
fi

[ "$verdict" = "pass" ] || fail "verdict is '$verdict', expected 'pass'"
[ "$stable" = "true" ] || fail "tree_stable is '$stable', expected 'true'"

# 2. Resolve and verify landing commit ancestry in the verdict's commit
if [ -z "$landing_commit" ]; then
  landing_commit="$(python3 -B - "$repo_dir" "$manifest_commit" "$bead_id" <<'PY' 2>/dev/null || true
import re, subprocess, sys
repo, commit, bid = sys.argv[1:4]
pat = re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(bid) + r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])")
out = subprocess.check_output(
    ["git", "-C", repo, "log", "--format=%H%x00%B%x1e", commit],
    text=True, stderr=subprocess.DEVNULL
)
for rec in out.split("\x1e"):
    rec = rec.lstrip("\r\n")
    if "\x00" not in rec:
        continue
    sha, body = rec.split("\x00", 1)
    if pat.search(body):
        print(sha.strip())
        sys.exit(0)
PY
)"
  [ -n "$landing_commit" ] || fail "no commit mentioning $bead_id is reachable from verdict commit $manifest_commit (supply --commit explicitly if commit message does not mention $bead_id)"
else
  landing_commit="$(git -C "$repo_dir" rev-parse --verify "${landing_commit}^{commit}" 2>/dev/null)" \
    || fail "landing commit $landing_commit does not exist in $repo_dir"
fi

if ! git -C "$repo_dir" merge-base --is-ancestor "$landing_commit" "$manifest_commit" 2>/dev/null; then
  fail "verdict commit ${manifest_commit:0:12} (tree ${manifest_tree:0:12}) does not contain landing commit ${landing_commit:0:12} for $bead_id"
fi

actual_manifest_tree="$(git -C "$repo_dir" rev-parse "${manifest_commit}^{tree}")"
[ "$actual_manifest_tree" = "$manifest_tree" ] \
  || fail "verdict tree $manifest_tree does not match commit tree $actual_manifest_tree"

# 3. Verify acceptance-tests block against the verdict's test inventory
decision_json="$(run_py_helper verify-close "$repo_dir" "$bead_id" "$verify_spec" "$landing_commit" "$no_tests_reason" "$require_block")" \
  || exit $?

note_id="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["note_id"])' <<< "$decision_json")"
close_mode="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["mode"])' <<< "$decision_json")"

if [ "$close_mode" = "process" ]; then
  proc_reason="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["process_reason"])' <<< "$decision_json")"
  cited_reason="${reason} [process-closure: ${proc_reason}] [verdict_note: ${note_id:0:12} commit=${manifest_commit:0:12} tree=${manifest_tree:0:12}]"
else
  cited_reason="${reason} [verdict_note: ${note_id:0:12} commit=${manifest_commit:0:12} tree=${manifest_tree:0:12}]"
fi

if [ "${FA_CLOSE_BEAD_DRY_RUN:-0}" = "1" ]; then
  printf 'CLOSE_BEAD_VERIFIED bead=%s note_id=%s commit=%s tree=%s landing=%s\n' \
    "$bead_id" "$note_id" "$manifest_commit" "$manifest_tree" "$landing_commit"
  exit 0
fi

"${FA_BR_BIN:-br}" close "$bead_id" --reason "$cited_reason"
printf 'CLOSE_BEAD_OK bead=%s note_id=%s commit=%s tree=%s landing=%s\n' \
  "$bead_id" "$note_id" "$manifest_commit" "$manifest_tree" "$landing_commit"
