#!/usr/bin/env bash
# =============================================================================
# scripts/tests/trunk_audit_selftest.sh — Self-test for scripts/trunk_audit.sh
# (bead fa-0hs4.3)
# =============================================================================
# Acceptance test entry points:
#   trunk_audit_selftest::reports_commit_without_tier0_note
#   trunk_audit_selftest::reports_note_tree_mismatch
#   trunk_audit_selftest::reports_fail_tier0_note
#   trunk_audit_selftest::accepts_fully_covered_first_parent_history
# =============================================================================

set -uo pipefail

if [[ "${OSTYPE:-}" == darwin* ]] && (( BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1 )); then
  export BASH_COMPAT=5.0
fi

source_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../lib/gate_verdict.sh
. "$source_root/scripts/lib/gate_verdict.sh"
gate_init "trunk-audit-selftest"

fail() {
  cd "$source_root" 2>/dev/null || true
  gate_fail "$*"
  exit 1
}

base="${TMPDIR:-/tmp}/fa-trunk-audit-selftest-$$-${RANDOM:-0}"
mkdir -p "$base"

init_repo() {
  local dir="$1"
  mkdir -p "$dir"
  git -C "$dir" init -q -b main
  git -C "$dir" config user.name "Tier0 Selftest"
  git -C "$dir" config user.email "tier0-selftest@example.invalid"
}

add_tier0_note() {
  local repo="$1" sha="$2" verdict="$3" tree="$4" lane="$5" host="$6"
  local body
  body="$(printf 'tier0 v1\nverdict=%s\ncommit=%s\ntree=%s\nlane=%s\nhost=%s\n' \
    "$verdict" "$sha" "$tree" "$lane" "$host")"
  git -C "$repo" notes --ref=fa-tier0 add -f -m "$body" "$sha"
}

commit_file() {
  local repo="$1" name="$2" contents="$3" msg="$4"
  printf '%s\n' "$contents" > "$repo/$name"
  git -C "$repo" add "$name"
  git -C "$repo" commit -q -m "$msg"
  git -C "$repo" rev-parse HEAD
}

reports_commit_without_tier0_note() {
  local repo="$base/missing-note"
  init_repo "$repo"
  local c1 t1 c2 t2 c3 t3 out_text out_json rc
  c1="$(commit_file "$repo" "a.txt" "v1" "c1")"
  t1="$(git -C "$repo" rev-parse "${c1}^{tree}")"
  add_tier0_note "$repo" "$c1" "pass" "$t1" "remote" "worker-a"

  c2="$(commit_file "$repo" "b.txt" "v2" "c2")"
  t2="$(git -C "$repo" rev-parse "${c2}^{tree}")"
  # Deliberately omit refs/notes/fa-tier0 on c2, AND also add an empty commit
  # c3 sharing c2's tree (must still be reported as missing_tier0_note).
  git -C "$repo" commit -q --allow-empty -m "c3-empty"
  c3="$(git -C "$repo" rev-parse HEAD)"
  t3="$(git -C "$repo" rev-parse "${c3}^{tree}")"

  rc=0
  out_text="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --last 5 --tier0 2>&1)" || rc=$?
  [ "$rc" -eq 1 ] || fail "missing-note text: expected exit 1, got $rc"
  grep -Fq "sha=$c1 tree=$t1 note_tree=$t1 verdict=pass lane=remote host=worker-a" <<< "$out_text" \
    || fail "missing-note text: missing covered commit fields: $out_text"
  grep -Fq "sha=$c2 tree=$t2 note_tree=none verdict=missing lane=none host=none reason=missing_tier0_note" <<< "$out_text" \
    || fail "missing-note text: missing uncovered commit fields for c2: $out_text"
  grep -Fq "sha=$c3 tree=$t3 note_tree=none verdict=missing lane=none host=none reason=missing_tier0_note" <<< "$out_text" \
    || fail "missing-note text: missing uncovered commit fields for empty commit c3: $out_text"

  rc=0
  out_json="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --last 5 --tier0 --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "missing-note json: expected exit 1, got $rc"
  FA_OUT_JSON="$out_json" python3 - "$c1" "$c2" "$c3" "$t2" <<'PY' \
    || fail "missing-note json assertions failed"
import json, os, sys
c1, c2, c3, t2 = sys.argv[1:5]
d = json.loads(os.environ["FA_OUT_JSON"])
assert d["status"] == "FAIL", d
assert d["checked"] == 3 and d["covered"] == 1 and d["missing"] == 2, d
assert [u["sha"] for u in d["unverified"]] == [c2, c3], d
u0 = d["unverified"][0]
assert u0["tree"] == t2 and u0["note_tree"] == "none", u0
assert u0["verdict"] == "missing" and u0["lane"] == "none" and u0["host"] == "none", u0
assert u0["reason"] == "missing_tier0_note", u0
PY
  gate_pass "trunk_audit_selftest::reports_commit_without_tier0_note"
}

reports_note_tree_mismatch() {
  local repo="$base/tree-mismatch"
  init_repo "$repo"
  local c1 t1 c2 t2 wrong_tree out_text out_json rc
  c1="$(commit_file "$repo" "a.txt" "v1" "c1")"
  t1="$(git -C "$repo" rev-parse "${c1}^{tree}")"
  add_tier0_note "$repo" "$c1" "pass" "$t1" "remote" "worker-a"

  c2="$(commit_file "$repo" "b.txt" "v2" "c2")"
  t2="$(git -C "$repo" rev-parse "${c2}^{tree}")"
  wrong_tree="$t1"
  add_tier0_note "$repo" "$c2" "pass" "$wrong_tree" "local" "worker-b"

  rc=0
  out_text="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --since "$c1" --head "$c2" --tier0 2>&1)" || rc=$?
  [ "$rc" -eq 1 ] || fail "tree-mismatch text: expected exit 1, got $rc"
  grep -Fq "sha=$c2 tree=$t2 note_tree=$wrong_tree verdict=pass lane=local host=worker-b reason=note_tree_mismatch" <<< "$out_text" \
    || fail "tree-mismatch text: expected mismatch log fields, got: $out_text"

  rc=0
  out_json="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --since "$c1" --head "$c2" --tier0 --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "tree-mismatch json: expected exit 1, got $rc"
  FA_OUT_JSON="$out_json" python3 - "$c2" "$t2" "$wrong_tree" <<'PY' \
    || fail "tree-mismatch json assertions failed"
import json, os, sys
c2, t2, wrong_tree = sys.argv[1:4]
d = json.loads(os.environ["FA_OUT_JSON"])
assert d["status"] == "FAIL" and d["checked"] == 1 and d["missing"] == 1, d
u = d["unverified"][0]
assert u["sha"] == c2 and u["tree"] == t2 and u["note_tree"] == wrong_tree, u
assert u["verdict"] == "pass" and u["lane"] == "local" and u["host"] == "worker-b", u
assert u["reason"] == "note_tree_mismatch", u
PY
  gate_pass "trunk_audit_selftest::reports_note_tree_mismatch"
}

reports_fail_tier0_note() {
  local repo="$base/fail-note"
  init_repo "$repo"
  local c1 t1 out_text out_json rc
  c1="$(commit_file "$repo" "a.txt" "v1" "c1")"
  t1="$(git -C "$repo" rev-parse "${c1}^{tree}")"
  add_tier0_note "$repo" "$c1" "fail" "$t1" "remote" "worker-fail"

  rc=0
  out_text="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --head "$c1" --tier0 2>&1)" || rc=$?
  [ "$rc" -eq 1 ] || fail "fail-note text: expected exit 1, got $rc"
  grep -Fq "sha=$c1 tree=$t1 note_tree=$t1 verdict=fail lane=remote host=worker-fail reason=non_pass_verdict" <<< "$out_text" \
    || fail "fail-note text: expected non_pass_verdict fields, got: $out_text"

  rc=0
  out_json="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --head "$c1" --tier0 --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "fail-note json: expected exit 1, got $rc"
  FA_OUT_JSON="$out_json" python3 - "$c1" "$t1" <<'PY' \
    || fail "fail-note json assertions failed"
import json, os, sys
c1, t1 = sys.argv[1:3]
d = json.loads(os.environ["FA_OUT_JSON"])
assert d["status"] == "FAIL" and d["checked"] == 1 and d["missing"] == 1, d
u = d["unverified"][0]
assert u["sha"] == c1 and u["tree"] == t1 and u["note_tree"] == t1, u
assert u["verdict"] == "fail" and u["lane"] == "remote" and u["host"] == "worker-fail", u
assert u["reason"] == "non_pass_verdict", u
PY
  gate_pass "trunk_audit_selftest::reports_fail_tier0_note"
}

accepts_fully_covered_first_parent_history() {
  local repo="$base/covered"
  init_repo "$repo"
  local c1 t1 c2 t2 c3 t3 out_text out_json rc
  c1="$(commit_file "$repo" "a.txt" "v1" "c1")"
  t1="$(git -C "$repo" rev-parse "${c1}^{tree}")"
  # Leave c1 uncovered to also prove --last 2 inspects only the 2 newest commits
  # while --last 3 catches c1.
  c2="$(commit_file "$repo" "b.txt" "v2" "c2")"
  t2="$(git -C "$repo" rev-parse "${c2}^{tree}")"
  add_tier0_note "$repo" "$c2" "pass" "$t2" "remote" "worker-2"

  c3="$(commit_file "$repo" "c.txt" "v3" "c3")"
  t3="$(git -C "$repo" rev-parse "${c3}^{tree}")"
  add_tier0_note "$repo" "$c3" "pass" "$t3" "remote" "worker-3"

  rc=0
  out_text="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --last 2 --tier0 2>&1)" || rc=$?
  [ "$rc" -eq 0 ] || fail "covered --last 2 text: expected exit 0, got $rc: $out_text"
  grep -Fq "sha=$c2 tree=$t2 note_tree=$t2 verdict=pass lane=remote host=worker-2" <<< "$out_text" \
    || fail "covered text missing c2 log line: $out_text"
  grep -Fq "sha=$c3 tree=$t3 note_tree=$t3 verdict=pass lane=remote host=worker-3" <<< "$out_text" \
    || fail "covered text missing c3 log line: $out_text"

  rc=0
  out_json="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --last 2 --tier0 --json)" || rc=$?
  [ "$rc" -eq 0 ] || fail "covered --last 2 json: expected exit 0, got $rc"
  FA_OUT_JSON="$out_json" python3 - "$c2" "$c3" <<'PY' \
    || fail "covered --last 2 json assertions failed"
import json, os, sys
c2, c3 = sys.argv[1:3]
d = json.loads(os.environ["FA_OUT_JSON"])
assert d["status"] == "PASS" and d["checked"] == 2 and d["covered"] == 2 and d["missing"] == 0, d
assert d["last"] == 2 and [c["sha"] for c in d["commits"]] == [c2, c3], d
assert d["unverified"] == [], d
PY

  # Expanding the window to --last 3 must fail because c1 has no Tier-0 note.
  rc=0
  out_json="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --last 3 --tier0 --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "covered --last 3 should catch uncovered c1, got $rc"
  add_tier0_note "$repo" "$c1" "pass" "$t1" "local" "worker-1"
  rc=0
  out_json="$(bash "$source_root/scripts/trunk_audit.sh" --repository "$repo" --last 3 --tier0 --json)" || rc=$?
  [ "$rc" -eq 0 ] || fail "covered all 3 commits should pass, got $rc"
  gate_pass "trunk_audit_selftest::accepts_fully_covered_first_parent_history"
}

reports_commit_without_tier0_note
reports_note_tree_mismatch
reports_fail_tier0_note
accepts_fully_covered_first_parent_history

cd "$source_root" || fail "cannot cd back to $source_root"
gate_verdict
