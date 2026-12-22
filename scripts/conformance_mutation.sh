#!/usr/bin/env bash
# =============================================================================
# scripts/conformance_mutation.sh — the fa-conformance mutation run (bead fa-zy1)
#
# Usage: scripts/conformance_mutation.sh
#
# crates/fa-conformance/tests/substrate.rs asserts each relied-upon substrate
# behavior through `relied_upon`, which inverts its expectation when
# FA_CONFORMANCE_INVERT names the test. For every `#[test]` in that file this
# gate runs the suite with that one test inverted and requires that exactly
# that test fails: a test whose inversion still passes asserts nothing, and one
# whose inversion fails a sibling is not independent.
#
# The runtime switch travels through RCH_ENV_ALLOWLIST. Every command uses
# the same job count and profile as check.sh; no accounting predicate or
# timeout changes. A missing switch leaves the inverted suite green and fails.
#
# Verdicts (scripts/lib/gate_verdict.sh):
#   PASS  inverting the test failed exactly that test
#   FAIL  the inversion left the suite green, or failed another test
#   UNRUN the suite did not run (build failure, offloader refusal)
#
# No-claim boundary: proves each test discriminates its own assertion at the
# pinned revision; it does not prove the assertion covers the whole behavior.
# =============================================================================
set -u

if [[ "${OSTYPE:-}" == darwin* ]] && (( ${BASH_VERSINFO[0]:-0} < 4 || (${BASH_VERSINFO[0]:-0} == 5 && ${BASH_VERSINFO[1]:-0} >= 1) )); then
  export BASH_COMPAT=5.0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

gate_init "conformance-mutation"

SUITE="$ROOT/crates/fa-conformance/tests/substrate.rs"
[ -r "$SUITE" ] || gate_abort_unrun "conformance-mutation — no suite at $SUITE"
command -v rch >/dev/null 2>&1 || gate_abort_unrun "conformance-mutation — rch is unavailable"
command -v python3 >/dev/null 2>&1 || gate_abort_unrun "conformance-mutation — python3 is unavailable"

LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fa-conformance-mutation.XXXXXX")" \
  || gate_abort_unrun "conformance-mutation — cannot create a log directory"

jobs="${CHECK_JOBS:-2}"
attempts="${CHECK_TEST_ATTEMPTS:-3}"
consec_limit="${CHECK_CONSECUTIVE_REFUSAL_LIMIT:-3}"
read -r -a config_args <<<"${CHECK_TEST_CONFIG---config profile.dev.debug=false --config profile.test.debug=false}"
allowlist="${RCH_ENV_ALLOWLIST:-}"
allowlist="${allowlist:+$allowlist,}FA_CONFORMANCE_INVERT"
inventory="$LOG_DIR/tests.txt"

cm_commit="${CHECK_COMMIT_HASH:-$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null || echo unknown)}"
cm_tree="${CHECK_TREE_HASH:-$(git -C "$ROOT" rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)}"
cm_toolchain="${CHECK_TOOLCHAIN:-$(rustc --version 2>/dev/null || echo unavailable)}"
cm_triple="${CHECK_TARGET_TRIPLE:-$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' | head -n 1 || true)}"
cm_triple="${cm_triple:-unknown}"
cm_check_blob="${CHECK_SCRIPT_BLOB:-$(git -C "$ROOT" rev-parse --verify 'HEAD:scripts/check.sh' 2>/dev/null || echo unknown)}"
cm_fresh="${CHECK_FRESH:-0}"
cm_run_id="${CHECK_RUN_ID:-}"
cm_rerun_job="${CHECK_RERUN_KILLED_JOB:-}"
cm_rerun_reason="${CHECK_RERUN_KILLED_REASON:-}"
cm_store="${CHECK_JOB_RECEIPTS_DIR:-}"
tsp="$ROOT/scripts/test_shard_plan.py"
use_receipts=0
if [ -n "$cm_store" ] && [ -f "$tsp" ]; then
  use_receipts=1
fi

source_args=()
frozen_commit=""
if [ "$use_receipts" -eq 1 ] && [ "${CHECK_NO_FROZEN_OVERLAY:-0}" != "1" ]; then
  if [[ "$cm_commit" =~ ^[0-9a-f]{40}$ ]] && git -C "$ROOT" cat-file -e "${cm_commit}^{commit}" 2>/dev/null; then
    frozen_commit="$cm_commit"
  else
    frozen_commit="$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null || true)"
  fi
  [ -n "$frozen_commit" ] && source_args=(--base "$frozen_commit" --clean-overlay --no-overlay)
fi

worktree_snap() {
  local h s
  h="$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null || echo nogit)"
  s="$(git -C "$ROOT" status --porcelain=v1 --untracked-files=all 2>/dev/null || echo nostatus)"
  printf '%s\n%s\n' "$h" "$s"
}

cm_unsettled() {
  grep -Eq \
    -e '^RCH_(SCOPED_COMPLETION_UNCONFIRMED|SOURCE_NAMESPACE_CONTROL_UNSETTLED)([[:space:]:]|$)|^\[RCH\] remote .* completion unconfirmed; ownership retained for recovery|remote execution completion is unconfirmed; automatic replay is unsafe' \
    -e '^RCH_EXTERNAL_DEADLINE:[[:alnum:]-]+_DISK_BUDGET:\{.*"reason":"monitor_unavailable".*"started":true([,}])|^\[RCH\] remote .* stopped \[RCH-E330\]: .*; execution cannot be replayed$|Failed to persist acknowledged durable lease terminal state: .*acknowledgement refused' \
    "$1"
}

cm_offloader_unrun() {
  local rc="$1" log="$2"
  [ "$rc" -eq 103 ] && return 0
  if [ -f "$log" ] && grep -Fq 'Remote command finished' "$log"; then
    return 1
  fi
  [ "$rc" -eq 100 ] && return 0
  if [ -f "$log" ] && grep -Eiq 'SSH command timed out|no admissible workers?|refusing local fallback|completion unconfirmed|Connection timed out|Connection refused|Broken pipe|\[RCH-E[0-9]+\]' "$log"; then
    return 0
  fi
  return 1
}

cm_is_killed() {
  local rc="$1" log="$2"
  [ "$rc" -eq 137 ] && return 0
  [ -f "$log" ] || return 1
  grep -Fiq 'No space left on device' "$log" || return 1
  python3 -B -c '
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read().replace("\r", "")
plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
hdr = re.compile(r"^---- \S+ stdout ----$")
outside = []
in_out = False
for line in plain.splitlines():
    if hdr.match(line):
        in_out = True
        continue
    if in_out:
        if line == "failures:" or line.startswith(("test result:", "Remote command finished:", "==== ")):
            in_out = False
            outside.append(line)
        continue
    outside.append(line)
sys.exit(0 if re.search(r"No space left on device", "\n".join(outside), re.I) else 1)
' "$log"
}

cm_receipt_check() {
  local job_label="$1" cmd_json="$2" env_json="$3" log_out="$4" status_out="${5:-}"
  [ "$use_receipts" -eq 1 ] || return 2
  local exp="$LOG_DIR/exp-${job_label//[^A-Za-z0-9_.-]/_}.json"
  python3 -B -c '
import json, sys
open(sys.argv[4], "w", encoding="utf-8").write(json.dumps([{"step": "conformance-mutation", "job_label": sys.argv[1], "command": json.loads(sys.argv[2]), "rch_env": json.loads(sys.argv[3])}]) + "\n")
' "$job_label" "$cmd_json" "$env_json" "$exp"
  local -a extra=()
  [ -n "$cm_run_id" ] && extra+=(--active-run-id "$cm_run_id")
  [ "$cm_fresh" = "1" ] && [ -z "$cm_run_id" ] && extra+=(--fresh)
  local rc=0 out=""
  out="$(python3 -B "$tsp" receipt-status \
    --store-dir "$cm_store" --step conformance-mutation --commit "$cm_commit" --tree "$cm_tree" \
    --toolchain "$cm_toolchain" --target-triple "$cm_triple" \
    --check-script-blob "$cm_check_blob" --expected-jobs "$exp" \
    --write-log "$log_out" "${extra[@]}" 2>/dev/null)" || rc=$?
  [ -n "$status_out" ] && printf '%s\n' "$out" >"$status_out"
  return "$rc"
}

cm_receipt_save() {
  local job_label="$1" status="$2" cmd_json="$3" env_json="$4" started="$5" finished="$6" dur="$7" rc="$8" log_file="$9"
  shift 9
  [ "$use_receipts" -eq 1 ] || return 0
  python3 -B "$tsp" receipt-write \
    --store-dir "$cm_store" --step conformance-mutation --job-label "$job_label" \
    --status "$status" --commit "$cm_commit" --tree "$cm_tree" \
    --command-json "$cmd_json" --rch-env-json "$env_json" \
    --check-script-blob "$cm_check_blob" --toolchain "$cm_toolchain" \
    --target-triple "$cm_triple" --started "$started" --finished "$finished" \
    --duration-secs "$dur" --exit-code "$rc" --log-file "$log_file" \
    --run-id "$cm_run_id" "$@" >/dev/null 2>&1 || true
}

CM_LAST_RC=0
CM_LAST_UNSETTLED=0
CM_LAST_TREE_MOVED=0

run_suite_with_retry() {
  local log="$1" inverse="$2"
  shift 2
  CM_LAST_RC=0
  CM_LAST_UNSETTLED=0
  CM_LAST_TREE_MOVED=0
  local a=0 snap_before="" snap_after="" max_att="$attempts"
  [ "$use_receipts" -eq 0 ] && max_att=1
  while :; do
    a=$((a + 1))
    [ -z "$frozen_commit" ] && snap_before="$(worktree_snap)"
    FA_CONFORMANCE_INVERT="$inverse" RCH_ENV_ALLOWLIST="$allowlist" \
      RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
      rch exec "${source_args[@]}" -- cargo test -j "$jobs" "${config_args[@]}" --locked \
        -p fa-conformance --test substrate --no-fail-fast "$@" >"$log" 2>&1
    CM_LAST_RC=$?
    if cm_unsettled "$log"; then
      CM_LAST_UNSETTLED=1
      return
    fi
    if [ -z "$frozen_commit" ]; then
      snap_after="$(worktree_snap)"
      if [ "$snap_before" != "$snap_after" ]; then
        CM_LAST_TREE_MOVED=1
        return
      fi
    fi
    if [ "$CM_LAST_RC" -ne 0 ] && cm_offloader_unrun "$CM_LAST_RC" "$log" && [ "$a" -lt "$max_att" ]; then
      continue
    fi
    return
  done
}

# Classify actual complete harness output, including qualified test names.
# A transcript without matching remote completion is UNRUN, never evidence.
classify_run() {
  python3 - "$1" "$2" "$3" "$4" "$inventory" <<'PY'
import collections
import pathlib
import re
import sys

log_path, command_rc, phase, inverse, inventory_path = sys.argv[1:]
command_rc = int(command_rc)
text = re.sub(
    r"\x1b\[[0-9;]*[A-Za-z]",
    "",
    pathlib.Path(log_path).read_text(errors="replace").replace("\r", ""),
)

def refuse(detail, code):
    print(f"conformance transcript: {detail}; log={log_path}")
    raise SystemExit(code)

remote = re.findall(r"Remote command finished: exit=(-?\d+)\b", text)
if len(remote) != 1 or int(remote[0]) != command_rc:
    refuse("missing or inconsistent remote completion", 2)

if phase == "list":
    if command_rc != 0:
        refuse("compiled test discovery did not complete", 2)
    names = re.findall(r"^([\w:]+): test$", text, re.MULTILINE)
    summary = re.findall(r"^(\d+) tests?, (\d+) benchmarks?$", text, re.MULTILINE)
    if (not names or len(set(names)) != len(names)
            or any(not re.fullmatch(r"\w+(?:::\w+)*", name) for name in names)
            or summary != [(str(len(names)), "0")]):
        refuse("empty, duplicated or incomplete compiled test inventory", 2)
    with pathlib.Path(inventory_path).open("w") as output:
        output.write("\n".join(names) + "\n")
    print(f"conformance inventory: {len(names)} compiled tests")
    raise SystemExit(0)

names = pathlib.Path(inventory_path).read_text().splitlines()
summaries = re.findall(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out;",
    text, re.MULTILINE,
)
if command_rc not in (0, 101) or len(summaries) != 1:
    refuse("the native suite did not produce one complete result", 2)
results = re.findall(
    r"^test ([\w:]+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)(?:(?<=ignored), .*)?$",
    text, re.MULTILINE,
)
if collections.Counter(name for name, _ in results) != collections.Counter(names):
    refuse("executed names differ from the complete compiled inventory", 1)
failed = sorted(name for name, status in results if status == "FAILED")
expected_failed = [] if phase == "baseline" else [inverse]
kind, *counts = summaries[0]
expected_counts = [len(names) - len(expected_failed), len(expected_failed), 0, 0, 0]
expected_rc = 0 if phase == "baseline" else 101
expected_kind = "ok" if phase == "baseline" else "FAILED"
if (failed != expected_failed or list(map(int, counts)) != expected_counts
        or kind != expected_kind or command_rc != expected_rc
        or any(status == "ignored" for _, status in results)):
    refuse(f"expected failures {expected_failed}, observed {failed}; summary={summaries[0]}", 1)
print(f"conformance transcript: complete {phase}, tests={len(names)}, failures={failed}")
PY
}

json_cmd() {
  python3 -B -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@"
}

json_cm_env() {
  python3 -B -c '
import json, sys
print(json.dumps({
    "FA_CONFORMANCE_INVERT": sys.argv[1],
    "RCH_ENV_ALLOWLIST": sys.argv[2],
    "RCH_QUEUE_WHEN_BUSY": "1",
    "RCH_REQUIRE_REMOTE": "1",
}, sort_keys=True))
' "$1" "$allowlist"
}

list_log="$LOG_DIR/list.log"
list_cmd_json="$(json_cmd rch exec "${source_args[@]}" -- cargo test -j "$jobs" "${config_args[@]}" --locked -p fa-conformance --test substrate --no-fail-fast -- --list)"
list_env_json="$(json_cm_env "")"
list_reused=0
if cm_receipt_check "list" "$list_cmd_json" "$list_env_json" "$list_log"; then
  if classify_run "$list_log" 0 list ""; then
    list_reused=1
  fi
fi
if [ "$list_reused" -eq 0 ]; then
  st="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; t0="$(date +%s)"
  run_suite_with_retry "$list_log" "" -- --list
  fin="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; dur=$(($(date +%s) - t0))
  [ "$CM_LAST_UNSETTLED" -eq 0 ] || gate_abort_unrun "conformance-mutation — unsettled RCH completion during list (log $list_log)"
  [ "$CM_LAST_TREE_MOVED" -eq 0 ] || gate_abort_unrun "conformance-mutation — tree moved during list; no receipt written"
  classify_run "$list_log" "$CM_LAST_RC" list ""
  classified=$?
  [ "$classified" -eq 0 ] || gate_abort_unrun "conformance-mutation — compiled discovery is incomplete (log $list_log)"
  cm_receipt_save "list" "PASS" "$list_cmd_json" "$list_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$list_log"
fi
TESTS=()
while IFS= read -r _test_name; do
  [ -n "$_test_name" ] && TESTS+=("$_test_name")
done <"$inventory"

baseline_log="$LOG_DIR/baseline.log"
base_cmd_json="$(json_cmd rch exec "${source_args[@]}" -- cargo test -j "$jobs" "${config_args[@]}" --locked -p fa-conformance --test substrate --no-fail-fast)"
base_env_json="$(json_cm_env "")"
base_reuse_rc=2
cm_receipt_check "baseline" "$base_cmd_json" "$base_env_json" "$baseline_log" || base_reuse_rc=$?
if [ "$base_reuse_rc" -eq 0 ]; then
  gate_pass "baseline — all ${#TESTS[@]} compiled tests passed (reused job receipt)"
elif [ "$base_reuse_rc" -eq 1 ]; then
  gate_fail "baseline — kept FAIL job receipt on tree ${cm_tree:0:12} (log $baseline_log)"
  gate_verdict
  exit $?
else
  st="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; t0="$(date +%s)"
  run_suite_with_retry "$baseline_log" ""
  fin="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; dur=$(($(date +%s) - t0))
  [ "$CM_LAST_UNSETTLED" -eq 0 ] || gate_abort_unrun "conformance-mutation — unsettled RCH completion during baseline (log $baseline_log)"
  [ "$CM_LAST_TREE_MOVED" -eq 0 ] || gate_abort_unrun "conformance-mutation — tree moved during baseline; no receipt written"
  classify_run "$baseline_log" "$CM_LAST_RC" baseline ""
  classified=$?
  case "$classified" in
    0)
      cm_receipt_save "baseline" "PASS" "$base_cmd_json" "$base_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$baseline_log"
      gate_pass "baseline — all ${#TESTS[@]} compiled tests passed"
      ;;
    1)
      cm_receipt_save "baseline" "FAIL" "$base_cmd_json" "$base_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$baseline_log"
      gate_fail "baseline — the suite is not green (log $baseline_log)"
      ;;
    *) gate_unrun "baseline — the suite did not complete (log $baseline_log)" ;;
  esac
  if [ "$classified" -ne 0 ]; then
    gate_verdict
    rc=$?
    exit "$rc"
  fi
fi

consec_refused=0
for t in "${TESTS[@]}"; do
  log="$LOG_DIR/$t.log"
  st_json="$LOG_DIR/status-$t.json"
  mut_env_json="$(json_cm_env "$t")"
  mut_reuse_rc=2
  cm_receipt_check "mutation.$t" "$base_cmd_json" "$mut_env_json" "$log" "$st_json" || mut_reuse_rc=$?
  rk_extra=()
  if [ "$mut_reuse_rc" -eq 0 ]; then
    gate_pass "$t — inverted, and exactly it failed (reused job receipt)"
    continue
  elif [ "$mut_reuse_rc" -eq 1 ]; then
    if [ "$cm_rerun_job" = "mutation.$t" ] && [ -f "$st_json" ]; then
      cur_m_st="$(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["jobs"].get(sys.argv[2],{}).get("status",""))' "$st_json" "mutation.$t" 2>/dev/null || echo "")"
      if [ "$cur_m_st" = "KILLED" ]; then
        while IFS= read -r kd; do
          [ -n "$kd" ] && rk_extra+=(--repeats-killed "$kd")
        done < <(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d["jobs"].get(sys.argv[2],{}).get("killed_digests",[])))' "$st_json" "mutation.$t")
        rk_extra+=(--rerun-reason "$cm_rerun_reason")
      else
        gate_fail "$t — cannot --rerun-killed FAIL job mutation.$t (log $log)"
        continue
      fi
    else
      gate_fail "$t — kept FAIL/KILLED job receipt on commit ${cm_commit:0:12} (log $log)"
      continue
    fi
  fi
  st="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; t0="$(date +%s)"
  run_suite_with_retry "$log" "$t"
  fin="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; dur=$(($(date +%s) - t0))
  if [ "$CM_LAST_UNSETTLED" -eq 1 ]; then
    if [ "$CM_LAST_RC" -eq 137 ]; then
      cm_receipt_save "mutation.$t" "KILLED" "$base_cmd_json" "$mut_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$log"
      gate_fail "$t — cap kill (137) with unsettled wrapper; KILLED receipt kept; recover wrapper first (log $log)"
    elif grep -Fq 'Remote command finished:' "$log"; then
      classify_run "$log" "$CM_LAST_RC" mutation "$t"
      u_cls=$?
      if [ "$u_cls" -eq 1 ]; then
        cm_receipt_save "mutation.$t" "FAIL" "$base_cmd_json" "$mut_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$log"
        gate_fail "$t — wrong mutation result with unsettled wrapper; FAIL receipt kept; recover wrapper first (log $log)"
      else
        gate_unrun "$t — unsettled RCH completion (no receipt written); stopping visit for recovery (log $log)"
      fi
    else
      gate_unrun "$t — unsettled RCH completion; stopping visit for recovery (log $log)"
    fi
    break
  fi
  if [ "$CM_LAST_TREE_MOVED" -eq 1 ]; then
    gate_unrun "$t — tree moved during non-overlay execution; no receipt written"
    break
  fi
  if cm_is_killed "$CM_LAST_RC" "$log"; then
    consec_refused=0
    cm_receipt_save "mutation.$t" "KILLED" "$base_cmd_json" "$mut_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$log"
    gate_fail "$t — killed (exit $CM_LAST_RC or out of space; repeat only via --rerun-killed mutation.$t --reason <text>; log $log)"
    continue
  fi
  classify_run "$log" "$CM_LAST_RC" mutation "$t"
  classified=$?
  case "$classified" in
    0)
      consec_refused=0
      cm_receipt_save "mutation.$t" "PASS" "$base_cmd_json" "$mut_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$log" "${rk_extra[@]}"
      gate_pass "$t — inverted, and exactly it failed; all other tests passed"
      ;;
    1)
      consec_refused=0
      cm_receipt_save "mutation.$t" "FAIL" "$base_cmd_json" "$mut_env_json" "$st" "$fin" "$dur" "$CM_LAST_RC" "$log"
      gate_fail "$t — inversion did not fail exactly this test (log $log)"
      ;;
    *)
      gate_unrun "$t — the suite did not complete (exit $CM_LAST_RC; log $log)"
      consec_refused=$((consec_refused + 1))
      if [ "$consec_refused" -ge "$consec_limit" ]; then
        break
      fi
      ;;
  esac
done

gate_verdict
