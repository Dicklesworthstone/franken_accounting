#!/usr/bin/env bash
# =============================================================================
# scripts/tests/check_classify.sh — Unit and step-harness tests for check.sh
# offloader-failure classification (bead fa-j1fc)
# =============================================================================
# Verifies that check.sh classifies rch offloader failures as UNRUN regardless
# of exit code (1, 100, 101, 103) when "Remote command finished" is absent, and
# classifies executed remote failures ("Remote command finished: exit=...") and
# non-rch local command failures as FAIL.
#
# Acceptance test entry points:
#   scripts/tests/check_classify.sh::ssh_timeout_exit1_is_unrun
#   scripts/tests/check_classify.sh::a_crashed_receipt_reader_is_unrun_and_names_its_error
#   scripts/tests/check_classify.sh::a_receipt_that_cannot_be_written_is_named_and_a_lost_fail_ends_the_visit
#   scripts/tests/check_classify.sh::a_damaged_receipt_is_unrun_and_no_job_runs_in_its_place
#   scripts/tests/check_classify.sh::a_lost_fail_stops_every_later_visit_of_the_receipts_folder
#   scripts/tests/check_classify.sh::a_killed_job_names_the_failed_tests_its_log_shows
#   scripts/tests/check_classify.sh::single_builds_run_beside_the_test_jobs
#   scripts/tests/check_classify.sh::a_local_step_never_acts_on_the_run_that_started_it
#   scripts/tests/check_classify.sh::a_local_step_on_a_moved_checkout_is_unrun_and_leaves_no_receipt
# =============================================================================

set -uo pipefail

# macOS Homebrew Bash 5.3 stalls on large heredocs inside $(...) unless compat 5.0 is exported.
if [[ "${OSTYPE:-}" == darwin* ]] && (( ${BASH_VERSINFO[0]:-0} == 5 && ${BASH_VERSINFO[1]:-0} >= 1 )); then
  export BASH_COMPAT=5.0
fi

SOURCE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../lib/gate_verdict.sh
. "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
gate_init "check-classify"

tmp_base="${TMPDIR:-/tmp}"
tmp_base="${tmp_base%/}"
base="$tmp_base/fa-check-classify-$$-${RANDOM:-0}"
mkdir -p "$base/bin" "$base/logs"
base="$(cd "$base" && pwd -P)"
# Inside a real proof, local_proof.sh exports CHECK_STEP_MANIFEST and
# CHECK_LOG_DIR for check.sh. The harness below truncates $STEP_MANIFEST and
# records into it, so an inherited value would erase the real proof's step
# records. Every case starts from this selftest's own files instead.
export CHECK_LOG_DIR="$base/logs"
export CHECK_STEP_MANIFEST="$base/step-verdicts.jsonl"
unset CHECK_RESUME_FROM

# Extract the real helpers (hash_file, extract_worker, record_step_verdict,
# try_reuse_step, is_rch_offloader_unrun) and run_step/cargo_build from check.sh.
harness="$base/check_harness.sh"
cat > "$harness" <<'HDR'
set -u
LOG_DIR="${CHECK_LOG_DIR:-/tmp}"
STEP_MANIFEST="${CHECK_STEP_MANIFEST:-/dev/null}"
: >"$STEP_MANIFEST"
CHECK_TREE_HASH="0123456789abcdef0123456789abcdef01234567"
CHECK_TOOLCHAIN="rustc 1.100.0-nightly"
CHECK_JOB_RECEIPTS_DIR="${CHECK_JOB_RECEIPTS_DIR:-}"
HDR
sed -n '/^hash_file() {/,/^gate_init /{ /^gate_init /!p; }' "$SOURCE_ROOT/scripts/check.sh" >> "$harness"
sed -n '/^run_step() {/,/^run_gate() {/{ /^run_gate() {/!p; }' "$SOURCE_ROOT/scripts/check.sh" >> "$harness"
sed -n '/^run_gate() {/,/^}/p' "$SOURCE_ROOT/scripts/check.sh" >> "$harness"
sed -n '/^run_invariant_gates() {/,/^}/p' "$SOURCE_ROOT/scripts/check.sh" >> "$harness"
sed -n '/^run_evidence_gates() {/,/^}/p' "$SOURCE_ROOT/scripts/check.sh" >> "$harness"
# The checks of the steps registries, forbidden-deps and reference-boundary, and in
# closure_steps the lines with which check.sh runs them (fa-rr74).
for name in registries_are_embedded direct_dependencies_are_admitted oracle_closure_is_admitted; do
  sed -n "/^$name() {/,/^}/p" "$SOURCE_ROOT/scripts/check.sh" >> "$harness"
done
{
  printf 'closure_steps() {\n  :\n'
  grep -E '^run_step "(registries|forbidden-deps|reference-boundary)" ' "$SOURCE_ROOT/scripts/check.sh"
  printf '}\n'
} >> "$harness"

# Helper that runs a single step through check.sh's actual run_step or cargo_build
# in a subshell and echoes the recorded status from step-verdicts.jsonl.
invoke_run_step() {
  local rc="$1" log_body="$2"
  local step_dir="$base/run-$$-${RANDOM:-0}"
  mkdir -p "$step_dir/bin"
  cat > "$step_dir/bin/fake-tool" <<EOF
#!/usr/bin/env bash
cat <<'LOGEOF'
$log_body
LOGEOF
exit $rc
EOF
  chmod +x "$step_dir/bin/fake-tool"
  (
    export PATH="$step_dir/bin:$PATH"
    export CHECK_LOG_DIR="$step_dir/logs"
    export CHECK_STEP_MANIFEST="$step_dir/step-verdicts.jsonl"
    export CHECK_JOB_RECEIPTS_DIR=""
    export ROOT="$SOURCE_ROOT"
    mkdir -p "$CHECK_LOG_DIR"
    # shellcheck source=../lib/gate_verdict.sh
    . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
    gate_init "inner"
    # shellcheck disable=SC1090
    . "$harness"
    run_step "probe-step" fake-tool
  ) > "$step_dir/stdout.log" 2> "$step_dir/stderr.log" || true
  python3 - "$step_dir/step-verdicts.jsonl" "$step_dir/stdout.log" <<'PY'
import json, pathlib, sys
manifest = pathlib.Path(sys.argv[1])
stdout = pathlib.Path(sys.argv[2]).read_text()
rec = json.loads(manifest.read_text().splitlines()[0])
status = rec["status"]
if status == "UNRUN" and not stdout.startswith("UNRUN probe-step"):
    print(f"MISMATCH:{status}:{stdout.strip()}")
elif status == "FAIL" and not stdout.startswith("FAIL probe-step"):
    print(f"MISMATCH:{status}:{stdout.strip()}")
elif status == "PASS" and not stdout.startswith("PASS probe-step"):
    print(f"MISMATCH:{status}:{stdout.strip()}")
else:
    print(status)
PY
}

invoke_cargo_build() {
  local rc="$1" sub="$2" log_body="$3"
  local step_dir="$base/cargo-$$-${RANDOM:-0}"
  mkdir -p "$step_dir/bin"
  cat > "$step_dir/bin/rch" <<EOF
#!/usr/bin/env bash
cat <<'LOGEOF'
$log_body
LOGEOF
exit $rc
EOF
  chmod +x "$step_dir/bin/rch"
  (
    export PATH="$step_dir/bin:$PATH"
    export CHECK_LOG_DIR="$step_dir/logs"
    export CHECK_STEP_MANIFEST="$step_dir/step-verdicts.jsonl"
    export CHECK_JOB_RECEIPTS_DIR=""
    export ROOT="$SOURCE_ROOT"
    mkdir -p "$CHECK_LOG_DIR"
    # shellcheck source=../lib/gate_verdict.sh
    . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
    gate_init "inner"
    # shellcheck disable=SC1090
    . "$harness"
    cargo_build "probe-cargo" "$sub" --workspace
    : > "$step_dir/continued"
  ) > "$step_dir/stdout.log" 2> "$step_dir/stderr.log" || true
  if [ "${4:-}" = stop ] && [ -e "$step_dir/continued" ]; then
    printf 'CONTINUED\n'
    return
  fi
  python3 - "$step_dir/step-verdicts.jsonl" "$step_dir/stdout.log" <<'PY'
import json, pathlib, sys
manifest = pathlib.Path(sys.argv[1])
stdout = pathlib.Path(sys.argv[2]).read_text()
rec = json.loads(manifest.read_text().splitlines()[0])
status = rec["status"]
if status == "UNRUN" and not stdout.startswith("UNRUN probe-cargo"):
    print(f"MISMATCH:{status}:{stdout.strip()}")
elif status == "FAIL" and not stdout.startswith("FAIL probe-cargo"):
    print(f"MISMATCH:{status}:{stdout.strip()}")
elif status == "PASS" and not stdout.startswith("PASS probe-cargo"):
    print(f"MISMATCH:{status}:{stdout.strip()}")
else:
    print(status)
PY
}

# 1. Planted negative (acceptance test): a log containing "[RCH-E104] SSH command timed out"
#    with exit 1 classifies UNRUN, not FAIL, in both run_step and cargo_build.
ssh_timeout_exit1_is_unrun() {
  local log_text="[RCH-E104] SSH command timed out (no local fallback)"
  local step_verdict cargo_verdict
  step_verdict="$(invoke_run_step 1 "$log_text")"
  if [ "$step_verdict" != "UNRUN" ]; then
    gate_fail "ssh_timeout_exit1_is_unrun — run_step classified exit 1 + '$log_text' as $step_verdict, expected UNRUN"
    return 1
  fi
  cargo_verdict="$(invoke_cargo_build 1 clippy "$log_text")"
  if [ "$cargo_verdict" != "UNRUN" ]; then
    gate_fail "ssh_timeout_exit1_is_unrun — cargo_build classified exit 1 + '$log_text' as $cargo_verdict, expected UNRUN"
    return 1
  fi
  gate_pass "ssh_timeout_exit1_is_unrun (exit 1 with '[RCH-E104] SSH command timed out' classifies UNRUN in run_step and cargo_build)"
  return 0
}

# 2. Classifier table test: every rch failure marker x exit code (1, 100, 101, 103) -> UNRUN,
#    and executed failures / local failures -> FAIL.
classifier_table_covers_rch_markers_and_exit_codes() {
  # shellcheck disable=SC1090
  . "$harness"

  local -a unrun_markers=(
    "[RCH-E104] SSH command timed out (no local fallback)"
    "2026-10-25T00:00:00Z ERROR rch::hook: SSH command timed out after 1800s"
    "[RCH] no admissible workers available; refusing local fallback"
    "rch::fleet: no admissible workers in pool"
    "[RCH] remote command completion unconfirmed"
    "RCH_SCOPED_COMPLETION_UNCONFIRMED: lost SSH stream"
    "rch::transfer: Connection timed out while syncing"
    "[RCH] source topology incompatible; no command was executed. worker: RCH_SOURCE_TOPOLOGY_INCOMPATIBLE: conflicting_alias_base"
  )
  local marker rc f cases=0
  for marker in "${unrun_markers[@]}"; do
    for rc in 1 100 101 103; do
      cases=$((cases + 1))
      f="$base/logs/unrun-$cases.log"
      printf '%s\n' "$marker" > "$f"
      if ! is_rch_offloader_unrun "$rc" "$f"; then
        gate_fail "classifier_table — marker '$marker' with exit $rc classified FAIL, expected UNRUN"
        return 1
      fi
    done
  done

  # Executed remote failures (containing "Remote command finished") must classify as FAIL
  # for exit codes 1, 100, 101 (while exit 103 remains rch refusal UNRUN).
  local -a fail_logs=(
    "Selected worker: hz2 at ubuntu@178.104.77.29
error[E0432]: unresolved import \`foo\`
Remote command finished: exit=101 in 1200ms"
    "Selected worker: vmi1149989 at root@212.90.121.76
test foo::bar ... FAILED
test result: FAILED. 0 passed; 1 failed
Remote command finished: exit=1 in 900ms"
    "Diff in /data/projects/franken_accounting/src/lib.rs:1"
    "error: source topology incompatible for this ledger"
    "[RCH] source topology incompatible; no command was executed. worker: RCH_SOURCE_TOPOLOGY_INCOMPATIBLE
Remote command finished: exit=101"
  )
  for marker in "${fail_logs[@]}"; do
    for rc in 1 101; do
      cases=$((cases + 1))
      f="$base/logs/fail-$cases.log"
      printf '%s\n' "$marker" > "$f"
      if is_rch_offloader_unrun "$rc" "$f"; then
        gate_fail "classifier_table — executed failure log with exit $rc classified UNRUN, expected FAIL: $marker"
        return 1
      fi
    done
  done

  # Also verify end-to-end cargo_build for no admissible workers (exit 101) and completion unconfirmed (exit 1)
  local v1 v2 v3
  v1="$(invoke_cargo_build 101 check "rch: no admissible workers")"
  [ "$v1" = "UNRUN" ] || { gate_fail "classifier_table — no admissible workers exit 101 got $v1"; return 1; }
  v2="$(invoke_cargo_build 1 test "[RCH] completion unconfirmed")"
  [ "$v2" = "UNRUN" ] || { gate_fail "classifier_table — completion unconfirmed exit 1 got $v2"; return 1; }
  v3="$(invoke_cargo_build 101 check "error[E0432]: bad\nRemote command finished: exit=101")"
  [ "$v3" = "FAIL" ] || { gate_fail "classifier_table — Remote command finished exit 101 got $v3"; return 1; }

  gate_pass "classifier_table_covers_rch_markers_and_exit_codes ($cases marker x exit-code cases + cargo_build end-to-end verified)"
  return 0
}

compile_stops_on_unsettled_rch_receipts() {
  local case_name rc want log actual failed=0
  for case_name in finished-but-held ack-lost failed-but-held disk-monitor-lost disk-receipt-only lease-ack-refused; do
    case "$case_name" in
      finished-but-held)
        rc=0; want=UNRUN
        log=$'    Finished dev profile\nRemote command finished: exit=0 in 9ms\nRCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held' ;;
      ack-lost)
        rc=1; want=UNRUN
        log='RCH_SCOPED_COMPLETION_UNCONFIRMED' ;;
      failed-but-held)
        rc=101; want=FAIL
        log=$'error[E0432]: bad\nRemote command finished: exit=101 in 9ms\nRCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held' ;;
      disk-monitor-lost)
        rc=137; want=UNRUN
        log='[RCH] remote hz2 stopped [RCH-E330]: remote_build_disk_budget_exceeded: monitor_unavailable; disk supervisor did not publish a complete receipt; execution cannot be replayed' ;;
      disk-receipt-only)
        rc=137; want=UNRUN
        log='RCH_EXTERNAL_DEADLINE:fixture_DISK_BUDGET:{"reason":"monitor_unavailable","started":true}' ;;
      lease-ack-refused)
        rc=137; want=UNRUN
        log='WARN rch::hook: Failed to persist acknowledged durable lease terminal state: terminal command result contradicts durable delivery; acknowledgement refused' ;;
    esac
    actual="$(invoke_cargo_build "$rc" check "$log" stop)"
    if [ "$actual" != "$want" ]; then
      gate_fail "compile_stops_on_unsettled_rch_receipts — $case_name: $actual, expected $want and driver exit"
      failed=1
    fi
  done
  [ "$failed" -eq 0 ] || return 1
  gate_pass "compile_stops_on_unsettled_rch_receipts (six exit and custody cases)"
}

# 3. The split `test` step (fa-0hs4.2): check.sh's real cargo_test_jobs over a
#    fixed three-job list and a fake rch whose answer per job comes from the
#    scenario. Reports the verdict, attempts, retained job headers, actual
#    submissions and child exit. These are protocol fixtures, not Rust tests.
invoke_test_jobs() {
  local scenario="$1" child_rc
  local use_receipts="${2:-0}"
  local step_dir="$base/jobs-${scenario}-r${use_receipts}"
  mkdir -p "$step_dir/bin" "$step_dir/state"
  cat > "$step_dir/bin/rch" <<'EOF'
#!/usr/bin/env bash
# Fake `rch exec -- cargo test -j N --no-fail-fast <job args>`.
args="$*"
# Attempts are counted per job, under the job's own arguments (from its `-p`).
# The whole command line, with `--base <commit>` and the test runner flags, is
# longer than the 255 bytes a file name may have.
job="${args##* -p }"
[ "$job" != "$args" ] || job="$(printf '%s' "$args" | cksum | tr ' ' '_')"
key="$(printf '%s' "$job" | tr -c 'A-Za-z0-9' '_')"
attempt=$(( $(cat "$FAKE_STATE/$key" 2>/dev/null || echo 0) + 1 ))
echo "$attempt" > "$FAKE_STATE/$key"
printf '%s|%s\n' "${RCH_TEST_TIMEOUT_SEC:-fleet}" "$args" >> "$FAKE_STATE/budgets"
ran() { printf 'Selected worker: w1 at u@h\nrunning %s test%s\n' "$1" "$([ "$1" = 1 ] || echo s)"; }
pass() { ran 1; printf 'test %s ... ok\n\ntest result: ok. 1 passed; 0 failed\nRemote command finished: exit=0 in 9ms\n' "$1"; exit 0; }
# What cargo writes to stderr and scripts/lib/mark_test_binary.sh to stdout.
named() { printf '     Running tests/%s.rs (target/debug/deps/%s-0123456789abcdef)\n' "$1" "$1" >&2; }
begins() { printf '\n==== test binary begins: /w/target/debug/deps/%s-0123456789abcdef\n' "$1"; }
ends() { printf '\n==== test binary ends: /w/target/debug/deps/%s-0123456789abcdef (exit 0)\n' "$1"; }
case "$FAKE_SCENARIO:$args" in
  names-late:*-p\ alpha*)
    begins a1; ran 1; printf 'test a ... ok\n\ntest result: ok. 1 passed; 0 failed\n'; ends a1
    begins a2; ran 2; named a1; named a2
    printf 'test b ... ok\ntest c ... ok\n\ntest result: ok. 2 passed; 0 failed\n'; ends a2
    printf 'Remote command finished: exit=0 in 9ms\n'; exit 0 ;;
  silent-binary:*-p\ alpha*)
    named a1; begins a1; ran 1; printf 'test a ... ok\n\ntest result: ok. 1 passed; 0 failed\n'; ends a1
    named a2; begins a2; ran 2; ends a2
    printf 'Remote command finished: exit=0 in 9ms\n'; exit 0 ;;
  unmarked-binary:*-p\ alpha*)
    named a1; pass a ;;
  fail-first:*-p\ alpha*|fail-then-lost:*-p\ alpha*|fail-then-unsettled:*-p\ alpha*)
    ran 1; printf 'test a ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed\nRemote command finished: exit=101 in 9ms\n'; exit 101 ;;
  refused-once:*-p\ alpha*)
    [ "$attempt" -ge 2 ] && pass a
    printf '[RCH] no admissible workers available; refusing local fallback\n'; exit 103 ;;
  disk-refused-once:*-p\ alpha*)
    [ "$attempt" -ge 2 ] && pass a
    printf '%s\n' 'RCH_EXTERNAL_DEADLINE:fixture_DISK_BUDGET:{"reason":"admission","started":false}' \
      '[RCH] remote hz2 stopped [RCH-E330]: remote_build_disk_budget_exceeded: admission; free space cannot cover active build reservations'
    exit 120 ;;
  disk-monitor-lost:*-p\ alpha*)
    printf '%s\n' 'RCH_EXTERNAL_DEADLINE:fixture_DISK_BUDGET:{"reason":"monitor_unavailable","started":true}' \
      '[RCH] remote hz2 stopped [RCH-E330]: remote_build_disk_budget_exceeded: monitor_unavailable; disk supervisor did not publish a complete receipt; execution cannot be replayed'
    exit 137 ;;
  refused-always:*-p\ alpha*)
    printf '[RCH] no admissible workers available; refusing local fallback\n'; exit 103 ;;
  lost-after-pass:*--skip\ slow*|fail-then-lost:*--skip\ slow*)
    printf '[RCH] no admissible workers available; refusing local fallback\n'; exit 103 ;;
  unconfirmed:*-p\ alpha*)
    ran 1; printf 'test a ... ok\n\ntest result: ok. 1 passed; 0 failed\n'; exit 0 ;;
  lost-ack:*-p\ alpha*|fail-then-unsettled:*--skip\ slow*)
    printf '%s\n' '    Compiling fa v0.0.1' 'RCH_SCOPED_COMPLETION_UNCONFIRMED' \
      '[RCH] remote trj completion unconfirmed; ownership retained for recovery (no local fallback)'
    exit 1 ;;
  held-source:*-p\ alpha*)
    printf '%s\n' 'RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held'
    exit 1 ;;
  unsettled-success:*-p\ alpha*)
    ran 1; printf 'test a ... ok\n\ntest result: ok. 1 passed; 0 failed\nRemote command finished: exit=0 in 9ms\n'
    printf '%s\n' 'RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held'
    exit 0 ;;
  unsettled-failure:*-p\ alpha*)
    ran 1; printf 'test a ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed\nRemote command finished: exit=101 in 9ms\n'
    printf '%s\n' 'RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held'
    exit 101 ;;
  cap-kill:*-p\ alpha*)
    ran 1; printf 'Remote command finished: exit=137 in 1800000ms\n'; exit 137 ;;
  stale:*--exact\ slow*)
    ran 0; printf '\ntest result: ok. 0 passed; 0 failed; 1 filtered out\nRemote command finished: exit=0 in 9ms\n'; exit 0 ;;
  *-p\ alpha*) pass a ;;
  *--exact\ slow*) pass slow ;;
  *) pass x ;;
esac
EOF
  chmod +x "$step_dir/bin/rch"
  (
    export PATH="$step_dir/bin:$PATH" FAKE_STATE="$step_dir/state" FAKE_SCENARIO="$scenario"
    export CHECK_LOG_DIR="$step_dir/logs" CHECK_TEST_TIMEOUT_SEC=4321
    unset RCH_TEST_TIMEOUT_SEC CHECK_TEST_WORKERS
    export CHECK_TEST_ATTEMPTS=3
    export CHECK_STEP_MANIFEST="$step_dir/step-verdicts.jsonl"
    if [ "$use_receipts" = "1" ]; then
      export CHECK_JOB_RECEIPTS_DIR="$step_dir/receipts"
    else
      export CHECK_JOB_RECEIPTS_DIR=""
    fi
    export ROOT="$SOURCE_ROOT"
    mkdir -p "$CHECK_LOG_DIR"
    # shellcheck source=../lib/gate_verdict.sh
    . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
    gate_init "inner"
    # shellcheck disable=SC1090
    . "$harness"
    list_test_jobs() {
      printf 'alpha\t-p alpha\nbeta.test.x\t-p beta --test x -- --exact --skip slow\n'
      printf 'beta.test.x.isolated.slow\t-p beta --test x -- --exact slow\n'
    }
    cargo_test_jobs
    touch "$step_dir/continued"
    gate_verdict
  ) > "$step_dir/stdout.log" 2> "$step_dir/stderr.log"
  child_rc=$?
  printf '%s\n' "$child_rc" > "$step_dir/exit"
  local status alpha headers submissions
  status="$(python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).readline())["status"])' "$step_dir/step-verdicts.jsonl" 2>/dev/null)"
  [ -n "$status" ] && grep -q "^$status test" "$step_dir/stdout.log" || status="MISMATCH:${status:-none}:$(head -c 200 "$step_dir/stdout.log")"
  alpha="$(cat "$step_dir/state/"*alpha* 2>/dev/null || echo 0)"
  headers="$(grep -c '^==== test job .* (exit ' "$step_dir/logs/test.log" 2>/dev/null)"
  submissions="$(wc -l < "$step_dir/state/budgets" | tr -d ' ')"
  if [ "$scenario" = unsettled-failure ] && [ -e "$step_dir/continued" ]; then status="CONTINUED:$status"; fi
  printf '%s %s %s %s %s\n' "$status" "$alpha" "${headers:-0}" "$submissions" "$child_rc"
}

split_test_jobs_compose_one_step() {
  local got expect scenario failures=0
  for scenario in pass fail-first refused-once refused-always cap-kill stale lost-after-pass fail-then-lost \
      unconfirmed lost-ack held-source unsettled-success unsettled-failure fail-then-unsettled \
      disk-refused-once disk-monitor-lost names-late silent-binary unmarked-binary; do
    got="$(invoke_test_jobs "$scenario" 0)"
    case "$scenario" in
      # Every job ran once and its output is in the one step log.
      pass) expect="PASS 1 3 3 0" ;;
      # A red job fails the step and never hides the jobs after it.
      fail-first) expect="FAIL 1 3 3 1" ;;
      # A command the offloader never ran is retried; the retry decides.
      refused-once|disk-refused-once) expect="PASS 2 3 4 0" ;;
      # Exhausted admission stops immediately without a receipt directory (the way back).
      refused-always) expect="UNRUN 3 1 3 2" ;;
      # A cap kill executed: a failure, never retried.
      cap-kill) expect="FAIL 1 3 3 1" ;;
      # An isolated test that matches nothing fails, so the list cannot rot.
      stale) expect="FAIL 1 3 3 1" ;;
      # Losing admission after an earlier job finished stops without receipts; failure still ranks above UNRUN.
      lost-after-pass) expect="UNRUN 1 2 4 2" ;;
      fail-then-lost) expect="FAIL 1 2 4 1" ;;
      # Exit zero without confirmed completion is UNRUN and stops without receipts.
      unconfirmed) expect="UNRUN 1 1 1 2" ;;
      # An unsettled execution or source namespace must stop immediately and retain the original job.
      lost-ack|held-source|unsettled-success|disk-monitor-lost) expect="UNRUN 1 1 1 2" ;;
      unsettled-failure) expect="FAIL 1 1 1 1" ;;
      # A previous confirmed product failure still dominates the unfinished job.
      fail-then-unsettled) expect="FAIL 1 2 2 1" ;;
      # Cargo's names may arrive after the results they belong to.
      names-late) expect="PASS 1 3 3 0" ;;
      # A test that calls `exit(0)` ends its binary early; cargo sees a success.
      silent-binary) expect="FAIL 1 3 3 1" ;;
      # A named binary without marks: nobody can say whose results these are.
      unmarked-binary) expect="UNRUN 1 1 1 2" ;;
    esac
    if [ "$got" != "$expect" ]; then
      gate_fail "split_test_jobs_compose_one_step — scenario $scenario: got '$got', expected '$expect' (status, alpha attempts, job headers, submissions, child exit)"
      failures=$((failures + 1))
    fi
  done
  # With a receipt directory enabled (fa-r8zg.52), the 4 refusal/unconfirmed scenarios
  # continue past 1-2 refusals and retain finished job receipts.
  for scenario in refused-always lost-after-pass fail-then-lost unconfirmed \
      names-late silent-binary unmarked-binary; do
    got="$(invoke_test_jobs "$scenario" 1)"
    case "$scenario" in
      refused-always) expect="UNRUN 3 3 5 2" ;;
      lost-after-pass) expect="UNRUN 1 3 5 2" ;;
      fail-then-lost) expect="FAIL 1 3 5 1" ;;
      unconfirmed|unmarked-binary) expect="UNRUN 1 3 3 2" ;;
      names-late) expect="PASS 1 3 3 0" ;;
      silent-binary) expect="FAIL 1 3 3 1" ;;
    esac
    if [ "$got" != "$expect" ]; then
      gate_fail "split_test_jobs_compose_one_step (receipts) — scenario $scenario: got '$got', expected '$expect' (status, alpha attempts, job headers, submissions, child exit)"
      failures=$((failures + 1))
    fi
  done
  local mixed="$base/jobs-fail-then-lost-r0"
  if [ "$(wc -l < "$mixed/step-verdicts.jsonl")" -ne 1 ] \
    || [ "$(grep -Ec '^(PASS|FAIL|UNRUN) test([ (]|$)' "$mixed/stdout.log")" -ne 1 ] \
    || ! grep '^FAIL test ' "$mixed/stdout.log" | grep -Fq '1 of 2 jobs failed: alpha' \
    || ! grep -Fq 'unrun=beta.test.x' "$mixed/logs/test.log"; then
    gate_fail "split_test_jobs_compose_one_step — mixed execution must report one failed step with both the failed target and missing inventory"
    return 1
  fi
  local mixed_r="$base/jobs-fail-then-lost-r1"
  if [ "$(wc -l < "$mixed_r/step-verdicts.jsonl")" -ne 1 ] \
    || ! grep '^FAIL test ' "$mixed_r/stdout.log" | grep -Fq 'jobs failed: alpha' \
    || ! grep -Fq 'missing=beta.test.x' "$mixed_r/logs/test.log"; then
    gate_fail "split_test_jobs_compose_one_step (receipts) — mixed execution must report one failed step with both the failed target and missing inventory"
    return 1
  fi
  # Each name now stands before its own binary's results; the log as it arrived is kept.
  local late order want='Running a1;begins a1;ok. 1;Running a2;begins a2;ok. 2;'
  for late in "$base/jobs-names-late-r0" "$base/jobs-names-late-r1"; do
    order="$(sed -nE -e 's/^ +Running tests\/(a[12])\.rs .*/Running \1/p' \
      -e 's/^==== test binary begins: .*\/(a[12])-.*/begins \1/p' \
      -e 's/^test result: (ok\. [0-9]) .*/\1/p' "$late/logs/test-jobs/alpha.log" | tr '\n' ';')"
    if [ "$order" != "$want" ] || ! grep -q 'Running tests/a2.rs' "$late/logs/test.log" \
      || [ "$(grep -A 1 'Running tests/a1.rs' "$late/logs/test-jobs/alpha.log.received" | grep -c 'Running tests/a2.rs')" -ne 1 ]; then
      gate_fail "split_test_jobs_compose_one_step — names-late: the job's log reads '$order' (want '$want'); see $late"
      return 1
    fi
  done
  if ! grep -q '^==== test binary without a result: .*/a2-' "$base/jobs-silent-binary-r0/logs/test.log" \
    || ! grep -q '^==== test binary not accounted for: .*/a1-.* never began$' "$base/jobs-unmarked-binary-r0/logs/test.log"; then
    gate_fail "split_test_jobs_compose_one_step — the step's log does not name the binary that gave no result or no marks"
    return 1
  fi
  # Every job carries the step's own time limit, never the fleet's.
  local budgets
  budgets="$(cut -d' ' -f1 "$base/jobs-pass-r0/state/budgets" | tr '\n' ' ')"
  if [ "$budgets" != "4321|exec 4321|exec 4321|exec " ] \
    || ! grep -q '^4321|.* -- --exact slow$' "$base/jobs-pass-r0/state/budgets"; then
    gate_fail "split_test_jobs_compose_one_step — rch test budgets per command: '$budgets' (want 4321 for each of the three jobs)"
    return 1
  fi
  [ "$failures" -eq 0 ] || return 1
  gate_pass "split_test_jobs_compose_one_step (19 scenarios, real exits and submission counts; one time limit)"
}

# 4. The real job list runs every target that Cargo itself would test exactly
#    once, and every TEST_ISOLATED entry names a target of a grouped package
#    (otherwise list_test_jobs exits 1). Three planted lists (a target dropped,
#    a target twice, no doc tests) show that the comparison can fail.
split_test_job_list_covers_the_workspace() {
  local list="$base/jobs.tsv" meta="$base/jobs-metadata.json" verdict
  # shellcheck disable=SC1090,SC2034  # list_test_jobs reads ROOT.
  if ! (ROOT="$SOURCE_ROOT"; . "$harness"; list_test_jobs) >"$list" 2>"$base/jobs.err"; then
    gate_fail "split_test_job_list_covers_the_workspace — list_test_jobs failed: $(head -c 300 "$base/jobs.err")"
    return 1
  fi
  if ! cargo metadata --no-deps --offline --format-version 1 --manifest-path "$SOURCE_ROOT/Cargo.toml" >"$meta" 2>"$base/jobs.err"; then
    gate_unrun "split_test_job_list_covers_the_workspace — cargo metadata did not list the targets: $(head -c 300 "$base/jobs.err")"
    return 1
  fi
  verdict="$(python3 -B - "$meta" "$list" <<'PY'
import collections, json, re, sys

expected = collections.Counter()
for package in json.load(open(sys.argv[1], encoding="utf-8"))["packages"]:
    for target in package["targets"]:
        kind = target["kind"][0]
        if target["test"]:
            expected[(package["name"], kind, target["name"] if kind == "test" else "")] = 1
        if target["doctest"]:
            expected[(package["name"], "doc", "")] = 1


def compare(jobs):
    """What is wrong with this job list, compared with Cargo's own targets."""
    wrong, found = [], collections.Counter()
    for label, args in jobs:
        words = args.split(" -- ")[0].split()
        packages = [words[i + 1] for i, word in enumerate(words) if word == "-p"]
        if len(packages) != 1 or label.split(".")[0] != packages[0] or not re.fullmatch(r"[A-Za-z0-9_.-]+", label):
            wrong.append(f"{label}: not one package's job")
            continue
        package, names = packages[0], {words[i + 1] for i, word in enumerate(words) if word == "--test"}
        if ".isolated." in label:
            continue
        if words == ["-p", package]:  # Cargo itself picks a whole package's targets.
            found.update(key for key in expected if key[0] == package)
            continue
        found.update((package, "test", name) for name in names)
        found.update((package, flag, "") for flag in ("lib", "bin", "doc") if f"--{flag}" in words or f"--{flag}s" in words)
    wrong += [f"{'.'.join(key)}: {found[key]} jobs, not {expected[key]}" for key in sorted(expected | found) if found[key] != expected[key]]
    return wrong


jobs = [line.rstrip("\n").split("\t") for line in open(sys.argv[2], encoding="utf-8")]
wrong = compare(jobs)
if len(set(label for label, _ in jobs)) != len(jobs):
    wrong.append("two jobs share a label")
if not any(".isolated." in label for label, _ in jobs):
    wrong.append("no isolated job")
grouped = next(i for i, (_, args) in enumerate(jobs) if args.count("--test ") > 1 and " -- " not in args)
label, args = jobs[grouped]
last = args.rsplit(" --test ", 1)[0]
for name, planted in (
    ("a dropped target", jobs[:grouped] + [[label, last]] + jobs[grouped + 1:]),
    ("a target in two jobs", jobs + [[label + ".again", "-p " + args.split()[1] + args[len(last):]]]),
    ("a package without its doc tests", [job for job in jobs if not job[1].endswith(" --doc")]),
):
    if not compare(planted):
        wrong.append(f"the comparison accepts {name}")
print("; ".join(wrong) or f"PASS {sum(expected.values())} targets in {len(jobs)} jobs")
PY
)"
  if [[ "$verdict" != PASS\ * ]]; then
    gate_fail "split_test_job_list_covers_the_workspace — ${verdict:-the comparison did not run}"
    return 1
  fi
  gate_pass "split_test_job_list_covers_the_workspace (${verdict#PASS }; three planted lists refused)"
}

# 5. The proof summary (fa-0hs4.2): check.sh's exit hook prints exactly what
#    local_proof_verify.sh requires of a transcript, one `ALL GATES GREEN` for
#    a green run and `QUALITY GATE RED` on stdout and stderr for anything else.
check_summary_matches_the_proof_verifier() {
  local case rc pass fail unrun want out
  if ! grep -qx 'gate_init "check.sh" check_summary' "$SOURCE_ROOT/scripts/check.sh"; then
    gate_fail "check_summary_matches_the_proof_verifier — check.sh does not register check_summary as its exit hook"
    return 1
  fi
  for case in "0 3 0 0 green" "1 3 1 0 red" "2 3 0 1 red" "0 3 0 1 red" "0 0 0 0 red"; do
    read -r rc pass fail unrun want <<<"$case"
    out="$base/summary-$rc-$pass-$fail-$unrun"
    # shellcheck disable=SC1090,SC2034  # check_summary reads the GATE_* tallies.
    (. "$harness"; GATE_PASS=$pass GATE_FAIL=$fail GATE_UNRUN=$unrun; check_summary "$rc") \
      >"$out.out" 2>"$out.err"
    if [ "$want" = green ]; then
      [ "$(cat "$out.out")" = "ALL GATES GREEN" ] && [ ! -s "$out.err" ] && continue
    else
      [ "$(cat "$out.out")" = "QUALITY GATE RED" ] && [ "$(cat "$out.err")" = "QUALITY GATE RED" ] && continue
    fi
    gate_fail "check_summary_matches_the_proof_verifier — exit $rc with $pass/$fail/$unrun passed/failed/unrun: stdout '$(cat "$out.out")', stderr '$(cat "$out.err")' (want $want)"
    return 1
  done
  # Exercise the actual initialization, including its installed signal traps.
  # These children run outside Git and signal only themselves, never the gate
  # running this selftest or a real worker.
  local signal_dir="$base/summary-signals"
  mkdir -p "$signal_dir"
  python3 - "$SOURCE_ROOT" "$signal_dir" <<'PY'
import json
import os
import pathlib
import signal
import subprocess
import sys

# A gate started with `&` inherits an ignored SIGINT, which no shell can trap.
signal.signal(signal.SIGINT, signal.SIG_DFL)
root, directory = map(pathlib.Path, sys.argv[1:])
source = (root / "scripts/check.sh").read_text()
start = source.index("check_summary() {")
end = source.index("# run_step <label>", start)
probe = directory / "probe.sh"
probe.write_text(
    'set -u\n. "$1/scripts/lib/gate_verdict.sh"\n'
    + source[start:end]
    + '\ngate_pass completed-before-interrupt\n'
    + 'if [ "$2" = normal ]; then\n  gate_verdict\n'
    + 'else\n  kill -s "$2" "$BASHPID"\n  exit 0\nfi\n'
)
environment = os.environ.copy()
environment.pop("CHECK_RESUME_FROM", None)
environment["FGDB_LANDING_LEASE"] = "0"
results = []
for mode, expected_rc in (("normal", 0), ("INT", 130), ("TERM", 143)):
    argv = ["bash", str(probe), str(root), mode]
    result = subprocess.run(
        argv, cwd=directory, env=environment, capture_output=True, text=True, timeout=120
    )
    (directory / f"{mode}.argv.json").write_text(json.dumps(argv) + "\n")
    (directory / f"{mode}.stdout").write_text(result.stdout)
    (directory / f"{mode}.stderr").write_text(result.stderr)
    (directory / f"{mode}.exit").write_text(f"{result.returncode}\n")
    results.append((mode, expected_rc, result))
for mode, expected_rc, result in results:
    out, err = result.stdout.splitlines(), result.stderr.splitlines()
    assert result.returncode == expected_rc, (mode, result.returncode, expected_rc)
    if mode == "normal":
        assert out.count("ALL GATES GREEN") == 1 and "QUALITY GATE RED" not in out, out
        assert not err, err
    else:
        assert out.count("QUALITY GATE RED") == 1, out
        assert err == ["QUALITY GATE RED"], err
        assert "ALL GATES GREEN" not in out, out
        assert any(line.startswith("FAIL ") for line in out), out
PY
  rc=$?
  if [ "$rc" -ne 0 ]; then
    gate_fail "check_summary_matches_the_proof_verifier — signal controls failed; see $signal_dir"
    return 1
  fi
  gate_pass "check_summary_matches_the_proof_verifier (green, failed, unrun, unrun under exit 0, no assertions, INT, TERM)"
}

# The ubs step scans each package directory (scripts/ubs_scan.sh). A fake
# scanner answers per directory: a complete clean scan is PASS, a critical
# finding FAIL, a partial or crashed scan UNRUN, and no file in scope anywhere
# is UNRUN; every scan carries the test-scope flags. A scan that did not
# complete is repeated, three scans at most; a critical finding never is.
ubs_scan_classifies_each_package_scan() {
  local repo="$base/ubs-repo" bin="$base/ubs-bin" case a b want_rc scans want rc
  # shellcheck disable=SC2016  # the literal check.sh line, not an expansion.
  if ! grep -qF 'run_gate "ubs" "$ROOT/scripts/ubs_scan.sh"' "$SOURCE_ROOT/scripts/check.sh"; then
    gate_fail "ubs_scan_classifies_each_package_scan — check.sh does not run scripts/ubs_scan.sh as its ubs step"
    return 1
  fi
  mkdir -p "$repo/scripts/lib" "$repo/crates/a/src" "$repo/crates/b/src" "$bin"
  cp "$SOURCE_ROOT/scripts/ubs_scan.sh" "$repo/scripts/"
  cp "$SOURCE_ROOT/scripts/lib/gate_verdict.sh" "$repo/scripts/lib/"
  printf 'pub fn a() {}\n' > "$repo/crates/a/src/lib.rs"
  printf 'pub fn b() {}\n' > "$repo/crates/b/src/lib.rs"
  : > "$repo/.ubsignore"
  git -C "$repo" init -q && git -C "$repo" add -A
  # An untracked standalone directory outside crates/ and tools/ (e.g. web/)
  # must not be swept into the Rust package scan.
  mkdir -p "$repo/web/wasm/src"
  printf 'pub fn ignored_web() {}\n' > "$repo/web/wasm/src/lib.rs"
  cat > "$bin/ubs" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_UBS_ARGS"
printf '%s\n' "${BASH_COMPAT:-}" >> "${FAKE_UBS_COMPAT:-/dev/null}"
target="${!#}"
mode=ok
case "$target" in crates/a) mode="$FAKE_UBS_A" ;; crates/b) mode="$FAKE_UBS_B" ;; esac
case " $* " in *" --format=jsonl "*) ;; *) printf '  CRITICAL (1 found)\n    fake finding in %s\n' "$target"; exit 1 ;; esac
seen=$(grep -c -- "--format=jsonl $target\$" "$FAKE_UBS_ARGS")
case "$mode:$seen" in third-ok:3) mode=ok ;; then-crit:2) mode=crit ;; third-ok:* | then-crit:*) mode=partial ;; esac
case "$mode" in
  ok) printf '{"type":"totals","status":"ok","failed_modules":[],"files":3,"critical":0}\n'; exit 0 ;;
  empty) printf '{"type":"totals","status":"ok","failed_modules":[],"files":0,"critical":0}\n'; exit 0 ;;
  crit) printf '{"type":"totals","status":"ok","failed_modules":[],"files":3,"critical":2}\n'; exit 1 ;;
  partial) printf '{"type":"totals","status":"partial","failed_modules":["rust"],"files":3,"critical":0}\n'; exit 2 ;;
  crash) printf 'Segmentation fault\n'; exit 139 ;;
esac
EOF
  chmod +x "$bin/ubs"
  for case in "ok ok 0 2 PASS.ubs.crates/b" "crit ok 1 2 FAIL.ubs.crates/a" "ok partial 2 4 UNRUN.ubs.crates/b" \
    "crash ok 2 4 UNRUN.ubs.crates/a" "empty empty 2 2 UNRUN.no.file.was.in.scope" \
    "third-ok ok 0 4 PASS.ubs.crates/a" "then-crit ok 1 3 FAIL.ubs.crates/a"; do
    read -r a b want_rc scans want <<<"$case"
    : > "$base/ubs-args"
    : > "$base/ubs-compat"
    env -u BASH_COMPAT PATH="$bin:$PATH" FAKE_UBS_A="$a" FAKE_UBS_B="$b" \
      FAKE_UBS_ARGS="$base/ubs-args" FAKE_UBS_COMPAT="$base/ubs-compat" \
      bash "$repo/scripts/ubs_scan.sh" --root "$repo" > "$base/ubs-$a-$b.out" 2>&1
    rc=$?
    if [ "$rc" -ne "$want_rc" ] || ! grep -Eq "^${want//./ }" "$base/ubs-$a-$b.out"; then
      gate_fail "ubs_scan_classifies_each_package_scan — a=$a b=$b: exit $rc (want $want_rc), want a line '${want//./ }': $(tr '\n' '|' < "$base/ubs-$a-$b.out")"
      return 1
    fi
    if [ "$(grep -cF -- '--format=jsonl' "$base/ubs-args")" -ne "$scans" ]; then
      gate_fail "ubs_scan_classifies_each_package_scan — a=$a b=$b: want $scans scans, got: $(tr '\n' '|' < "$base/ubs-args")"
      return 1
    fi
    if grep -F -- '--format=jsonl' "$base/ubs-args" | grep -vqF -- "--no-cargo --no-color --exclude-tests --ignore-file=$repo/.ubsignore"; then
      gate_fail "ubs_scan_classifies_each_package_scan — a scan ran without the test-scope flags: $(tr '\n' '|' < "$base/ubs-args")"
      return 1
    fi
    if [[ "${OSTYPE:-}" == darwin* ]] && (( ${BASH_VERSINFO[0]:-0} == 5 && ${BASH_VERSINFO[1]:-0} >= 1 )); then
      if ! grep -qxF '5.0' "$base/ubs-compat"; then
        gate_fail "ubs_scan_classifies_each_package_scan — darwin Bash 5.1+ did not export BASH_COMPAT=5.0 to child ubs: $(tr '\n' '|' < "$base/ubs-compat")"
        return 1
      fi
    fi
  done
  if [ -x /bin/bash ]; then
    : > "$base/ubs-args"
    : > "$base/ubs-compat"
    env -u BASH_COMPAT PATH="$bin:$PATH" FAKE_UBS_A=ok FAKE_UBS_B=ok \
      FAKE_UBS_ARGS="$base/ubs-args" FAKE_UBS_COMPAT="$base/ubs-compat" \
      /bin/bash "$repo/scripts/ubs_scan.sh" --root "$repo" > "$base/ubs-sysbash.out" 2>&1
    rc=$?
    if [ "$rc" -ne 0 ] || ! grep -q '^PASS ubs crates/b ' "$base/ubs-sysbash.out"; then
      gate_fail "ubs_scan_classifies_each_package_scan — /bin/bash failed (exit $rc): $(tr '\n' '|' < "$base/ubs-sysbash.out")"
      return 1
    fi
    if [[ "${OSTYPE:-}" == darwin* ]] && ! grep -qxF '5.0' "$base/ubs-compat"; then
      gate_fail "ubs_scan_classifies_each_package_scan — darwin /bin/bash did not export BASH_COMPAT=5.0 to child ubs: $(tr '\n' '|' < "$base/ubs-compat")"
      return 1
    fi
  fi
  gate_pass "ubs_scan_classifies_each_package_scan (clean, critical, partial, crashed, nothing in scope, completed on a repeat, critical on a repeat)"
}

# run_gate runs a gate script with this run's step manifest read-only, and a
# script that changes the manifest anyway fails its own step: no gate script
# can erase the records of the steps before it. The scripts here know the manifest's path
# from the fixture, since check.sh no longer tells them (fa-rdt0).
run_gate_protects_the_step_manifest() {
  local dir="$base/run-gate"
  mkdir -p "$dir/logs"
  cat > "$dir/truncate.sh" <<'EOF'
#!/usr/bin/env bash
: > "$FAKE_MANIFEST" 2>/dev/null
exit 0
EOF
  cat > "$dir/append.sh" <<'EOF'
#!/usr/bin/env bash
chmod u+w "$FAKE_MANIFEST"
printf '{}\n' >> "$FAKE_MANIFEST"
exit 0
EOF
  (
    export CHECK_LOG_DIR="$dir/logs" CHECK_STEP_MANIFEST="$dir/step-verdicts.jsonl"
    export FAKE_MANIFEST="$CHECK_STEP_MANIFEST"
    # shellcheck source=../lib/gate_verdict.sh
    . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
    gate_init "inner"
    # shellcheck disable=SC1090
    . "$harness"
    printf '{"step":"earlier","status":"PASS"}\n' >> "$STEP_MANIFEST"
    run_gate "truncating-script" "$dir/truncate.sh"
    run_gate "appending-script" "$dir/append.sh"
  ) > "$dir/stdout.log" 2>&1
  if ! head -n 1 "$dir/step-verdicts.jsonl" | grep -Fq '"step":"earlier"'; then
    gate_fail "run_gate_protects_the_step_manifest — an earlier step record was erased: $(head -c 200 "$dir/step-verdicts.jsonl")"
    return 1
  fi
  if ! grep -q "^FAIL appending-script changed this run's step manifest" "$dir/stdout.log"; then
    gate_fail "run_gate_protects_the_step_manifest — a script that changed the manifest did not fail its step: $(tr '\n' '|' < "$dir/stdout.log")"
    return 1
  fi
  gate_pass "run_gate_protects_the_step_manifest (truncation blocked, earlier record kept; a changed manifest fails the step)"
}

# The invariant gates judge the transcript only after a passing test step:
# with the test step UNRUN both are recorded UNRUN and neither checker runs;
# with it PASS both run.
invariant_gates_wait_for_a_passing_test_step() {
  local dir="$base/invariants" status out
  mkdir -p "$dir/scripts/tests" "$dir/registries"
  cat > "$dir/scripts/invariants_check.sh" <<'EOF'
#!/usr/bin/env bash
touch "$INVARIANTS_RAN"
exit 0
EOF
  cp "$dir/scripts/invariants_check.sh" "$dir/scripts/tests/invariants_negative.sh"
  for status in UNRUN PASS; do
    out="$dir/$status"
    mkdir -p "$out/logs"
    (
      export CHECK_LOG_DIR="$out/logs" CHECK_STEP_MANIFEST="$out/step-verdicts.jsonl"
      export INVARIANTS_RAN="$out/ran-invariants"
      # shellcheck source=../lib/gate_verdict.sh
      . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
      gate_init "inner"
      # shellcheck disable=SC1090
      . "$harness"
      # shellcheck disable=SC2034  # read by run_invariant_gates.
      ROOT="$dir"
      printf '{"step":"test","status":"%s"}\n' "$status" >> "$STEP_MANIFEST"
      run_invariant_gates
    ) > "$out/stdout.log" 2>&1
    if [ "$status" = UNRUN ]; then
      if [ -e "$out/ran-invariants" ] \
        || [ "$(grep -c '"status":"UNRUN"' "$out/step-verdicts.jsonl")" -ne 3 ] \
        || ! grep -q '^UNRUN invariants — the test step did not pass' "$out/stdout.log" \
        || ! grep -q '^UNRUN invariants-negative — the test step did not pass' "$out/stdout.log"; then
        gate_fail "invariant_gates_wait_for_a_passing_test_step — with the test step UNRUN: $(tr '\n' '|' < "$out/stdout.log")"
        return 1
      fi
    elif [ ! -e "$out/ran-invariants" ] || ! grep -q '^PASS invariants ' "$out/stdout.log" \
      || ! grep -q '^PASS invariants-negative ' "$out/stdout.log"; then
      gate_fail "invariant_gates_wait_for_a_passing_test_step — with the test step PASS the gates did not run: $(tr '\n' '|' < "$out/stdout.log")"
      return 1
    fi
  done
  gate_pass "invariant_gates_wait_for_a_passing_test_step (UNRUN test step: both UNRUN, nothing judged; PASS: both run)"
}

# Under a frozen run the evidence gates judge a copy of the frozen commit only
# when it was made whole (fa-46mj). A git archive that writes on after tar has
# read the end marker, as its trailing padding does on macOS, still gives a
# whole copy and all three gates run; a failed git archive, or a copy tar
# cannot write, leaves all three UNRUN and none of them runs.
evidence_gates_judge_only_a_whole_frozen_copy() {
  local dir="$base/evidence" real_git commit name out
  real_git="$(command -v git)"
  mkdir -p "$dir/repo/scripts/tests" "$dir/repo/registries"
  cat > "$dir/repo/scripts/gate_evidence_check.sh" <<'EOF'
#!/usr/bin/env bash
touch "$GATES_RAN/$(basename "$0")"
exit 0
EOF
  cp "$dir/repo/scripts/gate_evidence_check.sh" "$dir/repo/scripts/invariants_check.sh"
  cp "$dir/repo/scripts/gate_evidence_check.sh" "$dir/repo/scripts/tests/invariants_negative.sh"
  printf '# planted\n' > "$dir/repo/registries/invariants.toml"
  git -C "$dir/repo" init -q
  git -C "$dir/repo" add -A
  git -C "$dir/repo" -c user.name=selftest -c user.email=selftest@invalid -c commit.gpgsign=false \
    -c core.hooksPath=/dev/null commit -q -m start
  commit="$(git -C "$dir/repo" rev-parse HEAD)"
  for name in late-padding archive-fails tar-fails; do
    out="$dir/$name"
    mkdir -p "$out/bin" "$out/logs" "$out/ran"
    case "$name" in
      late-padding)
        printf '#!/usr/bin/env bash\n[ "$3" = archive ] || exec "%s" "$@"\n"%s" "$@" || exit\nhead -c 262144 /dev/zero\n' \
          "$real_git" "$real_git" > "$out/bin/git" ;;
      archive-fails)
        printf '#!/usr/bin/env bash\n[ "$3" = archive ] || exec "%s" "$@"\necho "fatal: planted" >&2\nexit 128\n' \
          "$real_git" > "$out/bin/git" ;;
      tar-fails)
        printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$real_git" > "$out/bin/git"
        mkdir -p "$out/logs/frozen-commit-tree"
        chmod a-w "$out/logs/frozen-commit-tree" ;;
    esac
    chmod +x "$out/bin/git"
    (
      export PATH="$out/bin:$PATH" GATES_RAN="$out/ran"
      export CHECK_LOG_DIR="$out/logs" CHECK_STEP_MANIFEST="$out/step-verdicts.jsonl"
      # shellcheck source=../lib/gate_verdict.sh
      . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
      gate_init "inner"
      # shellcheck disable=SC1090
      . "$harness"
      # shellcheck disable=SC2034  # read by run_evidence_gates.
      ROOT="$dir/repo" CHECK_FROZEN_ACTIVE=1 CHECK_COMMIT_HASH="$commit"
      printf '{"step":"test","status":"PASS"}\n' >> "$STEP_MANIFEST"
      run_evidence_gates
    ) > "$out/stdout.log" 2>&1
    chmod u+w "$out/logs/frozen-commit-tree" 2>/dev/null
    if [ "$name" = late-padding ]; then
      if [ ! -e "$out/ran/gate_evidence_check.sh" ] || [ ! -e "$out/ran/invariants_check.sh" ] \
        || [ ! -e "$out/ran/invariants_negative.sh" ] || grep -q '^UNRUN ' "$out/stdout.log" \
        || ! grep -q '^PASS gate-evidence ' "$out/stdout.log" || ! grep -q '^PASS invariants ' "$out/stdout.log" \
        || ! grep -q '^PASS invariants-negative ' "$out/stdout.log"; then
        gate_fail "evidence_gates_judge_only_a_whole_frozen_copy — a whole copy after late padding did not run all three gates: $(tr '\n' '|' < "$out/stdout.log")"
        return 1
      fi
    elif [ -n "$(ls -A "$out/ran")" ] \
      || [ "$(grep -c '"status":"UNRUN"' "$out/step-verdicts.jsonl")" -ne 3 ] \
      || ! grep -q '^UNRUN gate-evidence — the frozen commit was not copied whole' "$out/stdout.log" \
      || ! grep -q '^UNRUN invariants — the frozen commit was not copied whole' "$out/stdout.log" \
      || ! grep -q '^UNRUN invariants-negative — the frozen commit was not copied whole' "$out/stdout.log"; then
      gate_fail "evidence_gates_judge_only_a_whole_frozen_copy — $name did not leave all three UNRUN unjudged: $(tr '\n' '|' < "$out/stdout.log")"
      return 1
    fi
  done
  gate_pass "evidence_gates_judge_only_a_whole_frozen_copy (late padding: all three run; failed archive, unwritable copy: all three UNRUN, none run)"
}

# CHECK_TEST_WORKERS spreads the test step: the jobs are dealt to the workers in
# turn, each listing runs on the worker of its package's first job, and the
# workers run side by side (each one's first job here waits until the other
# worker's has started). A job or listing with an unsettled completion lets no
# lane start another one; a listing the offloader never runs leaves its step
# UNRUN; so does a lane that dies, whose last job may still run, so the gate ends
# there; a job that failed before its lane died is named.
test_jobs_and_listings_run_side_by_side_on_their_workers() {
  local scenario dir jobs lists submitted want want_list continued
  local config='--config profile.dev.debug=false --config profile.test.debug=false'
  local failures=0
  for scenario in pass refused-list lost-list held-list failed-held-list lost-job dead-lane failed-dead-lane; do
    dir="$base/spread-$scenario"
    mkdir -p "$dir/bin" "$dir/state" "$dir/ws" "$dir/logs"
    cat > "$dir/bin/rch" <<'EOF'
#!/usr/bin/env bash
args="$*"
printf '%s|%s\n' "${RCH_WORKER:-default}" "$args" >> "$FAKE_STATE/workers"
printf 'Selected worker: %s at u@h\n' "${RCH_WORKER:-default}"
: > "$FAKE_STATE/started-${RCH_WORKER:-default}"
# Waits for another lane; without one the wait ends, and the job fails.
until_file() {
  local n
  for ((n = 0; n < 2400; n++)); do [ "$1" "$2" ] && return; sleep 0.05; done
  printf 'no other lane made %s\n' "$2"; exit 99
}
until_file -e "$FAKE_STATE/started-w1"
until_file -e "$FAKE_STATE/started-w2"
case "$FAKE_SCENARIO:$args" in
  lost-job:*-p\ alpha\ --test\ a1)
    printf 'RCH_SCOPED_COMPLETION_UNCONFIRMED\n'; exit 1 ;;
  lost-job:*-p\ alpha\ --lib)
    until_file -s "$CHECK_LOG_DIR/test-jobs/lane.stop" ;;
  failed-dead-lane:*-p\ alpha\ --test\ a1)
    printf 'test a ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed\nRemote command finished: exit=101 in 9ms\n'; exit 101 ;;
  lost-list:*-p\ alpha\ --\ --list*|held-list:*-p\ alpha\ --\ --list*|failed-held-list:*-p\ alpha\ --\ --list*)
    until_file -s "$CHECK_LOG_DIR/test-jobs/list-lane.stop" ;;
esac
case "$FAKE_SCENARIO:$args" in
  refused-list:*-p\ beta\ --\ --list*)
    printf '[RCH] no admissible workers available; refusing local fallback\n'; exit 103 ;;
  lost-list:*-p\ beta\ --\ --list*)
    printf 'RCH_SCOPED_COMPLETION_UNCONFIRMED\n'; exit 1 ;;
  held-list:*-p\ beta\ --\ --list*)
    printf 'case_one: test\nRemote command finished: exit=0 in 9ms\n'
    printf 'RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held\n'; exit 0 ;;
  failed-held-list:*-p\ beta\ --\ --list*)
    printf 'error[E0432]: bad\nRemote command finished: exit=101 in 9ms\n'
    printf 'RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED state=held\n'; exit 101 ;;
  *--\ --list*)
    printf 'case_one: test\nRemote command finished: exit=0 in 9ms\n'; exit 0 ;;
  *)
    printf 'running 1 test\ntest case_one ... ok\n\ntest result: ok. 1 passed; 0 failed\nRemote command finished: exit=0 in 9ms\n'; exit 0 ;;
esac
EOF
    chmod +x "$dir/bin/rch"
    (
      export PATH="$dir/bin:$PATH" FAKE_STATE="$dir/state" FAKE_SCENARIO="$scenario"
      # The repeated worker must not run its jobs twice.
      export CHECK_LOG_DIR="$dir/logs" CHECK_STEP_MANIFEST="$dir/step-verdicts.jsonl" CHECK_TEST_WORKERS="w1 w2 w1"
      export CHECK_TEST_ATTEMPTS=3
      # shellcheck source=../lib/gate_verdict.sh
      . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
      gate_init "inner"
      # shellcheck disable=SC1090
      . "$harness"
      # shellcheck disable=SC2034  # read by worktree_snapshot.
      ROOT="$dir/ws"
      list_test_jobs() {
        printf 'alpha.lib\t-p alpha --lib\nalpha.test.a1\t-p alpha --test a1\nalpha.test.a2\t-p alpha --test a2\n'
        printf 'beta\t-p beta\ngamma\t-p gamma\n'
      }
      # The lane of this job ends inside its first check of the job's log.
      dies_at=none
      [ "$scenario" = dead-lane ] && dies_at=alpha.test.a1
      [ "$scenario" = failed-dead-lane ] && dies_at=beta
      { printf 'real_'; declare -f rch_completion_unsettled; } > "$dir/real_unsettled.sh"
      # shellcheck disable=SC1091
      . "$dir/real_unsettled.sh"
      rch_completion_unsettled() {
        [ "$1" != "$dir/logs/test-jobs/$dies_at.log" ] || exit 1
        real_rch_completion_unsettled "$1"
      }
      cargo_test_jobs
      cargo_test_lists
      : > "$dir/continued"
    ) > "$dir/stdout.log" 2>&1
    jobs='w1|-p alpha --lib;w1|-p alpha --test a2;w1|-p gamma;w2|-p alpha --test a1;w2|-p beta;'
    lists='w1|-p alpha -- --list;w1|-p gamma -- --list;w2|-p beta -- --list;'
    want='PASS test (5 jobs, 5 passed)'
    want_list='PASS test-list (3 package listings)'
    continued=yes
    case "$scenario" in
      pass) ;;
      refused-list)
        lists+='w2|-p beta -- --list;w2|-p beta -- --list;'
        want_list='UNRUN test-list — 1 of 3 package listings did not run or complete: beta' ;;
      lost-job)
        jobs='w1|-p alpha --lib;w2|-p alpha --test a1;' lists='' want_list='' continued=no
        want='UNRUN test — visit attempted 2 of 5 targets (refused=0, unrun=alpha.test.a1)' ;;
      dead-lane)
        jobs='w1|-p alpha --lib;w1|-p alpha --test a2;w1|-p gamma;w2|-p alpha --test a1;'
        lists='' want_list='' continued=no
        want='UNRUN test — visit attempted 4 of 5 targets (refused=0, unrun=a-lane-that-ended-early)' ;;
      failed-dead-lane)
        lists='' want_list='' continued=no
        want='FAIL test (1 of 5 jobs failed: alpha.test.a1;' ;;
      *)
        lists='w1|-p alpha -- --list;w2|-p beta -- --list;' continued=no
        want_list='UNRUN test-list — 1 of 2 package listings did not run or complete: beta'
        [ "$scenario" = failed-held-list ] && want_list='FAIL test-list (1 of 2 package listings failed: beta)' ;;
    esac
    # Every submission passes the same CHECK_TEST_CONFIG (default: no
    # debuginfo), so they build one pool; without it the pattern does not match.
    submitted="$(sed "s/|exec -- cargo test .*$config /|/" "$dir/state/workers" | LC_ALL=C sort)"
    if [ "$(grep -v -e ' --list$' <<<"$submitted" | tr '\n' ';')" != "$jobs" ] \
      || [ "$(grep -e ' --list$' <<<"$submitted" | tr '\n' ';')" != "$lists" ] \
      || ! grep -Fq "$want" "$dir/stdout.log" || ! grep -Fq "$want_list" "$dir/stdout.log" \
      || [ "$([ -e "$dir/continued" ] && echo yes || echo no)" != "$continued" ]; then
      gate_fail "test_jobs_and_listings_run_side_by_side_on_their_workers — $scenario: submitted $(tr '\n' ';' <<<"$submitted") (want $jobs$lists), next step reached: want $continued; $(grep -E '^(PASS|FAIL|UNRUN) ' "$dir/stdout.log" | tr '\n' ';') (want $want; $want_list)"
      failures=$((failures + 1))
    fi
  done
  [ "$failures" -eq 0 ] || return 1
  gate_pass "test_jobs_and_listings_run_side_by_side_on_their_workers (eight worker, refusal and recovery cases)"
}

# INT and TERM end the gate once the submitted jobs have ended, with no job and
# no retry started after them, whether or not workers are named. After a second
# signal, or when the gate is gone, the lanes finish their jobs and start no other.
a_signal_waits_for_the_submitted_jobs() {
  local dir="$base/lane-signals" rc
  mkdir -p "$dir"
  python3 -B - "$SOURCE_ROOT" "$dir" "$harness" <<'PY'
import os
import pathlib
import signal
import subprocess
import sys
import time

# A gate started with `&` inherits an ignored SIGINT, which no shell can trap.
signal.signal(signal.SIGINT, signal.SIG_DFL)
root, directory, harness = map(pathlib.Path, sys.argv[1:])
source = (root / "scripts/check.sh").read_text()
start = source.index('gate_init "check.sh" check_summary')
traps = source[start:source.index("if [", start)]
assert traps.count("\ntrap ") == 2, traps
PROBE = f"""set -u
. "{root}/scripts/lib/gate_verdict.sh"
. "{harness}"
{traps}
list_test_jobs() {{
  printf 'a\\t-p a\\nb\\t-p b\\nc\\t-p c\\nd\\t-p d\\n'
}}
builds_have_a_lane && set -- +builds
cargo_test_jobs "$@"
: >"$FAKE_STATE/next-step"
"""
RCH = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"$FAKE_STATE/submitted"
until [ -e "$FAKE_STATE/release" ]; do sleep 0.1; done
case "$*" in
  *"-p b"|*" cargo check "*) printf '[RCH] no admissible workers available; refusing local fallback\\n'; exit 103 ;;
esac
printf 'test result: ok. 1 passed; 0 failed\\nRemote command finished: exit=0 in 9ms\\n'
"""


def until(what, condition):
    end = time.monotonic() + 120
    while not condition():
        assert time.monotonic() < end, f"{case}: no {what} within 120 s"
        time.sleep(0.1)


for case, workers, lanes, signals, want in (
    ("term", "w1 w2", 2, [signal.SIGTERM], 143),
    ("int", "w1 w2", 2, [signal.SIGINT], 130),
    ("term-without-workers", "", 1, [signal.SIGTERM], 143),
    ("second-term", "w1 w2", 2, [signal.SIGTERM, signal.SIGTERM], 143),
    ("killed", "w1 w2", 2, [signal.SIGKILL], -signal.SIGKILL),
    # With kept receipts the single builds have the third lane; its first build is
    # refused here, and neither that build nor the next one may be submitted again.
    ("builds-term", "w1 w2", 3, [signal.SIGTERM], 143),
    ("builds-int", "w1 w2", 3, [signal.SIGINT], 130),
    ("builds-killed", "w1 w2", 3, [signal.SIGKILL], -signal.SIGKILL),
):
    state = directory / case
    (state / "bin").mkdir(parents=True)
    (state / "probe.sh").write_text(PROBE)
    (state / "bin/rch").write_text(RCH)
    (state / "bin/rch").chmod(0o755)
    environment = os.environ | {
        "PATH": f"{state}/bin:{os.environ['PATH']}", "FAKE_STATE": str(state), "ROOT": str(root),
        "CHECK_LOG_DIR": str(state), "CHECK_STEP_MANIFEST": str(state / "steps.jsonl"),
        "CHECK_JOB_RECEIPTS_DIR": str(state / "receipts") if case.startswith("builds-") else "",
        "CHECK_TEST_WORKERS": workers, "FGDB_LANDING_LEASE": "0",
    }
    submitted = lambda: (state / "submitted").read_text().splitlines() if (state / "submitted").exists() else []
    ended = lambda: sum("done\t" in f.read_text() for f in (state / "test-jobs").glob("lane.[0-9]"))
    with (state / "stdout").open("w") as out, (state / "stderr").open("w") as err:
        gate = subprocess.Popen(["bash", str(state / "probe.sh")], env=environment, stdout=out, stderr=err)
    until("submission from every lane", lambda: len(submitted()) == lanes)
    for number, name in enumerate(signals, 1):
        gate.send_signal(name)
        if number == 1 and name != signal.SIGKILL:
            until("word that the gate waits", lambda: "submitted jobs" in (state / "stderr").read_text())
            time.sleep(0.5)
            assert gate.poll() is None, f"{case}: the gate left its jobs behind"
    if signals[0] == signal.SIGKILL:
        # Nobody collects the dead gate before its lanes have ended.
        stat = ["ps", "-o", "stat=", "-p", str(gate.pid)]
        until("death of the gate", lambda: "Z" in subprocess.run(stat, capture_output=True, text=True).stdout)
        (state / "release").touch()
        until("end of the lanes", lambda: ended() == lanes)
        rc = gate.wait(timeout=120)
    elif len(signals) > 1:
        rc = gate.wait(timeout=120)
        assert ended() == 0, f"{case}: the gate waited for its jobs"
        (state / "release").touch()
        until("end of the lanes", lambda: ended() == lanes)
    else:
        (state / "release").touch()
        rc = gate.wait(timeout=120)
        assert ended() == lanes, f"{case}: a lane still ran when the gate had ended"
    assert rc == want, (case, rc, want)
    assert len(submitted()) == lanes, (case, submitted())
    assert not (state / "next-step").exists(), f"{case}: the gate went on to its next step"
    text = (state / "stdout").read_text()
    assert "ALL GATES GREEN" not in text, (case, text)
    if signals[0] != signal.SIGKILL:
        assert text.splitlines().count("QUALITY GATE RED") == 1, (case, text)
PY
  rc=$?
  if [ "$rc" -ne 0 ]; then
    gate_fail "a_signal_waits_for_the_submitted_jobs — a lane or the gate did not end as it should; see $dir"
    return 1
  fi
  gate_pass "a_signal_waits_for_the_submitted_jobs (TERM, INT, TERM without named workers, a second TERM, a killed gate; TERM, INT and a killed gate with a build lane)"
}

# One visit of the gate's Rust steps for the case below: the block of check.sh that
# runs `check`, `clippy`, the test jobs and the listings, then every other single build
# where check.sh asks for it, against a stub rch that has a job do what <scenario> says.
# Seven of the scenarios have only `check` and `clippy`. Prints the submissions (job@worker;
# in their order for a gate without a build lane), the step records in order, and the exit.
# A step whose PASS line and record do not agree one to one, as local_proof_verify.sh
# demands, reads MISMATCH.
invoke_single_builds() {
  local scenario="$1" store="$2" dir="$base/builds-$1" check="$SOURCE_ROOT/scripts/check.sh"
  mkdir -p "$dir/bin" "$dir/state" "$dir/ws" "$dir/logs"
  {
    sed -n '/^builds_lane=""$/,/^  cargo_test_lists$/p' "$check"
    printf 'fi\n'
    case "$scenario" in
      refused|failed|unkept|unmarked|killed*|fresh) ;;
      *) grep -E '^  single_build [a-z-]+$' "$check" | grep -vE ' (check|clippy)$' ;;
    esac
  } > "$dir/steps.sh"
  cat > "$dir/bin/rch" <<'EOF'
#!/usr/bin/env bash
args="$*"
case "$args" in
  *" -- --list") args="${args% -- --list}"; job="list-${args##*-p }" ;;
  *"cargo check "*) job=check ;;
  *"cargo clippy "*) job=clippy ;;
  *robot_schema*) job=robot-schema ;;
  *fa-fuzz-smoke*) job=fuzz-smoke ;;
  *fa-bench*) job=bench-smoke ;;
  *registry-check*) job=registry-check ;;
  *xtask*) job=reachability ;;
  *) job="test-${args##*-p }" ;;
esac
earlier="$(grep -c "^$job@" "$FAKE_STATE/submitted" 2>/dev/null)"
printf '%s@%s\n' "$job" "${RCH_WORKER:-default}" >> "$FAKE_STATE/submitted"
printf 'Selected worker: %s at u@h\n' "${RCH_WORKER:-default}"
# Waits for what another lane does; without one the wait ends, and the job fails.
until_file() {
  local n
  for ((n = 0; n < 2400; n++)); do [ "$1" "$2" ] && return; sleep 0.05; done
  printf 'no other lane made %s\nRemote command finished: exit=99 in 9ms\n' "$2"; exit 99
}
until_submitted() {
  local n
  for ((n = 0; n < 2400; n++)); do grep -q "^$1@" "$FAKE_STATE/submitted" && return; sleep 0.05; done
  printf 'no lane submitted %s\nRemote command finished: exit=99 in 9ms\n' "$1"; exit 99
}
case "$FAKE_SCENARIO:$job" in
  # The second build starts while the first test job runs, and that one after the first build.
  beside:check) until_submitted test-alpha ;;
  beside:test-alpha) until_submitted clippy ;;
  refused:clippy)
    [ "$earlier" != 0 ] || { printf '[RCH] no admissible workers available; refusing local fallback\n'; exit 103; } ;;
  failed:clippy) printf 'error[E0432]: bad\nRemote command finished: exit=101 in 9ms\n'; exit 101 ;;
  # Fails once, after every test job was submitted, and no receipt of it can be written;
  # run again, it would pass.
  unkept:clippy)
    [ "$earlier" != 0 ] || {
      until_submitted test-gamma
      mkdir -p "$CHECK_JOB_RECEIPTS_DIR/receipts/clippy"; chmod 500 "$CHECK_JOB_RECEIPTS_DIR/receipts/clippy"
      printf 'error[E0432]: bad\nRemote command finished: exit=101 in 9ms\n'; exit 101
    } ;;
  # Ends well, but without the offloader's line that says so.
  unmarked:clippy) printf '    Finished dev profile\n'; exit 0 ;;
  # Somebody edits the tree of a gate that builds the tree itself, not a commit.
  moved:clippy) until_submitted test-alpha; until_submitted test-beta; printf 'edited\n' >> "$FAKE_STATE/tree" ;;
  # Killed after a test it runs failed, once, after every test job was submitted, and no
  # receipt of it can be written (fa-eudr).
  killed-unkept:clippy)
    [ "$earlier" != 0 ] || {
      until_submitted test-gamma
      mkdir -p "$CHECK_JOB_RECEIPTS_DIR/receipts/clippy"; chmod 500 "$CHECK_JOB_RECEIPTS_DIR/receipts/clippy"
      printf 'test case_two ... FAILED\nRemote command finished: exit=137 in 9ms\n'; exit 137
    } ;;
  killed*:clippy) printf 'test case_two ... FAILED\nRemote command finished: exit=137 in 9ms\n'; exit 137 ;;
  lost:clippy) until_submitted test-alpha; until_submitted test-beta; printf 'RCH_SCOPED_COMPLETION_UNCONFIRMED\n'; exit 1 ;;
  lost:test-alpha|moved:test-alpha) until_file -s "$CHECK_LOG_DIR/test-jobs/lane.stop" ;;
esac
case "$job" in
  list-*) printf 'case_one: test\n' ;;
  *) printf 'running 1 test\ntest case_one ... ok\n\ntest result: ok. 1 passed; 0 failed\n    Finished dev profile\n' ;;
esac
printf 'Remote command finished: exit=0 in 9ms\n'
EOF
  chmod +x "$dir/bin/rch"
  (
    export PATH="$dir/bin:$PATH" FAKE_STATE="$dir/state" FAKE_SCENARIO="$scenario" RCH_WORKER=w3
    export CHECK_LOG_DIR="$dir/logs" CHECK_STEP_MANIFEST="$dir/step-verdicts.jsonl"
    export CHECK_JOB_RECEIPTS_DIR="$store" CHECK_TEST_WORKERS="w1 w2" CHECK_TEST_ATTEMPTS=1
    export CHECK_COMMIT_HASH=89abcdef0123456789abcdef0123456789abcdef
    export CHECK_SCRIPT_BLOB=fedcba9876543210fedcba9876543210fedcba98
    export CHECK_TARGET_TRIPLE=x86_64-unknown-linux-gnu
    unset CHECK_RUN_ID CHECK_FRESH FRESH CHECK_RERUN_KILLED_JOB CHECK_RERUN_KILLED_REASON \
      CHECK_NO_FROZEN_OVERLAY FA_TEST_SHARD_PLAN
    case "$scenario" in
      no-workers) CHECK_TEST_WORKERS="" ;;
      fresh) export CHECK_FRESH=1 ;;
      moved) export CHECK_NO_FROZEN_OVERLAY=1 ;;
      killed-again) export CHECK_RERUN_KILLED_JOB=clippy CHECK_RERUN_KILLED_REASON="the worker ran out of memory" ;;
    esac
    # shellcheck source=../lib/gate_verdict.sh
    . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
    gate_init "inner"
    # shellcheck disable=SC1090
    . "$harness"
    # shellcheck disable=SC2034  # read by job_receipts_script, frozen_source_commit and worktree_snapshot.
    ROOT="$dir/ws" QUICK=0
    list_test_jobs() { printf 'alpha\t-p alpha\nbeta\t-p beta\ngamma\t-p gamma\n'; }
    # shellcheck disable=SC2034  # SINGLE_BUILDS is read by run_build_lane.
    case "$scenario" in
      refused|failed|unkept|unmarked|killed*|fresh) SINGLE_BUILDS="check clippy" ;;
      moved) worktree_snapshot() { cat "$dir/state/tree" 2>/dev/null; } ;;
      # The build lane's shell ends as a killed one does: in the middle of a build, without its trap.
      dead) rch_completion_unsettled() { [ "$1" != "$dir/logs/clippy.log" ] || { trap - EXIT; exit 1; }; return 1; } ;;
    esac
    # shellcheck disable=SC1091
    . "$dir/steps.sh"
    gate_verdict
  ) > "$dir/stdout.log" 2> "$dir/stderr.log"
  python3 -B - "$dir" "$?" "$scenario" <<'PY'
import collections, json, pathlib, re, sys
directory, code, scenario = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
submitted = directory / "state/submitted"
jobs = submitted.read_text().split() if submitted.exists() else []
if scenario not in ("no-workers", "no-receipts", "fresh"):
    jobs.sort()
records = [json.loads(line) for line in (directory / "step-verdicts.jsonl").read_text().splitlines()]
passed = re.findall(r"^PASS ([A-Za-z0-9_.-]+)(?=\s|$)", (directory / "stdout.log").read_text(), re.M)
agree = collections.Counter(passed) == collections.Counter(r["step"] for r in records if r["status"] == "PASS")
print(" ".join(jobs) or "nothing", "|", " ".join(f"{r['step']}={r['status']}" for r in records)
      if agree and len({r["step"] for r in records}) == len(records) else "MISMATCH", "|", code)
PY
}

# With named workers and kept receipts the seven single builds run in one more lane of
# the test step (builds_have_a_lane). Every step is recorded once, in its own place, from
# the receipt; a second visit submits nothing. A build the fleet refused runs in its own
# place. One that ran is not run again, not even when it left no receipt: an exit 0
# without the completion marker, or a failure whose receipt cannot be written; that one
# fails in its own place right after the test step, naming the writer's error, and the
# visit ends there, before any listing (fa-ep5k). Its log is still the step's.
# --rerun-killed repeats a killed build once, not in the lane and then in its
# own place too. A build whose completion is unsettled, under which the tree moved, or
# whose lane dies, ends the gate there; the first two let no lane start another job.
# Without workers or receipts, and with --fresh, nothing changes.
single_builds_run_beside_the_test_jobs() {
  local two='check@w3 clippy@w3' tests='test-alpha@w1 test-beta@w2 test-gamma@w1'
  local lists='list-alpha@w1 list-beta@w2 list-gamma@w1' rest='reachability@w3 registry-check@w3 robot-schema@w3'
  local all="bench-smoke@w3 $two fuzz-smoke@w3 $lists $rest $tests"
  local after='test=PASS check=PASS clippy=PASS test-list=PASS'
  local others='robot-schema=PASS fuzz-smoke=PASS bench-smoke=PASS registry-check=PASS reachability=PASS'
  local later='robot-schema@w3 fuzz-smoke@w3 bench-smoke@w3 registry-check@w3 reachability@w3'
  local one='test-alpha@w3 test-beta@w3 test-gamma@w3 list-alpha@w3 list-beta@w3 list-gamma@w3'
  local before='check=PASS clippy=PASS test=PASS test-list=PASS'
  local -A want=(
    [beside]="$all | $after $others | 0"
    [again]="nothing | $after $others | 0"
    [refused]="$two clippy@w3 $lists $tests | $after | 0"
    [failed]="$two $lists $tests | ${after/clippy=PASS/clippy=FAIL} | 1"
    [unkept]="$two $tests | test=PASS clippy=FAIL | 1"
    [unmarked]="$two $lists $tests | ${after/clippy=PASS/clippy=UNRUN} | 2"
    [moved]="$two test-alpha@w1 test-beta@w2 | test=UNRUN | 2"
    [killed]="$two $lists $tests | ${after/clippy=PASS/clippy=FAIL} | 1"
    [killed-again]="clippy@w3 | ${after/clippy=PASS/clippy=FAIL} | 1"
    [killed-unkept]="$two $tests | test=PASS clippy=FAIL | 1"
    [lost]="$two test-alpha@w1 test-beta@w2 | test=UNRUN | 2"
    [dead]="$two $tests | test=UNRUN | 2"
    [no-workers]="$two $one $later | $before $others | 0"
  )
  local scenario got failures=0
  local -a pids=()
  # A second visit reads the receipts of the first; the others run beside them.
  for scenario in beside refused failed unkept unmarked moved killed killed-unkept lost dead no-workers no-receipts fresh; do
    (
      store="$base/builds-store-$scenario"
      [ "$scenario" = no-receipts ] && store=""
      invoke_single_builds "$scenario" "$store" > "$base/builds-$scenario.got"
      case "$scenario" in
        beside) invoke_single_builds again "$store" > "$base/builds-again.got" ;;
        unkept|killed-unkept) chmod 700 "$store/receipts/clippy" ;;
        killed) invoke_single_builds killed-again "$store" > "$base/builds-killed-again.got" ;;
      esac
    ) &
    pids+=("$!")
  done
  wait "${pids[@]}"
  for scenario in "${!want[@]}"; do
    got="$(cat "$base/builds-$scenario.got" 2>/dev/null)"
    if [ "$got" != "${want[$scenario]}" ]; then
      gate_fail "single_builds_run_beside_the_test_jobs — $scenario: got '$got', expected '${want[$scenario]}'; see $base/builds-$scenario"
      failures=$((failures + 1))
    fi
  done
  # Two workers side by side have no fixed order, but both builds come before every test.
  for scenario in no-receipts fresh; do
    got="$(cat "$base/builds-$scenario.got" 2>/dev/null)"
    [ "$scenario" = fresh ] && later="" others="" all="$two $lists $tests"
    if [[ "$got" != "$two test-"*"${later:+ $later} | $before${others:+ $others} | 0" ]] \
      || [ "$(tr ' ' '\n' <<<"${got%% |*}" | LC_ALL=C sort | paste -sd ' ' -)" != "$all" ]; then
      gate_fail "single_builds_run_beside_the_test_jobs — $scenario: got '$got', expected both builds before the test jobs and each job once; see $base/builds-$scenario"
      failures=$((failures + 1))
    fi
  done
  if ! grep -Fq 'stopped at clippy — recover the existing RCH wrapper' "$base/builds-lost/stdout.log"; then
    gate_fail "single_builds_run_beside_the_test_jobs — lost: the verdict does not name the build to recover; see $base/builds-lost"
    failures=$((failures + 1))
  fi
  if ! grep -Eq 'stopped at .*clippy — working tree changed' "$base/builds-moved/stdout.log" \
    || grep -Fq 'recover the existing RCH wrapper' "$base/builds-moved/stdout.log"; then
    gate_fail "single_builds_run_beside_the_test_jobs — moved: the verdict does not name the moved tree, or asks for a recovery; see $base/builds-moved"
    failures=$((failures + 1))
  fi
  if ! grep -Fq 'error[E0432]: bad' "$base/builds-unkept/logs/clippy.log" \
    || ! grep -Fq 'Finished dev profile' "$base/builds-unmarked/logs/clippy.log"; then
    gate_fail "single_builds_run_beside_the_test_jobs — unkept, unmarked: the step's log is not the build's own; see $base/builds-unkept and $base/builds-unmarked"
    failures=$((failures + 1))
  fi
  if ! grep -Eq '^FAIL clippy — ended FAIL beside the test jobs; the FAIL receipt of clippy was not kept \(PermissionError: ' "$base/builds-unkept/stdout.log" \
    || [ "$(grep -c '^==== the FAIL receipt of job clippy was not kept' "$base/builds-unkept/logs/clippy.log")" != 1 ]; then
    gate_fail "single_builds_run_beside_the_test_jobs — unkept: clippy's verdict does not name the writer's error, or its log does not hold that error once; see $base/builds-unkept"
    failures=$((failures + 1))
  fi
  # A build killed beside the test jobs names what its log shows, from its kept receipt
  # and without one (fa-eudr).
  if ! grep -Fq 'FAIL clippy (kept FAIL/KILLED job receipt on commit 89abcdef0123; its log shows failed tests: case_two; never retried automatically)' "$base/builds-killed/stdout.log" \
    || ! grep -Eq '^FAIL clippy — ended KILLED beside the test jobs \(its log shows failed tests: case_two\); the KILLED receipt of clippy was not kept \(PermissionError: ' "$base/builds-killed-unkept/stdout.log"; then
    gate_fail "single_builds_run_beside_the_test_jobs — killed, killed-unkept: clippy's verdict does not name case_two, which its log shows failed; see $base/builds-killed and $base/builds-killed-unkept"
    failures=$((failures + 1))
  fi
  [ "$failures" -eq 0 ] || return 1
  gate_pass "single_builds_run_beside_the_test_jobs (fifteen visits: beside, repeated, refused, failed, failed without a receipt, without a completion marker, under a moving tree, killed, killed again under --rerun-killed, killed without a receipt, unsettled, a dead lane, and three without a build lane)"
}

# This is an argv-contract test, not evidence that a Rust build ran. Every
# compiling entry point must use the same profile as split tests/listings.
compiling_steps_share_the_test_profile() {
  local mode dir rc
  for mode in default empty; do
    dir="$base/shared-profile-$mode"
    mkdir -p "$dir/bin" "$dir/state" "$dir/logs"
    cat > "$dir/bin/rch" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_STATE/args"
printf 'Finished test profile\ncase_one: test\ntest result: ok. 1 passed; 0 failed\nRemote command finished: exit=0 in 9ms\n'
EOF
    chmod +x "$dir/bin/rch"
    (
      export PATH="$dir/bin:$PATH" FAKE_STATE="$dir/state"
      export CHECK_LOG_DIR="$dir/logs" CHECK_STEP_MANIFEST="$dir/step-verdicts.jsonl"
      unset CHECK_TEST_CONFIG
      [ "$mode" = empty ] && export CHECK_TEST_CONFIG=""
      # shellcheck source=../lib/gate_verdict.sh
      . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
      gate_init "inner"
      # shellcheck disable=SC1090
      . "$harness"
      cargo_build check check --workspace --all-targets
      cargo_build clippy clippy --workspace --all-targets -- -D warnings
      list_test_jobs() { printf 'fa-canon\t-p fa-canon\n'; }
      cargo_test_jobs
      cargo_test_lists
      cargo_build robot-schema test -p fa-cli --test robot_schema
      cargo_build fuzz-smoke run -p fa-fuzz --bin fa-fuzz-smoke
    ) > "$dir/stdout.log" 2>&1
    rc=$?
    if [ "$rc" -ne 0 ]; then
      gate_fail "compiling_steps_share_the_test_profile — $mode: harness exit $rc"
      return 1
    fi
    python3 - "$dir/state/args" "$mode" <<'PY'
import pathlib, shlex, sys
commands = [shlex.split(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
marks = ["--config", "target.x86_64-unknown-linux-gnu.runner=scripts/lib/mark_test_binary.sh"]
expected = [
    ("check", [], ["--workspace", "--all-targets"]),
    ("clippy", [], ["--workspace", "--all-targets", "--", "-D", "warnings"]),
    ("test", ["--no-fail-fast", *marks], ["-p", "fa-canon"]),
    ("test", marks, ["-p", "fa-canon", "--", "--list"]),
    ("test", [], ["-p", "fa-cli", "--test", "robot_schema"]),
    ("run", [], ["-p", "fa-fuzz", "--bin", "fa-fuzz-smoke"]),
]
config = [] if sys.argv[2] == "empty" else [
    "--config", "profile.dev.debug=false", "--config", "profile.test.debug=false"
]
assert len(commands) == len(expected), commands
for actual, (subcommand, own, targets) in zip(commands, expected):
    # Preserve the caller's complete target set and compiler warning policy.
    assert actual[:4] == ["exec", "--", "cargo", subcommand], actual
    assert actual[4] == "-j" and actual[5].isdigit(), actual
    assert actual[6:] == own + config + targets, (sys.argv[2], actual)
PY
    rc=$?
    if [ "$rc" -ne 0 ]; then
      gate_fail "compiling_steps_share_the_test_profile — $mode: compiling argv differs"
      return 1
    fi
  done
  gate_pass "compiling_steps_share_the_test_profile (all six compile paths; default and explicit empty config)"
}

conformance_mutation_covers_nested_tests_and_rejects_hidden_failures() {
  # These are classifier/argv fixtures, never native conformance evidence. The
  # runner is the real one; only the offloader and the test binary are stand-ins.
  local scenario dir rc expected prefix
  local scenarios=(positive empty-profile hidden-failure wrong-failure
    missing-test ignored-test baseline-red baseline-silent vacuous silent killed
    killed-run duplicate-execution unrun build-red unmarked truncated skipped-run
    misplaced-result delivery unsettled empty-list bad-list duplicate-list)
  for scenario in "${scenarios[@]}"; do
    dir="$base/conformance-$scenario"
    mkdir -p "$dir/bin" "$dir/state"
    cat >"$dir/bin/rch" <<'PY'
#!/usr/bin/env python3
import os
import pathlib
import subprocess
import sys

scenario = os.environ["FAKE_SCENARIO"]
config = [] if scenario == "empty-profile" else [
    "--config", "profile.dev.debug=false", "--config", "profile.test.debug=false",
]
runner = "scripts/lib/invert_each_test.sh"
assert sys.argv[1:] == [
    "exec", "--", "cargo", "test", "-j", "1",
    "--config", f"target.x86_64-unknown-linux-gnu.runner='{runner}'", *config,
    "--locked", "-p", "fa-conformance", "--test", "substrate", "--no-fail-fast",
], sys.argv
assert os.environ["RCH_REQUIRE_REMOTE"] == "1"
assert os.environ["RCH_QUEUE_WHEN_BUSY"] == "1"
with (pathlib.Path(os.environ["FAKE_STATE"]) / "jobs.txt").open("a") as output:
    output.write("job\n")

if scenario == "unrun":
    print("[RCH] remote required; refusing local fallback")
    raise SystemExit(103)
binary = str(pathlib.Path(sys.argv[0]).with_name("suite"))
starter = [] if scenario == "unmarked" else [f"{os.environ['FAKE_SOURCE_ROOT']}/{runner}"]
run = subprocess.run([*starter, binary], stdout=subprocess.PIPE, text=True)
text, remote = run.stdout, run.returncode
if scenario == "build-red":
    text, remote = "error: could not compile `fa-conformance`\n", 101
elif scenario == "truncated":
    text = text[:text.rindex("==== inverted ")]
elif scenario == "skipped-run":
    text = text[:text.rindex("\n==== inverted ", 0, text.rindex("==== inverted "))]
elif scenario == "misplaced-result":
    text += "test alpha ... ok\n"
print(text)
if scenario == "killed":
    raise SystemExit(137)
print(f"Remote command finished: exit={remote} in 1ms")
if scenario == "unsettled":
    print("RCH_SCOPED_COMPLETION_UNCONFIRMED")
raise SystemExit(102 if scenario == "delivery" else remote)
PY
    cat >"$dir/bin/suite" <<'PY'
#!/usr/bin/env python3
import json
import os
import pathlib
import sys

scenario = os.environ["FAKE_SCENARIO"]
inverse = os.environ.get("FA_CONFORMANCE_INVERT", "")
names = [
    "alpha",
    "forensic_semantics::retained_versions_preserve_declared_method",
    "register_capacity::every_activation_path_preserves_representable_cells",
]
assert sys.argv[1:] in ([], ["--list"]), sys.argv
assert inverse in ["", *names], inverse
with (pathlib.Path(os.environ["FAKE_STATE"]) / "calls.jsonl").open("a") as output:
    output.write(json.dumps({"args": sys.argv[1:], "inverse": inverse}) + "\n")

if sys.argv[1:]:
    listed = [] if scenario == "empty-list" else names[:]
    if scenario == "duplicate-list":
        listed.append(names[0])
    for name in listed:
        print(f"{name}: test")
    count = 2 if scenario == "bad-list" else len(listed)
    print(f"\n{count} tests, 0 benchmarks")
    raise SystemExit(0)

failed = {inverse} if inverse else set()
ignored = set()
executed = names[:]
if scenario == "baseline-red" and not inverse:
    failed = {names[1]}
if inverse == "alpha":
    if scenario == "hidden-failure":
        failed.add(names[1])
    elif scenario == "wrong-failure":
        failed = {names[1]}
    elif scenario == "missing-test":
        executed.pop()
    elif scenario == "ignored-test":
        ignored.add(names[2])
    elif scenario == "vacuous":
        failed.clear()
    elif scenario == "killed-run":
        raise SystemExit(137)  # what a shell reports for a run that SIGKILL ended
for name in executed:
    status = "FAILED" if name in failed else "ignored" if name in ignored else "ok"
    print(f"test {name} ... {status}")
if scenario == "duplicate-execution" and inverse == "alpha":
    print(f"test {names[1]} ... ok")
if (scenario, inverse) not in (("silent", "alpha"), ("baseline-silent", "")):
    passed = len(executed) - len(failed) - len(ignored)
    kind = "FAILED" if failed else "ok"
    print(f"\ntest result: {kind}. {passed} passed; {len(failed)} failed; "
          f"{len(ignored)} ignored; 0 measured; 0 filtered out; finished in 0.01s")
raise SystemExit(101 if failed else 0)
PY
    cat >"$dir/bin/cargo" <<'SH'
#!/usr/bin/env bash
printf 'classifier fixture refuses an unexpected direct Cargo invocation\n' >&2
exit 107
SH
    chmod +x "$dir/bin/rch" "$dir/bin/suite" "$dir/bin/cargo"
    (
      export PATH="$dir/bin:$PATH" FAKE_STATE="$dir/state" FAKE_SCENARIO="$scenario"
      export CHECK_JOBS=1 FAKE_SOURCE_ROOT="$SOURCE_ROOT"
      unset CHECK_TEST_CONFIG CHECK_JOB_RECEIPTS_DIR
      [ "$scenario" = empty-profile ] && export CHECK_TEST_CONFIG=""
      bash "$SOURCE_ROOT/scripts/conformance_mutation.sh"
    ) >"$dir/stdout.log" 2>&1
    rc=$?
    case "$scenario" in
      positive|empty-profile) expected=0; prefix=PASS ;;
      unrun|build-red|unmarked|truncated|skipped-run|misplaced-result|delivery|unsettled \
        |empty-list|bad-list|duplicate-list) expected=2; prefix=UNRUN ;;
      *) expected=1; prefix=FAIL ;;
    esac
    if [ "$rc" -ne "$expected" ] || ! grep -q "^$prefix " "$dir/stdout.log" \
      || [ "$(cat "$dir/state/jobs.txt")" != job ]; then
      gate_fail "conformance_mutation_covers_nested_tests_and_rejects_hidden_failures — $scenario expected$expected actual$rc, from one job; log $dir/stdout.log"
      return 1
    fi
    if [ "$expected" -eq 0 ]; then
      python3 - "$dir/state/calls.jsonl" "$dir/stdout.log" <<'PY'
import json
import pathlib
import sys

calls = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
expected = [
    "alpha",
    "forensic_semantics::retained_versions_preserve_declared_method",
    "register_capacity::every_activation_path_preserves_representable_cells",
]
assert [call["args"] for call in calls] == [["--list"], [], [], [], []], calls
assert [call["inverse"] for call in calls] == ["", "", *expected], calls
output = pathlib.Path(sys.argv[2]).read_text()
for name in expected:
    assert f"PASS {name} — inverted, and exactly it failed" in output, output
PY
      rc=$?
      if [ "$rc" -ne 0 ]; then
        gate_fail "conformance_mutation_covers_nested_tests_and_rejects_hidden_failures — incomplete qualified inventory or runtime switch; $scenario"
        return 1
      fi
    elif [ "$scenario" = baseline-red ]; then
      python3 - "$dir/state/calls.jsonl" <<'PY'
import json
import pathlib
import sys

calls = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
assert calls == [{"args": ["--list"], "inverse": ""}, {"args": [], "inverse": ""}], calls
PY
      rc=$?
      if [ "$rc" -ne 0 ]; then
        gate_fail "conformance_mutation_covers_nested_tests_and_rejects_hidden_failures — $scenario continued after a nonpassing baseline"
        return 1
      fi
    fi
    # Only a kill may be repeated, whether it hit the job or one run of it.
    case "$scenario" in killed|killed-run) expected=0 ;; *) expected=1 ;; esac
    grep -Fq 'repeat only via --rerun-killed inversions' "$dir/stdout.log"
    rc=$?
    if [ "$rc" -ne "$expected" ]; then
      gate_fail "conformance_mutation_covers_nested_tests_and_rejects_hidden_failures — $scenario: a repeat is offered to a job that was not killed, or not to a killed one; log $dir/stdout.log"
      return 1
    fi
  done
  gate_pass "conformance_mutation_covers_nested_tests_and_rejects_hidden_failures (${#scenarios[@]} classifier/argv cases; no native proof)"
}

bench_only_returns_after_the_smoke_verdict() {
  local dir="$base/bench-only" expected rc status
  mkdir -p "$dir/bin"
  cat > "$dir/bin/rch" <<'SH'
#!/usr/bin/env bash
case "$*" in
  *" -p fa-bench --bin fa-bench -- --smoke --json") ;;
  *) echo '[RCH] unexpected command; refusing local fallback'; exit 103 ;;
esac
if [ "$BENCH_TEST_EXIT" = 2 ]; then
  echo '[RCH] refusing local fallback'
  exit 103
fi
if [[ "$RUST_LOG" != "warn,fa=error,rch::hook::transfer_orchestration=info" ]]; then
  echo 'missing completion logging or lost caller filters' >&2
  exit 1
fi
echo "Remote command finished: exit=$BENCH_TEST_EXIT"
exit "$BENCH_TEST_EXIT"
SH
  chmod +x "$dir/bin/rch"
  for expected in 0 1 2; do
    case "$expected" in 0) status=PASS ;; 1) status=FAIL ;; 2) status=UNRUN ;; esac
    PATH="$dir/bin:$PATH" BENCH_TEST_EXIT="$expected" CHECK_TEST_ATTEMPTS=1 RUST_LOG=warn,fa=error \
      CHECK_LOG_DIR="$dir/$expected" CHECK_STEP_MANIFEST="$dir/$expected/steps.jsonl" \
      bash "$SOURCE_ROOT/scripts/check.sh" --bench >"$dir/$expected.log" 2>&1
    rc=$?
    if [ "$rc" -ne "$expected" ] || ! python3 - "$dir/$expected/steps.jsonl" "$status" <<'PY'
import json, pathlib, sys
steps = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
assert [(s["step"], s["status"]) for s in steps] == [("bench-smoke", sys.argv[2])], steps
PY
    then
      gate_fail "bench-only mode produced extra steps or the wrong exit (expected $expected, got $rc); log $dir/$expected.log"
      return 1
    fi
  done
  gate_pass "bench-only mode exits after exactly one PASS, FAIL or UNRUN step (driver fixtures)"
}

# The error a failing receipt writer prints last (fa-ep5k).
RECEIPT_WRITER_ERROR="PermissionError: [Errno 13] Permission denied: fixture-receipt-store"

# One visit of a step that keeps job receipts, through check.sh's real functions:
# `receipt_visit <dir> <kind> <scenario> <store> <reader from> <reader exit> <writer>`.
# A `python3` in front of the real one stops `receipt-status` from the <reader from>th
# call on, the way a broken reader does (fa-unej): exit 1 with a traceback, or exit 2 with
# an argparse error (0: it never stops). <writer> is `fail:<n>` for a `receipt-write` that
# fails from its <n>th call on with $RECEIPT_WRITER_ERROR, `lose-fail` for one that fails
# so on every FAIL or KILLED receipt only, `damage` for one that keeps the receipt and then
# finds it overwritten (fa-ep5k), or `keep`. <store> holds the receipts, so two visits can
# share them. With RECEIPT_VISIT_WORKERS="w1 w2" the test jobs run in two lanes, alpha's
# job ending only after beta's began. With RECEIPT_VISIT_RERUN="<job>:<reason>" the visit
# repeats that killed job; <scenario> kill-shows or kill-clean kills alpha's test job, or
# the build, after a failed test or with none (fa-eudr); withdrawn cancels every job while
# it waits for a worker, interrupted after it had one (fa-1hg2). The step's commands (tool, gate
# script or rch) are counted in <dir>/state/runs; the visit writes <dir>/state/went-on
# after the step, which a step that ends the visit never reaches; the child's exit is in
# <dir>/exit. With RECEIPT_VISIT_CHECKOUT=<repository> the visit runs on that checkout with
# RECEIPT_VISIT_COMMIT frozen, and RECEIPT_VISIT_MOVE=edit or commit moves it while the
# step's tool or gate script runs (fa-69s2).
receipt_visit() {
  local dir="$1" kind="$2" scenario="$3" store="$4" from="$5" crash_rc="$6" writer="$7"
  mkdir -p "$dir/bin" "$dir/state" "$dir/ws" "$dir/logs"
  cat > "$dir/bin/python3" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = -B ] && [ "${3:-}" = receipt-write ] && [ "$FAKE_WRITER" != keep ]; then
  n=$(( $(cat "$FAKE_STATE/writer-calls" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$FAKE_STATE/writer-calls"
  lose=0
  case "$FAKE_WRITER" in
    fail:*) [ "$n" -lt "${FAKE_WRITER#fail:}" ] || lose=1 ;;
    lose-fail) case " $* " in *" --status FAIL "*|*" --status KILLED "*) lose=1 ;; esac ;;
  esac
  if [ "$lose" = 1 ]; then
    printf 'Traceback (most recent call last):\n  File "%s", line 40, in write_job_receipt\n' "$2" >&2
    printf '%s\n' "$RECEIPT_WRITER_ERROR" >&2
    exit 1
  fi
  case "$FAKE_WRITER" in
    damage)
      out="$("$FAKE_REAL_PYTHON" "$@")" || exit
      printf '%s\n' "$out"
      kept="$(printf '%s' "$out" | "$FAKE_REAL_PYTHON" -c 'import json, sys; print(json.load(sys.stdin)["receipt_path"])')"
      printf '{"truncated' > "$kept"
      exit 0 ;;
  esac
fi
if [ "${1:-}" = -B ] && [ "${3:-}" = receipt-status ]; then
  n=$(( $(cat "$FAKE_STATE/reader-calls" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$FAKE_STATE/reader-calls"
  if [ "$FAKE_READER_FROM" -gt 0 ] && [ "$n" -ge "$FAKE_READER_FROM" ]; then
    if [ "$FAKE_READER_RC" = 1 ]; then
      printf 'Traceback (most recent call last):\n  File "%s", line 12, in <module>\n' "$2" >&2
      printf "ModuleNotFoundError: No module named 'fixture_missing_module'\n" >&2
    else
      printf 'usage: test_shard_plan.py [-h] {receipt-status,receipt-write} ...\n' >&2
      printf 'test_shard_plan.py: error: unrecognized arguments: --fixture-option\n' >&2
    fi
    exit "$FAKE_READER_RC"
  fi
fi
exec "$FAKE_REAL_PYTHON" "$@"
EOF
  cat > "$dir/bin/rch" <<'EOF'
#!/usr/bin/env bash
args="$*"
printf 'rch %s\n' "$args" >> "$FAKE_STATE/runs"
if [ "$FAKE_SCENARIO" = withdrawn ]; then
  printf '[RCH] still waiting for a worker, for up to 720 more min; blocked by: slots.insufficient (w1)\n'
  printf '[RCH] cancelled before remote admission\n'
  exit 130
fi
printf 'Selected worker: w1 at u@h\n'
[ "$FAKE_SCENARIO" != interrupted ] || { printf 'running 1 test\n'; exit 130; }
fail=0
case "$FAKE_SCENARIO:$args" in fail:*cargo\ check*|fail:*-p\ alpha*) fail=1 ;; esac
# With two lanes, alpha's job ends only once beta's has begun (receipt_visit's <lanes>).
case "$args" in *-p\ beta*) : > "$FAKE_STATE/beta-started" ;; esac
if [ "${FAKE_ALPHA_WAITS:-0}" = 1 ]; then
  case "$args" in
    *-p\ alpha*)
      waited=0
      while [ ! -f "$FAKE_STATE/beta-started" ] && [ "$waited" -lt 600 ]; do sleep 0.1; waited=$((waited + 1)); done ;;
  esac
fi
# kill-shows and kill-clean: alpha's test job, or the build, is killed (exit 137) after
# case_two failed, or with nothing failed (fa-eudr). Whether --rerun-killed already said
# what the kill hid when the job is submitted again goes to $FAKE_STATE/notice-first.
case "$args" in
  *--\ --list*) ;;
  *cargo\ check*|*-p\ alpha*)
    if grep -q 'repeats a killed job' "$FAKE_OUT" 2>/dev/null; then : > "$FAKE_STATE/notice-first"; fi
    case "$FAKE_SCENARIO" in
      kill-*)
        printf 'running 2 tests\ntest case_one ... ok\n'
        [ "$FAKE_SCENARIO" = kill-shows ] && printf 'test case_two ... FAILED\n'
        printf 'Remote command finished: exit=137 in 9ms\n'
        exit 137 ;;
    esac ;;
esac
case "$args" in
  *--\ --list*)
    [ "$fail" = 0 ] || { printf 'error[E0432]: bad\nRemote command finished: exit=101 in 9ms\n'; exit 101; }
    printf 'case_one: test\nRemote command finished: exit=0 in 9ms\n' ;;
  *cargo\ check*)
    [ "$fail" = 0 ] || { printf 'error[E0432]: bad\nRemote command finished: exit=101 in 9ms\n'; exit 101; }
    printf '    Finished dev profile\nRemote command finished: exit=0 in 9ms\n' ;;
  *)
    [ "$fail" = 0 ] || { printf 'running 1 test\ntest case_one ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed\nRemote command finished: exit=101 in 9ms\n'; exit 101; }
    printf 'running 1 test\ntest case_one ... ok\n\ntest result: ok. 1 passed; 0 failed\nRemote command finished: exit=0 in 9ms\n' ;;
esac
EOF
  cat > "$dir/bin/fake-tool" <<'EOF'
#!/usr/bin/env bash
printf 'tool\n' >> "$FAKE_STATE/runs"
move-checkout "$FAKE_MOVE"
# A record of lost receipts that turns into a directory while the step runs cannot be written.
[ "$FAKE_SCENARIO" != fail-unrecordable ] || mkdir -p "$FAKE_STORE/lost-receipts.txt"
[ "$FAKE_SCENARIO" = pass ] || { printf 'fixture tool failed\n'; exit 1; }
printf 'fixture tool passed\n'
EOF
  # A kept PASS counts for the same command line only, so visits that are to read each
  # other's name one RECEIPT_VISIT_GATE.
  local gate="${RECEIPT_VISIT_GATE:-$dir/gate.sh}"
  cat > "$gate" <<'EOF'
printf 'gate\n' >> "$FAKE_STATE/runs"
move-checkout "$FAKE_MOVE"
# What a gate script prints when --rerun-killed repeats a killed job of its own (fa-eudr).
[ "$FAKE_SCENARIO" != notice ] || printf '==== --rerun-killed probe-gate repeats a killed job: fixture notice\n'
case "$FAKE_SCENARIO" in
  pass|notice) ;;
  *) printf 'FAIL fixture gate\nprobe-gate: 0 passed, 1 failed, 0 unrun\n'; exit 1 ;;
esac
printf 'probe-gate: 1 passed, 0 failed, 0 unrun\n'
EOF
  # Moves the checkout in $FAKE_CHECKOUT: a new file, or a commit that changes no file.
  cat > "$dir/bin/move-checkout" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  edit) printf 'moved\n' > "$FAKE_CHECKOUT/moved.txt" ;;
  commit) git -C "$FAKE_CHECKOUT" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m moved ;;
esac
EOF
  chmod +x "$dir/bin/python3" "$dir/bin/rch" "$dir/bin/fake-tool" "$dir/bin/move-checkout"
  (
    export FAKE_REAL_PYTHON FAKE_STORE="$store"
    export FAKE_CHECKOUT="${RECEIPT_VISIT_CHECKOUT:-}" FAKE_MOVE="${RECEIPT_VISIT_MOVE:-none}"
    FAKE_REAL_PYTHON="$(command -v python3)"
    export PATH="$dir/bin:$PATH" FAKE_STATE="$dir/state" FAKE_SCENARIO="$scenario"
    export FAKE_READER_FROM="$from" FAKE_READER_RC="$crash_rc" FAKE_WRITER="$writer" RECEIPT_WRITER_ERROR
    export CHECK_LOG_DIR="$dir/logs" CHECK_STEP_MANIFEST="$dir/step-verdicts.jsonl"
    export CHECK_JOB_RECEIPTS_DIR="$store" CHECK_TEST_TIMEOUT_SEC=4321 CHECK_TEST_ATTEMPTS=1
    # Fixed run coordinates: a git checkout and a plain copy read the same receipts.
    # RECEIPT_VISIT_COMMIT stands for another commit of the same tree.
    export CHECK_COMMIT_HASH="${RECEIPT_VISIT_COMMIT:-89abcdef0123456789abcdef0123456789abcdef}"
    export CHECK_SCRIPT_BLOB=fedcba9876543210fedcba9876543210fedcba98
    export CHECK_TARGET_TRIPLE=x86_64-unknown-linux-gnu
    unset RCH_TEST_TIMEOUT_SEC CHECK_TEST_WORKERS CHECK_RUN_ID CHECK_FRESH FRESH \
      CHECK_RERUN_KILLED_JOB CHECK_RERUN_KILLED_REASON CHECK_NO_FROZEN_OVERLAY FAKE_ALPHA_WAITS \
      CHECK_FROZEN_ACTIVE
    [ -z "$FAKE_CHECKOUT" ] || export CHECK_FROZEN_ACTIVE=1
    # RECEIPT_VISIT_WORKERS="w1 w2": alpha's lane and beta's run side by side.
    if [ -n "${RECEIPT_VISIT_WORKERS:-}" ]; then
      export CHECK_TEST_WORKERS="$RECEIPT_VISIT_WORKERS" FAKE_ALPHA_WAITS=1
    fi
    # RECEIPT_VISIT_RERUN="<job>:<reason>": the visit repeats that killed job (fa-eudr).
    if [ -n "${RECEIPT_VISIT_RERUN:-}" ]; then
      export CHECK_RERUN_KILLED_JOB="${RECEIPT_VISIT_RERUN%%:*}" CHECK_RERUN_KILLED_REASON="${RECEIPT_VISIT_RERUN#*:}"
    fi
    export FAKE_OUT="$dir/stdout.log"
    # shellcheck source=../lib/gate_verdict.sh
    . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
    gate_init "inner"
    # shellcheck disable=SC1090
    . "$harness"
    # shellcheck disable=SC2034  # read by job_receipts_script, frozen_source_commit and worktree_snapshot.
    ROOT="${FAKE_CHECKOUT:-$dir/ws}"
    list_test_jobs() { printf 'alpha\t-p alpha\nbeta\t-p beta\n'; }
    case "$kind" in
      step) run_step probe-step fake-tool ;;
      build) cargo_build probe-build check --workspace ;;
      test) cargo_test_jobs ;;
      list) cargo_test_lists ;;
      gate) run_gate probe-gate "$gate" ;;
      closures)
        # The steps read the working directory, and so does gate_verdict, which voids a
        # verdict when the tree it saw at gate_init is another one at the end.
        local began_in="$PWD"
        cd "$ROOT" || exit 1
        closure_steps
        cd "$began_in" || exit 1 ;;
    esac
    : > "$FAKE_STATE/went-on"
    gate_verdict
  ) > "$dir/stdout.log" 2> "$dir/stderr.log"
  printf '%s\n' "$?" > "$dir/exit"
}

# What a receipt_visit came to (`receipt_visit_summary <dir> <kind> <phrase> <marker>`): the
# step's status, how many commands it ran, whether its verdict line holds <phrase> and
# <marker> and its log <marker>, and the child's exit.
receipt_visit_summary() {
  local dir="$1" kind="$2" phrase="$3" marker="$4" label log
  case "$kind" in
    step) label=probe-step; log="$dir/logs/probe-step.log" ;;
    build) label=probe-build; log="$dir/logs/probe-build.log" ;;
    test) label="test"; log="$dir/logs/test.log" ;;
    list) label="test-list"; log="$dir/logs/test-list.log" ;;
    gate) label=probe-gate; log="$dir/logs/probe-gate.log" ;;
  esac
  local status runs=0 named=no line
  status="$(python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).readline())["status"])' "$dir/step-verdicts.jsonl" 2>/dev/null)"
  line="$(grep -E "^${status:-none} $label( |$)" "$dir/stdout.log" | head -n 1)"
  [ -n "$line" ] || status="MISMATCH:${status:-none}"
  [ -f "$dir/state/runs" ] && runs="$(wc -l < "$dir/state/runs" | tr -d ' ')"
  if [[ "$line" == *"$phrase"* ]] && [[ "$line" == *"$marker"* ]] \
    && grep -qF "$marker" "$log" 2>/dev/null; then
    named=yes
  fi
  printf '%s %s %s %s\n' "$status" "${runs:-0}" "$named" "$(cat "$dir/exit")"
}

# One visit with a receipt reader that stops from its <from>th call on (fa-unej): prints
# receipt_visit_summary's line, naming the reader's error.
invoke_crashed_reader() {
  local name="$1" kind="$2" from="$3" crash_rc="$4" scenario="$5" store="$6"
  local dir="$base/reader-$name" marker
  case "$crash_rc" in
    1) marker="No module named 'fixture_missing_module'" ;;
    *) marker="unrecognized arguments: --fixture-option" ;;
  esac
  receipt_visit "$dir" "$kind" "$scenario" "$store" "$from" "$crash_rc" keep
  receipt_visit_summary "$dir" "$kind" "the job receipt reader stopped" "$marker"
}

# A receipt reader that stops on an error of its own (fa-unej) says nothing about the
# receipts. Whether it exits 1 like a kept FAIL or 2 like "no receipts", the step is UNRUN,
# names the reader's error, and runs nothing in place of the receipts: a kept FAIL is
# never run again and hidden behind a pass. After a passing run the step is UNRUN too,
# neither the PASS of the run nor a FAIL nobody read; a failure of the same visit still
# ranks above it. The first visit of each pair keeps a FAIL with a reader that works.
a_crashed_receipt_reader_is_unrun_and_names_its_error() {
  # name:step:first stopped call (0 never):reader's exit:scenario:receipt store:expected
  local -a specs=(
    'step-first:step:1:1:pass:step-first:UNRUN 0 yes 2'
    'step-kept-1:step:0:1:fail:step-kept:FAIL 1 no 1'
    'step-kept-2:step:1:2:pass:step-kept:UNRUN 0 yes 2'
    'build-kept-1:build:0:1:fail:build-kept:FAIL 1 no 1'
    'build-kept-2:build:1:2:pass:build-kept:UNRUN 0 yes 2'
    'build-after-1:build:2:1:pass:build-after-1:UNRUN 1 yes 2'
    'build-after-2:build:2:2:pass:build-after-2:UNRUN 1 yes 2'
    'test-kept-1:test:0:1:fail:test-kept:FAIL 2 no 1'
    'test-kept-2:test:1:2:pass:test-kept:UNRUN 0 yes 2'
    'test-after:test:2:1:pass:test-after:UNRUN 2 yes 2'
    'test-after-fail:test:2:2:fail:test-after-fail:FAIL 2 yes 1'
    'list-kept-1:list:0:1:fail:list-kept:FAIL 2 no 1'
    'list-kept-2:list:1:2:pass:list-kept:UNRUN 0 yes 2'
    'list-after:list:2:1:pass:list-after:UNRUN 2 yes 2'
    'gate-first:gate:1:1:pass:gate-first:UNRUN 0 yes 2'
    'gate-kept-1:gate:0:1:fail:gate-kept:FAIL 1 no 1'
    'gate-kept-2:gate:1:2:pass:gate-kept:UNRUN 0 yes 2'
  )
  local spec name kind from crash_rc scenario store want got failures=0
  local -A visits=()
  local -a pids=()
  for spec in "${specs[@]}"; do
    IFS=: read -r name kind from crash_rc scenario store want <<<"$spec"
    visits[$store]+="$spec"$'\n'
  done
  # The visits of one store run in order; the stores run side by side.
  for store in "${!visits[@]}"; do
    (
      while IFS=: read -r name kind from crash_rc scenario store want; do
        [ -n "$name" ] || continue
        invoke_crashed_reader "$name" "$kind" "$from" "$crash_rc" "$scenario" "$base/reader-store-$store" \
          > "$base/reader-$name.got"
      done <<<"${visits[$store]}"
    ) &
    pids+=("$!")
  done
  wait "${pids[@]}"
  for spec in "${specs[@]}"; do
    IFS=: read -r name kind from crash_rc scenario store want <<<"$spec"
    got="$(cat "$base/reader-$name.got" 2>/dev/null)"
    if [ "$got" != "$want" ]; then
      gate_fail "a_crashed_receipt_reader_is_unrun_and_names_its_error — $name: got '$got', expected '$want' (status, commands run, reader's error named, child exit); see $base/reader-$name"
      failures=$((failures + 1))
    fi
  done
  [ "$failures" -eq 0 ] || return 1
  gate_pass "a_crashed_receipt_reader_is_unrun_and_names_its_error (17 visits over the 8 receipt reads; no job runs behind a stopped reader)"
}

# Runs the visits of <spec>s (`name:kind:a:b:store:expected`; the receipt store is the fifth
# field) store by store side by side, each store's visits in order:
# `run_receipt_visits <test> <visit function> <spec>...`. The visit function gets one spec
# and prints the line compared with its last field.
run_receipt_visits() {
  local test="$1" visit="$2" spec store want got failures=0
  shift 2
  local -A visits=()
  local -a pids=()
  for spec in "$@"; do
    store="$(cut -d: -f5 <<<"$spec")"
    visits[$store]+="$spec"$'\n'
  done
  for store in "${!visits[@]}"; do
    (
      while IFS= read -r spec; do
        [ -n "$spec" ] || continue
        "$visit" "$spec" > "$base/visit-${spec%%:*}.got"
      done <<<"${visits[$store]}"
    ) &
    pids+=("$!")
  done
  wait "${pids[@]}"
  for spec in "$@"; do
    want="${spec##*:}"
    got="$(cat "$base/visit-${spec%%:*}.got" 2>/dev/null)"
    if [ "$got" != "$want" ]; then
      gate_fail "$test — ${spec%%:*}: got '$got', expected '$want'; see $base/visit-${spec%%:*}"
      failures=$((failures + 1))
    fi
  done
  [ "$failures" -eq 0 ]
}

# A visit whose receipt writer fails from its <n>th call on (0: never; F: on every FAIL or
# KILLED receipt only): `name:kind:n:scenario:store:expected`. The kind `lanes` is the test
# step in two lanes. Prints receipt_visit_summary's line naming the writer's error, with
# whether the visit went on after the step before the child's exit.
writer_visit() {
  local name kind from scenario store want writer=keep workers=""
  IFS=: read -r name kind from scenario store want <<<"$1"
  case "$from" in
    0) ;;
    F) writer=lose-fail ;;
    *) writer="fail:$from" ;;
  esac
  [ "$kind" != lanes ] || { kind="test"; workers="w1 w2"; }
  local dir="$base/visit-$name" summary went=no
  RECEIPT_VISIT_WORKERS="$workers" receipt_visit "$dir" "$kind" "$scenario" "$base/visit-store-$store" 0 1 "$writer"
  summary="$(receipt_visit_summary "$dir" "$kind" "was not kept" "$RECEIPT_WRITER_ERROR")"
  [ -f "$dir/state/went-on" ] && went=yes
  printf '%s %s\n' "${summary% *}" "$went ${summary##* }"
}

# A receipt the writer could not keep is named in the step's verdict and log (fa-ep5k). A
# PASS keeps its verdict, and the next visit runs the job again; where the merged receipts
# decide (test, test-list), the job is missing and the step UNRUN. A FAIL or KILLED that
# left no receipt fails the step and ends the visit, because a later visit would find no
# receipt, run the job again and could pass it; so does one lost in one lane of the test
# step while the other lane passes and keeps its receipt. With a writer that works, the
# visit goes on.
a_receipt_that_cannot_be_written_is_named_and_a_lost_fail_ends_the_visit() {
  # name:step:writer fails from call (0 never, F on FAIL and KILLED):scenario:receipt store:expected
  # expected: status, commands run, writer's error named, visit went on, child exit
  local -a specs=(
    'w-lanes:lanes:F:fail:lanes:FAIL 2 yes no 1'
    'w-step-pass:step:1:pass:step-pass:PASS 1 yes yes 0'
    'w-step-again:step:0:pass:step-pass:PASS 1 no yes 0'
    'w-step-fail:step:1:fail:step-fail:FAIL 1 yes no 1'
    'w-step-kept:step:0:fail:step-kept:FAIL 1 no yes 1'
    'w-build-pass:build:1:pass:build-pass:PASS 1 yes yes 0'
    'w-build-fail:build:1:fail:build-fail:FAIL 1 yes no 1'
    'w-test-pass:test:1:pass:test-pass:UNRUN 2 yes yes 2'
    'w-test-fail:test:1:fail:test-fail:FAIL 1 yes no 1'
    'w-list-pass:list:1:pass:list-pass:UNRUN 2 yes yes 2'
    'w-list-fail:list:1:fail:list-fail:FAIL 1 yes no 1'
    'w-gate-pass:gate:1:pass:gate-pass:PASS 1 yes yes 0'
    'w-gate-fail:gate:1:fail:gate-fail:FAIL 1 yes no 1'
  )
  run_receipt_visits a_receipt_that_cannot_be_written_is_named_and_a_lost_fail_ends_the_visit \
    writer_visit "${specs[@]}" || return 1
  # The other lane's job passed and kept its receipt, and alpha left none.
  local kept
  kept="$(python3 -B - "$base/visit-store-lanes" <<'PY'
import json, pathlib, sys
found = sorted(
    (r["job_label"], r["status"])
    for r in (json.loads(p.read_text(encoding="utf-8")) for p in pathlib.Path(sys.argv[1]).glob("**/receipts/test/*.json"))
)
print(found)
PY
)"
  if [ "$kept" != "[('beta', 'PASS')]" ]; then
    gate_fail "a_receipt_that_cannot_be_written_is_named_and_a_lost_fail_ends_the_visit — w-lanes kept $kept, expected beta's PASS alone; see $base/visit-w-lanes"
    return 1
  fi
  gate_pass "a_receipt_that_cannot_be_written_is_named_and_a_lost_fail_ends_the_visit (13 visits over the 9 receipt writes; a lost FAIL ends the visit, in one lane of two too)"
}

# A FAIL or KILLED receipt that a visit could not keep stops every later visit of the
# receipts folder (fa-ep5k). Ending the visit is not enough: the next one would find no
# receipt, run the job again with a writer that works, and pass it. So the loss is written to
# the folder's record of lost receipts, and the next visit, with a command that would pass,
# judges no receipt and runs nothing: UNRUN, naming the lost receipt and the writer's error,
# and telling to start over with a new folder. In one lane of two too. A lost PASS is
# recorded nowhere, and the next visit runs the job again. When even the record cannot be
# written (here it is a directory), the losing visit says not to use the folder again, and
# the next one counts the record as unread and still runs nothing.
a_lost_fail_stops_every_later_visit_of_the_receipts_folder() {
  # name:step:writer fails from call (0 never, F on FAIL and KILLED):scenario:receipt store:expected
  # expected: status, commands run, the lost receipt and writer's error named, visit went on, child exit
  local -a specs=(
    'l1-step:step:1:fail:l-step:FAIL 1 yes no 1'
    'l2-step:step:0:pass:l-step:UNRUN 0 yes yes 2'
    'l1-build:build:1:fail:l-build:FAIL 1 yes no 1'
    'l2-build:build:0:pass:l-build:UNRUN 0 yes yes 2'
    'l1-test:test:1:fail:l-test:FAIL 1 yes no 1'
    'l2-test:test:0:pass:l-test:UNRUN 0 yes yes 2'
    'l1-lanes:lanes:F:fail:l-lanes:FAIL 2 yes no 1'
    'l2-lanes:lanes:0:pass:l-lanes:UNRUN 0 yes yes 2'
    'l1-list:list:1:fail:l-list:FAIL 1 yes no 1'
    'l2-list:list:0:pass:l-list:UNRUN 0 yes yes 2'
    'l1-gate:gate:1:fail:l-gate:FAIL 1 yes no 1'
    'l2-gate:gate:0:pass:l-gate:UNRUN 0 yes yes 2'
    'p1-step:step:1:pass:p-step:PASS 1 yes yes 0'
    'p2-step:step:0:pass:p-step:PASS 1 no yes 0'
    'u1-step:step:1:fail-unrecordable:u-step:FAIL 1 yes no 1'
    'u2-step:step:0:pass:u-step:UNRUN 0 no yes 2'
  )
  run_receipt_visits a_lost_fail_stops_every_later_visit_of_the_receipts_folder \
    writer_visit "${specs[@]}" || return 1
  local name failures=0 line
  for name in l2-step l2-build l2-test l2-lanes l2-list l2-gate; do
    line="$(grep -E '^UNRUN ' "$base/visit-$name/stdout.log" | head -n 1)"
    if [[ "$line" != *" — the FAIL receipt of "*" was not kept on an earlier visit ("*": $RECEIPT_WRITER_ERROR; 1 in all, listed in $base/visit-store-l-${name#l2-}/lost-receipts.txt): "*"; start over with a new --receipts-dir"* ]]; then
      gate_fail "a_lost_fail_stops_every_later_visit_of_the_receipts_folder — $name: its UNRUN does not name the earlier loss and the way out: '$line'; see $base/visit-$name"
      failures=$((failures + 1))
    fi
  done
  if [ -e "$base/visit-store-p-step/lost-receipts.txt" ]; then
    gate_fail "a_lost_fail_stops_every_later_visit_of_the_receipts_folder — a lost PASS was recorded as a loss; see $base/visit-store-p-step"
    failures=$((failures + 1))
  fi
  line="$(grep -E '^FAIL probe-step' "$base/visit-u1-step/stdout.log" | head -n 1)"
  if [[ "$line" != *"could not be recorded in $base/visit-store-u-step/lost-receipts.txt either"* ]] \
    || [[ "$line" != *"so do not use this receipts folder again"* ]]; then
    gate_fail "a_lost_fail_stops_every_later_visit_of_the_receipts_folder — u1-step: its FAIL does not say the loss went unrecorded: '$line'; see $base/visit-u1-step"
    failures=$((failures + 1))
  fi
  line="$(grep -E '^UNRUN probe-step' "$base/visit-u2-step/stdout.log" | head -n 1)"
  if [[ "$line" != "UNRUN probe-step — the record of lost FAIL and KILLED receipts in this receipts folder could not be read (it is no readable file; $base/visit-store-u-step/lost-receipts.txt), so no receipt is judged and no job is run; start over with a new --receipts-dir"* ]]; then
    gate_fail "a_lost_fail_stops_every_later_visit_of_the_receipts_folder — u2-step: its UNRUN does not name the unread record: '$line'; see $base/visit-u2-step"
    failures=$((failures + 1))
  fi
  [ "$failures" -eq 0 ] || return 1
  gate_pass "a_lost_fail_stops_every_later_visit_of_the_receipts_folder (16 visits over 8 receipt folders: after a lost FAIL the next visit runs nothing, in one lane of two too; a lost PASS stops nothing; an unwritable record)"
}

# Damages every FAIL receipt kept in <store> (`damage_receipts <store> <mode>`): `corrupt`
# cuts the file off, `edited` turns its status into PASS without its digest.
damage_receipts() {
  python3 -B - "$1" "$2" <<'PY'
import json, pathlib, sys
store, mode = pathlib.Path(sys.argv[1]), sys.argv[2]
hit = 0
for path in sorted(store.glob("**/receipts/*/*.json")):
    receipt = json.loads(path.read_text(encoding="utf-8"))
    if receipt["status"] != "FAIL":
        continue
    if mode == "corrupt":
        path.write_text('{"status": "FA', encoding="utf-8")
    else:
        receipt["status"] = "PASS"
        path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    hit += 1
sys.exit(0 if hit else 1)
PY
}

# One damaged-receipt case: `name:kind:mode:unused:store:expected`. <mode> `corrupt` or
# `edited` keeps a FAIL in a first visit, damages it and prints the second, passing visit;
# `after` damages the receipt a passing visit keeps, before the step reads it back;
# `foreign` keeps the FAIL under another commit, a routine mismatch.
damage_visit() {
  local name kind mode store want marker
  IFS=: read -r name kind mode _ store want <<<"$1"
  local dir="$base/visit-$name" first="$base/visit-$name-first" st="$base/visit-store-$store"
  case "$mode" in
    corrupt) marker="corrupt receipt file" ;;
    edited) marker="receipt_digest mismatch" ;;
    after) marker="corrupt receipt file" ;;
    foreign) marker="foreign commit" ;;
  esac
  case "$mode" in
    corrupt|edited)
      receipt_visit "$first" "$kind" fail "$st" 0 1 keep
      damage_receipts "$st" "$mode" || { echo "no FAIL receipt kept in $st"; return; }
      receipt_visit "$dir" "$kind" pass "$st" 0 1 keep ;;
    after)
      receipt_visit "$dir" "$kind" pass "$st" 0 1 damage ;;
    foreign)
      RECEIPT_VISIT_COMMIT=0123456789abcdef0123456789abcdef01234567 \
        receipt_visit "$first" "$kind" fail "$st" 0 1 keep
      receipt_visit "$dir" "$kind" pass "$st" 0 1 keep ;;
  esac
  receipt_visit_summary "$dir" "$kind" "a kept job receipt is damaged" "$marker"
}

# A damaged receipt (cut off, edited, its log gone) may have held a FAIL (fa-ep5k). It is
# never taken for a missing one: the step is UNRUN, names the damage, and runs nothing in
# its place, in every step that keeps receipts; a damage found when the step reads its
# receipts back after a passing run makes it UNRUN too. A receipt of another commit is
# routine and the job runs.
a_damaged_receipt_is_unrun_and_no_job_runs_in_its_place() {
  # name:step:mode::receipt store:expected (status, commands run, damage named, child exit)
  local -a specs=(
    'd-step:step:corrupt::d-step:UNRUN 0 yes 2'
    'd-build:build:edited::d-build:UNRUN 0 yes 2'
    'd-test:test:corrupt::d-test:UNRUN 0 yes 2'
    'd-test-edited:test:edited::d-test-edited:UNRUN 0 yes 2'
    'd-list:list:edited::d-list:UNRUN 0 yes 2'
    'd-gate:gate:corrupt::d-gate:UNRUN 0 yes 2'
    'd-build-after:build:after::d-build-after:UNRUN 1 yes 2'
    'd-step-foreign:step:foreign::d-step-foreign:PASS 1 no 0'
  )
  run_receipt_visits a_damaged_receipt_is_unrun_and_no_job_runs_in_its_place \
    damage_visit "${specs[@]}" || return 1
  gate_pass "a_damaged_receipt_is_unrun_and_no_job_runs_in_its_place (8 cases over the 5 receipt-keeping steps; no job runs in place of a damaged receipt)"
}

# note_rerun_lines <store> <out>: the verdict note's `rerun_killed=` lines for the kills
# that the receipts in <store> answered, made the way local_proof.sh makes them (fa-eudr).
# The store holds `receipts/` and `logs/` itself (receipts_store_root's canonical layout).
note_rerun_lines() {
  local store="$1" out="$2"
  python3 -B "$SOURCE_ROOT/scripts/test_shard_plan.py" receipt-verify-dir \
    --receipts-root "$store" --commit 89abcdef0123456789abcdef0123456789abcdef \
    --tree 0123456789abcdef0123456789abcdef01234567 --toolchain "rustc 1.100.0-nightly" \
    --target-triple x86_64-unknown-linux-gnu \
    --check-script-blob fedcba9876543210fedcba9876543210fedcba98 >"$out.verify.json"
  [ -s "$out.verify.json" ] \
    && python3 -B "$SOURCE_ROOT/scripts/test_shard_plan.py" note-rerun-lines --verify-json "$out.verify.json" >"$out"
}

# A job killed after one of its tests failed stays KILLED, as its exit says (fa-eudr). But
# the step's FAIL line names that test, --rerun-killed says so before it submits the job
# again, and the verdict note of the run that repeated it names it beside the reason. A
# kill with no test failed names none. For a test job, with receipts and without, and for
# a build.
a_killed_job_names_the_failed_tests_its_log_shows() {
  local dir="$base/eudr" reason="fixture: the worker ran out of memory"
  local shown="its log shows failed tests: case_two" spec kind job scenario store fail_line
  local first second again note step want_note line
  for spec in \
    "test|alpha|shows|FAIL test (jobs failed: none; killed: alpha (alpha — $shown); " \
    "test|alpha|clean|FAIL test (jobs failed: none; killed: alpha; " \
    "build|probe-build|shows|FAIL probe-build killed (exit 137 or out of disk space; $shown; repeat only via --rerun-killed probe-build " \
    "build|probe-build|clean|FAIL probe-build killed (exit 137 or out of disk space; repeat only via --rerun-killed probe-build "; do
    IFS='|' read -r kind job scenario fail_line <<<"$spec"
    store="$dir/store-$kind-$scenario" first="$dir/$kind-$scenario-killed" second="$dir/$kind-$scenario-repeated"
    receipt_visit "$first" "$kind" "kill-$scenario" "$store" 0 0 keep
    if [ "$(cat "$first/exit")" != 1 ] || ! grep -E '^FAIL ' "$first/stdout.log" | grep -Fq "$fail_line"; then
      gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind, kill-$scenario: want exit 1 and a line holding '$fail_line'; got exit $(cat "$first/exit"); log $first/stdout.log)"
      return 1
    fi
    if [ "$scenario" = clean ] && grep -Fq 'its log shows' "$first/stdout.log"; then
      gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind: a kill with no failed test named one; log $first/stdout.log)"
      return 1
    fi
    step="$job"
    [ "$kind" = test ] && step="test"
    # A later visit without --rerun-killed runs nothing, and its FAIL line, read from the
    # kept receipt, names what the kill's log showed.
    again="$dir/$kind-$scenario-again"
    receipt_visit "$again" "$kind" pass "$store" 0 0 keep
    if [ "$(cat "$again/exit")" != 1 ] || [ -s "$again/state/runs" ] \
      || { [ "$scenario" = shows ] && ! grep -E "^FAIL $step " "$again/stdout.log" | grep -Fq "$shown"; } \
      || { [ "$scenario" = clean ] && grep -Fq 'its log shows' "$again/stdout.log"; }; then
      gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind, kill-$scenario: a later visit ran the job, or its FAIL line from the kept receipt does not name what the kill's log showed; log $again/stdout.log)"
      return 1
    fi
    # The repeat may run only because the kept receipt is still KILLED.
    RECEIPT_VISIT_RERUN="$job:$reason" receipt_visit "$second" "$kind" pass "$store" 0 0 keep
    if [ "$(cat "$second/exit")" != 0 ]; then
      gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind, kill-$scenario: the repeat did not pass; exit $(cat "$second/exit"); log $second/stdout.log)"
      return 1
    fi
    if [ "$scenario" = shows ]; then
      if ! grep -Fxq "==== --rerun-killed $job repeats a killed job: $shown (a verdict note over this run names them beside the reason)" "$second/stdout.log" \
        || [ ! -f "$second/state/notice-first" ]; then
        gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind: --rerun-killed did not name case_two before it submitted $job again; log $second/stdout.log)"
        return 1
      fi
    elif grep -Fq 'repeats a killed job' "$second/stdout.log"; then
      gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind: --rerun-killed named failed tests that its log did not show; log $second/stdout.log)"
      return 1
    fi
    want_note="^rerun_killed=$step:$job old=[0-9a-f]{64} new=[0-9a-f]{64} reason=$reason\$"
    [ "$scenario" = shows ] \
      && want_note="^rerun_killed=$step:$job old=[0-9a-f]{64} new=[0-9a-f]{64} killed_run_showed=\\[\"case_two\"\\] reason=$reason\$"
    note="$dir/$kind-$scenario-note.txt"
    if ! note_rerun_lines "$store" "$note" || [ "$(wc -l <"$note" | tr -d ' ')" != 1 ] || ! grep -Eq "$want_note" "$note"; then
      gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind, kill-$scenario: the verdict note's line is not /$want_note/; see $note)"
      return 1
    fi
  done
  # Without receipts the visit's own lane names it.
  receipt_visit "$dir/test-shows-plain" test kill-shows "" 0 0 keep
  if [ "$(cat "$dir/test-shows-plain/exit")" != 1 ] \
    || ! grep -E '^FAIL test ' "$dir/test-shows-plain/stdout.log" | grep -Fq "killed: alpha (alpha — $shown); "; then
    gate_fail "a_killed_job_names_the_failed_tests_its_log_shows (a test job killed without receipts: its FAIL line does not name case_two; log $dir/test-shows-plain/stdout.log)"
    return 1
  fi
  # A kill whose receipt cannot be written names it too, in the line that ends the visit.
  for spec in "test|test (this visit: jobs failed: none; killed: alpha (alpha — $shown); " \
    "build|probe-build killed (exit 137 or out of disk space; $shown; "; do
    IFS='|' read -r kind fail_line <<<"$spec"
    receipt_visit "$dir/$kind-shows-lost" "$kind" kill-shows "$dir/store-$kind-lost" 0 0 lose-fail
    line="$(grep -E '^FAIL ' "$dir/$kind-shows-lost/stdout.log" | head -n 1)"
    if [ "$(cat "$dir/$kind-shows-lost/exit")" != 1 ] || [[ "$line" != "FAIL $fail_line"*"KILLED receipt of "*" was not kept"* ]]; then
      gate_fail "a_killed_job_names_the_failed_tests_its_log_shows ($kind killed with its receipt lost: want exit 1 and a FAIL line holding '$fail_line' and the loss; got exit $(cat "$dir/$kind-shows-lost/exit"), '$line'; log $dir/$kind-shows-lost/stdout.log)"
      return 1
    fi
  done
  # A gate script's own lines reach the transcript, indented under the step's verdict, so
  # that none counts as a verdict: its failures, and the notice it prints before
  # --rerun-killed repeats a killed job of its own (conformance-mutation's).
  receipt_visit "$dir/gate-fails" gate fail "" 0 0 keep
  receipt_visit "$dir/gate-notice" gate notice "" 0 0 keep
  if [ "$(cat "$dir/gate-fails/exit")" != 1 ] || [ "$(cat "$dir/gate-notice/exit")" != 0 ] \
    || ! grep -Fxq '    from the log: FAIL fixture gate' "$dir/gate-fails/stdout.log" \
    || grep -q '^FAIL fixture gate' "$dir/gate-fails/stdout.log" \
    || ! grep -Fxq '    from the log: ==== --rerun-killed probe-gate repeats a killed job: fixture notice' "$dir/gate-notice/stdout.log" \
    || grep -q '^FAIL\|^UNRUN' "$dir/gate-notice/stdout.log"; then
    gate_fail "a_killed_job_names_the_failed_tests_its_log_shows (a gate script's failure or notice is missing from the transcript, or counts as a verdict of its own; logs $dir/gate-fails/stdout.log and $dir/gate-notice/stdout.log)"
    return 1
  fi
  gate_pass "a_killed_job_names_the_failed_tests_its_log_shows (a test job and a build killed after case_two failed, and with nothing failed: FAIL line, the FAIL line of a later visit, rerun notice before the submission, verdict note; a test job without receipts; a test job and a build whose kill was not kept; a gate script's failures and notice in the transcript)"
}

# A local step runs without the variables of the run that started it (fa-rdt0): here a step,
# a step that is a function of check.sh, and a gate script each do what the self-tests did in
# the first full run, empty the step manifest and write into the receipts folder, wherever
# the environment names one. The names come from check.sh's own `export` lines, so a new one
# is covered. Only the conformance inversions, which keep receipts of this run, see them.
a_local_step_never_acts_on_the_run_that_started_it() {
  local dir="$base/own-run" step name failures=0
  local -a names=()
  mkdir -p "$dir/logs" "$dir/store" "$dir/seen"
  cat > "$dir/meddle.sh" <<'EOF'
#!/usr/bin/env bash
env | grep -oE '^(CHECK|FA)_[A-Z_]+' | sort > "$FAKE_SEEN/$1"
if [ "$1" != conformance-mutation ]; then
  [ -z "${CHECK_STEP_MANIFEST:-}" ] || { chmod u+w "$CHECK_STEP_MANIFEST"; : > "$CHECK_STEP_MANIFEST"; }
  [ -z "${CHECK_JOB_RECEIPTS_DIR:-}" ] || : > "$CHECK_JOB_RECEIPTS_DIR/planted-by-$1"
fi
printf 'probe: 1 passed, 0 failed, 0 unrun\n'
EOF
  while IFS= read -r name; do names+=("$name"); done < <({
    grep -E '^export ' "$SOURCE_ROOT/scripts/check.sh" | grep -oE 'CHECK_[A-Z_]+'
    printf '%s\n' CHECK_LOG_DIR CHECK_STEP_MANIFEST FA_JOB_RECEIPTS_DIR CHECK_RESUME_FROM \
      CHECK_FROZEN_REEXEC CHECK_REPO_ROOT
  } | sort -u)
  if [ "${#names[@]}" -lt 18 ]; then
    gate_fail "a_local_step_never_acts_on_the_run_that_started_it — only ${#names[@]} variables found in check.sh's export lines: ${names[*]}"
    return 1
  fi
  (
    for name in "${names[@]}"; do export "$name="; done
    export CHECK_LOG_DIR="$dir/logs" CHECK_STEP_MANIFEST="$dir/step-verdicts.jsonl" FAKE_SEEN="$dir/seen"
    export CHECK_JOB_RECEIPTS_DIR="$dir/store" CHECK_FROZEN_ACTIVE=0 CHECK_TARGET_TRIPLE=x86_64-unknown-linux-gnu
    export CHECK_COMMIT_HASH=89abcdef0123456789abcdef0123456789abcdef
    export CHECK_SCRIPT_BLOB=fedcba9876543210fedcba9876543210fedcba98
    # shellcheck source=../lib/gate_verdict.sh
    . "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
    gate_init "inner"
    # shellcheck disable=SC1090
    . "$harness"
    # shellcheck disable=SC2034  # read by job_receipts_script.
    ROOT="$dir"
    # Like public_ledger_unit, it reads a variable of check.sh that is not exported.
    a_function_of_check_sh() { [ "$LOG_DIR" = "$dir/logs" ] && bash "$dir/meddle.sh" own-function; }
    run_step own-step bash "$dir/meddle.sh" own-step
    run_step own-function a_function_of_check_sh
    run_gate own-gate "$dir/meddle.sh" own-gate
    run_gate conformance-mutation "$dir/meddle.sh" conformance-mutation
  ) > "$dir/stdout.log" 2>&1
  for step in own-step own-function own-gate conformance-mutation; do
    if ! grep -q "^PASS $step" "$dir/stdout.log" \
      || ! grep -F "\"step\":\"$step\"," "$dir/step-verdicts.jsonl" | grep -Fq '"status":"PASS"'; then
      gate_fail "a_local_step_never_acts_on_the_run_that_started_it — $step has no PASS in the transcript or in the step manifest; see $dir"
      failures=$((failures + 1))
    fi
  done
  for step in own-step own-function own-gate; do
    for name in "${names[@]}"; do
      if [ ! -f "$dir/seen/$step" ] || grep -qx "$name" "$dir/seen/$step"; then
        gate_fail "a_local_step_never_acts_on_the_run_that_started_it — $step saw $name; see $dir/seen/$step"
        failures=$((failures + 1))
      fi
    done
  done
  for name in CHECK_JOB_RECEIPTS_DIR CHECK_COMMIT_HASH CHECK_RUN_ID; do
    if ! grep -qx "$name" "$dir/seen/conformance-mutation"; then
      gate_fail "a_local_step_never_acts_on_the_run_that_started_it — conformance-mutation did not see $name; see $dir/seen/conformance-mutation"
      failures=$((failures + 1))
    fi
  done
  if [ -n "$(find "$dir/store" -name 'planted-by-*')" ]; then
    gate_fail "a_local_step_never_acts_on_the_run_that_started_it — a step wrote into this run's receipts folder; see $dir/store"
    failures=$((failures + 1))
  fi
  [ "$failures" -eq 0 ] || return 1
  gate_pass "a_local_step_never_acts_on_the_run_that_started_it (${#names[@]} variables kept from a step, a function and a gate script; the conformance inversions still get theirs)"
}

# One visit on a checkout that may leave the frozen commit (fa-69s2):
# `name:kind:move:scenario:store:expected`. <move> is `none`, or `before` or `during` the
# step with `edit` (a new file) or `commit` (another HEAD over the same files). Every visit
# builds the same commit in a repository of its own, so the visits of one store share it.
moved_visit() {
  local name kind move scenario store want commit during=none marker="its HEAD is"
  IFS=: read -r name kind move scenario store want <<<"$1"
  local dir="$base/visit-$name" repo="$base/visit-$name/repo"
  mkdir -p "$repo"
  (
    cd "$repo" || exit 1
    export GIT_AUTHOR_DATE="2026-01-01T00:00:00Z" GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"
    git init -q && printf 'frozen\n' > file.txt && git add file.txt \
      && git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -q -m frozen
  ) > "$dir/setup.log" 2>&1
  commit="$(git -C "$repo" rev-parse HEAD 2>/dev/null)"
  case "$move" in
    before-edit) printf 'moved\n' > "$repo/moved.txt" ;;
    before-commit) git -C "$repo" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false \
      commit -q --allow-empty -m moved ;;
    during-*) during="${move#during-}" ;;
  esac
  case "$move" in *-edit) marker="1 changed or untracked files, first: moved.txt" ;; esac
  RECEIPT_VISIT_CHECKOUT="$repo" RECEIPT_VISIT_COMMIT="$commit" RECEIPT_VISIT_MOVE="$during" \
    RECEIPT_VISIT_GATE="$base/visit-gate-$store.sh" \
    receipt_visit "$dir" "$kind" "$scenario" "$base/visit-store-$store" 0 1 keep
  receipt_visit_summary "$dir" "$kind" "no receipt is kept" "$marker"
}

# A local step runs on the checkout, but its result counts for the frozen commit (fa-69s2).
# When the checkout left that commit before the step, the step does not run; when it left
# while the step ran, the result, a pass or a failure, counts for nothing. Both are UNRUN
# and leave no receipt: the next visit on the right checkout runs the step again. A receipt
# earned on the right checkout is still read after it moved.
a_local_step_on_a_moved_checkout_is_unrun_and_leaves_no_receipt() {
  # name:step:move:scenario:receipt store:expected (status, commands run, move named, child exit)
  local -a specs=(
    'm-step-edited:step:before-edit:pass:m-step-edited:UNRUN 0 yes 2'
    'm-gate-committed:gate:before-commit:pass:m-gate-committed:UNRUN 0 yes 2'
    'm-step-during:step:during-commit:pass:m-step:UNRUN 1 yes 2'
    'm-step-again:step:none:pass:m-step:PASS 1 no 0'
    'm-step-kept:step:before-edit:pass:m-step:PASS 0 no 0'
    'm-gate-during:gate:during-edit:fail:m-gate:UNRUN 1 yes 2'
    'm-gate-again:gate:none:pass:m-gate:PASS 1 no 0'
    'm-gate-kept:gate:before-commit:pass:m-gate:PASS 0 no 0'
    'm-gate-fails:gate:none:fail:m-gate-fails:FAIL 1 no 1'
  )
  run_receipt_visits a_local_step_on_a_moved_checkout_is_unrun_and_leaves_no_receipt \
    moved_visit "${specs[@]}" || return 1
  gate_pass "a_local_step_on_a_moved_checkout_is_unrun_and_leaves_no_receipt (9 visits over 5 receipt folders: moved before and during a step and a gate script, by a new file and by a commit)"
}

# `rch jobs cancel` withdraws a job that waits for a worker: exit 130 and one line of rch
# (fa-1hg2). Nothing ran, so it is UNRUN and leaves no receipt, and the next visit of the
# same folder can pass. A job interrupted after it had a worker exits 130 too; it stays a
# FAIL, which the next visit reads. So does a log that quotes the line, or that shows the
# command finished.
a_job_withdrawn_before_it_started_is_unrun() {
  local dir="$base/withdrawn" line='[RCH] cancelled before remote admission'
  local spec kind scenario verdict first_exit left next_exit store first next receipts log
  for spec in \
    "test|withdrawn|UNRUN test |2|0|0" "build|withdrawn|UNRUN probe-build |2|0|0" \
    "test|interrupted|FAIL test |1|2|1" "build|interrupted|FAIL probe-build |1|1|1"; do
    IFS='|' read -r kind scenario verdict first_exit left next_exit <<<"$spec"
    store="$dir/store-$kind-$scenario" first="$dir/$kind-$scenario" next="$dir/$kind-$scenario-next"
    receipt_visit "$first" "$kind" "$scenario" "$store" 0 0 keep
    receipts="$(find "$store/receipts" -type f -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
    receipt_visit "$next" "$kind" pass "$store" 0 0 keep
    if [ "$(cat "$first/exit")" != "$first_exit" ] || ! grep -Eq "^$verdict" "$first/stdout.log" \
      || [ "$receipts" != "$left" ] || [ "$(cat "$next/exit")" != "$next_exit" ]; then
      gate_fail "a_job_withdrawn_before_it_started_is_unrun ($kind, $scenario: want '$verdict', exit $first_exit, $left receipt(s), next visit exit $next_exit; got exit $(cat "$first/exit"), $receipts receipt(s), next visit exit $(cat "$next/exit"); logs $first/stdout.log and $next/stdout.log)"
      return 1
    fi
  done
  # shellcheck disable=SC1090
  . "$harness"
  log="$dir/line.log"
  for spec in "101|$line" "130|test prints $line" "130|$line
Remote command finished: exit=130 in 9ms" "130|Selected worker: w1 at u@h"; do
    printf '%s\n' "${spec#*|}" > "$log"
    if is_rch_offloader_unrun "${spec%%|*}" "$log"; then
      gate_fail "a_job_withdrawn_before_it_started_is_unrun (exit ${spec%%|*} with '${spec#*|}' counted as a job that never started)"
      return 1
    fi
  done
  gate_pass "a_job_withdrawn_before_it_started_is_unrun (test jobs and a build, withdrawn and interrupted, each with the next visit of its receipts folder; four logs that stay a FAIL)"
}

# One visit of the steps registries, forbidden-deps and reference-boundary, as check.sh runs
# them, on a repository with one embedded registry: `closure_visit <name> <closure> <move>
# <store>`. <closure> says what the visit's `cargo` answers: good (first-party packages
# only), foreign (a direct dependency on serde, and fa-money below the oracle; the
# repository then has a registry that nothing embeds, too) or broken (cargo fails). <move>
# is before-commit when the checkout has left the frozen commit, else none. Prints the
# three verdicts, the number of receipts in the store and the child's exit.
closure_visit() {
  local name="$1" closure="$2" move="$3" store="$base/visit-store-$4"
  local dir="$base/visit-$name" repo="$base/visit-$name/repo" commit
  mkdir -p "$dir/bin" "$repo/registries" "$repo/crates/x/src"
  printf '%s\n' "$closure" > "$dir/closure"
  printf 'a = 1\n' > "$repo/registries/used.toml"
  printf '// registries/used.toml\n' > "$repo/crates/x/src/lib.rs"
  [ "$closure" != foreign ] || printf 'a = 1\n' > "$repo/registries/unused.toml"
  cat > "$dir/bin/cargo" <<'EOF'
#!/usr/bin/env bash
closure="$(cat "$(dirname "$0")/../closure")"
[ "$closure" != broken ] || { printf 'error: fixture cargo\n' >&2; exit 101; }
case "$1:$closure" in
  metadata:good) printf '{"packages":[{"name":"fa-x","dependencies":[{"name":"fa-money"}]}]}\n' ;;
  metadata:foreign) printf '{"packages":[{"name":"fa-x","dependencies":[{"name":"fa-money"},{"name":"serde"}]}]}\n' ;;
  tree:good) printf 'fa-reference v0.0.1 (/r)\nfa-time v0.0.1 (/r)\n' ;;
  tree:foreign) printf 'fa-reference v0.0.1 (/r)\nfa-money v0.0.1 (/r)\n' ;;
esac
EOF
  chmod +x "$dir/bin/cargo"
  (
    cd "$repo" || exit 1
    export GIT_AUTHOR_DATE="2026-01-01T00:00:00Z" GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"
    git init -q && git add . \
      && git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -q -m frozen
  ) > "$dir/setup.log" 2>&1
  commit="$(git -C "$repo" rev-parse HEAD 2>/dev/null)"
  [ "$move" != before-commit ] || git -C "$repo" -c user.name=t -c user.email=t@example.com \
    -c commit.gpgsign=false commit -q --allow-empty -m moved
  RECEIPT_VISIT_CHECKOUT="$repo" RECEIPT_VISIT_COMMIT="$commit" \
    receipt_visit "$dir" closures pass "$store" 0 0 keep
  python3 -c '
import json, sys
print(" ".join("{step}={status}".format(**json.loads(line)) for line in open(sys.argv[1])), end=" ")
' "$dir/step-verdicts.jsonl"
  printf 'receipts=%s exit=%s\n' \
    "$(find "$store/receipts" -type f -name '*.json' 2>/dev/null | wc -l | tr -d ' ')" "$(cat "$dir/exit")"
}

# These three steps kept their own books until fa-rr74: no receipt, and no look at the
# checkout. A visit on a checkout that has moved judges none of them; the visit on the right
# one keeps a receipt of each; a later visit reads those although the checkout moved and
# cargo no longer answers. What they look for still fails them, and a cargo that does not
# answer is UNRUN, without a receipt.
the_closure_steps_keep_receipts_and_notice_a_moved_checkout() {
  local spec name closure move store want got log
  for spec in \
    "c-moved|good|before-commit|c-good|registries=UNRUN forbidden-deps=UNRUN reference-boundary=UNRUN receipts=0 exit=2" \
    "c-here|good|none|c-good|registries=PASS forbidden-deps=PASS reference-boundary=PASS receipts=3 exit=0" \
    "c-later|broken|before-commit|c-good|registries=PASS forbidden-deps=PASS reference-boundary=PASS receipts=3 exit=0" \
    "c-foreign|foreign|none|c-foreign|registries=FAIL forbidden-deps=FAIL reference-boundary=FAIL receipts=3 exit=1" \
    "c-broken|broken|none|c-broken|registries=PASS forbidden-deps=UNRUN reference-boundary=UNRUN receipts=1 exit=2"; do
    IFS='|' read -r name closure move store want <<<"$spec"
    got="$(closure_visit "$name" "$closure" "$move" "$store")"
    if [ "$got" != "$want" ]; then
      gate_fail "the_closure_steps_keep_receipts_and_notice_a_moved_checkout — $name: got '$got', expected '$want'; see $base/visit-$name"
      return 1
    fi
  done
  log="$base/visit-c-foreign/logs"
  if ! grep -q '^FAIL unused.toml ' "$log/registries.log" || grep -q '^FAIL used.toml ' "$log/registries.log" \
    || ! grep -q '^FAIL fa-x depends directly on serde,' "$log/forbidden-deps.log" \
    || ! grep -q '^FAIL production dependency in oracle closure: fa-money ' "$log/reference-boundary.log" \
    || ! grep -Eq '^UNRUN registries .*no receipt is kept' "$base/visit-c-moved/stdout.log" \
    || ! grep -q '^UNRUN forbidden-deps — cargo metadata or jq did not produce' "$base/visit-c-broken/stdout.log"; then
    gate_fail "the_closure_steps_keep_receipts_and_notice_a_moved_checkout — a finding or a reason is not named; see $base/visit-c-foreign, $base/visit-c-moved and $base/visit-c-broken"
    return 1
  fi
  gate_pass "the_closure_steps_keep_receipts_and_notice_a_moved_checkout (registries, forbidden-deps and reference-boundary in 5 visits: moved, in place, read again after a move, with findings, without cargo)"
}

bench_only_returns_after_the_smoke_verdict
ssh_timeout_exit1_is_unrun
classifier_table_covers_rch_markers_and_exit_codes
compile_stops_on_unsettled_rch_receipts
split_test_jobs_compose_one_step
split_test_job_list_covers_the_workspace
check_summary_matches_the_proof_verifier
ubs_scan_classifies_each_package_scan
run_gate_protects_the_step_manifest
invariant_gates_wait_for_a_passing_test_step
evidence_gates_judge_only_a_whole_frozen_copy
test_jobs_and_listings_run_side_by_side_on_their_workers
a_signal_waits_for_the_submitted_jobs
single_builds_run_beside_the_test_jobs
compiling_steps_share_the_test_profile
conformance_mutation_covers_nested_tests_and_rejects_hidden_failures
a_crashed_receipt_reader_is_unrun_and_names_its_error
a_receipt_that_cannot_be_written_is_named_and_a_lost_fail_ends_the_visit
a_damaged_receipt_is_unrun_and_no_job_runs_in_its_place
a_lost_fail_stops_every_later_visit_of_the_receipts_folder
a_killed_job_names_the_failed_tests_its_log_shows
a_local_step_never_acts_on_the_run_that_started_it
a_local_step_on_a_moved_checkout_is_unrun_and_leaves_no_receipt
a_job_withdrawn_before_it_started_is_unrun
the_closure_steps_keep_receipts_and_notice_a_moved_checkout

gate_verdict
