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
# Everything is one remote `cargo test` command (fa-yuc4). It builds the suite
# once, and cargo starts the binary through scripts/lib/invert_each_test.sh,
# which runs it for the list of tests, as it is, and once per test inverted.
# A command per run would wait for a worker 17 times, and a gate run's receipts
# hold for only 72 hours.
#
# The job count and profile are those of check.sh; no accounting predicate
# changes. An inversion that never reaches the suite leaves it green and fails.
#
# Verdicts (scripts/lib/gate_verdict.sh):
#   PASS  inverting the test failed exactly that test
#   FAIL  the suite is not green as it is, or the inversion left it green, or
#         failed another test, or the job or one of its runs was killed (exit 137),
#         which alone may be repeated: check.sh --rerun-killed inversions --reason <text>
#   UNRUN the runs did not all come back (build failure, offloader refusal)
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
tsp="$ROOT/scripts/test_shard_plan.py"
[ -r "$SUITE" ] || gate_abort_unrun "conformance-mutation — no suite at $SUITE"
[ -r "$tsp" ] || gate_abort_unrun "conformance-mutation — no $tsp to judge the runs"
command -v rch >/dev/null 2>&1 || gate_abort_unrun "conformance-mutation — rch is unavailable"
command -v python3 >/dev/null 2>&1 || gate_abort_unrun "conformance-mutation — python3 is unavailable"

LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fa-conformance-mutation.XXXXXX")" \
  || gate_abort_unrun "conformance-mutation — cannot create a log directory"
log="$LOG_DIR/inversions.log"

read -r -a config_args <<<"${CHECK_TEST_CONFIG---config profile.dev.debug=false --config profile.test.debug=false}"

cm_commit="${CHECK_COMMIT_HASH:-$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null || echo unknown)}"
cm_tree="${CHECK_TREE_HASH:-$(git -C "$ROOT" rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)}"
cm_toolchain="${CHECK_TOOLCHAIN:-$(rustc --version 2>/dev/null || echo unavailable)}"
cm_triple="${CHECK_TARGET_TRIPLE:-$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' | head -n 1 || true)}"
cm_triple="${cm_triple:-unknown}"
cm_check_blob="${CHECK_SCRIPT_BLOB:-$(git -C "$ROOT" rev-parse --verify 'HEAD:scripts/check.sh' 2>/dev/null || echo unknown)}"
cm_run_id="${CHECK_RUN_ID:-}"
cm_store="${CHECK_JOB_RECEIPTS_DIR:-}"
# The label of the job's receipt, and of `--rerun-killed`.
cm_label="inversions"

source_args=()
frozen_commit=""
if [ -n "$cm_store" ] && [ "${CHECK_NO_FROZEN_OVERLAY:-0}" != "1" ]; then
  if [[ "$cm_commit" =~ ^[0-9a-f]{40}$ ]] && git -C "$ROOT" cat-file -e "${cm_commit}^{commit}" 2>/dev/null; then
    frozen_commit="$cm_commit"
  else
    frozen_commit="$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null || true)"
  fi
  [ -n "$frozen_commit" ] && source_args=(--base "$frozen_commit" --clean-overlay --no-overlay)
fi

command_line=(rch exec "${source_args[@]}" -- cargo test -j "${CHECK_JOBS:-2}"
  --config "target.x86_64-unknown-linux-gnu.runner='scripts/lib/invert_each_test.sh'"
  "${config_args[@]}" --locked -p fa-conformance --test substrate --no-fail-fast)
cmd_json="$(python3 -B -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${command_line[@]}")"
env_json='{"RCH_QUEUE_WHEN_BUSY": "1", "RCH_REQUIRE_REMOTE": "1"}'

worktree_snap() {
  local h s
  h="$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null || echo nogit)"
  s="$(git -C "$ROOT" status --porcelain=v1 --untracked-files=all 2>/dev/null || echo nostatus)"
  printf '%s\n%s\n' "$h" "$s"
}

# The record of the FAIL and KILLED receipts that a visit could not keep, as check.sh keeps
# it (lost_receipts_file, fa-ep5k): visit mark, status, job, time and the writer's last
# error, tab-separated, one line each.
lost_file="${cm_store:+$cm_store/lost-receipts.txt}"

# receipt_status: 0 a PASS receipt holds (its log is then at $log), 1 a FAIL or KILLED
# one does, 2 there is none. The merged state is kept in status.json. A FAIL or KILLED that
# an earlier visit could not keep, or a damaged receipt, which may have held one, is UNRUN:
# no receipt is judged and no job runs in their place (fa-ep5k, as in check.sh).
receipt_status() {
  [ -n "$cm_store" ] || return 2
  local stop="so no receipt is judged and no job is run; start over with a new --receipts-dir"
  if [ -e "$lost_file" ] || [ -L "$lost_file" ]; then
    local lost l_status l_job l_time l_error
    [ -f "$lost_file" ] && [ -r "$lost_file" ] \
      || gate_abort_unrun "conformance-mutation — the record of lost FAIL and KILLED receipts in this receipts folder could not be read (it is no readable file; $lost_file), $stop"
    # Without a mark of its own a run cannot tell its losses apart, so it takes them all.
    lost="$(awk -F '\t' -v visit="${CHECK_VISIT_TOKEN:-}" 'visit == "" || $1 != visit' "$lost_file" 2>"$LOG_DIR/lost.err")" \
      || gate_abort_unrun "conformance-mutation — the record of lost FAIL and KILLED receipts in this receipts folder could not be read ($(tail -n 1 "$LOG_DIR/lost.err" 2>/dev/null); $lost_file), $stop"
    if [ -n "$lost" ]; then
      IFS=$'\t' read -r _ l_status l_job l_time l_error <<<"$lost"
      gate_abort_unrun "conformance-mutation — the $l_status receipt of $l_job was not kept on an earlier visit ($l_time: $l_error; $(wc -l <<<"$lost" | tr -d ' ') in all, listed in $lost_file): no later visit can see what it showed, $stop"
    fi
  fi
  python3 -B -c '
import json, sys
job = {"step": "conformance-mutation", "job_label": sys.argv[1], "command": json.loads(sys.argv[2]), "rch_env": json.loads(sys.argv[3])}
open(sys.argv[4], "w", encoding="utf-8").write(json.dumps([job]) + "\n")
' "$cm_label" "$cmd_json" "$env_json" "$LOG_DIR/expected.json"
  local -a extra=()
  if [ -n "$cm_run_id" ]; then
    extra=(--active-run-id "$cm_run_id")
  elif [ "${CHECK_FRESH:-0}" = "1" ]; then
    extra=(--fresh)
  fi
  python3 -B "$tsp" receipt-status \
    --store-dir "$cm_store" --step conformance-mutation --commit "$cm_commit" --tree "$cm_tree" \
    --toolchain "$cm_toolchain" --target-triple "$cm_triple" \
    --check-script-blob "$cm_check_blob" --expected-jobs "$LOG_DIR/expected.json" \
    --write-log "$log" "${extra[@]}" >"$LOG_DIR/status.json" 2>"$LOG_DIR/status.err"
  local rc=$?
  # Python exits 1 for an error of its own too, but then it has printed no state.
  [ -s "$LOG_DIR/status.json" ] \
    || gate_abort_unrun "conformance-mutation — the kept receipts could not be read; see $LOG_DIR/status.err"
  if [ "$rc" -eq 2 ]; then
    local damaged
    damaged="$(python3 -B -c '
import json, sys
damaged = json.load(open(sys.argv[1], encoding="utf-8"))["damaged_receipts"]
assert isinstance(damaged, list)
print(len(damaged))
print(damaged[0] if damaged else "")
' "$LOG_DIR/status.json" 2>"$LOG_DIR/damaged.err")" \
      || gate_abort_unrun "conformance-mutation — the kept receipts could not be read; see $LOG_DIR/status.json and $LOG_DIR/damaged.err"
    [ "${damaged%%$'\n'*}" = 0 ] \
      || gate_abort_unrun "conformance-mutation — a kept job receipt is damaged (${damaged%%$'\n'*} of them; first: ${damaged#*$'\n'}); it may have held a FAIL, so it is not taken for a missing one, $stop (all of them: $LOG_DIR/status.json)"
  fi
  return "$rc"
}

# save_receipt <PASS|FAIL|KILLED> [further receipt-write arguments]. A PASS that is not kept
# is run again by the next visit. A FAIL or KILLED that is not kept would let it run the
# job again and pass it, so the loss is written to the record of lost receipts, which stops
# every later visit of the folder (receipt_status); if even that fails, the text says not
# to use the folder again.
save_receipt() {
  [ -n "$cm_store" ] || return 0
  local status="$1" err="$LOG_DIR/receipt-write.err" last
  shift
  if python3 -B "$tsp" receipt-write \
    --store-dir "$cm_store" --step conformance-mutation --job-label "$cm_label" \
    --status "$status" --commit "$cm_commit" --tree "$cm_tree" \
    --command-json "$cmd_json" --rch-env-json "$env_json" \
    --check-script-blob "$cm_check_blob" --toolchain "$cm_toolchain" \
    --target-triple "$cm_triple" --started "$started" --finished "$finished" \
    --duration-secs "$seconds" --exit-code "$job_rc" --log-file "$log" \
    --run-id "$cm_run_id" "$@" >/dev/null 2>"$err"; then
    return 0
  fi
  last="$(tail -n 1 "$err" 2>/dev/null)"
  if [ "$status" = PASS ]; then
    gate_diag "conformance-mutation: the PASS receipt of $cm_label was not kept (${last:-no error text}; $err), so the next visit runs it again"
    return 0
  fi
  local noted
  if { mkdir -p "$cm_store" && printf '%s\t%s\t%s\t%s\t%s\n' "${CHECK_VISIT_TOKEN:-unmarked}" "$status" "$cm_label" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(printf '%s' "${last:-no error text}" | tr '\t\n' '  ')" \
    >>"$lost_file"; } 2>"$err.record"; then
    noted="the loss is recorded in $lost_file, so no later visit of this receipts folder judges or runs anything"
  else
    noted="the loss could not be recorded in $lost_file either ($(tail -n 1 "$err.record" 2>/dev/null)), so do not use this receipts folder again"
  fi
  gate_fail "$cm_label — the $status receipt of $cm_label was not kept (${last:-no error text}; $err): a later visit could not see the $status; $noted"
}

# judge <exit code of the job>: one tab-separated `verdict test why` line per run.
judge() {
  python3 -B "$tsp" judge-inversions --log "$log" --exit-code "$1" >"$LOG_DIR/verdicts.tsv" \
    && [ -s "$LOG_DIR/verdicts.tsv" ] \
    || gate_abort_unrun "conformance-mutation — the runs could not be judged; log $log"
}

report() { # <remark for the passes>
  local verdict subject why
  while IFS=$'\t' read -r verdict subject why; do
    case "$verdict" in
      PASS) gate_pass "$subject — $why$1" ;;
      FAIL) gate_fail "$subject — $why (log $log)" ;;
      KILLED) gate_fail "$subject — $why; repeat only via --rerun-killed $cm_label --reason <text> (log $log)" ;;
      *) gate_unrun "$subject — $why (log $log)" ;;
    esac
  done <"$LOG_DIR/verdicts.tsv"
}

repeated=()
receipt_status
case "$?" in
  0)
    judge 0
    report " (reused job receipt)"
    gate_verdict
    exit $?
    ;;
  1)
    kills="$(python3 -B -c '
import json, sys
job = json.load(open(sys.argv[1], encoding="utf-8"))["jobs"].get(sys.argv[2], {})
print("\n".join(job.get("killed_digests", []) if job.get("status") == "KILLED" else []))
' "$LOG_DIR/status.json" "$cm_label" 2>/dev/null)"
    if [ "${CHECK_RERUN_KILLED_JOB:-}" != "$cm_label" ] || [ -z "$kills" ]; then
      gate_fail "$cm_label — a FAIL or KILLED job receipt is kept on commit ${cm_commit:0:12}; only a killed job may be repeated, via --rerun-killed $cm_label --reason <text>"
      gate_verdict
      exit $?
    fi
    # Before the job runs again: what the logs of its kills already show wrong (fa-eudr).
    hid="$(python3 -B -c '
import json, sys
job = json.load(open(sys.argv[1], encoding="utf-8"))["jobs"].get(sys.argv[2], {})
print(job.get("kill_shows", ""))
' "$LOG_DIR/status.json" "$cm_label")" || hid="what the logs of its kills show could not be read"
    [ -z "$hid" ] \
      || printf '==== --rerun-killed %s repeats a killed job: %s (a verdict note over this run names them beside the reason)\n' "$cm_label" "$hid"
    while IFS= read -r digest; do
      repeated+=(--repeats-killed "$digest")
    done <<<"$kills"
    repeated+=(--rerun-reason "${CHECK_RERUN_KILLED_REASON:-}")
    ;;
esac

attempts=1
[ -n "$cm_store" ] && attempts="${CHECK_TEST_ATTEMPTS:-3}"
started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
begin="$(date +%s)"
while :; do
  attempts=$((attempts - 1))
  [ -z "$frozen_commit" ] && before="$(worktree_snap)"
  # rch reports the remote exit at INFO, so a quiet caller must not hide it.
  RUST_LOG="${RUST_LOG:-info},rch::hook::transfer_orchestration=info" \
    RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 "${command_line[@]}" >"$log" 2>&1
  job_rc=$?
  if [ -z "$frozen_commit" ] && [ "$before" != "$(worktree_snap)" ]; then
    gate_abort_unrun "conformance-mutation — the tree changed while the job ran; no receipt written (log $log)"
  fi
  judge "$job_rc"
  # A job the offloader never ran is asked for again; one that ran, never.
  if [ "$attempts" -le 0 ] || [ "$job_rc" -eq 0 ] || grep -Fq 'Remote command finished' "$log" \
    || grep -Eq '^(UNSETTLED|KILLED)' "$LOG_DIR/verdicts.tsv"; then
    break
  fi
done
finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
seconds=$(($(date +%s) - begin))

if grep -q '^KILLED' "$LOG_DIR/verdicts.tsv"; then
  save_receipt KILLED
elif grep -q '^FAIL' "$LOG_DIR/verdicts.tsv"; then
  save_receipt FAIL
elif ! grep -qv '^PASS' "$LOG_DIR/verdicts.tsv"; then
  save_receipt PASS "${repeated[@]}"
fi
report ""
gate_verdict
