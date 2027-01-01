#!/usr/bin/env bash
# =============================================================================
# scripts/check.sh — the whole chain, under the verdict contract (bead fa-lbh)
#
# Consumer: every landing, and the merge train. Gate: nothing lands red.
# Observed defect class: a green `cargo test` in a dirty tree, and gates whose
# failures go to a stream nobody reads. Retire: never (it is the gate).
#
# Reading a gate: THE EXIT CODE IS THE VERDICT. Exit 0 iff every step ran and
# passed. Every failure is an anchored `FAIL ` line at column 0 of stdout;
# a step that could not execute (the rch fleet refused the offload, a tool is
# not installed) is `UNRUN` + `FAIL`, never a silent green. The contract is
# scripts/lib/gate_verdict.sh, adopted verbatim from FrankenGraphDB.
#
# STEPS (38 in full mode):
# CANONICAL_STEPS: acceptance-readiness, bench-smoke, fmt, public-ledger-unit, check, clippy, test-list, test, gate-evidence, invariants, invariants-negative, robot-schema, fuzz-smoke, conformance-mutation, deny, installer-integration, ubs, shellcheck, gate-evidence-negative, local-proof-selftest, tier0-selftest, check-classify, merge-train-selftest, owner-watch-selftest, close-bead-selftest, gate-health-selftest, docs-sync, registries, registry-check, reachability, forbidden-deps, foundations, foundations-negative, doctrine, doctrine-negative, reference-boundary, topology, topology-negative
#   acceptance-readiness (zero-compile acceptance-block & script/python name
#   readiness gate over fa-wwip's blocking closure, fa-r8zg.30),
#   fmt, public-ledger-unit (Python suites under scripts/tests and tools, with
#   per-test JUnit outcomes. Skipped inputs confer no replay or verifier evidence.),
#   check, clippy (-D warnings),
#   test-list + test (one rch command per package
#   or group of test targets, side by side on several workers, fa-0hs4.2), gate-evidence
#   (completion markers, test-inventory witness, per-crate ratchet, fa-czx)
#   and its planted negative, invariants (fa-37f) and its planted negative,
#   robot-schema (fa-12x), fuzz-smoke (fa-tre), bench-smoke (fa-tu58),
#   conformance-mutation (fa-zy1), deny, ubs, shellcheck, gate-evidence-negative,
#   local-proof-selftest, tier0-selftest, check-classify, merge-train-selftest,
#   owner-watch-selftest, close-bead-selftest, gate-health-selftest, docs-sync
#   (G0 README/AGENTS synchronization check, fa-vz7e), registries,
#   registry-check (tools/registry-check: schema validation, claims lint,
#   foundation API consumption, negative-checker disjointness, fa-szi / fa-r3d),
#   installer-integration (fa-o3zg), reachability (xtask reachability: every
#   library module a surface reaches or a live registries/unwired_modules.toml
#   row, expiry included; fa-2ioe), forbidden-deps, foundations
#   (resolved-foundation-graph, fa-c23) and its
#   planted negative, doctrine (fa-598p) and its planted negative,
#   reference-boundary, and topology (fa-37f) and its planted negative.
#   Scoreboards (crates/fa-cli/tests/scoreboard.rs, fa-e9z / fa-7s6d) and verb
#   parity (verbs.toml vs CLI vs MCP: crates/fa-mcp/tests/parity.rs and
#   deny_rows.rs, fa-xex) run under `test`.
#   NOT IMPLEMENTED: earlier versions of this header also listed file-coverage
#   (every tracked file claimed by a gate or exempted with a reason),
#   beads-cycles (br dep cycles) and tree-integrity. No step has ever checked
#   those three; a green run says nothing about them.
#   Exact-tree proof manifests and merge-train scripts are tracked in fa-u7u.
#   local-proof-selftest executes the existing producer/verifier controls,
#   including checksum-bound split-run reuse (fa-hlnd.1).
#
# Usage: bash scripts/check.sh            # everything
#        bash scripts/check.sh --quick    # fmt, check, clippy, ubs (no tests, no deny)
#        bash scripts/check.sh --bench    # smoke benchmarks + manifest/witness checks (fa-tu58)
#        TLA2TOOLS_JAR=/path/to/tla2tools.jar bash scripts/check.sh --tlc-models  # Tier 2
#        bash scripts/check.sh --lean-proofs                                       # Tier 2 (fa-09q8)
#        CHECK_LOG_DIR=<dir> keeps the per-step logs somewhere other than a temp dir.
# =============================================================================
set -u

# macOS Homebrew Bash 5.1-5.3 deadlocks on 16-64 KiB pipe-backed heredocs/here-strings
# inside check.sh and child gates (e.g. ubs). Export compat 5.0 once for the whole run.
if [[ "${OSTYPE:-}" == darwin* ]] && (( ${BASH_VERSINFO[0]:-0} < 4 || (${BASH_VERSINFO[0]:-0} == 5 && ${BASH_VERSINFO[1]:-0} >= 1) )); then
  export BASH_COMPAT=5.0
fi

# The anchored Cargo completion markers require plain output, including when
# rch or the caller otherwise requests color. Preserve other forwarded inputs.
export CARGO_TERM_COLOR=never
export RCH_ENV_ALLOWLIST="${RCH_ENV_ALLOWLIST:+$RCH_ENV_ALLOWLIST,}CARGO_TERM_COLOR"

ROOT="${CHECK_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$ROOT" || exit 1
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

if [ "$#" -eq 1 ] && [ "$1" = "--tlc-models" ]; then
  exec python3 -B "$ROOT/scripts/tlc_models.py"
fi
if [ "$#" -eq 1 ] && [ "$1" = "--lean-proofs" ]; then
  exec python3 -B "$ROOT/scripts/lean_proofs.py"
fi

ORIG_ARGS=("$@")
QUICK=0
BENCH_ONLY=0
FRESH="${CHECK_FRESH:-0}"
RERUN_KILLED_JOB="${CHECK_RERUN_KILLED_JOB:-}"
RERUN_KILLED_REASON="${CHECK_RERUN_KILLED_REASON:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1; shift ;;
    --bench) BENCH_ONLY=1; shift ;;
    --fresh) FRESH=1; shift ;;
    --receipts-dir)
      [ "$#" -ge 2 ] || { printf 'FAIL check.sh: --receipts-dir requires a directory\n'; exit 2; }
      CHECK_JOB_RECEIPTS_DIR="$2"
      shift 2
      ;;
    --rerun-killed)
      [ "$#" -ge 2 ] || { printf 'FAIL check.sh: --rerun-killed requires a job label\n'; exit 2; }
      RERUN_KILLED_JOB="$2"
      shift 2
      ;;
    --reason)
      [ "$#" -ge 2 ] || { printf 'FAIL check.sh: --reason requires text\n'; exit 2; }
      RERUN_KILLED_REASON="$2"
      shift 2
      ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf 'FAIL check.sh: unknown argument %s\n' "$1"; exit 2 ;;
  esac
done
export CHECK_FRESH="$FRESH"
export CHECK_RERUN_KILLED_JOB="$RERUN_KILLED_JOB"
export CHECK_RERUN_KILLED_REASON="$RERUN_KILLED_REASON"

if [ -n "$RERUN_KILLED_JOB" ] || [ -n "$RERUN_KILLED_REASON" ]; then
  if [ -z "$RERUN_KILLED_JOB" ] || [ -z "$(printf '%s' "$RERUN_KILLED_REASON" | tr -d '[:space:]')" ]; then
    printf 'FAIL check.sh: --rerun-killed <job> and non-empty --reason <text> must be supplied together\n'
    exit 2
  fi
fi

if [ -n "${FA_TEST_SHARD_PLAN:-}" ] || [ -n "${FA_TEST_SHARD_INDEX:-}" ]; then
  if [ -z "${FA_TEST_SHARD_PLAN:-}" ] || [ -z "${FA_TEST_SHARD_INDEX:-}" ]; then
    printf 'FAIL check.sh: FA_TEST_SHARD_PLAN and FA_TEST_SHARD_INDEX must be set together\n'
    exit 2
  fi
fi

LOG_DIR="${CHECK_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/fa-check.XXXXXX")}"
mkdir -p "$LOG_DIR"
STEP_MANIFEST="${CHECK_STEP_MANIFEST:-$LOG_DIR/step-verdicts.jsonl}"
if [ -n "${CHECK_RESUME_FROM:-}" ]; then
  # Do not truncate an input proof when invoked directly with overlapping paths.
  resume_root="$(cd "$CHECK_RESUME_FROM" && pwd -P)" || exit 2
  log_root="$(cd "$LOG_DIR" && pwd -P)" || exit 2
  case "$log_root/" in "$resume_root/"*) printf 'FAIL resume output overlaps input proof\n'; exit 2 ;; esac
  case "$STEP_MANIFEST" in "$resume_root/"*) printf 'FAIL resume manifest overlaps input proof\n'; exit 2 ;; esac
fi
: >"$STEP_MANIFEST"

if [ -z "${CHECK_JOB_RECEIPTS_DIR+x}" ]; then
  CHECK_JOB_RECEIPTS_DIR="${FA_JOB_RECEIPTS_DIR:-}"
fi
if [ -n "$RERUN_KILLED_JOB" ] && [ -z "$CHECK_JOB_RECEIPTS_DIR" ]; then
  printf 'FAIL check.sh: --rerun-killed requires --receipts-dir or CHECK_JOB_RECEIPTS_DIR\n'
  exit 2
fi

CHECK_TOOLCHAIN="$(rustc --version 2>/dev/null || echo unavailable)"
CHECK_TARGET_TRIPLE="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' | head -n 1 || true)"
CHECK_TARGET_TRIPLE="${CHECK_TARGET_TRIPLE:-unknown}"
CHECK_RUN_ID=""
CHECK_FROZEN_ACTIVE=0

if [ -n "$CHECK_JOB_RECEIPTS_DIR" ] && command -v python3 >/dev/null 2>&1 && [ -f "$ROOT/scripts/test_shard_plan.py" ]; then
  if [ -f "$CHECK_JOB_RECEIPTS_DIR/run.json" ]; then
    if [ "$FRESH" = "1" ]; then
      python3 -B "$ROOT/scripts/test_shard_plan.py" receipt-run \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --fresh >/dev/null \
        || { printf 'FAIL check.sh: could not start fresh run in %s/run.json\n' "$CHECK_JOB_RECEIPTS_DIR"; exit 2; }
    fi
    run_meta="$(python3 -B "$ROOT/scripts/test_shard_plan.py" receipt-run \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --show)" \
      || { printf 'FAIL check.sh: invalid run file at %s/run.json\n' "$CHECK_JOB_RECEIPTS_DIR"; exit 2; }
  else
    if [ "${CHECK_ALLOW_DIRTY_INIT:-0}" != "1" ]; then
      init_status="$(git -C "$ROOT" status --porcelain=v1 --untracked-files=all 2>/dev/null || true)"
      if [ -n "$init_status" ]; then
        printf 'FAIL check.sh: first visit with --receipts-dir requires a clean checkout\n'
        exit 2
      fi
    fi
    init_commit="$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null || echo unknown)"
    init_tree="$(git -C "$ROOT" rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)"
    init_blob="$(git -C "$ROOT" rev-parse --verify 'HEAD:scripts/check.sh' 2>/dev/null || true)"
    [ -n "$init_blob" ] || init_blob="$(git -C "$ROOT" hash-object "$ROOT/scripts/check.sh" 2>/dev/null || echo unknown)"
    run_meta="$(python3 -B "$ROOT/scripts/test_shard_plan.py" receipt-run \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" \
      --commit "$init_commit" --tree "$init_tree" --check-script-blob "$init_blob" \
      --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE")" \
      || { printf 'FAIL check.sh: could not initialize %s/run.json\n' "$CHECK_JOB_RECEIPTS_DIR"; exit 2; }
  fi
  CHECK_COMMIT_HASH="$(printf '%s' "$run_meta" | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["commit"])')"
  CHECK_TREE_HASH="$(printf '%s' "$run_meta" | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["tree"])')"
  CHECK_SCRIPT_BLOB="$(printf '%s' "$run_meta" | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["check_script_blob"])')"
  CHECK_RUN_ID="$(printf '%s' "$run_meta" | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["active_run_id"])')"
  CHECK_FROZEN_ACTIVE=1
  # Ensure `check.sh` itself comes from the frozen commit when HEAD or worktree moved.
  if [ "${CHECK_FROZEN_REEXEC:-}" != "$CHECK_COMMIT_HASH" ] \
    && git -C "$ROOT" cat-file -e "${CHECK_COMMIT_HASH}:scripts/check.sh" 2>/dev/null; then
    running_blob="$(git -C "$ROOT" hash-object "${BASH_SOURCE[0]}" 2>/dev/null || echo "")"
    if [ -n "$running_blob" ] && [ "$running_blob" != "$CHECK_SCRIPT_BLOB" ]; then
      frozen_script="$LOG_DIR/frozen-check.sh"
      git -C "$ROOT" show "${CHECK_COMMIT_HASH}:scripts/check.sh" >"$frozen_script" \
        || { printf 'FAIL check.sh: could not read scripts/check.sh from frozen commit %s\n' "$CHECK_COMMIT_HASH"; exit 2; }
      exec env CHECK_FROZEN_REEXEC="$CHECK_COMMIT_HASH" CHECK_REPO_ROOT="$ROOT" \
        CHECK_LOG_DIR="$LOG_DIR" CHECK_STEP_MANIFEST="$STEP_MANIFEST" \
        CHECK_JOB_RECEIPTS_DIR="$CHECK_JOB_RECEIPTS_DIR" CHECK_FRESH=0 \
        bash "$frozen_script" "${ORIG_ARGS[@]}"
    fi
  fi
  if [ -n "$RERUN_KILLED_JOB" ] && ! python3 -B "$ROOT/scripts/test_shard_plan.py" receipt-killed \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --tree "$CHECK_TREE_HASH" --job-label "$RERUN_KILLED_JOB"; then
    printf 'FAIL check.sh: --rerun-killed %s: no job of that name was killed on commit %s (the listing of a package is test-list.<package>)\n' \
      "$RERUN_KILLED_JOB" "$CHECK_COMMIT_HASH"
    exit 2
  fi
else
  CHECK_COMMIT_HASH="$(git rev-parse --verify HEAD 2>/dev/null || echo unknown)"
  CHECK_TREE_HASH="$(git rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)"
  CHECK_SCRIPT_BLOB="$(git rev-parse --verify 'HEAD:scripts/check.sh' 2>/dev/null || true)"
  if [ -z "$CHECK_SCRIPT_BLOB" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      CHECK_SCRIPT_BLOB="$(sha256sum "$ROOT/scripts/check.sh" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      CHECK_SCRIPT_BLOB="$(shasum -a 256 "$ROOT/scripts/check.sh" | awk '{print $1}')"
    else
      CHECK_SCRIPT_BLOB="unknown"
    fi
  fi
fi
export CHECK_COMMIT_HASH CHECK_TREE_HASH CHECK_TOOLCHAIN CHECK_TARGET_TRIPLE CHECK_SCRIPT_BLOB CHECK_JOB_RECEIPTS_DIR CHECK_RUN_ID CHECK_FROZEN_ACTIVE

hash_file() {
  local f="$1"
  if [ ! -f "$f" ]; then
    printf 'none\n'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | awk '{print $1}'
  else
    printf 'unavailable\n'
  fi
}

extract_worker() {
  local f="$1"
  local w=""
  if [ -f "$f" ]; then
    w="$(sed -n 's/.*Selected worker: \([^ ]*\) at .*/\1/p' "$f" | tail -n 1)"
    if [ -z "$w" ]; then
      w="$(sed -n 's/^\[RCH\] remote \([^ ]*\) (.*/\1/p' "$f" | tail -n 1)"
    fi
    if [ -z "$w" ] && grep -q '^\[RCH\]' "$f"; then w=unassigned; fi
  fi
  printf '%s\n' "${w:-local}"
}

record_step_verdict() {
  local step="$1" status="$2" started="$3" finished="$4" duration="$5" log_file="${6:-}"
  local worker log_digest
  worker="$(extract_worker "$log_file")"
  log_digest="$(hash_file "$log_file")"
  printf '{"step":"%s","status":"%s","tree_hash":"%s","toolchain":"%s","worker":"%s","started":"%s","finished":"%s","duration_secs":%s,"log_digest":"%s"}\n' \
    "$step" "$status" "$CHECK_TREE_HASH" "$CHECK_TOOLCHAIN" "$worker" "$started" "$finished" "${duration:-0}" "$log_digest" \
    >>"$STEP_MANIFEST"
}

try_reuse_step() {
  local label="$1" log_dest="$2"
  [ -n "${CHECK_RESUME_FROM:-}" ] || return 1
  # Admission verified the entire bundle. Recheck the selected bytes at copy
  # time, retain the execution record, and name its immediate source proof.
  python3 -B -c '
import hashlib
import json
import pathlib
import sys

prior, label, destination, manifest = sys.argv[1:]
try:
    root = pathlib.Path(prior)
    records = [json.loads(line) for line in (root / "step-verdicts.jsonl").read_text().splitlines()]
    selected = [record for record in records if record["step"] == label]
    if not selected or selected[0]["status"] != "PASS":
        sys.exit(1)
    if len(selected) != 1 or not destination:
        raise ValueError("ambiguous record or missing destination")
    record = selected[0]
    data = (root / "steps" / (label + ".log")).read_bytes()
    if hashlib.sha256(data).hexdigest() != record["log_digest"]:
        raise ValueError("prior step log changed after admission")
    # Exclusive creation: a failed copy never falls back to executing a job.
    with open(destination, "xb") as output:
        output.write(data)
    record["reused_from"] = {
        "proof": hashlib.sha256((root / "SHA256SUMS").read_bytes()).hexdigest(),
        "step": label,
    }
    with open(manifest, "a") as output:
        output.write(json.dumps(record, separators=(",", ":")) + "\n")
except (OSError, ValueError, KeyError, TypeError) as error:
    print(f"resume {label}: {error}", file=sys.stderr)
    sys.exit(2)
' "$CHECK_RESUME_FROM" "$label" "$log_dest" "$STEP_MANIFEST"
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    gate_pass "$label (reused from verified split-run for tree ${CHECK_TREE_HASH:0:12})"
    return 0
  fi
  [ "$rc" -eq 1 ] || gate_abort_unrun "resume $label — evidence copy failed; command was not retried"
  return 1
}

# RCH can report a Cargo result before it confirms completion or releases source.
rch_completion_unsettled() {
  grep -Eq \
    -e '^RCH_(SCOPED_COMPLETION_UNCONFIRMED|SOURCE_NAMESPACE_CONTROL_UNSETTLED)([[:space:]:]|$)|^\[RCH\] remote .* completion unconfirmed; ownership retained for recovery|remote execution completion is unconfirmed; automatic replay is unsafe' \
    -e '^RCH_EXTERNAL_DEADLINE:[[:alnum:]-]+_DISK_BUDGET:\{.*"reason":"monitor_unavailable".*"started":true([,}])|^\[RCH\] remote .* stopped \[RCH-E330\]: .*; execution cannot be replayed$|Failed to persist acknowledged durable lease terminal state: .*acknowledgement refused' \
    "$1"
}

rch_finished_failure() {
  [ "$1" -ne 0 ] && grep -Eq 'Remote command finished: exit=[1-9][0-9]*([[:space:]]|$)' "$2"
}

# is_rch_offloader_unrun <exit_code> <log_file>
# Returns 0 (UNRUN) when a nonzero exit came from the rch offloader failing to
# run or complete the command on a worker (exit 1/100/101/103 with "SSH command
# timed out", "no admissible workers", "refusing local fallback", "completion
# unconfirmed", etc. and no "Remote command finished" marker), or when somebody
# withdrew the job while it waited for a worker (exit 130 with rch's own line
# "cancelled before remote admission", fa-1hg2). If "Remote command finished"
# is present, the remote command executed and its exit code is a product
# verdict (returns 1 -> FAIL).
is_rch_offloader_unrun() {
  local rc="$1" log="$2"
  [ "$rc" -eq 103 ] && return 0
  if [ -f "$log" ] && grep -Fq 'Remote command finished' "$log"; then
    return 1
  fi
  if [ "$rc" -eq 130 ] && [ -f "$log" ] && grep -Fxq '[RCH] cancelled before remote admission' "$log"; then
    return 0
  fi
  if [ -f "$log" ] && grep -Eq '^\[RCH\] source topology incompatible; no command was executed\. .*RCH_SOURCE_TOPOLOGY_INCOMPATIBLE' "$log"; then
    return 0
  fi
  [ "$rc" -eq 100 ] && return 0
  if [ -f "$log" ] && grep -Eiq '(\[RCH(-E[0-9]+)?\]|rch::).*(SSH command timed out|refusing local fallback|no local fallback|no admissible worker|completion unconfirmed|RCH_SCOPED_COMPLETION_UNCONFIRMED|Connection timed out|Connection refused|Broken pipe)|\[RCH-E[0-9]+\]|SSH command timed out|no admissible workers?|refusing local fallback|completion unconfirmed|RCH_SCOPED_COMPLETION_UNCONFIRMED' "$log"; then
    return 0
  fi
  return 1
}

# check_summary <exit status>: the exit trap's tally hook. local_proof_verify.sh
# binds every proof to one anchored summary: exactly one `ALL GATES GREEN` on a
# green run, and `QUALITY GATE RED` on stdout and stderr on any other exit, an
# early death included. Before this hook no script printed either line, so no
# real proof, green or red, could verify (fa-0hs4.2).
check_summary() {
  if [ "$1" -eq 0 ] && [ "$GATE_FAIL" -eq 0 ] && [ "$GATE_UNRUN" -eq 0 ] && [ "$GATE_PASS" -gt 0 ]; then
    printf 'ALL GATES GREEN\n'
  else
    printf 'QUALITY GATE RED\n'
    printf 'QUALITY GATE RED\n' >&2
  fi
}

# stop_lanes: no lane (run_lanes) starts another job.
LANE_STOP=""
LANE_PIDS=()
# How cargo_build's command ended: a verdict, "refused" by the fleet, "tree-moved",
# or empty when it ran none or its completion is unsettled.
BUILD_OUTCOME=""
# <step>=<outcome> of the single builds that ran in the build lane without a PASS.
LANE_BUILD_OUTCOMES=""
stop_lanes() {
  if [ -n "$LANE_STOP" ]; then printf 'stop\n' >>"$LANE_STOP"; fi
}

# end_lanes: what INT and TERM do before this script exits. The jobs already
# submitted run to their end first: a wrapper left behind would leave its
# completion unsettled, and a lane still at work would write logs that the
# caller already reads. A second signal ends the script at once; the lanes then
# finish their jobs without it and start no other (lane_ends).
end_lanes() {
  local -a pids=("${LANE_PIDS[@]}")
  [ "${#pids[@]}" -gt 0 ] || return 0
  stop_lanes
  LANE_PIDS=()
  printf 'check.sh: stopping once the submitted jobs have ended; a second signal does not wait for them\n' >&2
  wait "${pids[@]}"
}

gate_init "check.sh" check_summary
# Preserve the signal status for the EXIT summary instead of the last command's
# successful status when an unfinished step is interrupted.
trap 'end_lanes; exit 130' INT
trap 'end_lanes; exit 143' TERM
if [ -n "${CHECK_RESUME_FROM:-}" ]; then
  if ! bash "$ROOT/scripts/local_proof_verify.sh" --repository "$ROOT" --for-resume "$CHECK_RESUME_FROM" \
      >"$LOG_DIR/resume-verification.log"; then
    gate_abort_unrun "resume — prior proof verification failed; no steps executed"
  fi
fi

# run_step <label> <command...>
# PASS when the command exits 0; UNRUN when it did not execute; FAIL
# otherwise. stdout+stderr of the step go to its log; only the verdict line
# goes to our stdout.
#
# "Did not execute" is decided conservatively from rch's own signals, never
# from the mere presence of an `[RCH]` line: a remote run that executed and
# failed also logs those, and rch passes the remote command's exit status
# through (observed: `Remote command finished: exit=101` with real rustc
# diagnostics). So:
#   exit 103 (rch refused to offload)                                → UNRUN
#   exit 130 with "[RCH] cancelled before remote admission" (somebody
#   withdrew the job while it waited for a worker)                   → UNRUN
#   "[RCH] … refusing local fallback" or "… completion unconfirmed" (SSH
#   timeout, remote process killed) or exit 100 (network/SSH) with NO
#   "Remote command finished" line (nothing executed)                → UNRUN
#   anything else nonzero, including 101/102 after execution         → FAIL
run_step() {
  local label="$1"; shift
  local log="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.log"
  if try_reuse_step "$label" "$log"; then
    return
  fi
  local use_receipts=0 tsp="" cmd_json="" env_json="" expected_json="" status_json=""
  if job_receipts_enabled; then
    job_receipts_init_defaults
    use_receipts=1
    tsp="$(job_receipts_script)"
    cmd_json="$(json_array_of "$@")"
    env_json="{}"
    expected_json="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.local-expected.json"
    status_json="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.local-status.json"
    python3 -B -c '
import json, sys
out = [{"step": sys.argv[1], "job_label": sys.argv[2], "command": json.loads(sys.argv[3]), "rch_env": json.loads(sys.argv[4])}]
open(sys.argv[5], "w", encoding="utf-8").write(json.dumps(out) + "\n")
' "$label" "$label" "$cmd_json" "$env_json" "$expected_json"
    local -a rid_args=()
    [ -n "${CHECK_RUN_ID:-}" ] && rid_args=(--active-run-id "$CHECK_RUN_ID")
    local pre_rc=0
    read_job_receipts "$tsp" "$status_json" \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
      --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
      --write-log "$log" "${rid_args[@]}" || pre_rc=$?
    if [ "$pre_rc" -eq 3 ]; then
      local r_now r_why
      r_why="$(receipt_reader_stopped "$status_json" "$log")"
      r_now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      record_step_verdict "$label" "UNRUN" "$r_now" "$r_now" 0 "$log"
      gate_unrun "$label — $r_why; log: $log"
      return
    fi
    if [ "$pre_rc" -eq 0 ] || [ "$pre_rc" -eq 1 ]; then
      local r_st r_fin r_dur
      r_st="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["earliest_started"])' "$status_json")"
      r_fin="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["latest_finished"])' "$status_json")"
      r_dur="$(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); j=d["jobs"][sys.argv[2]]; print(int(j.get("duration_secs",0)))' "$status_json" "$label" 2>/dev/null || echo 0)"
      if [ "$pre_rc" -eq 0 ]; then
        record_step_verdict "$label" "PASS" "$r_st" "$r_fin" "$r_dur" "$log"
        gate_pass "$label (reused job receipt)"
        return
      else
        record_step_verdict "$label" "FAIL" "$r_st" "$r_fin" "$r_dur" "$log"
        gate_fail "$label (kept FAIL receipt for commit ${CHECK_COMMIT_HASH:0:12}); log: $log"
        return
      fi
    fi
  fi
  local started t0 finished t1 dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  if ! command -v "$1" >/dev/null 2>&1; then
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "$label" "UNRUN" "$started" "$finished" 0 "$log"
    gate_unrun "$label — $1 is not installed; did not run; log: $log"
    return
  fi
  local moved
  if moved="$(checkout_left_the_frozen_commit)"; then
    local_step_unjudged "$label" "$log" "did not run: the checkout has moved, $moved" "$started" "$started" 0
    return
  fi
  without_this_run "$@" >"$log" 2>&1
  local rc=$?
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1="$(date +%s)"
  dur=$((t1 - t0))
  if moved="$(checkout_left_the_frozen_commit)"; then
    local_step_unjudged "$label" "$log" "exit $rc, but the checkout moved while it ran, $moved" \
      "$started" "$finished" "$dur"
    return
  fi
  if [ "$rc" -eq 0 ]; then
    local lost=""
    if [ "$use_receipts" -eq 1 ] && ! write_job_receipt "$tsp" "$log.receipt-err" \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$label" \
        --status PASS --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
        --command-json "$cmd_json" --rch-env-json "$env_json" \
        --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
        --target-triple "$CHECK_TARGET_TRIPLE" --started "$started" --finished "$finished" \
        --duration-secs "$dur" --exit-code "$rc" --log-file "$log" \
        --run-id "${CHECK_RUN_ID:-}" >/dev/null; then
      lost=" ($(receipt_not_kept PASS "$label" "$log.receipt-err" "$log"))"
    fi
    record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
    gate_pass "$label$lost"
    return
  fi
  if is_rch_offloader_unrun "$rc" "$log"; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — the rch offloader did not run the command (exit $rc: refused, no admissible worker, SSH timeout, or lost the worker before completion; retryable, not a product verdict); log: $log"
  else
    if [ "$use_receipts" -eq 1 ] && ! write_job_receipt "$tsp" "$log.receipt-err" \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$label" \
        --status FAIL --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
        --command-json "$cmd_json" --rch-env-json "$env_json" \
        --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
        --target-triple "$CHECK_TARGET_TRIPLE" --started "$started" --finished "$finished" \
        --duration-secs "$dur" --exit-code "$rc" --log-file "$log" \
        --run-id "${CHECK_RUN_ID:-}" >/dev/null; then
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
      gate_fail "$label (exit $rc; $(receipt_not_kept FAIL "$label" "$log.receipt-err" "$log")); log: $log"
      gate_verdict
      exit $?
    fi
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (exit $rc); log: $log"
    gate_diag "---- $label: last 40 lines of $log"
    tail -n 40 "$log" >&2
  fi
}

# ---- Per-job receipt helpers (bead fa-r8zg.52) -----------------------------
# Every remote job runs against the frozen commit stored in `run.json` via
# `--base <commit> --clean-overlay --no-overlay` whenever available so edits
# by other agents cannot contaminate a receipt for the clean tree. If a job
# cannot be sent with `--base`, HEAD and `git status --porcelain --untracked-files=all`
# are compared before and after; any change leaves no receipt and ends the visit.
CHECK_CONSECUTIVE_REFUSAL_LIMIT="${CHECK_CONSECUTIVE_REFUSAL_LIMIT:-3}"

is_killed_exit_or_log() {
  local rc="$1" log="$2"
  [ "$rc" -eq 137 ] && return 0
  [ -f "$log" ] || return 1
  grep -Fiq 'No space left on device' "$log" || return 1
  # Only counts as KILLED if 'No space left on device' appears outside failed-test stdout blocks.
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

# what_the_kill_hid <step> <log>: what the log of a killed job already shows wrong, as
# "its log shows failed tests: a, b", or nothing (fa-eudr). The job stays KILLED, as its
# exit says; but its FAIL line, --rerun-killed and the verdict note name these.
what_the_kill_hid() {
  python3 -B "$(job_receipts_script)" kill-shows --step "$1" --log-file "$2" \
    || printf 'what its log shows could not be read\n'
}

# kept_kill_shows <job>: what the logs of <job>'s kept kills already show wrong, from
# $status_json, as "its log shows failed tests: a, b", or nothing (fa-eudr).
kept_kill_shows() {
  python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["jobs"].get(sys.argv[2],{}).get("kill_shows",""))' "$status_json" "$1" \
    || printf 'what the logs of its kills show could not be read\n'
}

# say_what_the_kill_hid <job>: before --rerun-killed submits <job> again, what the logs of
# its open kills already show wrong (fa-eudr); nothing when they show nothing. A verdict
# note over the run that repeats it names them again, beside the reason.
say_what_the_kill_hid() {
  local hid
  hid="$(kept_kill_shows "$1")"
  [ -z "$hid" ] \
    || printf '==== --rerun-killed %s repeats a killed job: %s (a verdict note over this run names them beside the reason)\n' "$1" "$hid"
}

job_receipts_init_defaults() {
  CHECK_COMMIT_HASH="${CHECK_COMMIT_HASH:-$(git -C "${ROOT:-.}" rev-parse --verify HEAD 2>/dev/null || echo unknown)}"
  CHECK_TREE_HASH="${CHECK_TREE_HASH:-$(git -C "${ROOT:-.}" rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)}"
  CHECK_TOOLCHAIN="${CHECK_TOOLCHAIN:-$(rustc --version 2>/dev/null || echo unavailable)}"
  CHECK_TARGET_TRIPLE="${CHECK_TARGET_TRIPLE:-$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' | head -n 1 || true)}"
  CHECK_TARGET_TRIPLE="${CHECK_TARGET_TRIPLE:-unknown}"
  if [ -z "${CHECK_SCRIPT_BLOB:-}" ]; then
    CHECK_SCRIPT_BLOB="$(git -C "${ROOT:-.}" rev-parse --verify 'HEAD:scripts/check.sh' 2>/dev/null || echo unknown)"
  fi
  CHECK_RUN_ID="${CHECK_RUN_ID:-}"
  CHECK_FRESH="${CHECK_FRESH:-${FRESH:-0}}"
  CHECK_CONSECUTIVE_REFUSAL_LIMIT="${CHECK_CONSECUTIVE_REFUSAL_LIMIT:-3}"
  CHECK_TEST_ATTEMPTS="${CHECK_TEST_ATTEMPTS:-3}"
}

job_receipts_script() {
  if [ -n "${ROOT:-}" ] && [ -f "$ROOT/scripts/test_shard_plan.py" ]; then
    printf '%s/scripts/test_shard_plan.py\n' "$ROOT"
  elif [ -n "${SOURCE_ROOT:-}" ] && [ -f "$SOURCE_ROOT/scripts/test_shard_plan.py" ]; then
    printf '%s/scripts/test_shard_plan.py\n' "$SOURCE_ROOT"
  else
    printf '%s/scripts/test_shard_plan.py\n' "${ROOT:-.}"
  fi
}

job_receipts_enabled() {
  [ -n "${CHECK_JOB_RECEIPTS_DIR:-}" ] \
    && command -v python3 >/dev/null 2>&1 \
    && [ -f "$(job_receipts_script)" ]
}

# This visit's own mark in the record of lost receipts (`lost_receipts_file`): new on every
# start of check.sh, so a loss of this visit is told apart from one of an earlier visit.
CHECK_VISIT_TOKEN="$(python3 -B -c 'import uuid; print(uuid.uuid4().hex)' 2>/dev/null || true)"
export CHECK_VISIT_TOKEN

# The record of the FAIL and KILLED receipts that a visit could not keep (fa-ep5k), one line
# each: visit mark, status, job, time, the writer's last error, tab-separated. It sits in the
# receipts folder beside run.json, so it lasts as long as the folder does.
lost_receipts_file() {
  printf '%s/lost-receipts.txt' "$CHECK_JOB_RECEIPTS_DIR"
}

# Read a step's kept job receipts: `read_job_receipts <reader> <status_json> <receipt-status
# options>...`. The merged status goes to <status_json> and the reader's stderr to
# <status_json>.err. Returns 0 for a kept PASS, 1 for a kept FAIL or KILLED and 2 for no
# complete set of receipts, but only when the status file is whole and its status agrees
# with the exit code. Anything else means the reader stopped on an error of its own (a
# missing import, an option it does not know, a file it cannot read): 3. A stopped reader
# says nothing about the receipts, so the caller reports UNRUN and runs no job in their
# place: a kept FAIL is never hidden behind the crash (fa-unej). A damaged receipt (one
# that cannot be parsed, was edited or lost its log) may have held a FAIL, so without a
# kept FAIL it is 3 as well, and the damage is listed in <status_json>.damaged (fa-ep5k).
# So is a FAIL or KILLED that an earlier visit could not keep: the job left no receipt, and
# run again it could pass, so no later visit judges or runs anything from this folder. Those
# losses, or why their record cannot be read, are listed in <status_json>.lost (fa-ep5k).
read_job_receipts() {
  local tsp="$1" status_json="$2"
  shift 2
  local rc=0 lost_file
  : >"$status_json.damaged"
  : >"$status_json.lost"
  lost_file="$(lost_receipts_file)"
  if [ -e "$lost_file" ] || [ -L "$lost_file" ]; then
    # Without a mark of its own a visit cannot tell its losses apart, so it takes them all.
    # A record that is no readable file (a directory, a dangling link) counts as unread:
    # GNU awk skips a directory with a warning and exits 0.
    if [ ! -f "$lost_file" ] || [ ! -r "$lost_file" ]; then
      printf 'unreadable\t-\t-\t-\tit is no readable file\n' >"$status_json.lost"
    elif ! awk -F '\t' -v visit="${CHECK_VISIT_TOKEN:-}" 'visit == "" || $1 != visit' "$lost_file" \
      >"$status_json.lost" 2>"$status_json.lost.err"; then
      printf 'unreadable\t-\t-\t-\t%s\n' \
        "$(tail -n 1 "$status_json.lost.err" 2>/dev/null | tr '\t' ' ')" >"$status_json.lost"
    fi
    [ ! -s "$status_json.lost" ] || return 3
  fi
  python3 -B "$tsp" receipt-status "$@" >"$status_json" 2>"$status_json.err" || rc=$?
  python3 -B -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        d = json.load(fh)
    status = d["status"]
    for key in ("jobs", "passed_jobs", "failed_jobs", "killed_jobs", "missing_jobs",
                "earliest_started", "latest_finished", "progress_line"):
        d[key]
    damaged = d["damaged_receipts"]
    if not isinstance(damaged, list):
        sys.exit(1)
except Exception:
    sys.exit(1)
agrees = {"0": status == "PASS", "1": status == "FAIL", "2": status not in ("PASS", "FAIL")}
if not agrees.get(sys.argv[2], False):
    sys.exit(1)
if sys.argv[2] == "2" and damaged:
    with open(sys.argv[3], "w", encoding="utf-8") as fh:
        fh.write("".join(f"{line}\n" for line in damaged))
' "$status_json" "$rc" "$status_json.damaged" 2>/dev/null || return 3
  [ ! -s "$status_json.damaged" ] || return 3
  return "$rc"
}

# Receipts that could not be judged (`receipt_reader_stopped <status_json> <log>`), because
# the reader stopped or a receipt is damaged: appends the reader's error output or the
# damage to the step log and prints the UNRUN text, its last line and the file that holds
# all of it.
receipt_reader_stopped() {
  local status_json="$1" log="$2" last count
  if [ -s "$status_json.lost" ]; then
    {
      printf '==== FAIL and KILLED receipts that an earlier visit could not keep (%s):\n' "$(lost_receipts_file)"
      cat "$status_json.lost"
    } >>"$log"
    count="$(wc -l <"$status_json.lost" | tr -d ' ')"
    local l_visit l_status l_job l_time l_error
    IFS=$'\t' read -r l_visit l_status l_job l_time l_error <"$status_json.lost"
    if [ "$l_visit" = unreadable ]; then
      printf 'the record of lost FAIL and KILLED receipts in this receipts folder could not be read (%s; %s), so no receipt is judged and no job is run; start over with a new --receipts-dir' \
        "$l_error" "$(lost_receipts_file)"
    else
      printf 'the %s receipt of %s was not kept on an earlier visit (%s: %s; %s in all, listed in %s): no later visit can see what it showed, so no receipt is judged and no job is run; start over with a new --receipts-dir' \
        "$l_status" "$l_job" "$l_time" "$l_error" "$count" "$(lost_receipts_file)"
    fi
    return
  fi
  if [ -s "$status_json.damaged" ]; then
    {
      printf '==== damaged job receipts, not taken for missing ones (%s):\n' "$status_json.damaged"
      cat "$status_json.damaged"
    } >>"$log"
    last="$(head -n 1 "$status_json.damaged")"
    count="$(wc -l <"$status_json.damaged" | tr -d ' ')"
    printf 'a kept job receipt is damaged (%s of them; first: %s); it may have held a FAIL, so it is not taken for a missing one and no job is run in its place; all of them: %s; start over with a new --receipts-dir' \
      "$count" "$last" "$status_json.damaged"
    return
  fi
  {
    printf '==== the job receipt reader stopped; its error output (%s):\n' "$status_json.err"
    cat "$status_json.err" 2>/dev/null
  } >>"$log"
  last="$(tail -n 1 "$status_json.err" 2>/dev/null)"
  printf 'the job receipt reader stopped (%s), so no receipt was judged and no job ran in their place; error: %s' \
    "${last:-no error text}" "$status_json.err"
}

# Keep one job receipt (`write_job_receipt <writer> <err file> <receipt-write options>...`):
# the writer's error output goes to <err file>, and its exit code is returned, so that a
# receipt that was not kept is named (fa-ep5k). The writer's stdout is left on stdout.
write_job_receipt() {
  local tsp="$1" err="$2"
  shift 2
  python3 -B "$tsp" receipt-write "$@" 2>"$err"
}

# A receipt that was not kept (`receipt_not_kept <status> <job> <err file> <log>`): appends the
# writer's error output to <log> and prints what was lost, the writer's last error line and
# the file that holds all of it. A PASS is run again by the next visit. A lost FAIL or KILLED
# would let a later visit run the job again and pass it, so its caller ends the visit, and
# it is written to the record of lost receipts, which stops every later visit of the folder
# (read_job_receipts). If even that line cannot be written, the text says not to use the
# folder again.
receipt_not_kept() {
  local status="$1" job="$2" err="$3" log="$4" last
  {
    printf '==== the %s receipt of job %s was not kept; the writer'"'"'s error output (%s):\n' "$status" "$job" "$err"
    cat "$err" 2>/dev/null
  } >>"$log"
  last="$(tail -n 1 "$err" 2>/dev/null)"
  if [ "$status" = PASS ]; then
    printf 'the PASS receipt of %s was not kept (%s; %s), so the next visit runs it again' \
      "$job" "${last:-no error text}" "$err"
    return
  fi
  local lost_file noted
  lost_file="$(lost_receipts_file)"
  # The folder may not exist yet when the first visit loses its first receipt.
  if { mkdir -p "$CHECK_JOB_RECEIPTS_DIR" && printf '%s\t%s\t%s\t%s\t%s\n' "${CHECK_VISIT_TOKEN:-unmarked}" "$status" "$job" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(printf '%s' "${last:-no error text}" | tr '\t\n' '  ')" \
    >>"$lost_file"; } 2>"$err.record"; then
    noted="the loss is recorded in $lost_file, so no later visit of this receipts folder judges or runs anything"
  else
    noted="the loss could not be recorded in $lost_file either ($(tail -n 1 "$err.record" 2>/dev/null)), so do not use this receipts folder again"
  fi
  printf 'the %s receipt of %s was not kept (%s; %s): a later visit could not see the %s, so this visit ends here; %s' \
    "$status" "$job" "${last:-no error text}" "$err" "$status" "$noted"
}

# Print the frozen commit to pass to `rch exec --base <commit> --clean-overlay --no-overlay`,
# reading from `run.json` (CHECK_COMMIT_HASH) rather than HEAD when frozen.
# Only active when receipts are enabled (`--receipts-dir` / `CHECK_JOB_RECEIPTS_DIR`), so
# omitting the receipt directory preserves single-visit behavior unchanged.
frozen_source_commit() {
  [ "${CHECK_NO_FROZEN_OVERLAY:-0}" = "1" ] && return 1
  job_receipts_enabled || return 1
  local repo="${ROOT:-${SOURCE_ROOT:-}}"
  [ -n "$repo" ] || return 1
  if [ -n "${CHECK_COMMIT_HASH:-}" ] && [[ "${CHECK_COMMIT_HASH}" =~ ^[0-9a-f]{40}$ ]]; then
    if git -C "$repo" cat-file -e "${CHECK_COMMIT_HASH}^{commit}" 2>/dev/null; then
      printf '%s\n' "$CHECK_COMMIT_HASH"
      return 0
    fi
  fi
  git -C "$repo" rev-parse --verify HEAD 2>/dev/null
}

# Capture HEAD + full porcelain status (including untracked files) for the
# non-overlay tree-stability fallback check.
worktree_snapshot() {
  local repo="${ROOT:-${SOURCE_ROOT:-.}}"
  local head status
  head="$(git -C "$repo" rev-parse --verify HEAD 2>/dev/null || echo nogit)"
  status="$(git -C "$repo" status --porcelain=v1 --untracked-files=all 2>/dev/null || echo nostatus)"
  printf '%s\n%s\n' "$head" "$status"
}

# How the checkout differs from the frozen commit, in a few words. Prints nothing and
# returns 1 when it does not differ, or when this run has frozen no commit (fa-69s2).
checkout_left_the_frozen_commit() {
  [ "${CHECK_FROZEN_ACTIVE:-0}" = 1 ] || return 1
  local repo="${ROOT:-${SOURCE_ROOT:-.}}" head status
  if ! head="$(git -C "$repo" rev-parse --verify HEAD 2>/dev/null)"; then
    printf 'its HEAD cannot be read'
    return 0
  fi
  if [ "$head" != "$CHECK_COMMIT_HASH" ]; then
    printf 'its HEAD is %s' "${head:0:12}"
    return 0
  fi
  if ! status="$(git --no-optional-locks -C "$repo" status --porcelain=v1 --untracked-files=all 2>/dev/null)"; then
    printf 'its git status cannot be read'
    return 0
  fi
  [ -n "$status" ] || return 1
  printf '%s changed or untracked files, first: %s' \
    "$(grep -c '' <<<"$status")" "$(head -n 1 <<<"$status" | cut -c4-)"
}

# A local step runs on the checkout, but its result is filed under the frozen commit. When
# the two differ, before the step or after it, the step is UNRUN and keeps no receipt, so a
# later visit judges it again (fa-69s2):
# `local_step_unjudged <label> <log> <why> <started> <finished> <secs>`.
local_step_unjudged() {
  local label="$1" log="$2" why="$3 (the frozen commit is ${CHECK_COMMIT_HASH:0:12})"
  printf '==== not judged: %s\n' "$why" >>"$log"
  record_step_verdict "$label" "UNRUN" "$4" "$5" "$6" "$log"
  gate_unrun "$label — $why; no receipt is kept; log: $log"
}

# Runs a local step's command without the variables that describe this run (fa-rdt0).
# Several steps are tests that start check.sh or local_proof.sh again; with these variables
# they emptied this run's step manifest and took its receipts folder for their own.
without_this_run() {
  (
    unset CHECK_LOG_DIR CHECK_STEP_MANIFEST CHECK_JOB_RECEIPTS_DIR FA_JOB_RECEIPTS_DIR \
      CHECK_COMMIT_HASH CHECK_TREE_HASH CHECK_TOOLCHAIN CHECK_TARGET_TRIPLE CHECK_SCRIPT_BLOB \
      CHECK_RUN_ID CHECK_FROZEN_ACTIVE CHECK_FROZEN_REEXEC CHECK_REPO_ROOT CHECK_VISIT_TOKEN \
      CHECK_FRESH CHECK_RERUN_KILLED_JOB CHECK_RERUN_KILLED_REASON CHECK_RESUME_FROM
    "$@"
  )
}

# Encode shell argv as a JSON array on stdout.
json_array_of() {
  python3 -B -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@"
}

# Encode KEY=VALUE pairs as a canonical JSON object on stdout.
json_env_of() {
  python3 -B -c '
import json, sys
out = {}
for item in sys.argv[1:]:
    if "=" in item:
        k, v = item.split("=", 1)
        out[k] = v
print(json.dumps(out, sort_keys=True))
' "$@"
}

# cargo_build <label> <subcommand> <args...>
# Every compiling cargo step goes through rch explicitly and only through
# rch (suite rule: builds are offloaded; a bare `cargo` in a non-login shell
# resolves to rustup's binary and would build on this box). No local lane:
# without rch the step is UNRUN, never a local build. CHECK_JOBS bounds -j.
#
# Since fa-czx: an exit-0 compiling step is PASS only when its log ALSO
# contains `Remote command finished: exit=0` and a step-specific completion
# marker (`Finished` for check/clippy; `: test$` for test-list; `>= 1`
# `test result: ok.` line with a positive passed count for test steps).
# Missing markers classify as UNRUN (retryable), never PASS.
# Since fa-r8zg.52: each compiling step runs against the frozen commit,
# retries offloader refusals up to CHECK_TEST_ATTEMPTS, and keeps a durable
# per-job receipt so later visits skip already-finished steps.
CHECK_JOBS="${CHECK_JOBS:-2}"
# CHECK_TEST_WORKERS="<worker> <worker>...": the test jobs and test listings are
# dealt to these workers, which run side by side, each its own share in order.
# So no worker has to hold the whole test pool (about 62 GB on 2026-10-29, more
# than any worker kept free; rch drops slots near 15 GB free). An entry can be
# a comma list, one lane that rch places on any worker of that list. A repeated
# entry counts once. With kept receipts one more lane runs the single builds
# beside them (builds_have_a_lane). Unset, every rch step uses $RCH_WORKER, one
# after another.
CHECK_TEST_WORKERS="$(tr -s '[:space:]' '\n' <<<"${CHECK_TEST_WORKERS:-}" | awk 'NF && !seen[$0]++' | paste -sd ' ' -)"
# CHECK_TEST_CONFIG: cargo `--config` arguments shared by every compiling
# step, test job and test listing, so their dependency artifacts agree.
# By default they build without debuginfo. This changes symbols, not debug
# assertions, overflow checks, optimization or the selected targets/tests.
# Under the profile's line-tables-only, 494 of
# the 731 MB of fa-cli's `cli` test binary is DWARF; without debuginfo it is
# 238 MB. fa-cli's ~45 integration-test binaries made one worker's half of
# the test pool 49 GB on 2026-10-30, and that worker ran out of slots
# (fa-0hs4.2). A failing test still names its file and line, because the
# panic's Location is compiled in; only backtrace frames lose theirs. Set
# CHECK_TEST_CONFIG="" to use the developer profile throughout unchanged.
read -r -a CHECK_TEST_CONFIG_ARGS <<<"${CHECK_TEST_CONFIG---config profile.dev.debug=false --config profile.test.debug=false}"
# The test jobs and listings also start each test binary through a script that
# marks where its output begins and ends (order_test_log in
# scripts/test_shard_plan.py). The target is the workers'; binaries built for
# another one run unmarked, and an unmarked job never passes.
CHECK_TEST_RUN_ARGS=(--config "target.x86_64-unknown-linux-gnu.runner='scripts/lib/mark_test_binary.sh'"
  "${CHECK_TEST_CONFIG_ARGS[@]}")
# RCH emits the required remote exit receipt at INFO. Keep quiet caller
# filters for other targets and scope the override to the offloader.
CHECK_RCH_LOG="${RUST_LOG:-info},rch::hook::transfer_orchestration=info"
cargo_build() {
  local label="$1" sub="$2"; shift 2
  local log="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.log"
  BUILD_OUTCOME=""
  if try_reuse_step "$label" "$log"; then
    return
  fi
  job_receipts_init_defaults
  local started t0 finished t1 dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  if ! command -v rch >/dev/null 2>&1; then
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "$label" "UNRUN" "$started" "$finished" 0 "$log"
    gate_unrun "$label — rch is not installed; compiling steps go through rch (AGENTS.md); log: $log"
    return
  fi

  local -a source_args=() cmd_line=() env_pairs=()
  local frozen_commit="" snap_before="" snap_after=""
  if frozen_commit="$(frozen_source_commit)"; then
    source_args=(--base "$frozen_commit" --clean-overlay --no-overlay)
  fi
  cmd_line=(rch exec "${source_args[@]}" -- cargo "$sub" -j "$CHECK_JOBS" "${CHECK_TEST_CONFIG_ARGS[@]}" "$@")
  env_pairs=(
    "CARGO_TERM_COLOR=${CARGO_TERM_COLOR:-never}"
    "RCH_QUEUE_WHEN_BUSY=1"
    "RCH_REQUIRE_REMOTE=1"
  )
  [ -n "${RCH_WORKER:-}" ] && env_pairs+=("RCH_WORKER=${RCH_WORKER}")

  local use_receipts=0 tsp="" expected_json="" status_json="" cmd_json="" env_json=""
  local visit_num=1 visit_started="$started"
  if job_receipts_enabled; then
    use_receipts=1
    tsp="$(job_receipts_script)"
    cmd_json="$(json_array_of "${cmd_line[@]}")"
    env_json="$(json_env_of "${env_pairs[@]}")"
    expected_json="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.expected-job.json"
    python3 -B -c '
import json, sys
out = [{"step": sys.argv[1], "job_label": sys.argv[2], "command": json.loads(sys.argv[3]), "rch_env": json.loads(sys.argv[4])}]
open(sys.argv[5], "w", encoding="utf-8").write(json.dumps(out) + "\n")
' "$label" "$label" "$cmd_json" "$env_json" "$expected_json"
    visit_num="$(python3 -B "$tsp" receipt-cursor \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --tree "$CHECK_TREE_HASH" --step "$label" --bump-visit \
      | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["visit"])')"
    status_json="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.receipt-status.json"
    local -a rid_args=()
    [ -n "${CHECK_RUN_ID:-}" ] && rid_args=(--active-run-id "$CHECK_RUN_ID")
    local pre_rc=0
    read_job_receipts "$tsp" "$status_json" \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
      --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
      --write-log "$log" "${rid_args[@]}" || pre_rc=$?
    # Before --fresh and --rerun-killed are weighed: both need the kept receipts read.
    if [ "$pre_rc" -eq 3 ]; then
      local r_why
      r_why="$(receipt_reader_stopped "$status_json" "$log")"
      finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      dur=$(($(date +%s) - t0))
      record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
      gate_unrun "$label — $r_why; log: $log"
      return
    fi
    local rerun_this=0
    local -a rerun_killed_digests=()
    if [ -n "${CHECK_RERUN_KILLED_JOB:-}" ] && [ "${CHECK_RERUN_KILLED_JOB}" = "$label" ]; then
      local cur_job_status
      cur_job_status="$(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["jobs"].get(sys.argv[2],{}).get("status",""))' "$status_json" "$label" 2>/dev/null || echo "")"
      if [ "$cur_job_status" = "KILLED" ]; then
        while IFS= read -r kd; do
          [ -n "$kd" ] && rerun_killed_digests+=("$kd")
        done < <(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d["jobs"].get(sys.argv[2],{}).get("killed_digests",[])))' "$status_json" "$label")
        say_what_the_kill_hid "$label"
        rerun_this=1
      elif [ "$cur_job_status" = "FAIL" ]; then
        finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        dur=$(($(date +%s) - t0))
        record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
        gate_fail "$label — cannot --rerun-killed a FAIL job; only KILLED jobs may be repeated on the same commit; log: $log"
        return
      fi
    fi
    if [ "$rerun_this" -eq 0 ] && [ "${CHECK_FRESH:-0}" != "1" ]; then
      if [ "$pre_rc" -eq 0 ]; then
        local r_st r_fin
        r_st="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["earliest_started"])' "$status_json")"
        r_fin="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["latest_finished"])' "$status_json")"
        [ "$r_st" = "none" ] && r_st="$started"
        [ "$r_fin" = "none" ] && r_fin="$started"
        dur=$(($(date +%s) - t0))
        record_step_verdict "$label" "PASS" "$r_st" "$r_fin" "$dur" "$log"
        gate_pass "$label (reused job receipt)"
        return
      elif [ "$pre_rc" -eq 1 ]; then
        local r_st r_fin
        r_st="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["earliest_started"])' "$status_json")"
        r_fin="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["latest_finished"])' "$status_json")"
        [ "$r_st" = "none" ] && r_st="$started"
        [ "$r_fin" = "none" ] && r_fin="$started"
        dur=$(($(date +%s) - t0))
        local r_hid
        r_hid="$(kept_kill_shows "$label")"
        record_step_verdict "$label" "FAIL" "$r_st" "$r_fin" "$dur" "$log"
        gate_fail "$label (kept FAIL/KILLED job receipt on commit ${CHECK_COMMIT_HASH:0:12}${r_hid:+; $r_hid}; never retried automatically); log: $log"
        return
      fi
    fi
    # It ran in the build lane and left no receipt: the lane's outcome stands. Run again
    # here, it could pass after failing there. Reading the receipts emptied its log.
    local lane_outcome
    for lane_outcome in $LANE_BUILD_OUTCOMES; do
      [ "${lane_outcome%%=*}" = "$label" ] || continue
      lane_outcome="${lane_outcome#*=}"
      cp "$LOG_DIR/test-jobs/lane-build.$label.log" "$log" \
        || gate_diag "$label: the log of its run beside the test jobs was not kept"
      finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      dur=$(($(date +%s) - t0))
      # A kill with no receipt to carry it names here what its log already shows (fa-eudr).
      local l_hid=""
      case "$lane_outcome" in
        KILLED|receipt-lost-KILLED) l_hid="$(what_the_kill_hid "$label" "$log")" ;;
      esac
      if [ "$lane_outcome" = "UNRUN" ]; then
        record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
        gate_unrun "$label — ran beside the test jobs, but its log lacks a completion marker; log: $log"
      elif [ "${lane_outcome#receipt-lost-}" != "$lane_outcome" ]; then
        # Its log already holds the writer's error output, so nothing is appended to it.
        record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
        gate_fail "$label — ended ${lane_outcome#receipt-lost-} beside the test jobs${l_hid:+ ($l_hid)}; $(receipt_not_kept "${lane_outcome#receipt-lost-}" "$label" "$log.receipt-err" /dev/null); log: $log"
      else
        record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
        gate_fail "$label — ended $lane_outcome beside the test jobs${l_hid:+ ($l_hid)}, and no receipt of it could be read; log: $log"
      fi
      return
    done
  fi

  local attempt=0 rc=0 unsettled=0 tree_moved=0
  local max_attempts="${CHECK_TEST_ATTEMPTS:-3}"
  # When receipts are disabled (e.g. unit harness without CHECK_JOB_RECEIPTS_DIR),
  # preserve single-shot cargo_build behavior for check_classify.sh unit probes.
  [ "$use_receipts" -eq 0 ] && max_attempts=1
  while :; do
    attempt=$((attempt + 1))
    [ -z "$frozen_commit" ] && snap_before="$(worktree_snapshot)"
    RUST_LOG="$CHECK_RCH_LOG" RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
      rch exec "${source_args[@]}" -- cargo "$sub" -j "$CHECK_JOBS" "${CHECK_TEST_CONFIG_ARGS[@]}" "$@" >"$log" 2>&1
    rc=$?
    if rch_completion_unsettled "$log"; then
      unsettled=1
      break
    fi
    if [ -z "$frozen_commit" ]; then
      snap_after="$(worktree_snapshot)"
      if [ "$snap_before" != "$snap_after" ]; then
        tree_moved=1
        break
      fi
    fi
    if [ "$rc" -ne 0 ] && is_rch_offloader_unrun "$rc" "$log" && [ "$attempt" -lt "$max_attempts" ] \
      && { [ -z "$LANE_STOP" ] || ! lane_ends; }; then
      continue
    fi
    break
  done
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1="$(date +%s)"
  dur=$((t1 - t0))

  if [ "$unsettled" -eq 1 ]; then
    if rch_finished_failure "$rc" "$log"; then
      local unsettled_st="FAIL" u_lost="" u_hid=""
      if is_killed_exit_or_log "$rc" "$log"; then
        unsettled_st="KILLED"
        u_hid="$(what_the_kill_hid "$label" "$log")"
      fi
      if [ "$use_receipts" -eq 1 ] && ! write_job_receipt "$tsp" "$log.receipt-err" \
          --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$label" \
          --status "$unsettled_st" --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
          --command-json "$cmd_json" --rch-env-json "$env_json" \
          --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
          --target-triple "$CHECK_TARGET_TRIPLE" --started "$started" --finished "$finished" \
          --duration-secs "$dur" --exit-code "$rc" --log-file "$log" \
          --visit "$visit_num" --attempt "$attempt" --run-id "${CHECK_RUN_ID:-}" >/dev/null; then
        u_lost="; $(receipt_not_kept "$unsettled_st" "$label" "$log.receipt-err" "$log")"
      fi
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
      gate_fail "$label — remote command failed (exit $rc)${u_hid:+; $u_hid}; recover the existing RCH wrapper before retrying$u_lost; log: $log"
    else
      record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
      gate_unrun "$label — remote completion or source release is unconfirmed; recover the existing RCH wrapper before retrying; log: $log"
    fi
    gate_verdict
    exit $?
  fi
  if [ "$tree_moved" -eq 1 ]; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — working tree changed during non-overlay execution; no receipt recorded and visit ended; log: $log"
    BUILD_OUTCOME="tree-moved"
    gate_verdict
    exit $?
  fi

  local step_verdict="" fail_msg="" unrun_msg="" pass_lost=""
  if [ "$rc" -eq 0 ]; then
    if ! grep -Fq 'Remote command finished: exit=0' "$log"; then
      step_verdict="UNRUN"
      unrun_msg="$label — exit 0 without 'Remote command finished: exit=0' completion marker; log: $log"
    else
      case "$sub" in
        check|clippy)
          if ! grep -Eq '^[[:space:]]*Finished ' "$log"; then
            step_verdict="UNRUN"
            unrun_msg="$label — exit 0 without cargo 'Finished' completion marker; log: $log"
          fi
          ;;
        test)
          local passed_total
          passed_total="$(awk '/^test result: ok\./ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
          if ! grep -Eq '^test result: ok\. ' "$log" || [ "${passed_total:-0}" -le 0 ]; then
            step_verdict="UNRUN"
            unrun_msg="$label — exit 0 without a positive 'test result: ok. N passed' completion marker (passed=${passed_total:-0}); log: $log"
          fi
          ;;
      esac
      [ -z "$step_verdict" ] && step_verdict="PASS"
    fi
  elif is_rch_offloader_unrun "$rc" "$log"; then
    step_verdict="UNRUN"
    BUILD_OUTCOME="refused"
    unrun_msg="$label — the rch offloader did not run the command (exit $rc: refused, no admissible worker, SSH timeout, or lost the worker before completion; retryable, not a product verdict); log: $log"
  elif is_killed_exit_or_log "$rc" "$log"; then
    step_verdict="KILLED"
    local kill_hid
    kill_hid="$(what_the_kill_hid "$label" "$log")"
    fail_msg="$label killed (exit $rc or out of disk space${kill_hid:+; $kill_hid}; repeat only via --rerun-killed $label --reason <text>); log: $log"
  else
    step_verdict="FAIL"
    fail_msg="$label (exit $rc); log: $log"
  fi
  [ -n "$BUILD_OUTCOME" ] || BUILD_OUTCOME="$step_verdict"

  if [ "$use_receipts" -eq 1 ] && { [ "$step_verdict" = "PASS" ] || [ "$step_verdict" = "FAIL" ] || [ "$step_verdict" = "KILLED" ]; }; then
    local -a rk_args=()
    if [ "$step_verdict" = "PASS" ] && [ "${rerun_this:-0}" -eq 1 ] && [ "${#rerun_killed_digests[@]}" -gt 0 ]; then
      local kd
      for kd in "${rerun_killed_digests[@]}"; do
        rk_args+=(--repeats-killed "$kd")
      done
      rk_args+=(--rerun-reason "${CHECK_RERUN_KILLED_REASON}")
    fi
    if ! write_job_receipt "$tsp" "$log.receipt-err" \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$label" \
        --status "$step_verdict" --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
        --command-json "$cmd_json" --rch-env-json "$env_json" \
        --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
        --target-triple "$CHECK_TARGET_TRIPLE" --started "$started" --finished "$finished" \
        --duration-secs "$dur" --exit-code "$rc" --log-file "$log" \
        --visit "$visit_num" --attempt "$attempt" --run-id "${CHECK_RUN_ID:-}" "${rk_args[@]}" >/dev/null; then
      if [ "$step_verdict" = "PASS" ]; then
        pass_lost=" ($(receipt_not_kept PASS "$label" "$log.receipt-err" "$log"))"
      else
        # The run failed, so the step fails; but no later visit could see it.
        record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
        gate_fail "${fail_msg%; log: *}; $(receipt_not_kept "$step_verdict" "$label" "$log.receipt-err" "$log"); log: $log"
        BUILD_OUTCOME="receipt-lost-$step_verdict"
        gate_verdict
        exit $?
      fi
    fi
    if [ "$step_verdict" = "PASS" ]; then
      local -a post_rid_args=()
      [ -n "${CHECK_RUN_ID:-}" ] && post_rid_args=(--active-run-id "$CHECK_RUN_ID")
      local post_rc=0
      read_job_receipts "$tsp" "$status_json" \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
        --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
        --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
        "${post_rid_args[@]}" || post_rc=$?
      if [ "$post_rc" -eq 1 ]; then
        step_verdict="FAIL"
        fail_msg="$label — run passed, but a kept FAIL/KILLED receipt still governs commit ${CHECK_COMMIT_HASH:0:12}; log: $log"
      elif [ "$post_rc" -eq 3 ]; then
        # The run passed, but whether a kept FAIL still governs the commit is unknown.
        step_verdict="UNRUN"
        unrun_msg="$label — run passed, but $(receipt_reader_stopped "$status_json" "$log"); log: $log"
      fi
    fi
  fi

  case "$step_verdict" in
    PASS)
      record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
      gate_pass "$label$pass_lost"
      ;;
    UNRUN)
      record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
      gate_unrun "$unrun_msg"
      ;;
    FAIL|KILLED)
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
      gate_fail "$fail_msg"
      gate_diag "---- $label: last 40 lines of $log"
      tail -n 40 "$log" >&2
      ;;
  esac
}

# ---- the workspace test, one rch command per job (fa-0hs4.2, fa-r8zg.52) ----
# A single `cargo test --workspace` outgrows every worker's time and disk, so
# `test` runs as separate jobs. Until 2026-12-26 there were 215 of them, one
# after another. In the remote runs of 2026-12-22 to 12-26 a job waited 11 min
# for a worker, built for 22 min and tested for 1 min (medians): 120 hours for
# 215 jobs, more than the 72 hours a run's receipts hold. So a job is now as
# large as one is known to finish:
#   - one command per package, its unit, integration and doc tests together;
#   - for a package in TEST_GROUPED, "<package>:<n>", one command per n targets
#     (lib+bins first, then the integration targets by name) and one for its
#     doc tests. In the same runs fa finished with 9 targets in one job and
#     fa-cli with 12. fa-journal, fa-mcp, fa-notary, fa-verify and fad
#     finished whole;
#   - one command per test in TEST_ISOLATED, which its target's command skips
#     by exact name. That skip would reach a test of the same name in another
#     target, so such a target never shares a command.
# With CHECK_TEST_WORKERS the workers run side by side, each its own jobs in
# order; a signal then ends the gate once the submitted jobs have ended, and a
# second one at once.
#
# rch carries cargo's output in two streams, so the name of a test binary
# (stderr) can arrive in the middle of another binary's results (stdout), while
# every reader credits a result to the last name before it. Each binary therefore
# starts through scripts/lib/mark_test_binary.sh, whose marks travel with the
# results, and order-log puts each name at its mark. The log as it arrived stays
# beside it as <job>.log.received. A binary that ends without a result fails its
# job; a name and a mark that do not belong together leave the job UNRUN.
#
# The step log is the jobs' concatenation. Nothing is excluded:
# test-list lists whole packages and knows nothing of this split, so
# gate-evidence's inventory witness (and local_proof_verify's) fails the step
# if the split ever drops a test. Each command runs --no-fail-fast, so one red
# binary never hides another. A command the offloader never ran is retried
# (CHECK_TEST_ATTEMPTS); an executed failure, a cap kill (exit 137) included,
# never is. An unsettled completion or source namespace requires recovery of
# the existing wrapper: no worker then starts another job, and those already
# running finish and keep their receipts.
# An isolated test that matches no test fails the step, so the list cannot go stale.
# Since fa-r8zg.52: each finished job persists an authenticated receipt (order-free
# CALM join: NONE < PASS < FAIL); a refused job leaves no receipt and the visit
# continues until CHECK_CONSECUTIVE_REFUSAL_LIMIT (3) consecutive refusals
# (per-worker when CHECK_TEST_WORKERS is set), then resumes on the next visit
# starting after the last job tried and wrapping around. Completed failures
# always dominate UNRUN and never expire for their tree.
TEST_GROUPED="fa:8 fa-cli:6 fa-registers:12"
# "<package> <--lib|--test=NAME> <test path>": a test that needs a command of
# its own. The G1 release check reads the campaign's report from its job. The
# `cases` target took 11,843 s on a loaded worker (495 s on a free one), so it
# must not share a command either; `enron` is one of its five whole cases.
TEST_ISOLATED=(
  "fa-registers --test=differential multi_seed_campaign_tier1"
  "fa-cli --test=cases enron"
)
CHECK_TEST_ATTEMPTS="${CHECK_TEST_ATTEMPTS:-3}"
# The time limit of each test job and listing, its build included. The slowest
# job that finished on a loaded worker took 13,897 s, more than the fleet's own
# limit for a test command (7,200 s). One job was stopped at 14,403 s without a
# test result; repeated, the same job took 2,624 s. A job stopped by the limit is
# KILLED, so it runs again only through --rerun-killed.
CHECK_TEST_TIMEOUT_SEC="${CHECK_TEST_TIMEOUT_SEC:-14400}"

# list_test_jobs: one "<label>\t<cargo test arguments>" line per job.
# When a frozen commit is active (`CHECK_FROZEN_ACTIVE=1`), reads Cargo.toml
# and test file paths directly from that Git commit so dirty worktree edits
# (e.g. uncommitted `[[test]]` stanzas in Cargo.toml) never alter the job list.
list_test_jobs() {
  local list_commit=""
  if [ "${CHECK_FROZEN_ACTIVE:-0}" = "1" ] && [[ "${CHECK_COMMIT_HASH:-}" =~ ^[0-9a-f]{40}$ ]]; then
    list_commit="$CHECK_COMMIT_HASH"
  fi
  # Darwin Bash can block while filling a here-document before Python starts.
  python3 -B -c '
import fnmatch
import glob
import os
import subprocess
import sys
import tomllib

root, commit = sys.argv[1], sys.argv[2]
grouped = {name: int(size) for name, size in (spec.split(":") for spec in sys.argv[3].split())}
isolated = {}
for spec in sys.argv[4:]:
    package, selector, test = spec.split()
    isolated.setdefault((package, selector), []).append(test)

tree_files = None
if commit:
    raw = subprocess.check_output(
        ["git", "-C", root, "ls-tree", "-r", "--name-only", commit],
        text=True,
    )
    tree_files = [line for line in raw.splitlines() if line]
    tree_file_set = set(tree_files)


def load(rel_or_abs):
    if commit:
        rel = rel_or_abs.lstrip("./")
        data = subprocess.check_output(["git", "-C", root, "show", f"{commit}:{rel}"])
        return tomllib.loads(data.decode("utf-8"))
    with open(os.path.join(root, rel_or_abs), "rb") as handle:
        return tomllib.load(handle)


def list_members(patterns):
    if not commit:
        out = []
        for pattern in patterns:
            out.extend(sorted(
                os.path.relpath(p, root) for p in glob.glob(os.path.join(root, pattern))
            ))
        return out
    out = []
    dirs = sorted({os.path.dirname(f) for f in tree_files if f.endswith("/Cargo.toml") or f == "Cargo.toml"})
    for pattern in patterns:
        pat = pattern.rstrip("/")
        out.extend(sorted(d for d in dirs if fnmatch.fnmatchcase(d, pat)))
    return out


def match_rel(directory, pattern):
    prefix = f"{directory}/" if directory and directory != "." else ""
    if not commit:
        return sorted(
            os.path.relpath(p, root) for p in glob.glob(os.path.join(root, directory, pattern))
        )
    full_pat = prefix + pattern
    return sorted(f for f in tree_files if fnmatch.fnmatchcase(f, full_pat))


members = list_members(load("Cargo.toml")["workspace"]["members"])
placed = set()
for directory in members:
    manifest_rel = f"{directory}/Cargo.toml" if directory and directory != "." else "Cargo.toml"
    manifest = load(manifest_rel)
    name = manifest["package"]["name"]
    if name not in grouped:
        print(f"{name}\t-p {name}")
        continue
    has_lib = "lib" in manifest or bool(match_rel(directory, "src/lib.rs"))
    has_bins = bool(manifest.get("bin")) or any(
        bool(match_rel(directory, p)) for p in ("src/main.rs", "src/bin/*.rs", "src/bin/*/main.rs"))
    shared = []
    targets = []
    if has_lib or has_bins:
        unit = (["--lib"] if has_lib else []) + (["--bins"] if has_bins else [])
        targets.append(("lib", "--lib", unit, ["--lib"]))
    tests = {test["name"] for test in manifest.get("test", [])}
    if manifest["package"].get("autotests", True):
        tests.update(os.path.basename(p)[:-3] for p in match_rel(directory, "tests/*.rs")
                     if os.path.dirname(p) == (f"{directory}/tests" if directory else "tests"))
        tests.update(os.path.basename(os.path.dirname(p))
                     for p in match_rel(directory, "tests/*/main.rs"))
    for test in sorted(tests):
        targets.append((f"test.{test}", f"--test={test}", ["--test", test], ["--test", test]))
    for suffix, selector, args, alone in targets:
        slow = isolated.get((name, selector), [])
        if not slow:
            shared.append(args)
            continue
        skips = ["--", "--exact"] + [arg for test in slow for arg in ("--skip", test)]
        print(f"{name}.{suffix}\t" + " ".join(["-p", name, *args, *skips]))
        for test in slow:
            placed.add((name, selector, test))
            label = test.replace("::", ".")
            # Retain the fixed cohort witness for the post-proof G1 consumer.
            capture = ["--show-output"] if (name, test) == ("fa-registers", "multi_seed_campaign_tier1") else []
            print(f"{name}.{suffix}.isolated.{label}\t" + " ".join(["-p", name, *alone, "--", "--exact", test, *capture]))
    size = grouped[name]
    for number, start in enumerate(range(0, len(shared), size), 1):
        selected = [arg for args in shared[start:start + size] for arg in args]
        print(f"{name}.tests.{number:02}\t" + " ".join(["-p", name, *selected]))
    if has_lib:
        print(f"{name}.doc\t-p {name} --doc")
unplaced = [f"{p} {s} {t}" for (p, s), tests in isolated.items() for t in tests if (p, s, t) not in placed]
if unplaced:
    sys.exit("TEST_ISOLATED names no target of a grouped package: " + "; ".join(unplaced))
' "$ROOT" "$list_commit" "$TEST_GROUPED" "${TEST_ISOLATED[@]}"
}

# assign_test_workers <jobs.tsv>: one "<job>\t<worker>" line per job, dealt to
# $CHECK_TEST_WORKERS in turn. A job's wait in the fleet's queue outweighs the
# differences between their builds, so equal numbers of jobs are the balance
# that counts, and a grouped package's jobs land on different workers. The same
# job list and worker list always assign alike. With no worker named, each job
# gets the empty one: the caller's $RCH_WORKER decides.
assign_test_workers() {
  local -a workers=()
  local job _args count=0
  read -r -a workers <<<"$CHECK_TEST_WORKERS"
  [ "${#workers[@]}" -gt 0 ] || workers=("")
  while IFS=$'\t' read -r job _args; do
    [ -n "$job" ] || continue
    printf '%s\t%s\n' "$job" "${workers[count % ${#workers[@]}]}"
    count=$((count + 1))
  done <"$1"
}

# lane_ends: whether this lane may start no other command: a stop was asked for,
# or the shell that started the lane is gone. The lane then has another parent;
# the shell's own process number still answers until somebody collects it.
lane_ends() {
  local lane="$BASHPID" parent
  [ ! -s "$LANE_STOP" ] || return 0
  parent="$(ps -o ppid= -p "$lane")"
  [ -n "$parent" ] && [ "$parent" -ne "$LANE_PARENT" ]
}

# lane_tally <kind> <value>: one line of the lane's result file, written when
# it happens, so that a lane that dies still names the jobs that failed in it.
lane_tally() {
  printf '%s\t%s\n' "$1" "$2" >>"$result"
}

# lane_kill_hid <job> <log>: what the log of the test job just killed already shows
# wrong, as a `killed-shows` tally for the step's FAIL line (fa-eudr).
lane_kill_hid() {
  local hid
  hid="$(what_the_kill_hid test "$2")"
  [ -z "$hid" ] || lane_tally killed-shows "$1 — $hid"
}

# kill_hid_note [<entry>...]: the `killed-shows` entries of a visit as " (<entry>; <entry>)",
# for the FAIL line after the killed jobs, or nothing when there are none (fa-eudr).
kill_hid_note() {
  [ "$#" -gt 0 ] || return 0
  local joined
  printf -v joined '%s; ' "$@"
  printf ' (%s)' "${joined%; }"
}

# take_killed_job <job>: the job that --rerun-killed names. Puts the digests of
# its open kills (from $status_json) into the caller's rerun_killed_digests, so
# that a PASS can answer them, and says what their logs show wrong (fa-eudr). For
# a job in any other state it records the step's failure and returns 1.
take_killed_job() {
  local cur_st kd finished dur
  cur_st="$(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["jobs"].get(sys.argv[2],{}).get("status",""))' "$status_json" "$1" 2>/dev/null || echo "")"
  if [ "$cur_st" != "KILLED" ]; then
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    dur=$(($(date +%s) - t0))
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    if [ "$cur_st" = "FAIL" ]; then
      gate_fail "$label — cannot --rerun-killed FAIL job $1; only KILLED jobs may be repeated on the same commit"
    else
      gate_fail "$label — --rerun-killed job $1 has status ${cur_st:-MISSING}, not KILLED"
    fi
    return 1
  fi
  while IFS= read -r kd; do
    [ -n "$kd" ] && rerun_killed_digests+=("$kd")
  done < <(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(d["jobs"].get(sys.argv[2],{}).get("killed_digests",[])))' "$status_json" "$1")
  say_what_the_kill_hid "$1"
}

# order_job_log <log>: the names cargo gave its test binaries, moved in front of
# their results. Prints nothing when every named binary ran and reported, else
# "silent" (one ended without a result: the job failed, whatever cargo's exit)
# or "unmatched" (the transcript cannot say whose results it holds: no verdict).
order_job_log() {
  local rc
  python3 -B "$(job_receipts_script)" order-log --log "$1"
  rc=$?
  case "$rc" in 0) ;; 3) printf 'silent\n' ;; *) printf 'unmatched\n' ;; esac
}

# run_test_lane <worker|""> <result file>: the queued jobs of one worker (or
# all of them, when no worker is named) in order. It runs in a subshell of
# cargo_test_jobs, reads that function's variables, and leaves its transcript
# in <result file>.log and its tallies in <result file>, "done" on the last line.
run_test_lane() {
  local wkey="$1" result="$2"
  local job args job_log rc attempt consec_refused=0 binaries
  local recovery_job="" tree_moved_job=""
  local job_started job_finished job_t0 job_dur snap_before snap_after
  local -a argv budget
  local visit_log="$result.log"
  : >"$visit_log"
  : >"$result"

  for job in "${run_queue[@]}"; do
    [ "${test_worker[$job]:-}" = "$wkey" ] || continue
    ! lane_ends || break
    args="${job_args_map[$job]}"
    lane_tally count 1
    if [ "$use_receipts" -eq 1 ]; then
      python3 -B "$tsp" receipt-cursor \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --tree "$CHECK_TREE_HASH" \
        --step "$label" --set-last "$job" --record-tried "$job" >/dev/null 2>&1 || true
    fi
    job_log="$job_dir/$job.log"
    read -r -a argv <<<"$args"
    budget=("RCH_TEST_TIMEOUT_SEC=$CHECK_TEST_TIMEOUT_SEC")
    [ -n "$wkey" ] && budget+=("RCH_WORKER=$wkey")

    job_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    job_t0="$(date +%s)"
    attempt=0
    while :; do
      attempt=$((attempt + 1))
      [ -z "$frozen_commit" ] && snap_before="$(worktree_snapshot)"
      env "${budget[@]}" RUST_LOG="$CHECK_RCH_LOG" RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
        rch exec "${source_args[@]}" -- cargo test -j "$CHECK_JOBS" --no-fail-fast "${CHECK_TEST_RUN_ARGS[@]}" "${argv[@]}" </dev/null >"$job_log" 2>&1
      rc=$?
      if rch_completion_unsettled "$job_log"; then
        recovery_job="$job"
        break
      fi
      if [ -z "$frozen_commit" ]; then
        snap_after="$(worktree_snapshot)"
        if [ "$snap_before" != "$snap_after" ]; then
          tree_moved_job="$job"
          break
        fi
      fi
      if [ "$rc" -ne 0 ] && is_rch_offloader_unrun "$rc" "$job_log" && [ "$attempt" -lt "$CHECK_TEST_ATTEMPTS" ] && ! lane_ends; then
        { printf '==== test job %s: cargo test %s (attempt %s not run by the offloader, exit %s; retrying)\n' \
            "$job" "$args" "$attempt" "$rc"
          cat "$job_log"; } >>"$visit_log"
        continue
      fi
      break
    done
    job_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    job_dur=$(($(date +%s) - job_t0))
    binaries="$(order_job_log "$job_log")"
    { printf '==== test job %s: cargo test %s (exit %s)\n' "$job" "$args" "$rc"; cat "$job_log"; } >>"$visit_log"

    local job_worker
    job_worker="$(extract_worker "$job_log")"

    if [ -n "$recovery_job" ]; then
      local rec_u="none"
      if rch_finished_failure "$rc" "$job_log"; then
        local u_outcome="FAIL"
        if is_killed_exit_or_log "$rc" "$job_log"; then
          u_outcome="KILLED"
          lane_tally killed "$job"
          lane_kill_hid "$job" "$job_log"
        else
          lane_tally failed "$job"
        fi
        if [ "$use_receipts" -eq 1 ]; then
          local -a u_cmd=(rch exec "${source_args[@]}" -- cargo test -j "$CHECK_JOBS" --no-fail-fast "${CHECK_TEST_RUN_ARGS[@]}" "${argv[@]}")
          local -a u_env=("CARGO_TERM_COLOR=${CARGO_TERM_COLOR:-never}" "RCH_QUEUE_WHEN_BUSY=1" "RCH_REQUIRE_REMOTE=1" "RCH_TEST_TIMEOUT_SEC=$CHECK_TEST_TIMEOUT_SEC")
          if [ -n "$wkey" ]; then u_env+=("RCH_WORKER=$wkey"); elif [ -n "${RCH_WORKER:-}" ]; then u_env+=("RCH_WORKER=${RCH_WORKER}"); fi
          local u_cmd_json u_env_json u_out
          u_cmd_json="$(json_array_of "${u_cmd[@]}")"
          u_env_json="$(json_env_of "${u_env[@]}")"
          if u_out="$(write_job_receipt "$tsp" "$job_log.receipt-err" \
            --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$job" \
            --status "$u_outcome" --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
            --command-json "$u_cmd_json" --rch-env-json "$u_env_json" \
            --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
            --target-triple "$CHECK_TARGET_TRIPLE" --started "$job_started" --finished "$job_finished" \
            --duration-secs "$job_dur" --exit-code "$rc" --log-file "$job_log" \
            --worker "$job_worker" --visit "$visit_num" --attempt "$attempt" \
            --run-id "${CHECK_RUN_ID:-}")"; then
            rec_u="$(printf '%s' "$u_out" | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["receipt_digest"])')"
          else
            lane_tally receipt-lost "$(receipt_not_kept "$u_outcome" "$job" "$job_log.receipt-err" "$visit_log" | tr '\t\n' '  ')"
          fi
        fi
      else
        lane_tally unrun "$job"
      fi
      printf '==== job-log label=%s visit=%s attempt=%s worker=%s exit=%s secs=%s receipt=%s reason=unsettled\n' \
        "$job" "$visit_num" "$attempt" "$job_worker" "$rc" "$job_dur" "$rec_u" >>"$visit_log"
      lane_tally recovery "$job"
      stop_lanes
      break
    fi

    if [ -n "$tree_moved_job" ]; then
      printf '==== job-log label=%s visit=%s attempt=%s worker=%s exit=%s secs=%s receipt=none reason=tree_moved\n' \
        "$job" "$visit_num" "$attempt" "$job_worker" "$rc" "$job_dur" >>"$visit_log"
      lane_tally unrun "$job"
      lane_tally tree-moved "$job"
      stop_lanes
      break
    fi

    local job_outcome="" no_receipt_reason=""
    if [ "$rc" -eq 0 ] && grep -Fq 'Remote command finished: exit=0' "$job_log"; then
      if [[ "$job" == *.isolated.* ]] && ! grep -Eq '^running 1 test$' "$job_log"; then
        lane_tally stale "$job"
        job_outcome="FAIL"
      elif [ "$binaries" = silent ]; then
        lane_tally failed "$job"
        job_outcome="FAIL"
      elif [ -n "$binaries" ]; then
        lane_tally unrun "$job"
        lane_tally refused 1
        no_receipt_reason="$binaries"
      else
        job_outcome="PASS"
      fi
    elif [ "$rc" -eq 0 ] || is_rch_offloader_unrun "$rc" "$job_log"; then
      lane_tally unrun "$job"
      lane_tally refused 1
      no_receipt_reason="refused"
    elif is_killed_exit_or_log "$rc" "$job_log"; then
      lane_tally killed "$job"
      lane_kill_hid "$job" "$job_log"
      job_outcome="KILLED"
    else
      lane_tally failed "$job"
      job_outcome="FAIL"
    fi

    if [ -n "$job_outcome" ]; then
      # Any completed execution resets consecutive-refusal tracking.
      consec_refused=0
      local rec_digest="none"
      if [ "$use_receipts" -eq 1 ]; then
        local -a j_cmd=(rch exec "${source_args[@]}" -- cargo test -j "$CHECK_JOBS" --no-fail-fast "${CHECK_TEST_RUN_ARGS[@]}" "${argv[@]}")
        local -a j_env=("CARGO_TERM_COLOR=${CARGO_TERM_COLOR:-never}" "RCH_QUEUE_WHEN_BUSY=1" "RCH_REQUIRE_REMOTE=1" "RCH_TEST_TIMEOUT_SEC=$CHECK_TEST_TIMEOUT_SEC")
        if [ -n "$wkey" ]; then
          j_env+=("RCH_WORKER=$wkey")
        elif [ -n "${RCH_WORKER:-}" ]; then
          j_env+=("RCH_WORKER=${RCH_WORKER}")
        fi
        local j_cmd_json j_env_json rw_out
        j_cmd_json="$(json_array_of "${j_cmd[@]}")"
        j_env_json="$(json_env_of "${j_env[@]}")"
        local -a rk_args=()
        if [ "$job_outcome" = "PASS" ] && [ -n "${rerun_job:-}" ] && [ "$job" = "$rerun_job" ] && [ "${#rerun_killed_digests[@]}" -gt 0 ]; then
          local kd
          for kd in "${rerun_killed_digests[@]}"; do
            rk_args+=(--repeats-killed "$kd")
          done
          rk_args+=(--rerun-reason "${CHECK_RERUN_KILLED_REASON}")
        fi
        if rw_out="$(write_job_receipt "$tsp" "$job_log.receipt-err" \
          --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$job" \
          --status "$job_outcome" --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
          --command-json "$j_cmd_json" --rch-env-json "$j_env_json" \
          --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
          --target-triple "$CHECK_TARGET_TRIPLE" --started "$job_started" --finished "$job_finished" \
          --duration-secs "$job_dur" --exit-code "$rc" --log-file "$job_log" \
          --worker "$job_worker" --visit "$visit_num" --attempt "$attempt" \
          --run-id "${CHECK_RUN_ID:-}" "${rk_args[@]}")"; then
          rec_digest="$(printf '%s' "$rw_out" | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["receipt_digest"])')"
        elif [ "$job_outcome" = "PASS" ]; then
          # A PASS whose receipt the writer refused (one without a positive test witness, or
          # a writer that failed) is UNRUN, and the next visit runs it again.
          lane_tally unrun "$job"
          lane_tally refused 1
          lane_tally pass-not-kept "$(receipt_not_kept PASS "$job" "$job_log.receipt-err" "$visit_log" | tr '\t\n' '  ')"
        else
          # A later visit could not see this FAIL or KILLED and would run the job again.
          lane_tally receipt-lost "$(receipt_not_kept "$job_outcome" "$job" "$job_log.receipt-err" "$visit_log" | tr '\t\n' '  ')"
          printf '==== job-log label=%s visit=%s attempt=%s worker=%s exit=%s secs=%s receipt=none\n' \
            "$job" "$visit_num" "$attempt" "$job_worker" "$rc" "$job_dur" >>"$visit_log"
          stop_lanes
          break
        fi
      fi
      printf '==== job-log label=%s visit=%s attempt=%s worker=%s exit=%s secs=%s receipt=%s\n' \
        "$job" "$visit_num" "$attempt" "$job_worker" "$rc" "$job_dur" "$rec_digest" >>"$visit_log"
    else
      printf '==== job-log label=%s visit=%s attempt=%s worker=%s exit=%s secs=%s receipt=none reason=%s\n' \
        "$job" "$visit_num" "$attempt" "$job_worker" "$rc" "$job_dur" "$no_receipt_reason" >>"$visit_log"
      if [ "$use_receipts" -eq 0 ]; then
        # Without a receipt directory, preserve single-visit fail-fast on the first unrun/refused job.
        stop_lanes
        break
      fi
      consec_refused=$((consec_refused + 1))
      if [ "$consec_refused" -ge "$CHECK_CONSECUTIVE_REFUSAL_LIMIT" ]; then
        # A named worker that keeps refusing ends its own lane only.
        [ -n "$wkey" ] || lane_tally stopped "$consec_refused"
        break
      fi
    fi
  done
  lane_tally "done" ""
}

# single_build <label>: the compiling steps that are one cargo command each. Their
# commands stand here once, because a step can be asked for twice: by the build
# lane, and in its own place in the gate.
SINGLE_BUILDS="check clippy robot-schema fuzz-smoke bench-smoke registry-check reachability"
single_build() {
  case "$1" in
    check) cargo_build "check" check --workspace --all-targets ;;
    clippy) cargo_build "clippy" clippy --workspace --all-targets -- -D warnings ;;
    # The robot-schema fixture pin (plan Appendix D, bead fa-12x): `fa
    # robot-docs schema --json` equals registries/robot_schema/<v>.jsonl byte
    # for byte. Its own target, so a missing pin is a failure, never zero
    # matched tests.
    robot-schema) cargo_build "robot-schema" test -p fa-cli --test robot_schema ;;
    # Fuzz corpora and targets smoke campaign (plan §16.8, bead fa-tre):
    # replays every checked-in seed and synthesized golden vector with
    # deterministic PRNG mutations across all 7 live decoder/parser targets.
    fuzz-smoke) cargo_build "fuzz-smoke" run -p fa-fuzz --bin fa-fuzz-smoke ;;
    # Operation-cost witness gate (plan Appendix G, beads fa-tu58 / fa-i5s):
    # verifies the 19 §17 manifests and all 9 counted kernel operation
    # witnesses. It measures no §17 workload: every §17 benchmark reports
    # `bench_unmeasured` until fa-ykbp (fa-e75k withdrew the earlier timings).
    bench-smoke) cargo_build "bench-smoke" run -p fa-bench --bin fa-bench -- --smoke --json ;;
    registry-check) cargo_build "registry-check" test -p registry-check --bins ;;
    # Reachability (fa-2ioe): a library module no surface references needs a
    # live registries/unwired_modules.toml row. `cargo test -p xtask` judges
    # the tree alone; this step also fails a row past its expiry date.
    reachability) cargo_build "reachability" run -p xtask -- reachability --today "$(date -u +%F)" ;;
    *) gate_fail "single_build — no step is called $1" ;;
  esac
}

# builds_have_a_lane: whether the test step also runs the single builds, in a
# lane beside its workers'. Each of them waits in the fleet's queue as a test
# job does; one after another before and after the test step, those waits are a
# large part of the 72 hours in which a run's receipts count. The lane needs
# the receipts, by which each step finds its build again in its own place, and
# a --fresh visit reads none. The builds go to $RCH_WORKER, and a worker takes
# one job of a project at a time: leave it one that CHECK_TEST_WORKERS does not name.
builds_have_a_lane() {
  [ -n "$CHECK_TEST_WORKERS" ] && [ "${CHECK_FRESH:-0}" != 1 ] && job_receipts_enabled
}

# end_visit_at_a_lost_build_receipt: right after the test step, a build of its lane
# whose FAIL or KILLED receipt was not kept fails in its own place, naming the
# writer's error, and the visit ends: a later visit could not see that failure and
# would run the build again. No other step is asked for first, so no job runs after
# the lost failure (fa-ep5k).
end_visit_at_a_lost_build_receipt() {
  local lane_outcome lost=0
  for lane_outcome in $LANE_BUILD_OUTCOMES; do
    case "${lane_outcome#*=}" in
      receipt-lost-*)
        single_build "${lane_outcome%%=*}"
        lost=1
        ;;
    esac
  done
  [ "$lost" -eq 0 ] && return
  gate_verdict
  exit $?
}

# run_build_lane <result file>: $SINGLE_BUILDS one after another, for run_lanes.
# Each step is still asked for in its own place, where it reads its receipt; what
# this lane prints and records is kept in <result file>.out and .steps. A build that
# the fleet refused here, or whose PASS left no receipt, is submitted again there.
# One that ran without a PASS is not, receipt or none: the gate gets its outcome and
# its log. cargo_build ends the shell on an unsettled completion, a moved tree, or a
# FAIL or KILLED whose receipt was not kept: the trap then names the build, and no
# lane starts another job. The last one fails in its own place, right after the test
# step, and the visit ends there (fa-ep5k). A build named by --rerun-killed is left
# to its own place: killed again here, it would be repeated there under the same
# reason. The variables are this lane's own shell's.
run_build_lane() {
  result="$1"
  lane_build=""
  : >"$result.log"
  : >"$result"
  : >"$result.out"
  STEP_MANIFEST="$result.steps"
  : >"$STEP_MANIFEST"
  trap 'case "$BUILD_OUTCOME" in
      tree-moved) lane_tally tree-moved "$lane_build" ;;
      receipt-lost-*)
        cp "$LOG_DIR/$lane_build.log" "$LOG_DIR/test-jobs/lane-build.$lane_build.log"
        lane_tally build-ended "$lane_build=$BUILD_OUTCOME" ;;
      *) lane_tally recovery "$lane_build" ;;
    esac
    lane_tally "done" ""; stop_lanes' EXIT
  for lane_build in $SINGLE_BUILDS; do
    ! lane_ends || break
    [ "$lane_build" != "${CHECK_RERUN_KILLED_JOB:-}" ] || continue
    single_build "$lane_build" >>"$result.out" 2>&1
    case "$BUILD_OUTCOME" in
      FAIL|KILLED|UNRUN)
        lane_tally build-ended "$lane_build=$BUILD_OUTCOME"
        cp "$LOG_DIR/$lane_build.log" "$LOG_DIR/test-jobs/lane-build.$lane_build.log" ;;
    esac
  done
  trap - EXIT
  lane_tally "done" ""
}

# run_test_step_lane <worker or "+builds"> <result file>: a lane of the test step.
run_test_step_lane() {
  if [ "$1" = "+builds" ]; then
    run_build_lane "$2"
  else
    run_test_lane "$@"
  fi
}

# run_lanes <lane function> <result file prefix> <worker>...: one lane per
# worker, side by side; with no worker, one lane for all. The lanes run in the
# background, because a shell waiting for a foreground command would not see a
# signal before the lane's last job had ended. Adds each lane's transcript to
# $visit_log and its tallies to the caller's variables, in the order of the
# workers. A lane that ended without its last line counts as not run, and its
# last command may still be running: the gate stops after this step, as after any
# other unsettled command.
run_lanes() {
  local lane_function="$1" prefix="$2"; shift 2
  local kind value n=0 complete
  local -a results=()
  LANE_STOP="$prefix.stop"
  LANE_PARENT="$BASHPID"
  : >"$LANE_STOP"
  [ "$#" -gt 0 ] || set -- ""
  for value in "$@"; do
    results+=("$prefix.$n")
    "$lane_function" "$value" "$prefix.$n" &
    LANE_PIDS+=("$!")
    n=$((n + 1))
  done
  wait "${LANE_PIDS[@]}"
  LANE_PIDS=()
  for value in "${results[@]}"; do
    [ -f "$value.log" ] && cat "$value.log" >>"$visit_log"
    complete=0
    if [ -f "$value" ]; then
      while IFS=$'\t' read -r kind value; do
        case "$kind" in
          count) count=$((count + value)) ;;
          refused) refused_total=$((refused_total + value)) ;;
          failed) failed+=("$value") ;;
          killed) killed+=("$value") ;;
          killed-shows) killed_shows+=("$value") ;;
          unrun) unrun+=("$value") ;;
          stale) stale+=("$value") ;;
          recovery) recovery_job="${recovery_job:+$recovery_job }$value" ;;
          tree-moved) tree_moved_job="${tree_moved_job:+$tree_moved_job }$value" ;;
          stopped) stopped_refusals=1 ;;
          receipt-lost) receipt_lost+=("$value") ;;
          pass-not-kept) pass_not_kept+=("$value") ;;
          build-ended) LANE_BUILD_OUTCOMES+=" $value" ;;
          done) complete=1 ;;
        esac
      done <"$value"
    fi
    if [ "$complete" -eq 0 ]; then
      unrun+=("a-lane-that-ended-early")
      recovery_job="${recovery_job:+$recovery_job }a-lane-that-ended-early"
    fi
  done
  LANE_STOP=""
}

# cargo_test_jobs [+builds]: the `test` step; with +builds, which only a gate whose
# builds_have_a_lane says so passes, the single builds run in one more of its lanes.
cargo_test_jobs() {
  local label="test" builds_lane="${1:-}"
  local log="$LOG_DIR/test.log"
  if try_reuse_step "$label" "$log"; then
    return
  fi
  job_receipts_init_defaults
  local started t0 finished t1 dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  local jobs="$LOG_DIR/test-jobs.tsv" job_dir="$LOG_DIR/test-jobs"
  mkdir -p "$job_dir"
  if ! command -v rch >/dev/null 2>&1; then
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "$label" "UNRUN" "$started" "$finished" 0 "$log"
    gate_unrun "$label — rch is not installed; compiling steps go through rch (AGENTS.md); log: $log"
    return
  fi
  if [ -n "${FA_TEST_SHARD_PLAN:-}" ] || [ -n "${FA_TEST_SHARD_INDEX:-}" ]; then
    if [ -z "${FA_TEST_SHARD_PLAN:-}" ] || [ -z "${FA_TEST_SHARD_INDEX:-}" ]; then
      finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$(($(date +%s) - t0))" "$log"
      gate_fail "$label — FA_TEST_SHARD_PLAN and FA_TEST_SHARD_INDEX must be set together"
      return
    fi
    if ! python3 -B -c '
import json, sys
plan_path, idx_raw = sys.argv[1], sys.argv[2]
isolated = {}
for spec in sys.argv[3:]:
    pkg, sel, test = spec.split()
    isolated.setdefault((pkg, sel), []).append(test)
plan = json.load(open(plan_path, encoding="utf-8"))
idx = int(idx_raw)
shards = plan.get("shards", [])
if not (0 <= idx < len(shards)):
    sys.exit(f"shard index {idx} out of range 0..{len(shards)}")
targets = shards[idx].get("targets", [])
if not targets:
    sys.exit(f"shard {idx} has no assigned test targets")
for t in targets:
    pkg = t["package"]
    kind = t["target_kind"]
    tname = t["target_name"]
    if kind == "lib":
        suffix, selector, args, alone = "lib", "--lib", ["--lib"], ["--lib"]
    elif kind == "bin":
        suffix, selector, args, alone = f"bin.{tname}", f"--bin={tname}", ["--bin", tname], ["--bin", tname]
    elif kind == "test":
        suffix, selector, args, alone = f"test.{tname}", f"--test={tname}", ["--test", tname], ["--test", tname]
    else:
        sys.exit(f"unknown shard target_kind: {kind}")
    slow = isolated.get((pkg, selector), [])
    skips = ["--", "--exact"] + [a for test in slow for a in ("--skip", test)] if slow else []
    print(f"{pkg}.{suffix}\t" + " ".join(["-p", pkg, *args, *skips]))
    for test in slow:
        tlabel = test.replace("::", ".")
        capture = ["--show-output"] if (pkg, test) == ("fa-registers", "multi_seed_campaign_tier1") else []
        print(f"{pkg}.{suffix}.isolated.{tlabel}\t" + " ".join(["-p", pkg, *alone, "--", "--exact", test, *capture]))
    if kind == "lib":
        print(f"{pkg}.doc\t-p {pkg} --doc")
' "$FA_TEST_SHARD_PLAN" "$FA_TEST_SHARD_INDEX" "${TEST_ISOLATED[@]}" >"$jobs" 2>"$job_dir/list.err" || [ ! -s "$jobs" ]; then
      cp "$job_dir/list.err" "$log"
      finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$(($(date +%s) - t0))" "$log"
      gate_fail "$label — cannot expand FA_TEST_SHARD_PLAN shard ${FA_TEST_SHARD_INDEX}: $(head -c 300 "$job_dir/list.err"); log: $log"
      return
    fi
  elif ! list_test_jobs >"$jobs" 2>"$job_dir/list.err" || [ ! -s "$jobs" ]; then
    cp "$job_dir/list.err" "$log"
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$(($(date +%s) - t0))" "$log"
    gate_fail "$label — cannot enumerate the test jobs: $(head -c 300 "$job_dir/list.err"); log: $log"
    return
  fi

  : >"$log"
  local -A test_worker=() job_args_map=()
  local -a lanes=()
  local worker job args
  if [ -n "$CHECK_TEST_WORKERS" ]; then
    read -r -a lanes <<<"$CHECK_TEST_WORKERS"
    while IFS=$'\t' read -r job worker; do
      test_worker[$job]="$worker"
      printf '==== test worker %s: %s\n' "$job" "$worker" >>"$log"
    done < <(assign_test_workers "$jobs")
  fi
  local -a all_jobs=()
  while IFS=$'\t' read -r job args; do
    [ -n "$job" ] || continue
    all_jobs+=("$job")
    job_args_map[$job]="$args"
  done <"$jobs"
  local planned="${#all_jobs[@]}"

  local frozen_commit=""
  local -a source_args=()
  if frozen_commit="$(frozen_source_commit)"; then
    source_args=(--base "$frozen_commit" --clean-overlay --no-overlay)
  fi

  local use_receipts=0 tsp="" expected_json="$job_dir/expected-jobs.json"
  local pending_file="$job_dir/pending-jobs.txt" status_json="$job_dir/receipt-status.json"
  local visit_num=1 visit_started="$started"
  local -a run_queue=()
  if job_receipts_enabled; then
    use_receipts=1
    tsp="$(job_receipts_script)"
    # Build expected-jobs manifest with exact per-job command & RCH environment.
    local -a worker_pairs=()
    local wk
    for wk in "${!test_worker[@]}"; do
      worker_pairs+=("${wk}=${test_worker[$wk]}")
    done
    local workers_json
    workers_json="$(json_env_of "${worker_pairs[@]}")"
    python3 -B -c '
import json, sys
jobs_path, out_path, check_jobs, config_raw, timeout, source_raw, workers_raw, rch_worker_env, cargo_color = sys.argv[1:10]
config_args = config_raw.split() if config_raw else []
source_args = source_raw.split() if source_raw else []
worker_map = json.loads(workers_raw) if workers_raw else {}
entries = []
with open(jobs_path, encoding="utf-8") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        job, args_str = line.split("\t", 1)
        argv = args_str.split()
        cmd = ["rch", "exec", *source_args, "--", "cargo", "test", "-j", check_jobs, "--no-fail-fast", *config_args, *argv]
        env_obj = {
            "CARGO_TERM_COLOR": cargo_color,
            "RCH_QUEUE_WHEN_BUSY": "1",
            "RCH_REQUIRE_REMOTE": "1",
            "RCH_TEST_TIMEOUT_SEC": timeout,
        }
        if job in worker_map:
            env_obj["RCH_WORKER"] = worker_map[job]
        elif rch_worker_env:
            env_obj["RCH_WORKER"] = rch_worker_env
        entries.append({"step": "test", "job_label": job, "command": cmd, "rch_env": env_obj})
open(out_path, "w", encoding="utf-8").write(json.dumps(entries, indent=2) + "\n")
' "$jobs" "$expected_json" "$CHECK_JOBS" "${CHECK_TEST_RUN_ARGS[*]}" \
      "$CHECK_TEST_TIMEOUT_SEC" "${source_args[*]:-}" "$workers_json" \
      "${RCH_WORKER:-}" "${CARGO_TERM_COLOR:-never}"
    local -a rid_args=()
    [ -n "${CHECK_RUN_ID:-}" ] && rid_args=(--active-run-id "$CHECK_RUN_ID")
    local -a fresh_args=()
    [ "${CHECK_FRESH:-0}" = "1" ] && [ -z "${CHECK_RUN_ID:-}" ] && fresh_args=(--fresh)
    # Read previous visit's cursor & tried_in_visit BEFORE clearing for this visit.
    local pre_rc=0
    read_job_receipts "$tsp" "$status_json" \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
      --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
      --pending-out "$pending_file" "${rid_args[@]}" "${fresh_args[@]}" || pre_rc=$?
    # Which jobs are missing is unknown, so none runs: a kept FAIL is not run again.
    if [ "$pre_rc" -eq 3 ]; then
      local r_why
      r_why="$(receipt_reader_stopped "$status_json" "$log")"
      finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      dur=$(($(date +%s) - t0))
      record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
      gate_unrun "$label — $r_why; log: $log"
      return
    fi
    visit_num="$(python3 -B "$tsp" receipt-cursor \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --tree "$CHECK_TREE_HASH" --step "$label" \
      --bump-visit --clear-tried \
      | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["visit"])')"
    local rerun_job="${CHECK_RERUN_KILLED_JOB:-}"
    local -a rerun_killed_digests=()
    if [ -n "$rerun_job" ] && [ -n "${job_args_map[$rerun_job]+x}" ]; then
      take_killed_job "$rerun_job" || return
      run_queue=("$rerun_job")
    else
      while IFS= read -r job; do
        [ -n "$job" ] && run_queue+=("$job")
      done <"$pending_file"
    fi
  else
    run_queue=("${all_jobs[@]}")
  fi

  local count=0 refused_total=0 recovery_job="" tree_moved_job="" stopped_refusals=0
  local -a failed=() killed=() killed_shows=() unrun=() stale=() receipt_lost=() pass_not_kept=()
  local visit_log="$job_dir/visit-transcript.log"
  : >"$visit_log"
  [ -n "$builds_lane" ] && lanes+=("$builds_lane")
  run_lanes run_test_step_lane "$job_dir/lane" "${lanes[@]}"
  if [ "$count" -lt "${#run_queue[@]}" ] && [ "${#unrun[@]}" -eq 0 ] && [ -z "$recovery_job" ]; then
    unrun+=("jobs-that-no-lane-started")
  fi

  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1="$(date +%s)"
  dur=$((t1 - t0))

  if [ "$use_receipts" -eq 1 ]; then
    local pass_note=""
    if [ "${#pass_not_kept[@]}" -gt 0 ]; then
      pass_note="$(printf '%s; ' "${pass_not_kept[@]}")"
    fi
    if [ "${#receipt_lost[@]}" -gt 0 ]; then
      # This visit's results stand, and the visit ends: no later visit could see the FAIL
      # or KILLED whose receipt was not kept, and it would run that job again (fa-ep5k).
      cat "$visit_log" >>"$log"
      local lost_text
      lost_text="$(printf '%s; ' "${receipt_lost[@]}")"
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
      gate_fail "$label (this visit: jobs failed: ${failed[*]:-none}; killed: ${killed[*]:-none}$(kill_hid_note ${killed_shows[@]+"${killed_shows[@]}"}); isolated stale: ${stale[*]:-none}; ${lost_text}${pass_note}log: $log)"
      gate_verdict
      exit $?
    fi
    local -a post_args=()
    [ -n "${CHECK_RUN_ID:-}" ] && post_args+=(--active-run-id "$CHECK_RUN_ID")
    [ "${CHECK_FRESH:-0}" = "1" ] && [ -z "${CHECK_RUN_ID:-}" ] && post_args+=(--ignore-pass-before "$visit_started")
    local merge_rc=0
    read_job_receipts "$tsp" "$status_json" \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
      --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
      --refused-count "$refused_total" --write-log "$log" "${post_args[@]}" || merge_rc=$?
    if [ "$merge_rc" -eq 3 ]; then
      # This visit's own results stand; the receipts kept by earlier visits are unread.
      cat "$visit_log" >>"$log"
      local r_why
      r_why="$(receipt_reader_stopped "$status_json" "$log")"
      if [ "${#failed[@]}" -gt 0 ] || [ "${#killed[@]}" -gt 0 ] || [ "${#stale[@]}" -gt 0 ]; then
        record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
        gate_fail "$label (this visit: jobs failed: ${failed[*]:-none}; killed: ${killed[*]:-none}$(kill_hid_note ${killed_shows[@]+"${killed_shows[@]}"}); isolated stale: ${stale[*]:-none}; and $r_why; log: $log)"
      else
        record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
        gate_unrun "$label — this visit attempted $count of ${#run_queue[@]} queued jobs, but $r_why; log: $log"
      fi
      if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ] || [ "$stopped_refusals" -eq 1 ]; then
        gate_verdict
        rc=$?
        exit "$rc"
      fi
      return
    fi
    local progress_line oldest_receipt merged_failed merged_killed merged_killed_shows merged_missing merged_passed merged_conflicts merged_errors
    local rec_earliest rec_latest
    eval "$(python3 -B -c '
import json, shlex, sys
d = json.load(open(sys.argv[1]))
parts = []
for job, pair in sorted(d.get("conflicting_jobs", {}).items()):
    f_dig = pair["fail"]["receipt_digest"][:12]
    p_dig = pair["pass"]["receipt_digest"][:12]
    parts.append(f"{job}(FAIL:{f_dig} vs PASS:{p_dig})")
vals = {
    "progress_line": d["progress_line"],
    "oldest_receipt": d["oldest_pass_receipt"],
    "rec_earliest": d["earliest_started"],
    "rec_latest": d["latest_finished"],
    "merged_failed": " ".join(d["failed_jobs"]),
    "merged_killed": " ".join(d["killed_jobs"]),
    "merged_killed_shows": "; ".join(f"{job} — {hid}" for job, hid in sorted(d.get("killed_shows", {}).items())),
    "merged_missing": " ".join(d["missing_jobs"]),
    "merged_passed": str(d["passed_count"]),
    "merged_conflicts": "; ".join(parts),
    "merged_errors": "; ".join(d.get("errors", [])),
}
for k, v in vals.items():
    print(f"{k}={shlex.quote(v)}")
' "$status_json")"
    # Append per-job diagnostics for non-receipted attempts without duplicating headers of receipted jobs.
    if [ "$merge_rc" -ne 0 ] && [ -s "$visit_log" ]; then
      python3 -B -c '
import json, re, sys
d = json.load(open(sys.argv[1]))
receipted = set(d["passed_jobs"]) | set(d["failed_jobs"]) | set(d["killed_jobs"])
hdr_re = re.compile(r"^==== test job ([^:]+): .*\(exit ")
with open(sys.argv[2], encoding="utf-8", errors="replace") as inp, open(sys.argv[3], "a", encoding="utf-8") as out:
    for line in inp:
        if line.startswith("==== job-log "):
            out.write(line)
        else:
            m = hdr_re.match(line)
            if m and m.group(1) not in receipted:
                out.write(line)
' "$status_json" "$visit_log" "$log"
    fi
    printf '==== %s\n' "$progress_line" >>"$log"
    [ "${#pass_not_kept[@]}" -eq 0 ] || printf '==== %s\n' "${pass_not_kept[@]}" >>"$log"
    [ -n "$merged_conflicts" ] && printf '==== conflicting PASS and FAIL receipts (FAIL wins): %s\n' "$merged_conflicts" >>"$log"
    [ -n "$merged_errors" ] && printf '==== receipt errors: %s\n' "$merged_errors" >>"$log"
    local step_st="$started" step_fin="$finished"
    if [ "$rec_earliest" != "none" ] && [[ "$rec_earliest" < "$step_st" ]]; then
      step_st="$rec_earliest"
    fi
    if [ "$rec_latest" != "none" ] && [ "$count" -eq 0 ]; then
      step_fin="$rec_latest"
    fi
    local passed_total
    passed_total="$(awk '/^test result: ok\./ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
    local admission_detail=""
    if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ] || [ "$stopped_refusals" -eq 1 ] || [ -n "$merged_missing" ]; then
      admission_detail="visit $visit_num attempted $count of $planned targets (refused=$refused_total, missing=${merged_missing:-none}, oldest_receipt=$oldest_receipt); inventory: $jobs"
      local lane_outcome
      for lane_outcome in $LANE_BUILD_OUTCOMES; do
        case "${lane_outcome#*=}" in
          receipt-lost-*) admission_detail+="; stopped when the ${lane_outcome#*=receipt-lost-} receipt of ${lane_outcome%%=*} was not kept" ;;
        esac
      done
      [ -n "$recovery_job" ] && admission_detail+="; stopped at $recovery_job — recover the existing RCH wrapper before retrying"
      [ -n "$tree_moved_job" ] && admission_detail+="; stopped at $tree_moved_job — working tree changed during non-overlay job"
      [ "$stopped_refusals" -eq 1 ] && admission_detail+="; stopped after $CHECK_CONSECUTIVE_REFUSAL_LIMIT consecutive refused jobs"
      printf '==== %s — %s\n' "$label" "$admission_detail" >>"$log"
    fi
    if [ -n "$merged_failed" ] || [ -n "$merged_killed" ] || [ "${#failed[@]}" -gt 0 ] || [ "${#killed[@]}" -gt 0 ] || [ "${#stale[@]}" -gt 0 ]; then
      record_step_verdict "$label" "FAIL" "$step_st" "$step_fin" "$dur" "$log"
      # What the killed jobs' logs show: the kept kills' when the receipts name any, else
      # this visit's (fa-eudr).
      local kill_note="${merged_killed_shows:+ ($merged_killed_shows)}"
      [ -n "$merged_killed" ] || kill_note="$(kill_hid_note ${killed_shows[@]+"${killed_shows[@]}"})"
      gate_fail "$label (jobs failed: ${merged_failed:-${failed[*]:-none}}; killed: ${merged_killed:-${killed[*]:-none}}$kill_note; isolated stale: ${stale[*]:-none}; ${merged_conflicts:+conflicts: $merged_conflicts; }${progress_line}; ${pass_note}${admission_detail:+$admission_detail; }log: $log)"
      gate_diag "---- $label: failed tests"
      grep -E '^test .+ \.\.\. FAILED$' "$log" >&2 || true
    elif [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ] || [ "$stopped_refusals" -eq 1 ] || [ -n "$merged_missing" ] || [ -n "$merged_errors" ]; then
      record_step_verdict "$label" "UNRUN" "$step_st" "$step_fin" "$dur" "$log"
      gate_unrun "$label — $progress_line; ${merged_errors:+errors: $merged_errors; }${pass_note}${admission_detail}; log: $log"
    elif ! grep -Eq '^test result: ok\. ' "$log" || [ "${passed_total:-0}" -le 0 ]; then
      record_step_verdict "$label" "UNRUN" "$step_st" "$step_fin" "$dur" "$log"
      gate_unrun "$label — $merged_passed jobs exited 0 without a positive 'test result: ok. N passed' completion marker; log: $log"
    else
      record_step_verdict "$label" "PASS" "$step_st" "$step_fin" "$dur" "$log"
      gate_pass "$label ($merged_passed/$planned jobs, $passed_total passed; oldest_receipt=$oldest_receipt)"
    fi
    if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ] || [ "$stopped_refusals" -eq 1 ]; then
      gate_verdict
      rc=$?
      exit "$rc"
    fi
    return
  fi

  # Fallback when CHECK_JOB_RECEIPTS_DIR is explicitly disabled (empty).
  cat "$visit_log" >>"$log"
  local passed_total
  passed_total="$(awk '/^test result: ok\./ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
  local admission_detail=""
  if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ] || [ "${#unrun[@]}" -gt 0 ]; then
    admission_detail="visit attempted $count of $planned targets (refused=$refused_total, unrun=${unrun[*]:-none}); inventory: $jobs"
    [ -n "$recovery_job" ] && admission_detail+="; stopped at $recovery_job — recover the existing RCH wrapper before retrying"
    [ -n "$tree_moved_job" ] && admission_detail+="; stopped at $tree_moved_job — working tree changed during non-overlay job"
    [ "$stopped_refusals" -eq 1 ] && admission_detail+="; stopped after $CHECK_CONSECUTIVE_REFUSAL_LIMIT consecutive refused jobs"
    printf '==== %s — %s\n' "$label" "$admission_detail" >>"$log"
  fi
    if [ "${#failed[@]}" -gt 0 ] || [ "${#killed[@]}" -gt 0 ] || [ "${#stale[@]}" -gt 0 ]; then
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (${#failed[@]} of $count jobs failed: ${failed[*]:-none}; killed: ${killed[*]:-none}$(kill_hid_note ${killed_shows[@]+"${killed_shows[@]}"}); isolated tests matching no test: ${stale[*]:-none}); ${admission_detail:+$admission_detail; }log: $log"
    gate_diag "---- $label: failed tests"
    grep -E '^test .+ \.\.\. FAILED$' "$log" >&2 || true
  elif [ "${#unrun[@]}" -gt 0 ]; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — $admission_detail; log: $log"
  elif ! grep -Eq '^test result: ok\. ' "$log" || [ "${passed_total:-0}" -le 0 ]; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — $count jobs exited 0 without a positive 'test result: ok. N passed' completion marker; log: $log"
  else
    record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
    gate_pass "$label ($count jobs, $passed_total passed)"
  fi
  if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ] || [ "$stopped_refusals" -eq 1 ]; then
    gate_verdict
    rc=$?
    exit "$rc"
  fi
}

# run_list_lane <worker> <result file>: one worker's package listings in order,
# as run_test_lane does for the test jobs, for cargo_test_lists.
run_list_lane() {
  local worker="$1" result="$2"
  local package part rc attempt consec_refused=0
  local recovery_job="" tree_moved_job="" outcome binaries
  local snap_before snap_after j_st j_fin j_t0 j_dur
  local -a budget
  : >"$result.log"
  : >"$result"
  for package in "${run_pkgs[@]}"; do
    [ "${pkg_worker[$package]}" = "$worker" ] || continue
    ! lane_ends || break
    lane_tally count 1
    budget=("RCH_TEST_TIMEOUT_SEC=$CHECK_TEST_TIMEOUT_SEC")
    [ -n "$worker" ] && budget+=("RCH_WORKER=$worker")
    if [ "$use_receipts" -eq 1 ]; then
      python3 -B "$tsp" receipt-cursor \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --tree "$CHECK_TREE_HASH" \
        --step "$label" --set-last "$package" --record-tried "$package" >/dev/null 2>&1 || true
    fi
    part="$job_dir/list-$package.log"
    j_st="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    j_t0="$(date +%s)"
    attempt=0
    while :; do
      attempt=$((attempt + 1))
      [ -z "$frozen_commit" ] && snap_before="$(worktree_snapshot)"
      env "${budget[@]}" RUST_LOG="$CHECK_RCH_LOG" RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
        rch exec "${source_args[@]}" -- cargo test -j "$CHECK_JOBS" "${CHECK_TEST_RUN_ARGS[@]}" -p "$package" -- --list </dev/null >"$part" 2>&1
      rc=$?
      if rch_completion_unsettled "$part"; then
        recovery_job="$package"
        break
      fi
      if [ -z "$frozen_commit" ]; then
        snap_after="$(worktree_snapshot)"
        if [ "$snap_before" != "$snap_after" ]; then
          tree_moved_job="$package"
          break
        fi
      fi
      if [ "$rc" -ne 0 ] && is_rch_offloader_unrun "$rc" "$part" && [ "$attempt" -lt "$CHECK_TEST_ATTEMPTS" ] && ! lane_ends; then
        continue
      fi
      break
    done
    j_fin="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    j_dur=$(($(date +%s) - j_t0))
    binaries="$(order_job_log "$part")"
    { printf '==== test list %s on %s (exit %s)\n' "$package" "${worker:-any worker}" "$rc"; cat "$part"; } >>"$result.log"
    outcome=""
    if [ -n "$recovery_job" ]; then
      if rch_finished_failure "$rc" "$part"; then lane_tally failed "$package"; else lane_tally unrun "$package"; fi
      lane_tally recovery "$package"
      stop_lanes
      break
    elif [ -n "$tree_moved_job" ]; then
      lane_tally unrun "$package"
      lane_tally tree-moved "$package"
      stop_lanes
      break
    elif [ "$rc" -eq 0 ] && [ "$binaries" = silent ] && grep -Fq 'Remote command finished: exit=0' "$part"; then
      lane_tally failed "$package"
      outcome="FAIL"
    elif [ "$rc" -eq 0 ] && [ -z "$binaries" ] && grep -Fq 'Remote command finished: exit=0' "$part"; then
      outcome="PASS"
    elif [ "$rc" -eq 0 ] || is_rch_offloader_unrun "$rc" "$part"; then
      lane_tally unrun "$package"
      lane_tally refused 1
      consec_refused=$((consec_refused + 1))
      [ "$consec_refused" -lt "$CHECK_CONSECUTIVE_REFUSAL_LIMIT" ] || break
    elif is_killed_exit_or_log "$rc" "$part"; then
      lane_tally killed "$package"
      outcome="KILLED"
    else
      lane_tally failed "$package"
      outcome="FAIL"
    fi
    [ -z "$outcome" ] || consec_refused=0
    if [ "$use_receipts" -eq 1 ] && [ -n "$outcome" ]; then
      local -a l_cmd=(rch exec "${source_args[@]}" -- cargo test -j "$CHECK_JOBS" "${CHECK_TEST_RUN_ARGS[@]}" -p "$package" -- --list)
      local l_cmd_json l_env_json
      l_cmd_json="$(json_array_of "${l_cmd[@]}")"
      [ -n "$worker" ] || [ -z "${RCH_WORKER:-}" ] || budget+=("RCH_WORKER=$RCH_WORKER")
      l_env_json="$(json_env_of "CARGO_TERM_COLOR=${CARGO_TERM_COLOR:-never}" "RCH_QUEUE_WHEN_BUSY=1" "RCH_REQUIRE_REMOTE=1" "${budget[@]}")"
      local -a rk_args=()
      if [ "$outcome" = "PASS" ] && [ "$package" = "$rerun_job" ]; then
        local kd
        for kd in "${rerun_killed_digests[@]}"; do
          rk_args+=(--repeats-killed "$kd")
        done
        rk_args+=(--rerun-reason "$CHECK_RERUN_KILLED_REASON")
      fi
      if ! write_job_receipt "$tsp" "$part.receipt-err" \
          --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$package" \
          --status "$outcome" --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
          --command-json "$l_cmd_json" --rch-env-json "$l_env_json" \
          --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
          --target-triple "$CHECK_TARGET_TRIPLE" --started "$j_st" --finished "$j_fin" \
          --duration-secs "$j_dur" --exit-code "$rc" --log-file "$part" \
          --visit "$visit_num" --attempt "$attempt" --run-id "${CHECK_RUN_ID:-}" "${rk_args[@]}" >/dev/null; then
        if [ "$outcome" = "PASS" ]; then
          lane_tally pass-not-kept "$(receipt_not_kept PASS "$package" "$part.receipt-err" "$result.log" | tr '\t\n' '  ')"
        else
          # A later visit could not see this FAIL or KILLED and would list the package again.
          lane_tally receipt-lost "$(receipt_not_kept "$outcome" "$package" "$part.receipt-err" "$result.log" | tr '\t\n' '  ')"
          stop_lanes
          break
        fi
      fi
    fi
  done
  lane_tally "done" ""
}

# test-list: `cargo test -p <package> -- --list` for every package, whatever
# groups its test jobs were split into, so that a target the split dropped is
# still listed. Each runs on the worker of the package's first test job, the
# one most likely to keep a part of what it needs; the workers run side by
# side. Every listing must complete with the offloader's marker and every named
# binary must list; a listing the offloader never ran is retried and then
# UNRUN, an executed failure is FAIL, and zero listed tests is UNRUN.
cargo_test_lists() {
  local label="test-list"
  local log="$LOG_DIR/test-list.log"
  if try_reuse_step "$label" "$log"; then
    return
  fi
  job_receipts_init_defaults
  local started t0 finished dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  if ! command -v rch >/dev/null 2>&1; then
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "$label" "UNRUN" "$started" "$finished" 0 "$log"
    gate_unrun "$label — rch is not installed; compiling steps go through rch (AGENTS.md); log: $log"
    return
  fi
  local jobs="$LOG_DIR/test-jobs.tsv" job_dir="$LOG_DIR/test-jobs"
  mkdir -p "$job_dir"
  [ -s "$jobs" ] || list_test_jobs >"$jobs" 2>"$job_dir/list.err"
  : >"$log"
  local frozen_commit=""
  local -a source_args=()
  if frozen_commit="$(frozen_source_commit)"; then
    source_args=(--base "$frozen_commit" --clean-overlay --no-overlay)
  fi
  local -A pkg_worker=()
  local -a all_pkgs=() lanes=()
  local package worker
  read -r -a lanes <<<"$CHECK_TEST_WORKERS"
  while IFS=$'\t' read -r package worker; do
    package="${package%%.*}"
    [ -z "${pkg_worker[$package]+x}" ] || continue
    all_pkgs+=("$package")
    pkg_worker[$package]="$worker"
  done < <(assign_test_workers "$jobs")
  local use_receipts=0 tsp="" expected_json="$job_dir/list-expected.json"
  local pending_file="$job_dir/list-pending.txt" status_json="$job_dir/list-status.json"
  local visit_num=1
  local -a run_pkgs=()
  if job_receipts_enabled; then
    use_receipts=1
    tsp="$(job_receipts_script)"
    local -a wpairs=()
    local p
    for p in "${all_pkgs[@]}"; do
      wpairs+=("${p}=${pkg_worker[$p]:-${RCH_WORKER:-}}")
    done
    local wjson
    wjson="$(json_env_of "${wpairs[@]}")"
    python3 -B -c '
import json, sys
pkgs, wmap, out_path, check_jobs, config_raw, source_raw, cargo_color, timeout = sys.argv[1:9]
config_args = config_raw.split() if config_raw else []
source_args = source_raw.split() if source_raw else []
workers = json.loads(wmap)
entries = []
for pkg in pkgs.split():
    cmd = ["rch", "exec", *source_args, "--", "cargo", "test", "-j", check_jobs, *config_args, "-p", pkg, "--", "--list"]
    env_obj = {
        "CARGO_TERM_COLOR": cargo_color,
        "RCH_QUEUE_WHEN_BUSY": "1",
        "RCH_REQUIRE_REMOTE": "1",
        "RCH_TEST_TIMEOUT_SEC": timeout,
    }
    if workers[pkg]:
        env_obj["RCH_WORKER"] = workers[pkg]
    entries.append({"step": "test-list", "job_label": pkg, "command": cmd, "rch_env": env_obj})
open(out_path, "w", encoding="utf-8").write(json.dumps(entries, indent=2) + "\n")
' "${all_pkgs[*]}" "$wjson" "$expected_json" "$CHECK_JOBS" "${CHECK_TEST_RUN_ARGS[*]}" \
      "${source_args[*]:-}" "${CARGO_TERM_COLOR:-never}" "$CHECK_TEST_TIMEOUT_SEC"
    local -a rid_args=()
    [ -n "${CHECK_RUN_ID:-}" ] && rid_args=(--active-run-id "$CHECK_RUN_ID")
    local pre_rc=0
    read_job_receipts "$tsp" "$status_json" \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
      --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
      --pending-out "$pending_file" "${rid_args[@]}" || pre_rc=$?
    # Which listings are missing is unknown, so none runs: a kept FAIL is not run again.
    if [ "$pre_rc" -eq 3 ]; then
      local r_why
      r_why="$(receipt_reader_stopped "$status_json" "$log")"
      finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      dur=$(($(date +%s) - t0))
      record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
      gate_unrun "$label — $r_why; log: $log"
      return
    fi
    visit_num="$(python3 -B "$tsp" receipt-cursor \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --tree "$CHECK_TREE_HASH" --step "$label" \
      --bump-visit --clear-tried \
      | python3 -B -c 'import json, sys; print(json.load(sys.stdin)["visit"])')"
    # A package's whole test job already has the package's name.
    local rerun_job="${CHECK_RERUN_KILLED_JOB:-}"
    local -a rerun_killed_digests=()
    if [[ "$rerun_job" == test-list.* ]]; then
      rerun_job="${rerun_job#test-list.}"
      take_killed_job "$rerun_job" || return
      run_pkgs=("$rerun_job")
    else
      rerun_job=""
      while IFS= read -r p; do
        [ -n "$p" ] && run_pkgs+=("$p")
      done <"$pending_file"
    fi
  else
    run_pkgs=("${all_pkgs[@]}")
  fi

  local count=0 refused_total=0 recovery_job="" tree_moved_job="" stopped_refusals=0
  local -a failed=() killed=() killed_shows=() unrun=() stale=() receipt_lost=() pass_not_kept=()
  local visit_log="$log"
  run_lanes run_list_lane "$job_dir/list-lane" "${lanes[@]}"
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  dur=$(($(date +%s) - t0))
  if [ "$use_receipts" -eq 1 ]; then
    local pass_note=""
    if [ "${#pass_not_kept[@]}" -gt 0 ]; then
      pass_note="$(printf '%s; ' "${pass_not_kept[@]}")"
    fi
    if [ "${#receipt_lost[@]}" -gt 0 ]; then
      # A FAIL or KILLED listing whose receipt was not kept ends the visit (fa-ep5k).
      local lost_text
      lost_text="$(printf '%s; ' "${receipt_lost[@]}")"
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
      gate_fail "$label (this visit: failed: ${failed[*]:-none}; killed: ${killed[*]:-none}; ${lost_text}${pass_note}log: $log)"
      gate_verdict
      exit $?
    fi
    local -a post_rid=()
    [ -n "${CHECK_RUN_ID:-}" ] && post_rid=(--active-run-id "$CHECK_RUN_ID")
    local merge_rc=0
    read_job_receipts "$tsp" "$status_json" \
      --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
      --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
      --refused-count "$refused_total" --write-log "$log" "${post_rid[@]}" || merge_rc=$?
    # The read rewrote the log from the receipts; a PASS that left none is named again.
    [ "${#pass_not_kept[@]}" -eq 0 ] || printf '==== %s\n' "${pass_not_kept[@]}" >>"$log"
    if [ "$merge_rc" -eq 3 ]; then
      # This visit's own results stand; the receipts kept by earlier visits are unread.
      local r_why
      r_why="$(receipt_reader_stopped "$status_json" "$log")"
      if [ "${#failed[@]}" -gt 0 ] || [ "${#killed[@]}" -gt 0 ]; then
        record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
        gate_fail "$label (this visit: failed: ${failed[*]:-none}; killed: ${killed[*]:-none}; and $r_why; log: $log)"
      else
        record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
        gate_unrun "$label — this visit ran $count listings, but $r_why; log: $log"
      fi
      if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ]; then
        gate_verdict
        exit $?
      fi
      return
    fi
    local m_st m_fin m_failed m_killed m_missing m_prog
    m_st="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["earliest_started"])' "$status_json")"
    m_fin="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["latest_finished"])' "$status_json")"
    m_failed="$(python3 -B -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["failed_jobs"]))' "$status_json")"
    m_killed="$(python3 -B -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["killed_jobs"]))' "$status_json")"
    m_missing="$(python3 -B -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["missing_jobs"]))' "$status_json")"
    m_prog="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["progress_line"])' "$status_json")"
    local step_st="$started" step_fin="$finished"
    [ "$m_st" != "none" ] && [[ "$m_st" < "$step_st" ]] && step_st="$m_st"
    [ "$m_fin" != "none" ] && [ "$count" -eq 0 ] && step_fin="$m_fin"
    if [ -n "$m_failed" ] || [ -n "$m_killed" ] || [ "${#failed[@]}" -gt 0 ] || [ "${#killed[@]}" -gt 0 ]; then
      record_step_verdict "$label" "FAIL" "$step_st" "$step_fin" "$dur" "$log"
      gate_fail "$label (failed: ${m_failed:-${failed[*]:-none}}; killed: ${m_killed:-${killed[*]:-none}}; ${pass_note}$m_prog); log: $log"
    elif [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ] || [ -n "$m_missing" ]; then
      record_step_verdict "$label" "UNRUN" "$step_st" "$step_fin" "$dur" "$log"
      gate_unrun "$label — ${pass_note}$m_prog; log: $log"
    elif ! grep -Eq ': test$' "$log"; then
      record_step_verdict "$label" "UNRUN" "$step_st" "$step_fin" "$dur" "$log"
      gate_unrun "$label — every listing exited 0 with zero listed tests; log: $log"
    else
      record_step_verdict "$label" "PASS" "$step_st" "$step_fin" "$dur" "$log"
      gate_pass "$label (${#all_pkgs[@]} package listings; $m_prog)"
    fi
    if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ]; then
      gate_verdict
      exit $?
    fi
    return
  fi
  local recovery_detail=""
  if [ -n "$recovery_job" ]; then
    recovery_detail="; recover the existing RCH wrapper before retrying"
  elif [ -n "$tree_moved_job" ]; then
    recovery_detail="; working tree changed during non-overlay listing"
  fi
  if [ "${#failed[@]}" -gt 0 ] || [ "${#killed[@]}" -gt 0 ]; then
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    if [ "${#killed[@]}" -gt 0 ]; then
      gate_fail "$label (failed: ${failed[*]:-none}; killed: ${killed[*]:-none})$recovery_detail; log: $log"
    else
      gate_fail "$label (${#failed[@]} of $count package listings failed: ${failed[*]})$recovery_detail; log: $log"
    fi
  elif [ "${#unrun[@]}" -gt 0 ] || [ "$count" -eq 0 ]; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — ${#unrun[@]} of $count package listings did not run or complete: ${unrun[*]:-no packages}$recovery_detail; log: $log"
  elif ! grep -Eq ': test$' "$log"; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — every listing exited 0 with zero listed tests; log: $log"
  else
    record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
    gate_pass "$label ($count package listings)"
  fi
  if [ -n "$recovery_job" ] || [ -n "$tree_moved_job" ]; then
    gate_verdict
    exit $?
  fi
}

# run_gate <label> <script> <args...>
# A sub-gate that reports under the verdict contract itself (bead fa-37f):
# exit 0 is PASS; exit 2 with an UNRUN line in its transcript is UNRUN;
# anything else is FAIL, with the sub-gate's FAIL lines on stderr. Its full
# transcript goes to the step log.
run_gate() {
  local label="$1"; shift
  local log="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.log"
  if try_reuse_step "$label" "$log"; then
    return
  fi
  local use_local_receipt=0 tsp="" cmd_json="" expected_json="" status_json=""
  case "$label" in
    conformance-mutation|gate-evidence|invariants|invariants-negative) ;;
    *)
      if job_receipts_enabled; then
        job_receipts_init_defaults
        use_local_receipt=1
        tsp="$(job_receipts_script)"
        cmd_json="$(json_array_of bash "$@")"
        expected_json="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.gate-expected.json"
        status_json="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.gate-status.json"
        python3 -B -c '
import json, sys
out = [{"step": sys.argv[1], "job_label": sys.argv[2], "command": json.loads(sys.argv[3]), "rch_env": {}}]
open(sys.argv[4], "w", encoding="utf-8").write(json.dumps(out) + "\n")
' "$label" "$label" "$cmd_json" "$expected_json"
        local -a rid_args=()
        [ -n "${CHECK_RUN_ID:-}" ] && rid_args=(--active-run-id "$CHECK_RUN_ID")
        local pre_rc=0
        read_job_receipts "$tsp" "$status_json" \
          --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --commit "$CHECK_COMMIT_HASH" \
          --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$CHECK_TARGET_TRIPLE" \
          --check-script-blob "$CHECK_SCRIPT_BLOB" --expected-jobs "$expected_json" \
          --write-log "$log" "${rid_args[@]}" || pre_rc=$?
        if [ "$pre_rc" -eq 3 ]; then
          local r_now r_why
          r_why="$(receipt_reader_stopped "$status_json" "$log")"
          r_now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
          record_step_verdict "$label" "UNRUN" "$r_now" "$r_now" 0 "$log"
          gate_unrun "$label — $r_why; log: $log"
          return
        fi
        if [ "$pre_rc" -eq 0 ] || [ "$pre_rc" -eq 1 ]; then
          local r_st r_fin
          r_st="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["earliest_started"])' "$status_json")"
          r_fin="$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["latest_finished"])' "$status_json")"
          if [ "$pre_rc" -eq 0 ]; then
            record_step_verdict "$label" "PASS" "$r_st" "$r_fin" 0 "$log"
            gate_pass "$label (reused receipt)"
            return
          else
            record_step_verdict "$label" "FAIL" "$r_st" "$r_fin" 0 "$log"
            gate_fail "$label (kept FAIL receipt for commit ${CHECK_COMMIT_HASH:0:12}); log: $log"
            return
          fi
        fi
      fi
      ;;
  esac
  local started t0 finished t1 dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  local moved
  if [ "$use_local_receipt" -eq 1 ] && moved="$(checkout_left_the_frozen_commit)"; then
    local_step_unjudged "$label" "$log" "did not run: the checkout has moved, $moved" "$started" "$started" 0
    return
  fi
  # A gate script never writes this run's step manifest. A selftest that
  # inherited CHECK_STEP_MANIFEST once truncated it, erasing every earlier
  # record, so the script runs with the manifest read-only, and a manifest
  # that changed anyway fails the step.
  local manifest_sum="absent"
  if [ -f "$STEP_MANIFEST" ]; then
    manifest_sum="$(sha256sum "$STEP_MANIFEST" | cut -d' ' -f1)"
    chmod a-w "$STEP_MANIFEST"
  fi
  # Only the conformance inversions keep receipts of this run themselves.
  if [ "$label" = conformance-mutation ]; then
    bash "$@" >"$log" 2>&1
  else
    without_this_run bash "$@" >"$log" 2>&1
  fi
  local rc=$?
  # What a repeat of a killed job named before it ran (fa-eudr) reaches the transcript
  # too, indented, so that it counts as no verdict of its own.
  sed -n 's/^==== --rerun-killed /    from the log: ==== --rerun-killed /p' "$log"
  local manifest_now="absent"
  if [ -f "$STEP_MANIFEST" ]; then
    chmod u+w "$STEP_MANIFEST"
    manifest_now="$(sha256sum "$STEP_MANIFEST" | cut -d' ' -f1)"
  fi
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1="$(date +%s)"
  dur=$((t1 - t0))
  local tally
  tally="$(grep -E '^[a-z0-9-]+: [0-9]+ passed, [0-9]+ failed, [0-9]+ unrun$' "$log" | tail -n 1)"
  if [ "$manifest_now" != "$manifest_sum" ]; then
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label changed this run's step manifest ($STEP_MANIFEST); a gate script must not inherit CHECK_STEP_MANIFEST; log: $log"
  elif [ "$use_local_receipt" -eq 1 ] && moved="$(checkout_left_the_frozen_commit)"; then
    local_step_unjudged "$label" "$log" "exit $rc, but the checkout moved while it ran, $moved" \
      "$started" "$finished" "$dur"
  elif [ "$rc" -eq 0 ]; then
    local lost=""
    if [ "$use_local_receipt" -eq 1 ] && ! write_job_receipt "$tsp" "$log.receipt-err" \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$label" \
        --status PASS --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
        --command-json "$cmd_json" --rch-env-json "{}" \
        --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
        --target-triple "$CHECK_TARGET_TRIPLE" --started "$started" --finished "$finished" \
        --duration-secs "$dur" --exit-code "$rc" --log-file "$log" \
        --run-id "${CHECK_RUN_ID:-}" >/dev/null; then
      lost="; $(receipt_not_kept PASS "$label" "$log.receipt-err" "$log")"
    fi
    record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
    gate_pass "$label ($tally$lost)"
  elif [ "$rc" -eq 2 ] && grep -q '^UNRUN ' "$log"; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — $(grep -m1 '^UNRUN ' "$log" | cut -c7-); log: $log"
  else
    local lost=""
    if [ "$use_local_receipt" -eq 1 ] && ! write_job_receipt "$tsp" "$log.receipt-err" \
        --store-dir "$CHECK_JOB_RECEIPTS_DIR" --step "$label" --job-label "$label" \
        --status FAIL --commit "$CHECK_COMMIT_HASH" --tree "$CHECK_TREE_HASH" \
        --command-json "$cmd_json" --rch-env-json "{}" \
        --check-script-blob "$CHECK_SCRIPT_BLOB" --toolchain "$CHECK_TOOLCHAIN" \
        --target-triple "$CHECK_TARGET_TRIPLE" --started "$started" --finished "$finished" \
        --duration-secs "$dur" --exit-code "$rc" --log-file "$log" \
        --run-id "${CHECK_RUN_ID:-}" >/dev/null; then
      lost="; $(receipt_not_kept FAIL "$label" "$log.receipt-err" "$log")"
    fi
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (exit $rc; $tally$lost); log: $log"
    # The script's own failures, such as what a killed job's log showed (fa-eudr), in the
    # transcript as well, indented under the step's one FAIL line.
    sed -n 's/^FAIL /    from the log: FAIL /p' "$log"
    grep '^FAIL ' "$log" >&2 || true
    if [ -n "$lost" ]; then
      # No later visit could see this FAIL, and it would run the gate again.
      gate_verdict
      exit $?
    fi
  fi
}

# The invariant gates judge checkers only over a passing test step. A test
# step that did not run every job leaves checkers out of the transcript for
# reasons that are not the product's (2026-10-29: 195 refused jobs read as 283
# failed checkers), so both stay UNRUN until the test step passes.
run_invariant_gates() {
  if grep -F '"step":"test",' "$STEP_MANIFEST" 2>/dev/null | tail -n 1 | grep -Fq '"status":"PASS"'; then
    local inv_root="${FROZEN_ARCHIVE_ROOT:-$ROOT}"
    run_gate "invariants" "$ROOT/scripts/invariants_check.sh" \
      "$inv_root/registries/invariants.toml" "$LOG_DIR/test.log"
    run_gate "invariants-negative" "$ROOT/scripts/tests/invariants_negative.sh" \
      "$inv_root/registries/invariants.toml" "$LOG_DIR/test.log" "$LOG_DIR/invariants-negative"
    return
  fi
  local label log now
  for label in invariants invariants-negative; do
    log="$LOG_DIR/$label.log"
    now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'UNRUN %s — the test step did not pass, so its transcript is incomplete\n' "$label" >"$log"
    record_step_verdict "$label" "UNRUN" "$now" "$now" 0 "$log"
    gate_unrun "$label — the test step did not pass; checkers are judged only over a passing test step; log: $log"
  done
}

# Gate evidence witness & per-crate ratchet (bead fa-czx): listed tests match
# executed tests, no source test disappears without `Retired-tests:`, and
# per-crate negative test / assert counts do not decrease without
# `Weakened-tests:`; then the invariant gates. Under a frozen receipted run
# (fa-r8zg.52) all three judge a `git archive` copy of the frozen commit, never
# the live checkout, and only a copy made whole (fa-46mj): both statuses are
# read and the rest of the stream drained, because macOS tar exits at the
# archive's end marker and git archive would die of SIGPIPE writing its
# trailing padding. A copy not made whole leaves all three UNRUN.
run_evidence_gates() {
  local evidence_root="$ROOT" evidence_commit="HEAD" copy_failed="" label log now
  FROZEN_ARCHIVE_ROOT=""
  if [ "${CHECK_FROZEN_ACTIVE:-0}" = "1" ] && [[ "${CHECK_COMMIT_HASH:-}" =~ ^[0-9a-f]{40}$ ]] \
    && grep -F '"step":"test",' "$STEP_MANIFEST" 2>/dev/null | tail -n 1 | grep -Fq '"status":"PASS"'; then
    FROZEN_ARCHIVE_ROOT="$LOG_DIR/frozen-commit-tree"
    mkdir -p "$FROZEN_ARCHIVE_ROOT"
    git -C "$ROOT" archive "$CHECK_COMMIT_HASH" 2>"$LOG_DIR/frozen-commit-tree.err" \
      | { tar -x -C "$FROZEN_ARCHIVE_ROOT" 2>>"$LOG_DIR/frozen-commit-tree.err"; tar_rc=$?; cat >/dev/null; exit "$tar_rc"; }
    local copy_rc=("${PIPESTATUS[@]}")
    if [ "${copy_rc[0]}" -ne 0 ] || [ "${copy_rc[1]}" -ne 0 ]; then
      copy_failed="git archive exit ${copy_rc[0]}, tar exit ${copy_rc[1]}; see $LOG_DIR/frozen-commit-tree.err"
    fi
    evidence_root="$FROZEN_ARCHIVE_ROOT"
    evidence_commit="$CHECK_COMMIT_HASH"
  fi
  if [ -n "$copy_failed" ]; then
    for label in gate-evidence invariants invariants-negative; do
      log="$LOG_DIR/$label.log"
      now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      printf 'UNRUN %s — the frozen commit %s was not copied whole (%s)\n' \
        "$label" "$CHECK_COMMIT_HASH" "$copy_failed" >"$log"
      record_step_verdict "$label" "UNRUN" "$now" "$now" 0 "$log"
      gate_unrun "$label — the frozen commit was not copied whole ($copy_failed); log: $log"
    done
    return
  fi
  run_gate "gate-evidence" "$ROOT/scripts/gate_evidence_check.sh" \
    "$evidence_root" "$LOG_DIR/test-list.log" "$LOG_DIR/test.log" "$LOG_DIR/gate-evidence" \
    --require-binary-coverage --landing "$ROOT" "$evidence_commit"
  # Invariant cross-check (bead fa-37f): every live clause's checker and
  # negative tests ran and passed in THIS run's test transcript; then the
  # same gate is shown able to fail on a planted rename.
  run_invariant_gates
}

public_ledger_unit() {
  python3 -B "$ROOT/scripts/python_tests.py" --junit "$LOG_DIR/public-ledger-unit.xml"
}

# ---- Rust -------------------------------------------------------------------
if [ "$BENCH_ONLY" -eq 1 ]; then
  cargo_build "bench-smoke" run -p fa-bench --bin fa-bench -- --smoke --json
  gate_verdict
  rc=$?
  exit "$rc"
fi

run_step "acceptance-readiness" bash "$ROOT/scripts/close_bead.sh" --readiness --gate --repository "$ROOT"
run_step "fmt" cargo fmt --all --check
if [ "$QUICK" -eq 0 ]; then
  run_step "public-ledger-unit" public_ledger_unit
fi
# With a build lane, `check` and `clippy` run beside the test jobs, so they are
# asked for after the test step; without one, before it.
builds_lane=""
[ "$QUICK" -eq 0 ] && builds_have_a_lane && builds_lane="+builds"
if [ -z "$builds_lane" ]; then
  single_build check
  single_build clippy
fi
if [ "$QUICK" -eq 0 ]; then
  # The test jobs run first: a listing that lands on a worker which still holds
  # its package's build repeats none of it.
  cargo_test_jobs "$builds_lane"
  if [ -n "$builds_lane" ]; then
    end_visit_at_a_lost_build_receipt
    single_build check
    single_build clippy
  fi
  cargo_test_lists
  # Gate evidence witness & per-crate ratchet (bead fa-czx), then the invariant
  # cross-check (bead fa-37f).
  run_evidence_gates
  single_build robot-schema
  single_build fuzz-smoke
  single_build bench-smoke
  # Substrate conformance mutation gate (plan §16.3, bead fa-zy1):
  # inverts each #[test] in crates/fa-conformance/tests/substrate.rs via
  # FA_CONFORMANCE_INVERT and proves that exactly that test fails.
  run_gate "conformance-mutation" "$ROOT/scripts/conformance_mutation.sh"
  if cargo deny --version >/dev/null 2>&1; then
    # Full cargo deny --locked check plus source, registry and Cx parity.
    # The JSON verdict points at the unabridged cargo-deny diagnostics.
    run_step "deny" python3 -B "$ROOT/scripts/foundation_closure_check.py" \
      --json --receipts-dir "$LOG_DIR"
  else
    record_step_verdict "deny" "UNRUN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$LOG_DIR/deny.log"
    gate_unrun "deny — cargo-deny is not installed; the dependency allowlists in deny.toml were not checked"
  fi
fi

# ---- Non-Rust gates ----------------------------------------------------------
if [ "$QUICK" -eq 0 ]; then
  run_gate "installer-integration" "$ROOT/scripts/tests/installer_integration.sh"
fi

# ubs: the bug scanner as a STATIC scan (`--no-cargo`; it compiles nothing),
# one package directory at a time with test code out of scope. Why per
# directory and what is in scope: scripts/ubs_scan.sh and .ubsignore. Each
# directory needs a complete scan with 0 critical findings; a partial scan is
# UNRUN, never a pass.
run_gate "ubs" "$ROOT/scripts/ubs_scan.sh"

# Lint our scripts with shellcheck (the gate library is adopted verbatim and exempt).
SHELL_FILES=(install.sh)
while IFS= read -r _sh_file; do
  [ -n "$_sh_file" ] && SHELL_FILES+=("$_sh_file")
done < <(git ls-files --cached --others --exclude-standard -- 'scripts/*.sh' | grep -v 'scripts/lib/gate_verdict.sh')
if [ "${#SHELL_FILES[@]}" -gt 0 ]; then
  run_step "shellcheck" shellcheck -S warning "${SHELL_FILES[@]}"
fi
run_gate "gate-evidence-negative" "$ROOT/scripts/tests/gate_evidence_negative.sh" \
  "$ROOT" "$LOG_DIR/gate-evidence-negative"
run_step "local-proof-selftest" bash "$ROOT/scripts/local_proof_selftest.sh"
run_gate "tier0-selftest" "$ROOT/scripts/tests/tier0_selftest.sh"
run_gate "check-classify" "$ROOT/scripts/tests/check_classify.sh"
run_gate "merge-train-selftest" "$ROOT/scripts/tests/merge_train_selftest.sh"
run_gate "owner-watch-selftest" "$ROOT/scripts/tests/owner_watch_selftest.sh"
run_gate "close-bead-selftest" "$ROOT/scripts/tests/close_bead_selftest.sh"
run_gate "gate-health-selftest" "$ROOT/scripts/tests/gate_health_selftest.sh"
run_gate "docs-sync" "$ROOT/scripts/docs_sync_check.sh" "$ROOT"

# Registries: every TOML under registries/ is consumed by compiled code and
# validated by the fa-registry / fa-model tests, which `test` above ran. This
# step asserts the closure: a registry file nothing embeds is a dead artifact.
REG_LOG="$LOG_DIR/registries.log"
if ! try_reuse_step "registries" "$REG_LOG"; then
  REG_STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  REG_FAIL=0
  : >"$REG_LOG"
  for f in registries/*.toml; do
    base="$(basename "$f")"
    if ! grep -rq "registries/$base" crates/ --include='*.rs'; then
      printf 'FAIL %s is not embedded\n' "$base" >>"$REG_LOG"
      gate_fail "registry $base is not embedded by any crate (dead artifact)"
      REG_FAIL=1
    else
      printf 'PASS %s is embedded\n' "$base" >>"$REG_LOG"
    fi
  done
  REG_FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ "$REG_FAIL" -eq 0 ]; then
    record_step_verdict "registries" "PASS" "$REG_STARTED" "$REG_FINISHED" 0 "$REG_LOG"
    gate_pass "registries — every registries/*.toml is embedded by code"
  else
    record_step_verdict "registries" "FAIL" "$REG_STARTED" "$REG_FINISHED" 0 "$REG_LOG"
  fi
fi
if [ "$QUICK" -eq 0 ]; then
  single_build registry-check
  single_build reachability
fi

# Forbidden dependencies (plan §1 constraint 1): every first-party crate may
# depend DIRECTLY only on first-party crates and the admitted foundations. The
# foundations' own transitive dependencies (serde, tokio, … inside asupersync,
# frankengraphdb, franken_networkx, fastmcp-rust, frankensympy, franken_markdown) are confined to their pinned
# closures and are deny.toml's business (cargo deny), not this tripwire's.
# What this admits that a lockfile grep would not: foundation-transitive paths.
# What it still catches: any new direct dependency of fa-* on anything else.
DEPS_LOG="$LOG_DIR/forbidden-deps.log"
if try_reuse_step "forbidden-deps" "$DEPS_LOG"; then
  :
elif ! command -v jq >/dev/null 2>&1; then
  record_step_verdict "forbidden-deps" "UNRUN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$DEPS_LOG"
  gate_unrun "forbidden-deps — jq is not installed; first-party direct dependencies were not checked"
else
  DEPS_STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  # Two steps, each checked: a failed `cargo metadata` must not become an
  # empty edge list that jq turns into a green zero-edge verdict.
  if cargo metadata --no-deps --format-version 1 >"$DEPS_LOG.json" 2>>"$DEPS_LOG" \
    && jq -r '.packages[] | .name as $p | .dependencies[] | "\($p) \(.name)"' <"$DEPS_LOG.json" >"$DEPS_LOG.pairs" 2>>"$DEPS_LOG" \
    && [ -s "$DEPS_LOG.pairs" ]; then
    DEP_FAIL=0
    while read -r pkg dep; do
      case "$dep" in
        fa|fa-*|asupersync|fgdb|fgdb-*|fnx-*|fastmcp-rust|fastmcp-*|fsym-bigint|fsym-rational|fsym-budget|fmd-font|franken_markdown) ;;
        *)
          gate_fail "forbidden-deps — $pkg depends directly on \`$dep\`, which is neither first-party nor a foundation"
          DEP_FAIL=1
          ;;
      esac
    done <"$DEPS_LOG.pairs"
    if [ "$DEP_FAIL" -eq 0 ]; then
      record_step_verdict "forbidden-deps" "PASS" "$DEPS_STARTED" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$DEPS_LOG"
      gate_pass "forbidden-deps — every first-party direct dependency is first-party or a foundation ($(wc -l <"$DEPS_LOG.pairs" | tr -d ' ') edges)"
    else
      record_step_verdict "forbidden-deps" "FAIL" "$DEPS_STARTED" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$DEPS_LOG"
    fi
  else
    record_step_verdict "forbidden-deps" "UNRUN" "$DEPS_STARTED" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$DEPS_LOG"
    gate_unrun "forbidden-deps — cargo metadata or jq did not produce the dependency edges (offloader, toolchain, or empty output); log: $DEPS_LOG"
  fi
fi

# Resolved foundation sources, singleton type identities and production feature
# ceilings, separately for each shipped posture. Metadata's workspace feature
# union is never attributed to one posture. Preserve the direct-name tripwire
# above; this gate adds resolved identities, not a replacement exception list.
run_gate "foundations" "$ROOT/scripts/check-forbidden-deps.sh" "$LOG_DIR/foundations"
run_step "foundations-negative" python3 -B "$ROOT/scripts/tests/foundation_negative.py" \
  "$LOG_DIR/foundations" "$LOG_DIR/foundations-negative"
run_gate "doctrine" "$ROOT/scripts/doctrine_check.sh" "$ROOT" "$LOG_DIR/foundations"
run_gate "doctrine-negative" "$ROOT/scripts/tests/doctrine_negative.sh" \
  "$LOG_DIR/foundations" "$LOG_DIR/doctrine-negative"

# The reference model must not reach the production arithmetic through a
# registry dependency. Observed before fa-pri: fa-reference -> fa-registry ->
# fa-money. Check the actual resolved normal closure, not just direct edges.
REFERENCE_LOG="$LOG_DIR/reference-boundary.log"
if try_reuse_step "reference-boundary" "$REFERENCE_LOG"; then
  :
elif cargo tree --locked -p fa-reference --edges normal --prefix none --format '{p}' >"$REFERENCE_LOG" 2>"$REFERENCE_LOG.stderr" \
  && [ -s "$REFERENCE_LOG" ]; then
  REFERENCE_FAIL=0
  while read -r pkg rest; do
    case "$pkg" in
      fa-reference|fa-registry|fa-time) ;;
      *) gate_fail "reference-boundary — production dependency in oracle closure: $pkg $rest"; REFERENCE_FAIL=1 ;;
    esac
  done <"$REFERENCE_LOG"
  if [ "$REFERENCE_FAIL" -eq 0 ]; then
    record_step_verdict "reference-boundary" "PASS" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$REFERENCE_LOG"
    gate_pass "reference-boundary — oracle imports only registry data and calendar primitives"
  else
    record_step_verdict "reference-boundary" "FAIL" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$REFERENCE_LOG"
  fi
else
  record_step_verdict "reference-boundary" "UNRUN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$REFERENCE_LOG"
  gate_unrun "reference-boundary — cargo tree did not resolve the oracle closure; log: $REFERENCE_LOG.stderr"
fi

# Workspace topology (bead fa-37f): the cargo graph obeys the layer order of
# registries/workspace_topology.toml (plan §18.1) and every crate has a row;
# then the same gate is shown able to fail on planted defects.
TOPOLOGY_META="$LOG_DIR/topology-metadata.json"
if ! command -v jq >/dev/null 2>&1; then
  record_step_verdict "topology" "UNRUN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$LOG_DIR/topology.log"
  gate_unrun "topology — jq is not installed; the cargo graph was not read"
elif cargo metadata --no-deps --format-version 1 >"$TOPOLOGY_META" 2>"$TOPOLOGY_META.stderr" \
  && [ -s "$TOPOLOGY_META" ]; then
  run_gate "topology" "$ROOT/scripts/topology_check.sh" \
    "$ROOT/registries/workspace_topology.toml" "$TOPOLOGY_META"
  run_gate "topology-negative" "$ROOT/scripts/tests/topology_negative.sh" \
    "$ROOT/registries/workspace_topology.toml" "$TOPOLOGY_META" "$LOG_DIR/topology-negative"
else
  cat "$TOPOLOGY_META" "$TOPOLOGY_META.stderr" >"$LOG_DIR/topology.log"
  record_step_verdict "topology" "UNRUN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0 "$LOG_DIR/topology.log"
  gate_unrun "topology — cargo metadata did not produce the workspace graph; log: $TOPOLOGY_META.stderr"
fi

gate_verdict
