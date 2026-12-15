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
# STEPS (37 in full mode):
# CANONICAL_STEPS: bench-smoke, fmt, public-ledger-unit, check, clippy, test-list, test, gate-evidence, invariants, invariants-negative, robot-schema, fuzz-smoke, conformance-mutation, deny, installer-integration, ubs, shellcheck, gate-evidence-negative, local-proof-selftest, tier0-selftest, check-classify, merge-train-selftest, owner-watch-selftest, close-bead-selftest, gate-health-selftest, docs-sync, registries, registry-check, reachability, forbidden-deps, foundations, foundations-negative, doctrine, doctrine-negative, reference-boundary, topology, topology-negative
#   fmt, public-ledger-unit (Python publisher, protocol, forensic replay driver,
#   source oracle and custody tests; not native replay or cryptographic verification),
#   check, clippy (-D warnings),
#   test-list + test (one rch command per
#   package or test target, each under the worker cap, fa-0hs4.2), gate-evidence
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

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

if [ "$#" -eq 1 ] && [ "$1" = "--tlc-models" ]; then
  exec python3 -B "$ROOT/scripts/tlc_models.py"
fi
if [ "$#" -eq 1 ] && [ "$1" = "--lean-proofs" ]; then
  exec python3 -B "$ROOT/scripts/lean_proofs.py"
fi

QUICK=0
BENCH_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=1 ;;
    --bench) BENCH_ONLY=1 ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf 'FAIL check.sh: unknown argument %s\n' "$arg"; exit 2 ;;
  esac
done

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

CHECK_TREE_HASH="$(git rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)"
CHECK_TOOLCHAIN="$(rustc --version 2>/dev/null || echo unavailable)"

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
# unconfirmed", etc. and no "Remote command finished" marker). If "Remote
# command finished" is present, the remote command executed and its exit code
# is a product verdict (returns 1 -> FAIL).
is_rch_offloader_unrun() {
  local rc="$1" log="$2"
  [ "$rc" -eq 103 ] && return 0
  if [ -f "$log" ] && grep -Fq 'Remote command finished' "$log"; then
    return 1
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

gate_init "check.sh" check_summary
# Preserve the signal status for the EXIT summary instead of the last command's
# successful status when an unfinished step is interrupted.
trap 'exit 130' INT
trap 'exit 143' TERM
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
  local started t0 finished t1 dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  if ! command -v "$1" >/dev/null 2>&1; then
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "$label" "UNRUN" "$started" "$finished" 0 "$log"
    gate_unrun "$label — $1 is not installed; did not run; log: $log"
    return
  fi
  "$@" >"$log" 2>&1
  local rc=$?
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1="$(date +%s)"
  dur=$((t1 - t0))
  if [ "$rc" -eq 0 ]; then
    record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
    gate_pass "$label"
    return
  fi
  if is_rch_offloader_unrun "$rc" "$log"; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — the rch offloader did not run the command (exit $rc: refused, no admissible worker, SSH timeout, or lost the worker before completion; retryable, not a product verdict); log: $log"
  else
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (exit $rc); log: $log"
    gate_diag "---- $label: last 40 lines of $log"
    tail -n 40 "$log" >&2
  fi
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
CHECK_JOBS="${CHECK_JOBS:-2}"
# CHECK_TEST_WORKERS="<worker> <worker>...": each package's test jobs and its
# test listing run on one assigned worker, so no worker has to hold the whole
# test pool (about 62 GB on 2026-10-29, more than any worker kept free; rch
# drops slots near 15 GB free). Unset, every rch step uses $RCH_WORKER.
CHECK_TEST_WORKERS="${CHECK_TEST_WORKERS:-}"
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
cargo_build() {
  local label="$1" sub="$2"; shift 2
  local log="$LOG_DIR/${label//[^A-Za-z0-9_.-]/_}.log"
  if try_reuse_step "$label" "$log"; then
    return
  fi
  local started t0 finished t1 dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  if ! command -v rch >/dev/null 2>&1; then
    finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "$label" "UNRUN" "$started" "$finished" 0 "$log"
    gate_unrun "$label — rch is not installed; compiling steps go through rch (AGENTS.md); log: $log"
    return
  fi
  RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
    rch exec -- cargo "$sub" -j "$CHECK_JOBS" "${CHECK_TEST_CONFIG_ARGS[@]}" "$@" >"$log" 2>&1
  local rc=$?
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1="$(date +%s)"
  dur=$((t1 - t0))
  if rch_completion_unsettled "$log"; then
    if rch_finished_failure "$rc" "$log"; then
      record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
      gate_fail "$label — remote command failed (exit $rc); recover the existing RCH wrapper before retrying; log: $log"
    else
      record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
      gate_unrun "$label — remote completion or source release is unconfirmed; recover the existing RCH wrapper before retrying; log: $log"
    fi
    gate_verdict
    exit $?
  fi
  if [ "$rc" -eq 0 ]; then
    if ! grep -Fq 'Remote command finished: exit=0' "$log"; then
      record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
      gate_unrun "$label — exit 0 without 'Remote command finished: exit=0' completion marker; log: $log"
      return
    fi
    case "$sub" in
      check|clippy)
        if ! grep -Eq '^[[:space:]]*Finished ' "$log"; then
          record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
          gate_unrun "$label — exit 0 without cargo 'Finished' completion marker; log: $log"
          return
        fi
        ;;
      test)
        if [ "$label" = "test-list" ]; then
          if ! grep -Eq ': test$' "$log"; then
            record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
            gate_unrun "$label — exit 0 with zero listed tests; log: $log"
            return
          fi
        else
          local passed_total
          passed_total="$(awk '/^test result: ok\./ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
          if ! grep -Eq '^test result: ok\. ' "$log" || [ "${passed_total:-0}" -le 0 ]; then
            record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
            gate_unrun "$label — exit 0 without a positive 'test result: ok. N passed' completion marker (passed=${passed_total:-0}); log: $log"
            return
          fi
        fi
        ;;
    esac
    record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
    gate_pass "$label"
    return
  fi
  if is_rch_offloader_unrun "$rc" "$log"; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — the rch offloader did not run the command (exit $rc: refused, no admissible worker, SSH timeout, or lost the worker before completion; retryable, not a product verdict); log: $log"
  else
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (exit $rc); log: $log"
    gate_diag "---- $label: last 40 lines of $log"
    tail -n 40 "$log" >&2
  fi
}

# ---- the workspace test, one rch command per job (fa-0hs4.2) ----------------
# rch kills any one remote command at its build/test cap (1800 s), and a
# single `cargo test --workspace` has not finished under it since 10-25. So
# `test` runs, in sequence, one command per package; one per lib+bins, doc and
# integration target of the packages in TEST_SPLIT_PACKAGES; and one per test
# in TEST_ISOLATED, which its target's command skips by exact name. The step
# log is their concatenation. Nothing is excluded: test-list stays one
# --workspace listing, so gate-evidence's inventory witness (and
# local_proof_verify's) fails the step if the split ever drops a test. Each
# command runs --no-fail-fast, so one red binary never hides another. A
# command the offloader never ran is retried (CHECK_TEST_ATTEMPTS); an
# executed failure, a cap kill (exit 137) included, never is. An unsettled
# completion or source namespace requires recovery of the existing wrapper.
# An isolated test that matches no test fails the step, so the list cannot go stale.
# Exhausted or unconfirmed admission stops the remaining submissions and the
# gate with a nonzero verdict. Completed failures keep precedence over UNRUN;
# the complete intended inventory and every attempted command stay in the logs.
# An isolated command runs one test, so it carries its own rch test budget
# (CHECK_ISOLATED_TIMEOUT_SEC, via RCH_TEST_TIMEOUT_SEC); every other command
# keeps the fleet's cap.
TEST_SPLIT_PACKAGES="fa fa-cli fa-journal fa-mcp fa-notary fa-registers fa-verify fad"
# "<package> <--lib|--test=NAME> <test path>": tests that alone take a large
# share of the cap. Sweep of 10-27 (vmi1153651): the fa metamorphic binary
# took 1,598-1,640 s, its last 1,500 s these five tests in parallel; the
# capsule-ceiling batch test alone ran about 55 min of a 3,553 s fa-journal
# lib run (gate z190, fa-wo2n's O(m^2) staging), past the 1800 s cap. Alone
# under a 5400 s budget on vmi1227854 (10-29) it was still running after
# about 64 min of test time when the budget killed it, so the isolated
# budget allows 3 h.
TEST_ISOLATED=(
  "fa --test=metamorphic draft_promote_equals_trunk_post"
  "fa --test=metamorphic export_import_identity_on_fixture_books"
  "fa --test=metamorphic metamorphic_draft_promote_equals_trunk_post"
  "fa --test=metamorphic metamorphic_export_reread_identity_on_fixture_books"
  "fa --test=metamorphic retention_cut_preserves_certified_results"
  "fa-journal --lib batch::tests::batch_exceeding_v1_capsule_ceiling_refuses_with_fa_ref_201_and_split_bound"
  "fa-registers --test=differential multi_seed_campaign_tier1"
)
CHECK_TEST_ATTEMPTS="${CHECK_TEST_ATTEMPTS:-3}"
CHECK_ISOLATED_TIMEOUT_SEC="${CHECK_ISOLATED_TIMEOUT_SEC:-10800}"

# list_test_jobs: one "<label>\t<cargo test arguments>" line per job.
list_test_jobs() {
  # Darwin Bash can block while filling a here-document before Python starts.
  python3 -B -c '
import glob
import os
import sys
import tomllib

root, split = sys.argv[1], set(sys.argv[2].split())
isolated = {}
for spec in sys.argv[3:]:
    package, selector, test = spec.split()
    isolated.setdefault((package, selector), []).append(test)


def load(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def exists(directory, pattern):
    return bool(glob.glob(os.path.join(directory, pattern)))


members = []
for pattern in load(os.path.join(root, "Cargo.toml"))["workspace"]["members"]:
    members.extend(sorted(glob.glob(os.path.join(root, pattern))))
placed = set()
for directory in members:
    manifest = load(os.path.join(directory, "Cargo.toml"))
    name = manifest["package"]["name"]
    if name not in split:
        print(f"{name}\t-p {name}")
        continue
    has_lib = "lib" in manifest or exists(directory, "src/lib.rs")
    has_bins = bool(manifest.get("bin")) or any(
        exists(directory, p) for p in ("src/main.rs", "src/bin/*.rs", "src/bin/*/main.rs"))
    targets = []
    if has_lib or has_bins:
        unit = (["--lib"] if has_lib else []) + (["--bins"] if has_bins else [])
        targets.append(("lib", "--lib", unit, ["--lib"]))
    tests = {test["name"] for test in manifest.get("test", [])}
    if manifest["package"].get("autotests", True):
        tests.update(os.path.basename(p)[:-3] for p in glob.glob(os.path.join(directory, "tests/*.rs")))
        tests.update(os.path.basename(os.path.dirname(p))
                     for p in glob.glob(os.path.join(directory, "tests/*/main.rs")))
    for test in sorted(tests):
        targets.append((f"test.{test}", f"--test={test}", ["--test", test], ["--test", test]))
    for suffix, selector, args, alone in targets:
        slow = isolated.get((name, selector), [])
        skips = ["--", "--exact"] + [arg for test in slow for arg in ("--skip", test)] if slow else []
        print(f"{name}.{suffix}\t" + " ".join(["-p", name, *args, *skips]))
        for test in slow:
            placed.add((name, selector, test))
            label = test.replace("::", ".")
            # Retain the fixed cohort witness for the post-proof G1 consumer.
            capture = ["--show-output"] if (name, test) == ("fa-registers", "multi_seed_campaign_tier1") else []
            print(f"{name}.{suffix}.isolated.{label}\t" + " ".join(["-p", name, *alone, "--", "--exact", test, *capture]))
    if has_lib:
        print(f"{name}.doc\t-p {name} --doc")
unplaced = [f"{p} {s} {t}" for (p, s), tests in isolated.items() for t in tests if (p, s, t) not in placed]
if unplaced:
    sys.exit("TEST_ISOLATED names no target of a split package: " + "; ".join(unplaced))
' "$ROOT" "$TEST_SPLIT_PACKAGES" "${TEST_ISOLATED[@]}"
}

# cargo_test_jobs: the `test` step (see above). Job logs go to
# $LOG_DIR/test-jobs/<label>.log; the step log is $LOG_DIR/test.log.
# assign_test_workers <jobs.tsv>: one "<package>\t<worker>" line per package
# in the job list, over $CHECK_TEST_WORKERS. A package weighs its test
# binaries plus one; heaviest first onto the least-loaded worker, list order
# breaking ties, so a given job list and worker list always assign alike.
assign_test_workers() {
  # shellcheck disable=SC2086  # the worker list splits into arguments.
  python3 -B -c '
import glob
import os
import sys
import tomllib

root, jobs, workers = sys.argv[1], sys.argv[2], sys.argv[3:]
dirs = {}
with open(os.path.join(root, "Cargo.toml"), "rb") as handle:
    members = tomllib.load(handle)["workspace"]["members"]
for pattern in members:
    for directory in sorted(glob.glob(os.path.join(root, pattern))):
        with open(os.path.join(directory, "Cargo.toml"), "rb") as handle:
            dirs[tomllib.load(handle)["package"]["name"]] = directory
order = []
with open(jobs) as handle:
    for line in handle:
        package = line.split("\t", 1)[0].split(".", 1)[0].strip()
        if package and package not in order:
            order.append(package)
weight = {p: 1 + len(glob.glob(os.path.join(dirs.get(p, "/nonexistent"), "tests", "*.rs"))) for p in order}
load = {w: 0 for w in workers}
for package in sorted(order, key=lambda p: (-weight[p], order.index(p))):
    worker = min(workers, key=lambda w: (load[w], workers.index(w)))
    load[worker] += weight[package]
    print(f"{package}\t{worker}")
' "$ROOT" "$1" $CHECK_TEST_WORKERS
}

cargo_test_jobs() {
  local label="test"
  local log="$LOG_DIR/test.log"
  if try_reuse_step "$label" "$log"; then
    return
  fi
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
  local -A test_worker=()
  local package worker
  if [ -n "$CHECK_TEST_WORKERS" ]; then
    while IFS=$'\t' read -r package worker; do
      test_worker[$package]="$worker"
      printf '==== test worker %s: %s\n' "$package" "$worker" >>"$log"
    done < <(assign_test_workers "$jobs")
  fi
  local job args job_log rc attempt planned count=0 recovery_job=""
  planned="$(awk 'NF { count++ } END { print count + 0 }' "$jobs")"
  local -a argv budget source_args failed=() unrun=() stale=()
  while IFS=$'\t' read -r job args; do
    [ -n "$job" ] || continue
    count=$((count + 1))
    job_log="$job_dir/$job.log"
    read -r -a argv <<<"$args"
    budget=()
    source_args=()
    if [[ "$job" == fa-cli.test.scoreboard* ]]; then
      # Ordinary RCH mirrors omit .beads/. A clean Git archive carries the
      # public issues.jsonl without including the local database or recovery files.
      local source_commit source_status
      if source_commit="$(git -C "$ROOT" rev-parse --verify HEAD)" &&
         source_status="$(git -C "$ROOT" status --porcelain)" && [[ -z "$source_status" ]]; then
        source_args=(--base "$source_commit" --clean-overlay --no-overlay)
      fi
    fi
    [[ "$job" == *.isolated.* ]] && budget=("RCH_TEST_TIMEOUT_SEC=$CHECK_ISOLATED_TIMEOUT_SEC")
    [ -n "${test_worker[${job%%.*}]:-}" ] && budget+=("RCH_WORKER=${test_worker[${job%%.*}]}")
    attempt=0
    while :; do
      attempt=$((attempt + 1))
      env "${budget[@]}" RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
        rch exec "${source_args[@]}" -- cargo test -j "$CHECK_JOBS" --no-fail-fast "${CHECK_TEST_CONFIG_ARGS[@]}" "${argv[@]}" </dev/null >"$job_log" 2>&1
      rc=$?
      if rch_completion_unsettled "$job_log"; then
        # The original job can still own the worker or its source namespace.
        # Stop this split run and preserve its transcript for same-ID recovery.
        recovery_job="$job"
        break
      fi
      if [ "$rc" -ne 0 ] && is_rch_offloader_unrun "$rc" "$job_log" && [ "$attempt" -lt "$CHECK_TEST_ATTEMPTS" ]; then
        { printf '==== test job %s: cargo test %s (attempt %s not run by the offloader, exit %s; retrying)\n' \
            "$job" "$args" "$attempt" "$rc"
          cat "$job_log"; } >>"$log"
        continue
      fi
      break
    done
    { printf '==== test job %s: cargo test %s (exit %s)\n' "$job" "$args" "$rc"; cat "$job_log"; } >>"$log"
    if [ -n "$recovery_job" ]; then
      # Keep an observed nonzero Cargo result even if source release is pending.
      if rch_finished_failure "$rc" "$job_log"; then
        failed+=("$job")
      else
        unrun+=("$job")
      fi
      break
    elif [ "$rc" -eq 0 ] && grep -Fq 'Remote command finished: exit=0' "$job_log"; then
      if [[ "$job" == *.isolated.* ]] && ! grep -Eq '^running 1 test$' "$job_log"; then
        stale+=("$job")
      fi
    elif [ "$rc" -eq 0 ] || is_rch_offloader_unrun "$rc" "$job_log"; then
      unrun+=("$job")
      break
    else
      failed+=("$job")
    fi
  done <"$jobs"
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t1="$(date +%s)"
  dur=$((t1 - t0))
  local passed_total
  passed_total="$(awk '/^test result: ok\./ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
  local admission_detail=""
  if [ -n "$recovery_job" ] || [ "${#unrun[@]}" -gt 0 ]; then
    admission_detail="submission stopped at ${recovery_job:-${unrun[*]}} after $attempt attempt(s); $count of $planned targets attempted, $((planned - count)) not submitted; completion is unqualified; inventory: $jobs"
    if [ -n "$recovery_job" ]; then
      admission_detail+="; recover the existing RCH wrapper before retrying"
    fi
    printf '==== %s — %s\n' "$label" "$admission_detail" >>"$log"
  fi
  if [ "${#failed[@]}" -gt 0 ] || [ "${#stale[@]}" -gt 0 ]; then
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (${#failed[@]} of $count jobs failed: ${failed[*]:-none}; isolated tests matching no test: ${stale[*]:-none}); ${admission_detail:+$admission_detail; }log: $log"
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
  if [ -n "$recovery_job" ] || [ "${#unrun[@]}" -gt 0 ]; then
    gate_verdict
    rc=$?
    exit "$rc"
  fi
}

# test-list under CHECK_TEST_WORKERS: `cargo test -p <package> -- --list` for
# every package, each on the worker its test jobs used (whose artifacts it
# reuses), composed into one log. Every listing must complete with the
# offloader's marker; a listing the offloader never ran is retried and then
# UNRUN, an executed failure is FAIL, and zero listed tests is UNRUN.
cargo_test_lists() {
  local label="test-list"
  local log="$LOG_DIR/test-list.log"
  if try_reuse_step "$label" "$log"; then
    return
  fi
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
  local package worker part rc attempt count=0 recovery_needed=0
  local -a failed=() unrun=()
  while IFS=$'\t' read -r package worker; do
    count=$((count + 1))
    part="$job_dir/list-$package.log"
    attempt=0
    while :; do
      attempt=$((attempt + 1))
      RCH_WORKER="$worker" RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
        rch exec -- cargo test -j "$CHECK_JOBS" "${CHECK_TEST_CONFIG_ARGS[@]}" -p "$package" -- --list </dev/null >"$part" 2>&1
      rc=$?
      if rch_completion_unsettled "$part"; then
        recovery_needed=1
        break
      fi
      if [ "$rc" -ne 0 ] && is_rch_offloader_unrun "$rc" "$part" && [ "$attempt" -lt "$CHECK_TEST_ATTEMPTS" ]; then
        continue
      fi
      break
    done
    { printf '==== test list %s on %s (exit %s)\n' "$package" "$worker" "$rc"; cat "$part"; } >>"$log"
    if [ "$recovery_needed" -eq 1 ]; then
      if rch_finished_failure "$rc" "$part"; then
        failed+=("$package")
      else
        unrun+=("$package")
      fi
      break
    elif [ "$rc" -eq 0 ] && grep -Fq 'Remote command finished: exit=0' "$part"; then
      :
    elif [ "$rc" -eq 0 ] || is_rch_offloader_unrun "$rc" "$part"; then
      unrun+=("$package")
    else
      failed+=("$package")
    fi
  done < <(assign_test_workers "$jobs")
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  dur=$(($(date +%s) - t0))
  local recovery_detail=""
  if [ "$recovery_needed" -eq 1 ]; then
    recovery_detail="; recover the existing RCH wrapper before retrying"
  fi
  if [ "${#failed[@]}" -gt 0 ]; then
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (${#failed[@]} of $count package listings failed: ${failed[*]})$recovery_detail; log: $log"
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
  if [ "$recovery_needed" -eq 1 ]; then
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
  local started t0 finished t1 dur
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  # A gate script never writes this run's step manifest. A selftest that
  # inherited CHECK_STEP_MANIFEST once truncated it, erasing every earlier
  # record, so the script runs with the manifest read-only, and a manifest
  # that changed anyway fails the step.
  local manifest_sum="absent"
  if [ -f "$STEP_MANIFEST" ]; then
    manifest_sum="$(sha256sum "$STEP_MANIFEST" | cut -d' ' -f1)"
    chmod a-w "$STEP_MANIFEST"
  fi
  bash "$@" >"$log" 2>&1
  local rc=$?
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
  elif [ "$rc" -eq 0 ]; then
    record_step_verdict "$label" "PASS" "$started" "$finished" "$dur" "$log"
    gate_pass "$label ($tally)"
  elif [ "$rc" -eq 2 ] && grep -q '^UNRUN ' "$log"; then
    record_step_verdict "$label" "UNRUN" "$started" "$finished" "$dur" "$log"
    gate_unrun "$label — $(grep -m1 '^UNRUN ' "$log" | cut -c7-); log: $log"
  else
    record_step_verdict "$label" "FAIL" "$started" "$finished" "$dur" "$log"
    gate_fail "$label (exit $rc; $tally); log: $log"
    grep '^FAIL ' "$log" >&2 || true
  fi
}

# The invariant gates judge checkers only over a passing test step. A test
# step that did not run every job leaves checkers out of the transcript for
# reasons that are not the product's (2026-10-29: 195 refused jobs read as 283
# failed checkers), so both stay UNRUN until the test step passes.
run_invariant_gates() {
  if grep -F '"step":"test",' "$STEP_MANIFEST" 2>/dev/null | tail -n 1 | grep -Fq '"status":"PASS"'; then
    run_gate "invariants" "$ROOT/scripts/invariants_check.sh" \
      "$ROOT/registries/invariants.toml" "$LOG_DIR/test.log"
    run_gate "invariants-negative" "$ROOT/scripts/tests/invariants_negative.sh" \
      "$ROOT/registries/invariants.toml" "$LOG_DIR/test.log" "$LOG_DIR/invariants-negative"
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

public_ledger_unit() {
  local rc
  python3 -B -m unittest discover -v \
    -s "$ROOT/scripts/tests" -p 'test_foundation_closure.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  python3 -B -m unittest discover \
    -s "$ROOT/scripts/tests" -p 'test_g1_release_check.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  python3 -B -m unittest discover \
    -s "$ROOT/scripts/tests" -p 'test_public_ledger*.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  python3 -B -m unittest discover \
    -s "$ROOT/scripts/tests" -p 'test_blmis*.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  python3 -B -m unittest discover \
    -s "$ROOT/scripts/tests" -p 'test_forensic*.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  python3 -B -m unittest discover \
    -s "$ROOT/scripts/tests" -p 'test_native_document_readback.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  python3 -B -m unittest discover \
    -s "$ROOT/tools/public-data/tests" -p 'test_house_disbursements.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  python3 -B -m unittest discover \
    -s "$ROOT/scripts/tests" -p 'test_house_disbursements_replay.py'
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  (
    cd "$ROOT/scripts/tests" || exit 1
    python3 -B -m unittest -v test_plaintext_oracle.ExactControlsTests test_xbrl_fasb_oracle
  )
  rc=$?
  return "$rc"
}

# ---- Rust -------------------------------------------------------------------
if [ "$BENCH_ONLY" -eq 1 ]; then
  cargo_build "bench-smoke" run -p fa-bench --bin fa-bench -- --smoke --json
  gate_verdict
  rc=$?
  exit "$rc"
fi

run_step "fmt" cargo fmt --all --check
if [ "$QUICK" -eq 0 ]; then
  run_step "public-ledger-unit" public_ledger_unit
fi
cargo_build "check" check --workspace --all-targets
cargo_build "clippy" clippy --workspace --all-targets -- -D warnings
if [ "$QUICK" -eq 0 ]; then
  # The split test jobs run first: each builds its package's artifacts under
  # the worker cap, so test-list's one --workspace build mostly reuses them.
  cargo_test_jobs
  if [ -n "$CHECK_TEST_WORKERS" ]; then
    cargo_test_lists
  else
    cargo_build "test-list" test --workspace -- --list
  fi
  # Gate evidence witness & per-crate ratchet (bead fa-czx): listed tests match
  # executed tests, no source test disappears without `Retired-tests:`, and
  # per-crate negative test / assert counts do not decrease without
  # `Weakened-tests:`.
  run_gate "gate-evidence" "$ROOT/scripts/gate_evidence_check.sh" \
    "$ROOT" "$LOG_DIR/test-list.log" "$LOG_DIR/test.log" "$LOG_DIR/gate-evidence"
  # Invariant cross-check (bead fa-37f): every live clause's checker and
  # negative tests ran and passed in THIS run's test transcript; then the
  # same gate is shown able to fail on a planted rename.
  run_invariant_gates
  # The robot-schema fixture pin (plan Appendix D, bead fa-12x): `fa
  # robot-docs schema --json` equals registries/robot_schema/<v>.jsonl byte
  # for byte. Its own target, so a missing pin is a failure, never zero
  # matched tests.
  cargo_build "robot-schema" test -p fa-cli --test robot_schema
  # Fuzz corpora and targets smoke campaign (plan §16.8, bead fa-tre):
  # replays every checked-in seed and synthesized golden vector with
  # deterministic PRNG mutations across all 7 live decoder/parser targets.
  cargo_build "fuzz-smoke" run -p fa-fuzz --bin fa-fuzz-smoke
  # Operation-cost witness gate (plan Appendix G, beads fa-tu58 / fa-i5s):
  # verifies the 19 §17 manifests and all 9 counted kernel operation
  # witnesses. It measures no §17 workload: every §17 benchmark reports
  # `bench_unmeasured` until fa-ykbp (fa-e75k withdrew the earlier timings).
  cargo_build "bench-smoke" run -p fa-bench --bin fa-bench -- --smoke --json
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
  cargo_build "registry-check" test -p registry-check --bins
  # Reachability (fa-2ioe): a library module no surface references needs a
  # live registries/unwired_modules.toml row. `cargo test -p xtask` judges
  # the tree alone; this step also fails a row past its expiry date.
  cargo_build "reachability" run -p xtask -- reachability --today "$(date -u +%F)"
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
