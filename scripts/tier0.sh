#!/usr/bin/env bash
# =============================================================================
# scripts/tier0.sh — Tier 0: the tree is formatted and every target type-checks
# (bead fa-1qk0). .github/workflows/tier0.yml is the same two steps as a
# hosted recipe for manual dispatch. Tier 0 says nothing about test results.
# =============================================================================
# Verdict contract (scripts/lib/gate_verdict.sh):
#   0. `scripts/close_bead.sh --readiness --gate` (zero-compile acceptance
#      block & script/python readiness gate over fa-wwip's blocking closure,
#      fa-r8zg.30; runs whenever `.beads/issues.jsonl` and `scripts/close_bead.sh`
#      exist in the checked repository)
#   1. `cargo fmt --all --check`
#   2. `rch exec -- cargo check --workspace --all-targets` with the same
#      completion-marker rules as scripts/check.sh (`Remote command finished:
#      exit=0` + `Finished `).
#   3. Availability (WHAT 5): when the `rch` fleet refuses to execute due to
#      disk/capacity pressure before remote execution, `tier0.sh` falls back
#      to the local lane on the gate host
#      (`RCH_CARGO_WRAPPER_BYPASS=1 cargo check ...`) unless
#      `TIER0_DISABLE_LOCAL_FALLBACK=1` is set (which reports `UNRUN`).
#      Explicit unconfirmed completion always reports `UNRUN` without replay.
#      Every run records the tree hash, toolchain, lane (`remote` or `local`),
#      host fingerprint, step verdicts, and durations, and writes a git note
#      under `refs/notes/fa-tier0` on a clean PASS tree.
# =============================================================================

set -uo pipefail

# Completion markers are a machine contract; forward plain Cargo output
# through rch without replacing any caller-supplied environment allowlist.
export CARGO_TERM_COLOR=never
export RCH_ENV_ALLOWLIST="${RCH_ENV_ALLOWLIST:+$RCH_ENV_ALLOWLIST,}CARGO_TERM_COLOR"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
DEFAULT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"

usage() {
  cat <<'USAGE'
Usage: bash scripts/tier0.sh [--repository DIR] [--log-dir DIR]
                             [--publish-note] [--push-note] [--remote NAME|URL]
                             [--no-note] [--require-clean] [--full]
                             [--self-test]
USAGE
}

repo="$DEFAULT_ROOT"
log_dir="${TIER0_LOG_DIR:-}"
publish_note="${TIER0_PUBLISH_NOTE:-1}"
push_note=0
remote="origin"
require_clean=0
full_g0="${TIER0_FULL_G0:-0}"
run_selftest=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repository)
      if [ "$#" -lt 2 ]; then
        printf 'FAIL tier0: --repository requires a path\n'
        exit 2
      fi
      repo="$2"
      shift 2
      ;;
    --log-dir)
      if [ "$#" -lt 2 ]; then
        printf 'FAIL tier0: --log-dir requires a path\n'
        exit 2
      fi
      log_dir="$2"
      shift 2
      ;;
    --publish-note)
      publish_note=1
      shift
      ;;
    --push-note)
      publish_note=1
      push_note=1
      shift
      ;;
    --remote)
      if [ "$#" -lt 2 ]; then
        printf 'FAIL tier0: --remote requires a name or URL\n'
        exit 2
      fi
      remote="$2"
      shift 2
      ;;
    --no-note)
      publish_note=0
      push_note=0
      shift
      ;;
    --require-clean)
      require_clean=1
      shift
      ;;
    --full)
      full_g0=1
      shift
      ;;
    --self-test)
      run_selftest=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'FAIL tier0: unknown argument %s\n' "$1"
      exit 2
      ;;
  esac
done

if [ "$run_selftest" -eq 1 ]; then
  exec bash "$SCRIPT_DIR/tests/tier0_selftest.sh"
fi

if [ ! -d "$repo" ]; then
  printf 'FAIL tier0: repository directory does not exist: %s\n' "$repo"
  exit 2
fi
cd "$repo" || exit 2

if [ -r "$SCRIPT_DIR/lib/gate_verdict.sh" ]; then
  # shellcheck source=lib/gate_verdict.sh
  . "$SCRIPT_DIR/lib/gate_verdict.sh"
elif [ -r "$repo/scripts/lib/gate_verdict.sh" ]; then
  # shellcheck source=lib/gate_verdict.sh
  . "$repo/scripts/lib/gate_verdict.sh"
else
  printf 'FAIL tier0: scripts/lib/gate_verdict.sh not found\n'
  exit 2
fi

gate_init "tier0"

if [ -z "$log_dir" ]; then
  log_dir="$(mktemp -d "${TMPDIR:-/tmp}/fa-tier0.XXXXXX")"
else
  mkdir -p "$log_dir"
fi
STEP_MANIFEST="$log_dir/step-verdicts.jsonl"
: > "$STEP_MANIFEST"

CARGO_BIN="${FA_CARGO_BIN:-cargo}"
RCH_BIN="${FA_RCH_BIN:-rch}"
TIER0_JOBS="${TIER0_JOBS:-2}"

commit="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
base_tree="$(git rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)"
tree="$base_tree"
dirty=0
if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  dirty=1
  tree="${base_tree}+dirty"
fi

if [ "$require_clean" -eq 1 ] && [ "$dirty" -eq 1 ]; then
  gate_fail "worktree tier0 FAIL step=worktree tree=$tree — working tree has uncommitted tracked changes"
  gate_verdict
  exit $?
fi

toolchain="$(rustc --version 2>/dev/null || "$CARGO_BIN" --version 2>/dev/null || echo unavailable)"
toolchain_id="$(printf '%s' "$toolchain" | tr ' \t' '__')"
host_name="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown-host)"
host_arch="$(uname -s 2>/dev/null || echo unknown)-$(uname -m 2>/dev/null || echo unknown)"
host_fp="${TIER0_HOST_FINGERPRINT:-${host_name}:${host_arch}}"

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
    if [ -z "$w" ] && grep -q '^\[RCH\]' "$f"; then
      w="unassigned"
    fi
  fi
  printf '%s\n' "${w:-local}"
}

record_step_verdict() {
  local step="$1" status="$2" lane="$3" worker="$4" started="$5" finished="$6" duration="$7" log_file="$8"
  local log_digest
  log_digest="$(hash_file "$log_file")"
  printf '{"step":"%s","status":"%s","tree_hash":"%s","commit":"%s","toolchain":"%s","lane":"%s","host":"%s","worker":"%s","started":"%s","finished":"%s","duration_secs":%s,"log_digest":"%s"}\n' \
    "$step" "$status" "$tree" "$commit" "$toolchain" "$lane" "$host_fp" "$worker" "$started" "$finished" "${duration:-0}" "$log_digest" \
    >> "$STEP_MANIFEST"
}

now_ms() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time() * 1000))' 2>/dev/null || printf '%s000\n' "$(date +%s)"
  else
    printf '%s000\n' "$(date +%s)"
  fi
}

is_g0_watched_path() {
  case "$1" in
    README.md|AGENTS.md|COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md|docs/*|registries/*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

g0_docs_or_registries_changed() {
  if [ "$full_g0" = "1" ]; then
    return 0
  fi
  local line path
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    path="${line#???}"
    path="${path##* -> }"
    if is_g0_watched_path "$path"; then
      return 0
    fi
  done < <(git status --porcelain --untracked-files=no 2>/dev/null || true)

  local base_ref=""
  if git rev-parse --verify '@{upstream}' >/dev/null 2>&1; then
    base_ref='@{upstream}'
  elif git rev-parse --verify origin/main >/dev/null 2>&1; then
    base_ref='origin/main'
  fi
  if [ -n "$base_ref" ]; then
    while IFS= read -r path; do
      [ -n "$path" ] || continue
      if is_g0_watched_path "$path"; then
        return 0
      fi
    done < <(git diff --name-only "${base_ref}..HEAD" 2>/dev/null || true)
  fi

  if git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
    while IFS= read -r path; do
      [ -n "$path" ] || continue
      if is_g0_watched_path "$path"; then
        return 0
      fi
    done < <(git diff --name-only HEAD~1..HEAD 2>/dev/null || true)
  else
    while IFS= read -r path; do
      [ -n "$path" ] || continue
      if is_g0_watched_path "$path"; then
        return 0
      fi
    done < <(git ls-tree -r --name-only HEAD 2>/dev/null || true)
  fi
  return 1
}

find_fresh_prebuilt_registry_check() {
  local target_base="${CARGO_TARGET_DIR:-$repo/target}"
  local candidate="$target_base/debug/registry-check"
  if [ ! -x "$candidate" ]; then
    return 1
  fi
  if [ -f "$repo/tools/registry-check/src/main.rs" ] && [ "$repo/tools/registry-check/src/main.rs" -nt "$candidate" ]; then
    return 1
  fi
  if [ -f "$repo/crates/fa-registry/src/evidence_artifacts.rs" ] && [ "$repo/crates/fa-registry/src/evidence_artifacts.rs" -nt "$candidate" ]; then
    return 1
  fi
  if ! "$candidate" --help >/dev/null 2>&1; then
    return 1
  fi
  printf '%s\n' "$candidate"
  return 0
}

gate_diag "tier0: commit=$commit tree=$tree toolchain=\"$toolchain\" host=$host_fp log_dir=$log_dir"

# -----------------------------------------------------------------------------
# Step 0: Acceptance-block readiness (zero-compile, fa-r8zg.30)
# Runs whenever the repository carries .beads/issues.jsonl and close_bead.sh so
# tracker mistakes fail in seconds before compilation.
# -----------------------------------------------------------------------------
readiness_status="SKIP"
readiness_dur=0
readiness_log="$log_dir/acceptance-readiness.log"
if [ -f "$repo/scripts/close_bead.sh" ] && [ -f "$repo/.beads/issues.jsonl" ]; then
  readiness_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  readiness_t0="$(date +%s)"
  if ! command -v python3 >/dev/null 2>&1; then
    readiness_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    readiness_status="UNRUN"
    record_step_verdict "acceptance-readiness" "UNRUN" "local" "local" "$readiness_started" "$readiness_finished" 0 "$readiness_log"
    gate_unrun "acceptance-readiness tier0 UNRUN step=acceptance-readiness tree=$tree lane=local host=$host_fp duration=0s — python3 is not installed; log: $readiness_log"
  else
    bash "$repo/scripts/close_bead.sh" --readiness --gate --repository "$repo" >"$readiness_log" 2>&1
    readiness_rc=$?
    readiness_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    readiness_t1="$(date +%s)"
    readiness_dur=$((readiness_t1 - readiness_t0))
    if [ "$readiness_rc" -eq 0 ]; then
      readiness_status="PASS"
      record_step_verdict "acceptance-readiness" "PASS" "local" "local" "$readiness_started" "$readiness_finished" "$readiness_dur" "$readiness_log"
      gate_pass "acceptance-readiness tier0 PASS step=acceptance-readiness tree=$tree lane=local host=$host_fp duration=${readiness_dur}s"
    else
      readiness_status="FAIL"
      record_step_verdict "acceptance-readiness" "FAIL" "local" "local" "$readiness_started" "$readiness_finished" "$readiness_dur" "$readiness_log"
      gate_fail "acceptance-readiness tier0 FAIL step=acceptance-readiness exit=$readiness_rc tree=$tree lane=local host=$host_fp duration=${readiness_dur}s; log: $readiness_log"
      gate_diag "---- acceptance-readiness: last 40 lines of $readiness_log"
      tail -n 40 "$readiness_log" >&2
    fi
  fi
fi

# -----------------------------------------------------------------------------
# Step 1: cargo fmt --all --check
# -----------------------------------------------------------------------------
fmt_log="$log_dir/fmt.log"
fmt_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fmt_t0="$(date +%s)"
fmt_dur=0
fmt_status="PASS"

if ! command -v "$CARGO_BIN" >/dev/null 2>&1; then
  fmt_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  record_step_verdict "fmt" "UNRUN" "local" "local" "$fmt_started" "$fmt_finished" 0 "$fmt_log"
  gate_unrun "fmt tier0 UNRUN step=fmt tree=$tree lane=local host=$host_fp toolchain=$toolchain_id duration=0s — $CARGO_BIN is not installed; log: $fmt_log"
  fmt_status="UNRUN"
else
  "$CARGO_BIN" fmt --all --check >"$fmt_log" 2>&1
  fmt_rc=$?
  fmt_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  fmt_t1="$(date +%s)"
  fmt_dur=$((fmt_t1 - fmt_t0))
  if [ "$fmt_rc" -eq 0 ]; then
    record_step_verdict "fmt" "PASS" "local" "local" "$fmt_started" "$fmt_finished" "$fmt_dur" "$fmt_log"
    gate_pass "fmt tier0 PASS step=fmt tree=$tree lane=local host=$host_fp toolchain=$toolchain_id duration=${fmt_dur}s"
    fmt_status="PASS"
  elif grep -Eq '^rch shim: refusing .*RCH_CARGO_WRAPPER_BYPASS|while RCH_REQUIRE_REMOTE is enabled' "$fmt_log"; then
    record_step_verdict "fmt" "UNRUN" "remote-refused" "none" "$fmt_started" "$fmt_finished" "$fmt_dur" "$fmt_log"
    gate_unrun "fmt tier0 UNRUN step=fmt exit=$fmt_rc tree=$tree lane=remote-refused host=$host_fp toolchain=$toolchain_id duration=${fmt_dur}s — rch shim refused local cargo fmt; log: $fmt_log"
    fmt_status="UNRUN"
  else
    record_step_verdict "fmt" "FAIL" "local" "local" "$fmt_started" "$fmt_finished" "$fmt_dur" "$fmt_log"
    gate_fail "fmt tier0 FAIL step=fmt exit=$fmt_rc tree=$tree lane=local host=$host_fp toolchain=$toolchain_id duration=${fmt_dur}s; log: $fmt_log"
    gate_diag "---- fmt: last 40 lines of $fmt_log"
    tail -n 40 "$fmt_log" >&2
    fmt_status="FAIL"
  fi
fi

# -----------------------------------------------------------------------------
# Step 2: cargo check --workspace --all-targets (remote via rch, local fallback)
# -----------------------------------------------------------------------------
check_log="$log_dir/check.log"
check_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
check_t0="$(date +%s)"
check_dur=0
check_lane="remote"
check_worker="local"
check_status="UNRUN"
remote_refused=0
remote_reason=""
check_rc=0

if ! command -v "$CARGO_BIN" >/dev/null 2>&1; then
  check_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  record_step_verdict "check" "UNRUN" "none" "none" "$check_started" "$check_finished" 0 "$check_log"
  gate_unrun "check tier0 UNRUN step=check tree=$tree lane=none host=$host_fp toolchain=$toolchain_id duration=0s — $CARGO_BIN is not installed; log: $check_log"
else
  if [ "${TIER0_FORCE_LOCAL:-0}" = "1" ]; then
    remote_refused=1
    remote_reason="TIER0_FORCE_LOCAL=1"
  elif command -v "$RCH_BIN" >/dev/null 2>&1; then
    # RCH's remote exit receipt is an INFO event even for successful checks.
    RUST_LOG="${RUST_LOG:-info},rch::hook::transfer_orchestration=info" \
      RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
      "$RCH_BIN" exec -- "$CARGO_BIN" check -j "$TIER0_JOBS" --workspace --all-targets >"$check_log" 2>&1
    check_rc=$?
    check_worker="$(extract_worker "$check_log")"
    if grep -Eq \
      -e '^RCH_SCOPED_COMPLETION_UNCONFIRMED$|^RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED([[:space:]]|$)|^\[RCH\] remote .* completion unconfirmed; ownership retained for recovery|remote execution completion is unconfirmed; automatic replay is unsafe' \
      -e '^RCH_EXTERNAL_DEADLINE:[[:alnum:]-]+_DISK_BUDGET:\{.*"reason":"monitor_unavailable".*"started":true([,}])|^\[RCH\] remote .* stopped \[RCH-E330\]: .*; execution cannot be replayed$|Failed to persist acknowledged durable lease terminal state: .*acknowledgement refused' \
      "$check_log"; then
      # The worker may still own a running command or its source namespace.
      # Missing completion is not proof of a pre-start refusal: never replay.
      check_lane="remote"
      check_status="UNRUN"
      remote_reason="remote completion or source release is unconfirmed; recover the existing RCH job before retrying"
    elif [ "$check_rc" -eq 0 ]; then
      if grep -Fq 'Remote command finished: exit=0' "$check_log" \
        && grep -Eq '^[[:space:]]*Finished ' "$check_log"; then
        check_lane="remote"
        check_status="PASS"
      else
        remote_refused=1
        remote_reason="remote exit 0 without 'Remote command finished: exit=0' and 'Finished' completion markers"
      fi
    else
      executed=0
      grep -q 'Remote command finished' "$check_log" && executed=1
      # Without `Remote command finished`, the remote result cannot qualify
      # this tree. Explicit unsettled completion was handled above and must
      # never replay. For the remaining offloader failures, an rch SSH timeout
      # (`[RCH-E104] SSH command timed out (no local fallback)`, exit 1) is
      # as UNRUN as a refusal (exit 103). check.sh classifies it the same
      # way (`ssh_timeout_exit1_is_unrun`). A compile error ran remotely and
      # always carries `Remote command finished: exit=101`, so it stays FAIL.
      if [ "$check_rc" -eq 103 ] || [ "$executed" -eq 0 ]; then
        remote_refused=1
        remote_reason="rch offloader did not execute command (exit $check_rc)"
      else
        check_lane="remote"
        check_status="FAIL"
      fi
    fi
  else
    remote_refused=1
    remote_reason="$RCH_BIN is not installed"
  fi

  if [ "$remote_refused" -eq 1 ]; then
    if [ "${TIER0_DISABLE_LOCAL_FALLBACK:-0}" = "1" ]; then
      check_lane="remote-refused"
      check_worker="none"
      check_status="UNRUN"
    elif [ "${TIER0_FORCE_LOCAL:-0}" != "1" ] && [ "${RCH_REQUIRE_REMOTE:-0}" = "1" ]; then
      check_lane="remote-refused"
      check_worker="none"
      check_status="UNRUN"
      remote_reason="$remote_reason (RCH_REQUIRE_REMOTE=1 disables local fallback)"
    else
      gate_diag "tier0: remote lane unavailable ($remote_reason); running local lane on $host_fp"
      local_log="$log_dir/check.local.log"
      : > "$local_log"
      if [ -f "$check_log" ] && [ -s "$check_log" ]; then
        cp "$check_log" "$check_log.remote" 2>/dev/null || true
        printf '\n=== tier0 local-lane fallback on %s (%s) ===\n' "$host_fp" "$remote_reason" >>"$check_log"
      else
        : > "$check_log"
      fi
      if [ "${TIER0_FORCE_LOCAL:-0}" = "1" ]; then
        RCH_REQUIRE_REMOTE="${RCH_REQUIRE_REMOTE:-0}" RCH_CARGO_WRAPPER_BYPASS=1 \
          "$CARGO_BIN" check -j "$TIER0_JOBS" --workspace --all-targets >"$local_log" 2>&1
      else
        RCH_CARGO_WRAPPER_BYPASS=1 \
          "$CARGO_BIN" check -j "$TIER0_JOBS" --workspace --all-targets >"$local_log" 2>&1
      fi
      check_rc=$?
      cat "$local_log" >>"$check_log"
      check_lane="local"
      check_worker="local"
      if [ "$check_rc" -eq 0 ]; then
        if grep -Eq '^[[:space:]]*Finished ' "$local_log"; then
          check_status="PASS"
        else
          check_status="UNRUN"
          remote_reason="local lane exited 0 without cargo 'Finished' completion marker"
        fi
      elif grep -Eq '^rch shim: refusing .*RCH_CARGO_WRAPPER_BYPASS|while RCH_REQUIRE_REMOTE is enabled' "$local_log"; then
        check_lane="remote-refused"
        check_worker="none"
        check_status="UNRUN"
        remote_reason="$remote_reason; local fallback refused by rch shim under RCH_REQUIRE_REMOTE"
      else
        check_status="FAIL"
      fi
    fi
  fi

  check_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  check_t1="$(date +%s)"
  check_dur=$((check_t1 - check_t0))
  record_step_verdict "check" "$check_status" "$check_lane" "$check_worker" "$check_started" "$check_finished" "$check_dur" "$check_log"

  case "$check_status" in
    PASS)
      gate_pass "check tier0 PASS step=check tree=$tree lane=$check_lane host=$host_fp worker=$check_worker toolchain=$toolchain_id duration=${check_dur}s"
      ;;
    UNRUN)
      gate_unrun "check tier0 UNRUN step=check exit=$check_rc tree=$tree lane=$check_lane host=$host_fp toolchain=$toolchain_id duration=${check_dur}s — $remote_reason; log: $check_log"
      ;;
    *)
      gate_fail "check tier0 FAIL step=check exit=$check_rc tree=$tree lane=$check_lane host=$host_fp worker=$check_worker toolchain=$toolchain_id duration=${check_dur}s; log: $check_log"
      gate_diag "---- check: last 40 lines of $check_log"
      tail -n 40 "$check_log" >&2
      ;;
  esac
fi

# -----------------------------------------------------------------------------
# Step 3: Fast static G0 pre-flight (registry-check + docs_sync_check.sh)
# Runs whenever docs/registries changed or --full is passed, and only when the
# checked repository actually holds registries/tools or docs_sync_check.sh
# (fa-r8zg.1).
# -----------------------------------------------------------------------------
g0_status="SKIP"
g0_lane="none"
g0_worker="none"
g0_exit_code=0
g0_duration_ms=0
g0_doc_file="none"
g0_paragraph="none"
g0_trigger="none"
g0_reason=""
g0_log="$log_dir/g0-docs-registry.log"

has_reg_check=0
if [ -d "$repo/registries" ] && { [ -d "$repo/tools/registry-check" ] || [ -n "${FA_REGISTRY_CHECK_BIN:-}" ]; }; then
  has_reg_check=1
fi
has_docs_sync=0
if [ -f "$repo/scripts/docs_sync_check.sh" ] && { [ -f "$repo/README.md" ] || [ -f "$repo/AGENTS.md" ]; }; then
  has_docs_sync=1
fi

if [ "$has_reg_check" -eq 1 ] || [ "$has_docs_sync" -eq 1 ]; then
  if g0_docs_or_registries_changed; then
    : > "$g0_log"
    g0_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    g0_t0_ms="$(now_ms)"
    g0_status="PASS"
    g0_lane="local"
    g0_worker="local"

    if [ "$has_docs_sync" -eq 1 ]; then
      g0_docs_log="$log_dir/g0-docs-sync.log"
      bash "$repo/scripts/docs_sync_check.sh" "$repo" >"$g0_docs_log" 2>&1
      g0_docs_rc=$?
      {
        printf '=== docs_sync_check.sh (exit=%s) ===\n' "$g0_docs_rc"
        cat "$g0_docs_log"
      } >> "$g0_log"
      if [ "$g0_docs_rc" -eq 2 ]; then
        g0_status="UNRUN"
        g0_exit_code=2
        g0_reason="docs_sync_check.sh reported UNRUN (exit 2)"
      elif [ "$g0_docs_rc" -ne 0 ]; then
        g0_status="FAIL"
        g0_exit_code="$g0_docs_rc"
        g0_reason="docs_sync_check.sh failed (exit $g0_docs_rc)"
      fi
    fi

    if [ "$has_reg_check" -eq 1 ] && [ "$g0_status" != "FAIL" ]; then
      g0_reg_log="$log_dir/g0-registry-check.log"
      : > "$g0_reg_log"
      g0_reg_bin=""
      if [ -n "${FA_REGISTRY_CHECK_BIN:-}" ] && [ -x "$FA_REGISTRY_CHECK_BIN" ]; then
        g0_reg_bin="$FA_REGISTRY_CHECK_BIN"
      elif g0_prebuilt="$(find_fresh_prebuilt_registry_check)"; then
        g0_reg_bin="$g0_prebuilt"
      fi

      if [ -n "$g0_reg_bin" ]; then
        "$g0_reg_bin" --root "$repo" >"$g0_reg_log" 2>&1
        g0_reg_rc=$?
        g0_lane="local"
        g0_worker="local"
        if [ "$g0_reg_rc" -eq 2 ]; then
          g0_status="UNRUN"
          g0_exit_code=2
          g0_reason="registry-check reported UNRUN (exit 2)"
        elif [ "$g0_reg_rc" -ne 0 ]; then
          g0_status="FAIL"
          g0_exit_code="$g0_reg_rc"
          g0_reason="registry-check failed (exit $g0_reg_rc)"
        fi
      else
        g0_remote_refused=0
        g0_remote_reason=""
        if ! command -v "$CARGO_BIN" >/dev/null 2>&1; then
          g0_status="UNRUN"
          g0_lane="none"
          g0_worker="none"
          g0_exit_code=2
          g0_reason="$CARGO_BIN is not installed for registry-check"
        elif [ "${TIER0_FORCE_LOCAL:-0}" = "1" ]; then
          g0_remote_refused=1
          g0_remote_reason="TIER0_FORCE_LOCAL=1"
        elif command -v "$RCH_BIN" >/dev/null 2>&1; then
          # The worker runs in its own copy of $repo; a path of this host may not exist there.
          RUST_LOG="${RUST_LOG:-info},rch::hook::transfer_orchestration=info" \
            RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 \
            "$RCH_BIN" exec -- "$CARGO_BIN" run --locked -j "$TIER0_JOBS" -p registry-check -- --root . >"$g0_reg_log" 2>&1
          g0_reg_rc=$?
          g0_lane="remote"
          g0_worker="$(extract_worker "$g0_reg_log")"
          if grep -Eq \
            -e '^RCH_SCOPED_COMPLETION_UNCONFIRMED$|^RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED([[:space:]]|$)|^\[RCH\] remote .* completion unconfirmed; ownership retained for recovery|remote execution completion is unconfirmed; automatic replay is unsafe' \
            -e '^RCH_EXTERNAL_DEADLINE:[[:alnum:]-]+_DISK_BUDGET:\{.*"reason":"monitor_unavailable".*"started":true([,}])|^\[RCH\] remote .* stopped \[RCH-E330\]: .*; execution cannot be replayed$|Failed to persist acknowledged durable lease terminal state: .*acknowledgement refused' \
            "$g0_reg_log"; then
            g0_status="UNRUN"
            g0_exit_code=2
            g0_reason="remote registry-check completion unconfirmed; recover existing RCH job"
          elif grep -Fq 'FAIL registry-check' "$g0_reg_log" \
            || grep -Eq 'Remote command finished: exit=[1-9]' "$g0_reg_log"; then
            g0_status="FAIL"
            g0_exit_code=1
            g0_reason="remote registry-check failed"
          elif grep -Fq 'Remote command finished: exit=0' "$g0_reg_log" \
            && grep -Fq 'registry-check: ok (' "$g0_reg_log"; then
            : # PASS (even if RCH later declined downloading a foreign ELF via RCH-E327)
          elif [ "$g0_reg_rc" -eq 103 ] || ! grep -q 'Remote command finished' "$g0_reg_log"; then
            g0_remote_refused=1
            g0_remote_reason="rch offloader did not execute registry-check (exit $g0_reg_rc)"
          else
            g0_status="FAIL"
            g0_exit_code="$g0_reg_rc"
            g0_reason="remote registry-check exited $g0_reg_rc"
          fi
        else
          g0_remote_refused=1
          g0_remote_reason="$RCH_BIN is not installed"
        fi

        if [ "$g0_remote_refused" -eq 1 ]; then
          if [ "${TIER0_DISABLE_LOCAL_FALLBACK:-0}" = "1" ]; then
            g0_lane="remote-refused"
            g0_worker="none"
            g0_status="UNRUN"
            g0_exit_code=2
            g0_reason="$g0_remote_reason"
          elif [ "${TIER0_FORCE_LOCAL:-0}" != "1" ] && [ "${RCH_REQUIRE_REMOTE:-0}" = "1" ]; then
            g0_lane="remote-refused"
            g0_worker="none"
            g0_status="UNRUN"
            g0_exit_code=2
            g0_reason="$g0_remote_reason (RCH_REQUIRE_REMOTE=1 disables local fallback)"
          else
            g0_local_log="$log_dir/g0-registry-check.local.log"
            : > "$g0_local_log"
            if [ "${TIER0_FORCE_LOCAL:-0}" = "1" ]; then
              RCH_REQUIRE_REMOTE="${RCH_REQUIRE_REMOTE:-0}" RCH_CARGO_WRAPPER_BYPASS=1 \
                "$CARGO_BIN" run --locked -j "$TIER0_JOBS" -p registry-check -- --root "$repo" >"$g0_local_log" 2>&1
            else
              RCH_CARGO_WRAPPER_BYPASS=1 \
                "$CARGO_BIN" run --locked -j "$TIER0_JOBS" -p registry-check -- --root "$repo" >"$g0_local_log" 2>&1
            fi
            g0_reg_rc=$?
            cat "$g0_local_log" >> "$g0_reg_log"
            g0_lane="local"
            g0_worker="local"
            if [ "$g0_reg_rc" -eq 0 ] && grep -Fq 'registry-check: ok (' "$g0_local_log"; then
              :
            elif grep -Eq '^rch shim: refusing .*RCH_CARGO_WRAPPER_BYPASS|while RCH_REQUIRE_REMOTE is enabled' "$g0_local_log"; then
              g0_lane="remote-refused"
              g0_worker="none"
              g0_status="UNRUN"
              g0_exit_code=2
              g0_reason="$g0_remote_reason; local registry-check fallback refused by rch shim under RCH_REQUIRE_REMOTE"
            elif [ "$g0_reg_rc" -eq 0 ]; then
              g0_status="UNRUN"
              g0_exit_code=2
              g0_reason="local registry-check exited 0 without ok marker"
            else
              g0_status="FAIL"
              g0_exit_code="$g0_reg_rc"
              g0_reason="local registry-check failed (exit $g0_reg_rc)"
            fi
          fi
        fi
      fi

      {
        printf '=== registry-check (lane=%s exit=%s) ===\n' "$g0_lane" "$g0_exit_code"
        cat "$g0_reg_log"
      } >> "$g0_log"
    fi

    if [ "$g0_status" = "FAIL" ]; then
      g0_claims_line="$(grep -m 1 'claims_lint\.toml:' "$g0_log" 2>/dev/null || true)"
      if [ -n "$g0_claims_line" ]; then
        g0_doc_file="$(printf '%s\n' "$g0_claims_line" | sed -n 's/.*claims_lint\.toml: \([^ (][^ (]*\) (paragraph [0-9][0-9]*).*/\1/p')"
        g0_paragraph="$(printf '%s\n' "$g0_claims_line" | sed -n 's/.*claims_lint\.toml: [^ (][^ (]* (paragraph \([0-9][0-9]*\)).*/\1/p')"
        g0_trigger="$(printf '%s\n' "$g0_claims_line" | sed -n 's/.*prose asserts `\([^`]*\)`.*/\1/p')"
        g0_doc_file="${g0_doc_file:-none}"
        g0_paragraph="${g0_paragraph:-none}"
        g0_trigger="${g0_trigger:-none}"
      fi
    fi

    g0_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    g0_t1_ms="$(now_ms)"
    g0_duration_ms=$((g0_t1_ms - g0_t0_ms))
    if [ "$g0_duration_ms" -lt 0 ]; then
      g0_duration_ms=0
    fi
    g0_dur_secs=$((g0_duration_ms / 1000))
    g0_log_digest="$(hash_file "$g0_log")"
    printf '{"step":"g0-docs-registry","status":"%s","tree_hash":"%s","commit":"%s","toolchain":"%s","lane":"%s","host":"%s","worker":"%s","started":"%s","finished":"%s","duration_secs":%s,"duration_ms":%s,"doc_file":"%s","paragraph":"%s","trigger":"%s","exit_code":%s,"log_digest":"%s"}\n' \
      "$g0_status" "$tree" "$commit" "$toolchain" "$g0_lane" "$host_fp" "$g0_worker" "$g0_started" "$g0_finished" "$g0_dur_secs" "$g0_duration_ms" "$g0_doc_file" "$g0_paragraph" "$g0_trigger" "$g0_exit_code" "$g0_log_digest" \
      >> "$STEP_MANIFEST"

    case "$g0_status" in
      PASS)
        gate_pass "g0-docs-registry tier0 PASS step=g0-docs-registry doc_file=$g0_doc_file paragraph=$g0_paragraph trigger=$g0_trigger exit_code=0 duration_ms=$g0_duration_ms tree=$tree lane=$g0_lane host=$host_fp worker=$g0_worker"
        ;;
      UNRUN)
        gate_unrun "g0-docs-registry tier0 UNRUN step=g0-docs-registry doc_file=$g0_doc_file paragraph=$g0_paragraph trigger=$g0_trigger exit_code=$g0_exit_code duration_ms=$g0_duration_ms tree=$tree lane=$g0_lane host=$host_fp — $g0_reason; log: $g0_log"
        ;;
      *)
        gate_fail "g0-docs-registry tier0 FAIL step=g0-docs-registry doc_file=$g0_doc_file paragraph=$g0_paragraph trigger=$g0_trigger exit_code=$g0_exit_code duration_ms=$g0_duration_ms tree=$tree lane=$g0_lane host=$host_fp worker=$g0_worker; log: $g0_log"
        gate_diag "---- g0-docs-registry: last 40 lines of $g0_log"
        tail -n 40 "$g0_log" >&2
        ;;
    esac
  else
    gate_diag "tier0: g0-docs-registry skipped (no docs/registries changes detected; pass --full to force)"
  fi
fi

# -----------------------------------------------------------------------------
# Summary file and git note under refs/notes/fa-tier0
# -----------------------------------------------------------------------------
overall_verdict="red"
if { [ "$readiness_status" = "PASS" ] || [ "$readiness_status" = "SKIP" ]; } \
  && [ "$fmt_status" = "PASS" ] && [ "$check_status" = "PASS" ] \
  && { [ "$g0_status" = "PASS" ] || [ "$g0_status" = "SKIP" ]; }; then
  if gate_check_tree_stable; then
    overall_verdict="pass"
  else
    overall_verdict="void"
  fi
elif [ "$readiness_status" != "FAIL" ] && [ "$fmt_status" != "FAIL" ] && [ "$check_status" != "FAIL" ] && [ "$g0_status" != "FAIL" ] \
  && { [ "$readiness_status" = "UNRUN" ] || [ "$fmt_status" = "UNRUN" ] || [ "$check_status" = "UNRUN" ] || [ "$g0_status" = "UNRUN" ]; }; then
  overall_verdict="unrun"
fi

{
  printf 'tier0 v1\n'
  printf 'verdict=%s\n' "$overall_verdict"
  printf 'commit=%s\n' "$commit"
  printf 'tree=%s\n' "$tree"
  printf 'lane=%s\n' "$check_lane"
  printf 'host=%s\n' "$host_fp"
  printf 'worker=%s\n' "$check_worker"
  printf 'toolchain=%s\n' "$toolchain"
  printf 'readiness_status=%s\n' "$readiness_status"
  printf 'readiness_seconds=%s\n' "$readiness_dur"
  printf 'fmt_status=%s\n' "$fmt_status"
  printf 'fmt_seconds=%s\n' "$fmt_dur"
  printf 'check_status=%s\n' "$check_status"
  printf 'check_seconds=%s\n' "$check_dur"
  printf 'g0_status=%s\n' "$g0_status"
  printf 'g0_duration_ms=%s\n' "$g0_duration_ms"
  printf 'log_dir=%s\n' "$log_dir"
  printf 'recorded_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$log_dir/tier0-summary.txt"

if [ "$overall_verdict" = "pass" ] && [ "$dirty" -eq 0 ] && [ "$publish_note" -eq 1 ]; then
  git notes --ref=fa-tier0 add -f -F "$log_dir/tier0-summary.txt" "$commit" >/dev/null 2>&1 || true
  if [ "$push_note" -eq 1 ]; then
    # Another publisher moves the remote notes ref, and a plain push of ours
    # is then refused as non-fast-forward. Merge the remote notes (keeping
    # this run's note only where both name this commit) and retry; a note
    # that still cannot be published is reported, never silently local.
    note_pushed=0
    for _ in 1 2 3; do
      if git push --quiet "$remote" "refs/notes/fa-tier0:refs/notes/fa-tier0" >/dev/null 2>&1; then
        note_pushed=1
        break
      fi
      git fetch --refmap="" --quiet "$remote" "+refs/notes/fa-tier0:refs/notes/fa-tier0-remote" >/dev/null 2>&1 || true
      git notes --ref=fa-tier0 merge -q -s ours refs/notes/fa-tier0-remote >/dev/null 2>&1 || true
    done
    [ "$note_pushed" -eq 1 ] \
      || gate_diag "tier0: the $overall_verdict note for $commit is recorded locally but was not published to $remote"
  fi
fi

gate_verdict
