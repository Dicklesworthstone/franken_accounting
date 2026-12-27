#!/usr/bin/env bash
# =============================================================================
# scripts/tests/tier0_selftest.sh — Mutation-sensitive self-test for Tier 0
# (bead fa-1qk0)
# =============================================================================
# Acceptance tests:
#   - scripts/tests/tier0_selftest.sh::folds_two_green_trains_and_updates_main
#   - scripts/tests/tier0_selftest.sh::refuses_test_target_syntax_error
#   - scripts/tests/tier0_selftest.sh::refuses_lib_type_error
#   - scripts/tests/tier0_selftest.sh::pre_push_requires_tier0_note
#   - scripts/tests/tier0_selftest.sh::falls_back_to_local_lane_on_rch_refusal
#   - scripts/tests/tier0_selftest.sh::unrun_refuses_to_fold_without_ejecting
#   - scripts/tests/tier0_selftest.sh::forced_color_preserves_completion_and_forwarded_inputs
#   - scripts/tests/tier0_selftest.sh::unconfirmed_remote_completion_never_replays_locally
#   - scripts/tests/tier0_selftest.sh::landing_lease_binds_live_holder
#   - scripts/tests/tier0_selftest.sh::tier0_fast_g0_preflight_catches_unbacked_proof_prose
#   - scripts/tests/tier0_selftest.sh::tier0_acceptance_readiness_fails_fast_on_refused_block
#   - scripts/tests/tier0_selftest.sh::tier0_registry_check_reads_the_copy_on_the_worker
# =============================================================================

set -uo pipefail

SOURCE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../lib/gate_verdict.sh
. "$SOURCE_ROOT/scripts/lib/gate_verdict.sh"
gate_init "tier0-selftest"

base="${TMPDIR:-/tmp}/fa-tier0-selftest-$$-${RANDOM:-0}"
mkdir -p "$base/bin"
remote="$base/remote.git"
dev="$base/dev"
op="$base/operator"
work="$base/work"

# Controlled rch shim: delegates to real cargo check in the throwaway workspace
# while emitting RCH remote markers, or simulates the 2026-10-20 disk-pressure
# capacity refusal when FAKE_RCH_MODE=refuse.
cat > "$base/bin/rch" <<'RCH_STUB'
#!/usr/bin/env bash
set -uo pipefail
if [ "${FAKE_RCH_MODE:-remote}" = "refuse" ]; then
  printf '[RCH] remote required; refusing local fallback: no admissible workers (3 workers critical, disk pressure)\n' >&2
  exit 103
fi
if [ "${FAKE_RCH_MODE:-remote}" = "ssh-timeout" ]; then
  printf '[RCH] remote hz3 failed [RCH-E104] SSH command timed out (no local fallback)\n' >&2
  exit 1
fi
case "${FAKE_RCH_MODE:-remote}" in
  completion-unconfirmed)
    printf 'RCH_SCOPED_COMPLETION_UNCONFIRMED\n' >&2
    exit 1
    ;;
  completion-unconfirmed-zero)
    printf 'Finished dev profile\nRemote command finished: exit=0\nRCH_SCOPED_COMPLETION_UNCONFIRMED\n' >&2
    exit 0
    ;;
  completion-unconfirmed-message)
    printf '[RCH] remote hz3 completion unconfirmed; ownership retained for recovery (no local fallback)\n' >&2
    exit 1
    ;;
  completion-unconfirmed-transport)
    printf '\033[33m WARN rch::hook: Remote execution failed on hz3; refusing local fallback: remote execution completion is unconfirmed; automatic replay is unsafe: SSH execution exit 255 does not prove remote completion\033[0m\n' >&2
    exit 1
    ;;
  source-unsettled)
    printf 'RCH_SOURCE_NAMESPACE_CONTROL_UNSETTLED status=0 cause=deadline-or-external-interruption\n' >&2
    exit 1
    ;;
  disk-monitor-lost)
    printf '%s\n' '[RCH] remote hz2 stopped [RCH-E330]: remote_build_disk_budget_exceeded: monitor_unavailable; disk supervisor did not publish a complete receipt; execution cannot be replayed' >&2
    exit 137
    ;;
  lease-ack-refused)
    printf '%s\n' 'WARN rch::hook: Failed to persist acknowledged durable lease terminal state: terminal command result contradicts durable delivery; acknowledgement refused' >&2
    exit 137
    ;;
  refuse-after-partial-finished)
    printf '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.01s\n[RCH] remote required; refusing local fallback: no admissible workers\n' >&2
    exit 103
    ;;
esac
if [ "${1:-}" = "exec" ] && [ "${2:-}" = "--" ]; then
  shift 2
fi
if [ "${FAKE_RCH_MODE:-remote}" = "check-color-forwarding" ]; then
  if [[ "${RUST_LOG:-}" != "warn,fa=error,rch::hook::transfer_orchestration=info" ]]; then
    printf 'missing completion logging or lost caller filters\n' >&2
    exit 97
  fi
  case " ${RCH_ENV_ALLOWLIST//,/ } " in
    *" FA_TIER0_SELFTEST_SENTINEL "*) ;;
    *) printf 'caller environment allowlist was replaced\n' >&2; exit 97 ;;
  esac
  # Model the observed remote color default unless the gate explicitly
  # forwards Cargo's setting. Cargo itself emits the completion marker.
  case " ${RCH_ENV_ALLOWLIST//,/ } " in
    *" CARGO_TERM_COLOR "*) ;;
    *) export CARGO_TERM_COLOR=always ;;
  esac
fi
printf '[RCH] Selected worker: hz2 at 10.0.0.2\n'
RCH_REQUIRE_REMOTE=0 RCH_CARGO_WRAPPER_BYPASS=1 "$@"
rc=$?
printf 'Remote command finished: exit=%s\n' "$rc"
exit "$rc"
RCH_STUB
chmod +x "$base/bin/rch"

export FA_RCH_BIN="$base/bin/rch"
unset RCH_CARGO_WRAPPER_BYPASS
unset RCH_REQUIRE_REMOTE
REAL_CARGO_FOR_FIXTURE="$(rustup which cargo 2>/dev/null || command -v cargo)"
export CARGO_TARGET_DIR="$base/target"
export TIER0_JOBS=2

setup_fixture_repo() {
  git init -q --bare -b main "$remote"
  git clone -q "$remote" "$dev" 2>/dev/null
  (
    cd "$dev" || exit 1
    git config user.name "Tier0 Dev"
    git config user.email "dev@example.invalid"

    mkdir -p scripts/lib scripts/hooks crates/fa/src crates/fa-mcp/src crates/fa-mcp/tests
    cp "$SOURCE_ROOT/scripts/tier0.sh" scripts/tier0.sh
    cp "$SOURCE_ROOT/scripts/merge_train.sh" scripts/merge_train.sh
    cp "$SOURCE_ROOT/scripts/install-hooks.sh" scripts/install-hooks.sh
    cp "$SOURCE_ROOT/scripts/hooks/pre-push" scripts/hooks/pre-push
    cp "$SOURCE_ROOT/scripts/gate_workers.conf" scripts/gate_workers.conf
    cp "$SOURCE_ROOT/scripts/lib/gate_verdict.sh" scripts/lib/gate_verdict.sh
    chmod +x scripts/*.sh scripts/hooks/pre-push

    cat > Cargo.toml <<'TOML'
[workspace]
resolver = "2"
members = ["crates/fa", "crates/fa-mcp"]

[workspace.lints.rust]
unsafe_code = "forbid"
TOML

    cat > crates/fa/Cargo.toml <<'TOML'
[package]
name = "fa"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
TOML

    cat > crates/fa/src/lib.rs <<'RS'
#![forbid(unsafe_code)]

pub mod book {
    pub struct AsyncBook {
        context: u64,
    }

    impl AsyncBook {
        #[must_use]
        pub const fn new(context: u64) -> Self {
            Self { context }
        }

        #[must_use]
        pub const fn context(&self) -> u64 {
            self.context
        }
    }
}
RS

    cat > crates/fa-mcp/Cargo.toml <<'TOML'
[package]
name = "fa-mcp"
version = "0.1.0"
edition = "2024"

[dependencies]
fa = { path = "../fa" }

[lints]
workspace = true
TOML

    cat > crates/fa-mcp/src/lib.rs <<'RS'
#![forbid(unsafe_code)]

#[must_use]
pub const fn mcp_ready() -> bool {
    true
}
RS

    cat > crates/fa-mcp/tests/e2e_stdio.rs <<'RS'
#[test]
fn inline_fx_rates_keep_agent_provenance() {
    let book = fa::book::AsyncBook::new(42);
    assert_eq!(book.context(), 42);
    assert!(fa_mcp::mcp_ready());
}
RS

    "$REAL_CARGO_FOR_FIXTURE" fmt --all
    git add .
    git commit -q -m "initial green workspace"
    bash scripts/tier0.sh --publish-note > "$base/init-tier0.out" 2>"$base/init-tier0.err" || exit 2
    git push -q origin main
    git push -q origin refs/notes/fa-tier0:refs/notes/fa-tier0
  ) || gate_die "tier0-selftest: initial fixture failed tier0 ($(cat "$base/init-tier0.out" "$base/init-tier0.err" 2>/dev/null))"

  git clone -q "$remote" "$op" 2>/dev/null
  git -C "$op" config user.name "Tier0 Train"
  git -C "$op" config user.email "train@example.invalid"
}

remote_main() {
  git --git-dir="$remote" rev-parse refs/heads/main
}

remote_tier0_note() {
  git --git-dir="$remote" notes --ref=fa-tier0 show "$1" 2>/dev/null || true
}

remote_train_note() {
  git --git-dir="$remote" notes --ref=merge-train show "$1" 2>/dev/null || true
}

forced_color_preserves_completion_and_forwarded_inputs() {
  local rc=0
  (
    cd "$dev" || exit 1
    CARGO_TERM_COLOR=always RCH_ENV_ALLOWLIST=FA_TIER0_SELFTEST_SENTINEL RUST_LOG=warn,fa=error \
      FAKE_RCH_MODE=check-color-forwarding \
      bash scripts/tier0.sh --no-note --require-clean
  ) >"$base/forced-color.out" 2>"$base/forced-color.err"
  rc=$?
  if [ "$rc" -ne 0 ]; then
    gate_fail "forced_color_preserves_completion_and_forwarded_inputs — completed compile was not admitted (exit $rc; $(cat "$base/forced-color.out" "$base/forced-color.err"))"
    return 1
  fi
  if ! grep -Eq '^PASS check tier0 PASS step=check ' "$base/forced-color.out"; then
    gate_fail "forced_color_preserves_completion_and_forwarded_inputs — no positive compile verdict"
    return 1
  fi
  gate_pass "forced_color_preserves_completion_and_forwarded_inputs (real Cargo completed, forced caller color overridden, existing allowlist retained)"
  return 0
}

delete_remote_trains() {
  local ref
  while IFS= read -r ref; do
    [ -n "$ref" ] || continue
    git --git-dir="$remote" update-ref -d "$ref"
  done < <(git --git-dir="$remote" for-each-ref --format='%(refname)' 'refs/heads/train/')
}

# 1. Positive: folding two green trains passes tier0, names both steps PASS,
#    updates main, and records a refs/notes/fa-tier0 PASS note for the merged tree.
folds_two_green_trains_and_updates_main() {
  local base_main
  base_main="$(remote_main)"
  delete_remote_trains

  git -C "$dev" fetch -q origin main
  git -C "$dev" checkout -q -B train-green-1 "$base_main"
  cat > "$dev/crates/fa/src/fx.rs" <<'RS'
#[must_use]
pub const fn spot_mantissa(units: i128, rate_ppm: i128) -> i128 {
    units * rate_ppm
}
RS
  cat >> "$dev/crates/fa/src/lib.rs" <<'RS'

pub mod fx;
RS
  (cd "$dev" && cargo fmt --all)
  git -C "$dev" add crates/fa/src/fx.rs crates/fa/src/lib.rs
  git -C "$dev" commit -q -m "feat(fa): add fx helper (fa-1qk0)"
  git -C "$dev" push -q origin HEAD:refs/heads/train/fa-1qk0-agent1

  git -C "$dev" checkout -q -B train-green-2 "$base_main"
  cat >> "$dev/crates/fa-mcp/tests/e2e_stdio.rs" <<'RS'

#[test]
fn stdio_health_check_compiles() {
    assert!(fa_mcp::mcp_ready());
}
RS
  (cd "$dev" && cargo fmt --all)
  git -C "$dev" add crates/fa-mcp/tests/e2e_stdio.rs
  git -C "$dev" commit -q -m "test(fa-mcp): add stdio health test (fa-1qk0)"
  git -C "$dev" push -q origin HEAD:refs/heads/train/fa-1qk0-agent2

  local rc=0
  (cd "$op" && bash scripts/merge_train.sh fold --work "$work") > "$base/fold-green.out" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ]; then
    gate_fail "folds_two_green_trains_and_updates_main — merge_train fold exited $rc ($(cat "$base/fold-green.out"))"
    return 1
  fi

  local new_main new_tree t0_note t0_log
  new_main="$(remote_main)"
  if [ "$new_main" = "$base_main" ]; then
    gate_fail "folds_two_green_trains_and_updates_main — main did not advance"
    return 1
  fi
  new_tree="$(git --git-dir="$remote" rev-parse "${new_main}^{tree}")"
  t0_note="$(remote_tier0_note "$new_main")"
  if ! grep -Fxq "verdict=pass" <<< "$t0_note" || ! grep -Fxq "tree=$new_tree" <<< "$t0_note"; then
    gate_fail "folds_two_green_trains_and_updates_main — promoted main tip lacks refs/notes/fa-tier0 pass note for tree $new_tree ($t0_note)"
    return 1
  fi

  t0_log="$(sed -n 's/^merge-train: TIER0 PASS .*; transcript: //p' "$base/fold-green.out" | tail -n 1)"
  if [ -z "$t0_log" ] || [ ! -f "$t0_log" ]; then
    gate_fail "folds_two_green_trains_and_updates_main — missing tier0 transcript path in output"
    return 1
  fi
  if ! grep -Eq '^PASS fmt tier0 PASS step=fmt tree=' "$t0_log" \
    || ! grep -Eq '^PASS check tier0 PASS step=check tree=.* lane=remote host=.* toolchain=.* duration=[0-9]+s$' "$t0_log"; then
    gate_fail "folds_two_green_trains_and_updates_main — tier0 transcript did not name both fmt and check PASS with metadata ($(cat "$t0_log"))"
    return 1
  fi

  delete_remote_trains
  gate_pass "folds_two_green_trains_and_updates_main (promoted ${new_main:0:12}, tree ${new_tree:0:12}, both fmt and check PASS)"
  return 0
}

# 2. Planted negative: replay 11df0f1 (syntax error spliced into crates/fa-mcp/tests/e2e_stdio.rs).
#    Only `--all-targets` compiles tests/e2e_stdio.rs; tier0 must fail and main must not move.
refuses_test_target_syntax_error() {
  local before_main bad_sha
  before_main="$(remote_main)"
  delete_remote_trains

  git -C "$dev" fetch -q origin main
  git -C "$dev" checkout -q -B train-splice "$before_main"
  # Replay 11df0f1: splice a second #[test] into the middle of inline_fx_rates_keep_agent_provenance
  # while keeping valid indentation so rustfmt would not even fix the broken syntax.
  cat > "$dev/crates/fa-mcp/tests/e2e_stdio.rs" <<'RS'
#[test]
fn inline_fx_rates_keep_agent_provenance() {
    let book = fa::book::AsyncBook::new(42);
#[test]
fn spliced_audit_cluster_test_breaks_parse() {
    assert_eq!(book.context(), 42);
}
RS
  git -C "$dev" add crates/fa-mcp/tests/e2e_stdio.rs
  git -C "$dev" commit -q -m "test(fa-mcp): replay 11df0f1 spliced test target syntax error"
  bad_sha="$(git -C "$dev" rev-parse HEAD)"
  git -C "$dev" push -q origin HEAD:refs/heads/train/fa-1qk0-splice

  local rc=0
  (cd "$op" && bash scripts/merge_train.sh fold --work "$work") > "$base/splice.out" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then
    gate_fail "refuses_test_target_syntax_error — merge_train fold succeeded on spliced test target syntax error"
    return 1
  fi
  if [ "$(remote_main)" != "$before_main" ]; then
    gate_fail "refuses_test_target_syntax_error — main moved on a test-target syntax error"
    return 1
  fi
  local note
  note="$(remote_train_note "$bad_sha")"
  if ! grep -Fxq "verdict=red" <<< "$note"; then
    gate_fail "refuses_test_target_syntax_error — rejected candidate lacks verdict=red note ($note)"
    return 1
  fi

  delete_remote_trains
  gate_pass "refuses_test_target_syntax_error (replay 11df0f1 splice refused, exit=$rc, main unchanged at ${before_main:0:12})"
  return 0
}

# 3. Planted negative: replay 9c34c53 (E0616 private field `AsyncBook::context` accessed
#    from crates/fa/src/fx_revaluation.rs). Formatted cleanly so `fmt` passes and `check` fails.
refuses_lib_type_error() {
  local before_main bad_sha
  before_main="$(remote_main)"
  delete_remote_trains

  git -C "$dev" fetch -q origin main
  git -C "$dev" checkout -q -B train-e0616 "$before_main"
  cat > "$dev/crates/fa/src/fx_revaluation.rs" <<'RS'
use crate::book::AsyncBook;

#[must_use]
pub const fn leak_private_context(book: &AsyncBook) -> u64 {
    book.context
}
RS
  cat >> "$dev/crates/fa/src/lib.rs" <<'RS'

pub mod fx_revaluation;
RS
  (cd "$dev" && cargo fmt --all)
  git -C "$dev" add crates/fa/src/fx_revaluation.rs crates/fa/src/lib.rs
  git -C "$dev" commit -q -m "feat(fa): replay 9c34c53 private field AsyncBook::context"
  bad_sha="$(git -C "$dev" rev-parse HEAD)"
  git -C "$dev" push -q origin HEAD:refs/heads/train/fa-1qk0-e0616

  local rc=0
  (cd "$op" && bash scripts/merge_train.sh fold --work "$work") > "$base/e0616.out" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then
    gate_fail "refuses_lib_type_error — merge_train fold succeeded on E0616 private field error"
    return 1
  fi
  if [ "$(remote_main)" != "$before_main" ]; then
    gate_fail "refuses_lib_type_error — main moved on E0616 lib type error"
    return 1
  fi
  local t0_log
  t0_log="$(sed -n 's/^merge-train: TIER0 RED .*; transcript: //p' "$base/e0616.out" | tail -n 1)"
  if [ -z "$t0_log" ] || ! grep -Eq '^PASS fmt ' "$t0_log" || ! grep -Eq '^FAIL check tier0 FAIL step=check' "$t0_log"; then
    gate_fail "refuses_lib_type_error — tier0 transcript did not record PASS fmt + FAIL check ($(cat "${t0_log:-/dev/null}"))"
    return 1
  fi

  delete_remote_trains
  gate_pass "refuses_lib_type_error (replay 9c34c53 E0616 refused on step=check after PASS fmt, main unchanged)"
  return 0
}

# 4. Planted negative + positive: pre-push hook installed by scripts/install-hooks.sh
#    refuses a push to main without a refs/notes/fa-tier0 PASS note for that exact tree,
#    refuses a stale tree note, and allows the push once tier0.sh records PASS for the tree.
pre_push_requires_tier0_note() {
  local before_main
  before_main="$(remote_main)"

  bash "$SOURCE_ROOT/scripts/install-hooks.sh" --repository "$dev" >/dev/null
  git -C "$dev" fetch -q origin main
  git -C "$dev" checkout -q -B main "$before_main"
  cat >> "$dev/crates/fa/src/lib.rs" <<'RS'

#[must_use]
pub const fn tier0_hook_probe() -> u32 {
    7
}
RS
  (cd "$dev" && cargo fmt --all)
  git -C "$dev" add crates/fa/src/lib.rs
  git -C "$dev" commit -q -m "feat(fa): direct main push probe (fa-1qk0)"
  local probe_sha probe_tree
  probe_sha="$(git -C "$dev" rev-parse HEAD)"
  probe_tree="$(git -C "$dev" rev-parse 'HEAD^{tree}')"

  # (a) Push without any tier0 note -> must be refused even without --strict
  if git -C "$dev" push -q origin main 2>"$base/prepush-missing.err"; then
    gate_fail "pre_push_requires_tier0_note — push to main succeeded without a refs/notes/fa-tier0 note"
    return 1
  fi
  if ! grep -Fq "refs/notes/fa-tier0" "$base/prepush-missing.err"; then
    gate_fail "pre_push_requires_tier0_note — refusal message did not name refs/notes/fa-tier0 ($(cat "$base/prepush-missing.err"))"
    return 1
  fi
  if [ "$(remote_main)" != "$before_main" ]; then
    gate_fail "pre_push_requires_tier0_note — remote main moved on refused push"
    return 1
  fi

  # (b) Push with a tier0 note for a different tree hash -> must still be refused
  git -C "$dev" notes --ref=fa-tier0 add -f \
    -m "$(printf 'tier0 v1\nverdict=pass\ncommit=%s\ntree=0000000000000000000000000000000000000000\n' "$probe_sha")" \
    "$probe_sha"
  if git -C "$dev" push -q origin main 2>"$base/prepush-stale.err"; then
    gate_fail "pre_push_requires_tier0_note — push to main succeeded with a mismatched tree hash in refs/notes/fa-tier0"
    return 1
  fi

  # (c) Run tier0.sh --publish-note -> records exact tree PASS note -> push succeeds
  if ! (cd "$dev" && bash scripts/tier0.sh --publish-note >"$base/prepush-tier0.out" 2>"$base/prepush-tier0.err"); then
    gate_fail "pre_push_requires_tier0_note — tier0.sh failed on valid probe commit ($(cat "$base/prepush-tier0.out" "$base/prepush-tier0.err"))"
    return 1
  fi
  if ! git -C "$dev" push -q origin main 2>"$base/prepush-ok.err"; then
    gate_fail "pre_push_requires_tier0_note — push to main failed after tier0.sh recorded PASS note ($(cat "$base/prepush-ok.err"))"
    return 1
  fi
  git -C "$dev" push -q origin +refs/notes/fa-tier0:refs/notes/fa-tier0
  if [ "$(remote_main)" != "$probe_sha" ]; then
    gate_fail "pre_push_requires_tier0_note — remote main did not advance to $probe_sha"
    return 1
  fi

  gate_pass "pre_push_requires_tier0_note (refused missing/stale tier0 note, allowed after tier0 PASS for tree ${probe_tree:0:12})"
  return 0
}

# 5. Availability (WHAT 5): when the rch fleet refuses due to disk/capacity pressure,
#    tier0.sh falls back to the local lane on the gate host and records lane=local + host fingerprint.
falls_back_to_local_lane_on_rch_refusal() {
  local rc=0
  (
    cd "$dev"
    FAKE_RCH_MODE=refuse RCH_REQUIRE_REMOTE=0 TIER0_HOST_FINGERPRINT="gate-host-01:Linux-x86_64" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/local-fallback-logs"
  ) > "$base/local-fallback.out" 2>"$base/local-fallback.err" || rc=$?

  if [ "$rc" -ne 0 ]; then
    gate_fail "falls_back_to_local_lane_on_rch_refusal — tier0.sh exited $rc under rch refusal ($(cat "$base/local-fallback.out" "$base/local-fallback.err"))"
    return 1
  fi
  if ! grep -Eq '^PASS check tier0 PASS step=check tree=.* lane=local host=gate-host-01:Linux-x86_64 worker=local ' "$base/local-fallback.out"; then
    gate_fail "falls_back_to_local_lane_on_rch_refusal — transcript did not record lane=local and host fingerprint ($(cat "$base/local-fallback.out"))"
    return 1
  fi
  local head_sha note
  head_sha="$(git -C "$dev" rev-parse HEAD)"
  note="$(git -C "$dev" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
  if ! grep -Fxq "lane=local" <<< "$note" || ! grep -Fxq "host=gate-host-01:Linux-x86_64" <<< "$note"; then
    gate_fail "falls_back_to_local_lane_on_rch_refusal — refs/notes/fa-tier0 did not record lane=local and host fingerprint ($note)"
    return 1
  fi

  gate_pass "falls_back_to_local_lane_on_rch_refusal (rch exit 103 -> local lane fallback PASS with lane=local and host fingerprint)"
  return 0
}

# 6. An rch transport failure before the check ran (RCH-E104 SSH timeout,
#    exit 1, no `Remote command finished`) says nothing about the tree: the
#    check is UNRUN and tier0 exits 2, never FAIL (2026-10-30, hz3).
unexecuted_transport_failure_is_unrun() {
  local rc=0
  (
    cd "$dev"
    FAKE_RCH_MODE=ssh-timeout TIER0_DISABLE_LOCAL_FALLBACK=1 \
      bash scripts/tier0.sh --log-dir "$base/ssh-timeout-logs"
  ) > "$base/ssh-timeout.out" 2>&1 || rc=$?

  # gate_unrun pairs every UNRUN line with an anchored FAIL line by design;
  # what must not appear is the check's own FAIL verdict.
  if [ "$rc" -ne 2 ] || ! grep -Eq '^UNRUN check tier0 UNRUN step=check ' "$base/ssh-timeout.out" \
    || grep -q '^FAIL check tier0 FAIL ' "$base/ssh-timeout.out"; then
    gate_fail "unexecuted_transport_failure_is_unrun — expected exit 2 and an UNRUN check, got $rc ($(cat "$base/ssh-timeout.out"))"
    return 1
  fi
  gate_pass "unexecuted_transport_failure_is_unrun (RCH-E104 SSH timeout, exit 1, nothing executed -> UNRUN, exit 2)"
  return 0
}

unconfirmed_remote_completion_never_replays_locally() {
  local mode rc head_sha note cargo_bin
  cargo_bin="$REAL_CARGO_FOR_FIXTURE"
  cat > "$base/bin/cargo-observer" <<'CARGO_OBSERVER'
#!/usr/bin/env bash
set -uo pipefail
printf '%s\n' "$*" >> "$FAKE_TIER0_CARGO_CALLS"
exec "$FAKE_TIER0_REAL_CARGO" "$@"
CARGO_OBSERVER
  chmod +x "$base/bin/cargo-observer"
  for mode in completion-unconfirmed completion-unconfirmed-zero completion-unconfirmed-message \
      completion-unconfirmed-transport source-unsettled disk-monitor-lost lease-ack-refused; do
    rc=0
    (
      cd "$dev" || exit 1
      git commit -q --allow-empty -m "fixture: $mode must not replay or publish PASS"
      FA_CARGO_BIN="$base/bin/cargo-observer" \
        FAKE_TIER0_REAL_CARGO="$cargo_bin" \
        FAKE_TIER0_CARGO_CALLS="$base/$mode-cargo-calls" \
        FAKE_RCH_MODE="$mode" \
        bash scripts/tier0.sh --log-dir "$base/$mode-logs"
    ) > "$base/$mode.out" 2> "$base/$mode.err"
    rc=$?
    head_sha="$(git -C "$dev" rev-parse HEAD)"
    note="$(git -C "$dev" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
    if [ "$rc" -ne 2 ] \
      || ! grep -Eq '^UNRUN check tier0 UNRUN step=check ' "$base/$mode.out" \
      || grep -Eq '^check([[:space:]]|$)' "$base/$mode-cargo-calls" \
      || grep -Fxq 'verdict=pass' <<< "$note"; then
      gate_fail "unconfirmed_remote_completion_never_replays_locally — $mode exit=$rc, calls=$(cat "$base/$mode-cargo-calls"), note=$note ($(cat "$base/$mode.out" "$base/$mode.err"))"
      return 1
    fi
  done
  gate_pass "unconfirmed_remote_completion_never_replays_locally (seven unsettled-completion cases -> UNRUN, no local check, no PASS note)"
  return 0
}

# 7. Note publication under a concurrent publisher: another clone moved the
#    remote refs/notes/fa-tier0, so a plain push of this run's note is refused
#    as non-fast-forward. --push-note must still publish this run's PASS note
#    and keep the other publisher's note.
publishes_note_after_the_remote_notes_ref_moved() {
  local rc=0 other="$base/other-publisher" other_sha head_sha published
  git clone -q "$remote" "$other" 2>/dev/null \
    || { gate_fail "publishes_note_after_the_remote_notes_ref_moved — cannot clone the remote"; return 1; }
  # The other publisher proves its own commit (a note on a commit this clone
  # also annotates is resolved in favor of this run, by design).
  git -C "$other" -c user.name=Other -c user.email=other@example.invalid \
    commit -q --allow-empty -m "other clone's own work"
  git -C "$other" push -q origin HEAD:refs/heads/other-work 2>/dev/null \
    || { gate_fail "publishes_note_after_the_remote_notes_ref_moved — the other clone could not push its commit"; return 1; }
  other_sha="$(git -C "$other" rev-parse HEAD)"
  git -C "$other" fetch -q origin '+refs/notes/fa-tier0:refs/notes/fa-tier0' 2>/dev/null || true
  git -C "$other" -c user.name=Other -c user.email=other@example.invalid \
    notes --ref=fa-tier0 add -f -m 'published-by=other-clone' "$other_sha"
  git -C "$other" push -q origin 'refs/notes/fa-tier0:refs/notes/fa-tier0' \
    || { gate_fail "publishes_note_after_the_remote_notes_ref_moved — the other clone could not publish"; return 1; }
  (
    cd "$dev" || exit 1
    printf 'concurrent publisher\n' >> README.md
    git add README.md
    git commit -q -m "chore: commit proved while another clone publishes notes"
    bash scripts/tier0.sh --publish-note --push-note --remote origin --log-dir "$base/concurrent-note-logs"
  ) > "$base/concurrent-note.out" 2>"$base/concurrent-note.err" || rc=$?
  head_sha="$(git -C "$dev" rev-parse HEAD)"
  if [ "$rc" -ne 0 ]; then
    gate_fail "publishes_note_after_the_remote_notes_ref_moved — tier0.sh exited $rc ($(cat "$base/concurrent-note.out" "$base/concurrent-note.err"))"
    return 1
  fi
  published="$(git --git-dir="$remote" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
  if ! grep -Fxq 'verdict=pass' <<< "$published"; then
    gate_fail "publishes_note_after_the_remote_notes_ref_moved — the remote lacks this run's PASS note for $head_sha ($(cat "$base/concurrent-note.err"))"
    return 1
  fi
  if ! git --git-dir="$remote" notes --ref=fa-tier0 show "$other_sha" 2>/dev/null | grep -Fxq 'published-by=other-clone'; then
    gate_fail "publishes_note_after_the_remote_notes_ref_moved — publishing dropped the other clone's note on $other_sha"
    return 1
  fi
  gate_pass "publishes_note_after_the_remote_notes_ref_moved (remote notes moved by another clone -> merged, this PASS published, the other note kept)"
  return 0
}

# 6. UNRUN handling (WHAT 2): when tier0 reports UNRUN (e.g. rch refused and local fallback disabled),
#    merge_train.sh refuses to fold ("do not fold yet", EX_UNRUN=7) without ejecting the candidate.
unrun_refuses_to_fold_without_ejecting() {
  local before_main cand_sha
  before_main="$(remote_main)"
  delete_remote_trains

  git -C "$dev" fetch -q origin main
  git -C "$dev" checkout -q -B train-unrun "$before_main"
  cat >> "$dev/crates/fa/src/lib.rs" <<'RS'

#[must_use]
pub const fn unrun_probe() -> u32 {
    99
}
RS
  (cd "$dev" && cargo fmt --all)
  git -C "$dev" add crates/fa/src/lib.rs
  git -C "$dev" commit -q -m "feat(fa): unrun fold probe (fa-1qk0)"
  cand_sha="$(git -C "$dev" rev-parse HEAD)"
  git -C "$dev" push -q origin HEAD:refs/heads/train/fa-1qk0-unrun

  local rc=0
  (
    cd "$op"
    FAKE_RCH_MODE=refuse TIER0_DISABLE_LOCAL_FALLBACK=1 \
      bash scripts/merge_train.sh fold --work "$work"
  ) > "$base/unrun-fold.out" 2>&1 || rc=$?

  if [ "$rc" -ne 7 ]; then
    gate_fail "unrun_refuses_to_fold_without_ejecting — expected exit 7 (EX_UNRUN), got $rc ($(cat "$base/unrun-fold.out"))"
    return 1
  fi
  if [ "$(remote_main)" != "$before_main" ]; then
    gate_fail "unrun_refuses_to_fold_without_ejecting — main moved on UNRUN"
    return 1
  fi
  if ! grep -Fq "do not fold yet; no candidate ejected" "$base/unrun-fold.out"; then
    gate_fail "unrun_refuses_to_fold_without_ejecting — missing 'do not fold yet; no candidate ejected' message ($(cat "$base/unrun-fold.out"))"
    return 1
  fi
  if [ -n "$(remote_train_note "$cand_sha")" ]; then
    gate_fail "unrun_refuses_to_fold_without_ejecting — candidate should not be marked red on UNRUN"
    return 1
  fi

  delete_remote_trains
  gate_pass "unrun_refuses_to_fold_without_ejecting (UNRUN -> exit 7 'do not fold yet', main unchanged, candidate not ejected)"
  return 0
}

rch_shim_bypass_refusal_under_require_remote_is_unrun_not_red() {
  local rc=0 head_sha note
  cat > "$base/bin/cargo-shim-refusal" <<'SHIM_REFUSE'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
  printf 'cargo 1.90.0-nightly\n'
  exit 0
fi
if [ "${1:-}" = "fmt" ] && [ "${RCH_CARGO_WRAPPER_BYPASS:-0}" != "1" ]; then
  exit 0
fi
printf 'rch shim: refusing caller-set RCH_CARGO_WRAPPER_BYPASS=1 while RCH_REQUIRE_REMOTE is enabled\n' >&2
exit 1
SHIM_REFUSE
  chmod +x "$base/bin/cargo-shim-refusal"

  # Case A: RCH_REQUIRE_REMOTE=1 in environment disables local fallback before invoking cargo
  (
    cd "$dev" || exit 1
    git commit -q --allow-empty -m "fixture: RCH_REQUIRE_REMOTE=1 must report UNRUN"
    FAKE_RCH_MODE=refuse RCH_REQUIRE_REMOTE=1 FA_CARGO_BIN="$base/bin/cargo-shim-refusal" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/req-remote-env-logs"
  ) > "$base/req-remote-env.out" 2> "$base/req-remote-env.err" || rc=$?
  head_sha="$(git -C "$dev" rev-parse HEAD)"
  note="$(git -C "$dev" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
  if [ "$rc" -ne 2 ] \
    || ! grep -Eq '^UNRUN check tier0 UNRUN step=check .* lane=remote-refused ' "$base/req-remote-env.out" \
    || grep -q '^FAIL check tier0 FAIL ' "$base/req-remote-env.out" \
    || grep -Fxq 'verdict=pass' <<< "$note"; then
    gate_fail "rch_shim_bypass_refusal_under_require_remote_is_unrun_not_red — env case exit=$rc ($(cat "$base/req-remote-env.out" "$base/req-remote-env.err"))"
    return 1
  fi

  # Case B: RCH shim refuses bypass via config file even without RCH_REQUIRE_REMOTE env var
  rc=0
  (
    cd "$dev" || exit 1
    git commit -q --allow-empty -m "fixture: rch shim config refusal must report UNRUN not FAIL"
    FAKE_RCH_MODE=refuse RCH_REQUIRE_REMOTE=0 FA_CARGO_BIN="$base/bin/cargo-shim-refusal" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/req-remote-shim-logs"
  ) > "$base/req-remote-shim.out" 2> "$base/req-remote-shim.err" || rc=$?
  head_sha="$(git -C "$dev" rev-parse HEAD)"
  note="$(git -C "$dev" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
  if [ "$rc" -ne 2 ] \
    || ! grep -Eq '^UNRUN check tier0 UNRUN step=check .* lane=remote-refused ' "$base/req-remote-shim.out" \
    || grep -q '^FAIL check tier0 FAIL ' "$base/req-remote-shim.out" \
    || grep -Fxq 'verdict=pass' <<< "$note"; then
    gate_fail "rch_shim_bypass_refusal_under_require_remote_is_unrun_not_red — shim case exit=$rc ($(cat "$base/req-remote-shim.out" "$base/req-remote-shim.err"))"
    return 1
  fi

  gate_pass "tier0_selftest::rch_shim_bypass_refusal_under_require_remote_is_unrun_not_red (env and shim bypass refusals report UNRUN exit 2, never FAIL or PASS)"
  return 0
}

local_fallback_resolves_real_cargo_only_when_permitted() {
  local rc=0 head_sha note
  cat > "$base/bin/cargo-silent-zero" <<'SILENT_ZERO'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
  printf 'cargo 1.90.0-nightly\n'
  exit 0
fi
exit 0
SILENT_ZERO
  cat > "$base/bin/cargo-permitted-local" <<'PERMITTED_LOCAL'
#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then
  printf 'cargo 1.90.0-nightly\n'
  exit 0
fi
printf '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.01s\n'
exit 0
PERMITTED_LOCAL
  chmod +x "$base/bin/cargo-silent-zero" "$base/bin/cargo-permitted-local"

  # Remote partial `Finished` line must NOT bleed into check.local.log when local exits 0 without Finished
  (
    cd "$dev" || exit 1
    git commit -q --allow-empty -m "fixture: remote Finished must not bleed into local fallback log"
    FAKE_RCH_MODE=refuse-after-partial-finished RCH_REQUIRE_REMOTE=0 FA_CARGO_BIN="$base/bin/cargo-silent-zero" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/bleed-logs"
  ) > "$base/bleed.out" 2> "$base/bleed.err" || rc=$?
  if [ "$rc" -ne 2 ] || ! grep -Eq '^UNRUN check tier0 UNRUN step=check ' "$base/bleed.out"; then
    gate_fail "local_fallback_resolves_real_cargo_only_when_permitted — remote Finished bled into silent local exit 0 (rc=$rc: $(cat "$base/bleed.out" "$base/bleed.err"))"
    return 1
  fi

  # Permitted local cargo with real Finished marker succeeds on lane=local
  rc=0
  (
    cd "$dev" || exit 1
    git commit -q --allow-empty -m "fixture: permitted local fallback passes with Finished marker"
    FAKE_RCH_MODE=refuse RCH_REQUIRE_REMOTE=0 FA_CARGO_BIN="$base/bin/cargo-permitted-local" \
      TIER0_HOST_FINGERPRINT="gate-host-02:Linux-x86_64" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/permitted-local-logs"
  ) > "$base/permitted-local.out" 2> "$base/permitted-local.err" || rc=$?
  head_sha="$(git -C "$dev" rev-parse HEAD)"
  note="$(git -C "$dev" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
  if [ "$rc" -ne 0 ] \
    || ! grep -Eq '^PASS check tier0 PASS step=check .* lane=local host=gate-host-02:Linux-x86_64 ' "$base/permitted-local.out" \
    || ! grep -Fxq 'verdict=pass' <<< "$note"; then
    gate_fail "local_fallback_resolves_real_cargo_only_when_permitted — permitted local fallback failed (rc=$rc: $(cat "$base/permitted-local.out" "$base/permitted-local.err"))"
    return 1
  fi

  gate_pass "tier0_selftest::local_fallback_resolves_real_cargo_only_when_permitted (check.local.log isolates remote Finished bleed and admits permitted local lane)"
  return 0
}

fetch_preserves_unpublished_verification_notes() {
  local origin="$base/notes-origin.git" writer="$base/notes-writer" reader="$base/notes-reader"
  local rc
  (
    set -e
    git clone -q --bare "$dev" "$origin"
    git clone -q "$origin" "$writer"
    git clone -q "$origin" "$reader"
    for checkout in "$writer" "$reader"; do
      git -C "$checkout" config user.name "Note writer"
      git -C "$checkout" config user.email "notes@example.invalid"
    done
    local base_sha remote_sha local_sha note tracking
    base_sha=$(git -C "$writer" rev-parse HEAD)
    for note in fa-tier0 fa-verdict; do
      git -C "$writer" notes --ref="$note" add -m original "$base_sha"
      git -C "$writer" push -q origin "refs/notes/$note"
    done
    git -C "$reader" config --add remote.origin.fetch '+refs/notes/*:refs/notes/*'
    git -C "$reader" config --add remote.origin.fetch '+refs/tags/probe/*:refs/probe-tags/*'
    git -C "$reader" fetch -q origin
    git -C "$writer" commit -q --allow-empty -m 'Remote proof target'
    remote_sha=$(git -C "$writer" rev-parse HEAD)
    git -C "$writer" push -q origin HEAD
    git -C "$reader" commit -q --allow-empty -m 'Unpublished proof target'
    local_sha=$(git -C "$reader" rev-parse HEAD)
    for note in fa-tier0 fa-verdict; do
      git -C "$reader" notes --ref="$note" add -m local-proof "$local_sha"
      git -C "$writer" notes --ref="$note" add -m remote-proof "$remote_sha"
      git -C "$writer" push -q origin "refs/notes/$note"
    done
    bash "$SOURCE_ROOT/scripts/install-hooks.sh" --repository "$reader"
    bash "$SOURCE_ROOT/scripts/install-hooks.sh" --repository "$reader"
    git -C "$reader" fetch -q origin
    for note in fa-tier0 fa-verdict; do
      test "$(git -C "$reader" notes --ref="$note" show "$local_sha")" = local-proof
    done
    tracking='+refs/notes/*:refs/fa-remote-notes/origin/*'
    test "$(git -C "$reader" config --get-all remote.origin.fetch | grep -Fxc "$tracking")" = 1
    git -C "$reader" config --fixed-value --get-all remote.origin.fetch '+refs/tags/probe/*:refs/probe-tags/*'
    git clone -q "$origin" "$base/notes-fresh"
    bash "$SOURCE_ROOT/scripts/install-hooks.sh" --repository "$base/notes-fresh" --sync-notes
    bash "$SOURCE_ROOT/scripts/install-hooks.sh" --repository "$reader" --sync-notes
    for note in fa-tier0 fa-verdict; do
      test "$(git -C "$reader" notes --ref="$note" show "$local_sha")" = local-proof
      test "$(git -C "$reader" notes --ref="$note" show "$remote_sha")" = remote-proof
      test "$(git -C "$base/notes-fresh" notes --ref="$note" show "$remote_sha")" = remote-proof
    done
    git -C "$writer" notes --ref=fa-verdict add -f -m remote-judgment "$base_sha"
    git -C "$writer" push -q origin refs/notes/fa-verdict
    git -C "$reader" notes --ref=fa-verdict add -f -m local-judgment "$base_sha"
    git -C "$reader" config notes.mergeStrategy theirs
    if bash "$SOURCE_ROOT/scripts/install-hooks.sh" --repository "$reader" --sync-notes; then
      echo 'conflicting verdicts unexpectedly merged'
      exit 1
    fi
    test "$(git -C "$reader" notes --ref=fa-verdict show "$base_sha")" = local-judgment
    test "$(git -C "$reader" rev-parse refs/fa-remote-notes/origin/fa-verdict)" = \
      "$(git -C "$writer" rev-parse refs/notes/fa-verdict)"
  ) >"$base/fetch-notes.log" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then
    cat "$base/fetch-notes.log" >&2
    gate_fail "fetch_preserves_unpublished_verification_notes (exit $rc)"
    return 1
  fi
  gate_pass "fetch_preserves_unpublished_verification_notes"
}

assert_landing_state() (
  local fixture="$1" state="$2" liveness="$3" status_text="$4" output
  export FA_TOKEN_DIR="$fixture"
  # shellcheck source=../lib/landing_lease.sh
  . "$SOURCE_ROOT/scripts/lib/landing_lease.sh"
  landing_lease_state
  output="$("$FA_TOKEN_SH" status landing)"
  printf '%s\n' "$output"
  [ "$LANDING_STATE" = "$state" ] && [ "$LANDING_LIVENESS" = "$liveness" ] &&
    [[ "$output" == *"$status_text"* ]]
)

landing_lease_binds_live_holder() {
  local rc
  (
    set -eCuo pipefail
    export FA_TOKEN_DIR="$base/lease-live"
    export FA_TOKEN_SH="$SOURCE_ROOT/scripts/token.sh"
    export FA_LANDING_LIB="$SOURCE_ROOT/scripts/lib/landing_lease.sh"
    # shellcheck source=../lib/landing_lease.sh
    . "$SOURCE_ROOT/scripts/lib/landing_lease.sh"
    landing_lease_acquire tier0-selftest 1
    cp "$LANDING_META" "$base/live-holder.before"
    [ "$(sed -n '4p' "$LANDING_META")" = "$$" ]
    assert_landing_state "$FA_TOKEN_DIR" BINDING alive ' alive'
    witness="$(sed -n '5p' "$LANDING_META")"
    case "$(uname -s)" in
      Darwin) [[ "$witness" =~ ^darwin:[0-9]+$ ]] ;;
      Linux)  [[ "$witness" =~ ^[0-9]+$ ]] ;;
    esac
    contender_rc=0
    "$FA_TOKEN_SH" acquire landing contender 1 || contender_rc=$?
    [ "$contender_rc" -eq 1 ]
    cmp "$LANDING_META" "$base/live-holder.before"

    lease_repo="$base/lease-export-repo"
    git init -qb main "$lease_repo"
    git -C "$lease_repo" -c user.name=Selftest -c user.email=selftest@example.invalid \
      commit -qm 'lease fixture' --allow-empty
    export_rc=0
    (cd "$lease_repo" && bash -C "$SOURCE_ROOT/scripts/br_sync.sh" fa-lease-selftest) \
      >"$base/lease-export.out" 2>&1 || export_rc=$?
    cat "$base/lease-export.out"
    [ "$export_rc" -eq 75 ]
    grep -q '^DEFERRED BEADS EXPORT' "$base/lease-export.out"
    cmp "$LANDING_META" "$base/live-holder.before"
    [ ! -e "$lease_repo/.beads/issues.jsonl" ]
    git -C "$lease_repo" diff --cached --quiet

    mkdir -p "$base/lease-legacy/landing.lock" "$base/lease-retired/landing.lock" \
      "$base/lease-reused/landing.lock"
    epoch="$(date +%s)"
    printf '%s\n' fixture-legacy "$epoch" 1 "$$" '' >"$base/lease-legacy/landing.lock/holder"
    assert_landing_state "$base/lease-legacy" BINDING alive ' alive'

    retired_pid="$(sh -c 'printf "%s\n" "$$"')"
    printf '%s\n' fixture-retired "$epoch" 1 "$retired_pid" '' >"$base/lease-retired/landing.lock/holder"
    assert_landing_state "$base/lease-retired" BREAKABLE dead ' DEAD '

    case "$witness" in
      darwin:*) wrong_witness="darwin:1${witness#darwin:}" ;;
      *) wrong_witness="1$witness" ;;
    esac
    printf '%s\n' fixture-reused "$epoch" 1 "$$" "$wrong_witness" >"$base/lease-reused/landing.lock/holder"
    assert_landing_state "$base/lease-reused" BREAKABLE dead 'different process start time'

    if [ "$(uname -s)" = Darwin ]; then
      mkdir "$base/ps-unavailable"
      printf '%s\n' '#!/bin/sh' 'exit 1' >"$base/ps-unavailable/ps"
      chmod +x "$base/ps-unavailable/ps"
      PATH="$base/ps-unavailable:$PATH" assert_landing_state "$FA_TOKEN_DIR" BINDING \
        indeterminate 'liveness indeterminate'
      cmp "$LANDING_META" "$base/live-holder.before"
    fi
  ) >"$base/landing-lease.out" 2>&1
  rc=$?
  cat "$base/landing-lease.out"
  if [ "$rc" -eq 0 ]; then
    gate_pass "landing_lease_binds_live_holder (token and exporter preserve the live gate holder)"
  else
    gate_fail "landing_lease_binds_live_holder (exit $rc)"
  fi
}

tier0_fast_g0_preflight_catches_unbacked_proof_prose() {
  local g0_remote="$base/g0-remote.git"
  local g0_repo="$base/g0-repo"
  local reg_bin="$base/bin/fake-registry-check"
  local rc=0 head_sha head_tree note

  cat > "$reg_bin" <<'REG_CHECK'
#!/usr/bin/env python3
import re, sys
from pathlib import Path

root = Path.cwd()
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--root" and i + 1 < len(args):
        root = Path(args[i + 1])

inv_file = root / "registries" / "invariants.toml"
registered = set(re.findall(r'FA-INV-[0-9]{2}', inv_file.read_text())) if inv_file.is_file() else set()
readme = root / "README.md"
text = readme.read_text() if readme.is_file() else ""

for marker in sorted(set(re.findall(r'FA-INV-[0-9]{2}', text))):
    if marker not in registered:
        sys.stderr.write(f"FAIL registry-check — README.md cites unknown marker {marker}\n")
        sys.exit(1)

triggers = ("external oracle", "measured", "calibrated", "constant-time", "agreement across", "proof")
for idx, para in enumerate(text.split("\n\n"), start=1):
    trimmed = para.strip()
    if not trimmed:
        continue
    low = trimmed.lower()
    for trig in triggers:
        if re.search(r'(?<![a-z0-9_])' + re.escape(trig) + r'(?![a-z0-9_])', low):
            cited = [m for m in re.findall(r'FA-INV-[0-9]{2}', trimmed) if m in registered]
            if not cited:
                sys.stderr.write(
                    f"FAIL registry-check — claims_lint.toml: README.md (paragraph {idx}): "
                    f"prose asserts `{trig}` without a live `FA-ART-*` or `FA-INV-*` citation in the same paragraph\n"
                )
                sys.exit(1)

print("registry-check: ok (1 TOML files, 1/1 live invariant clauses)")
sys.exit(0)
REG_CHECK
  chmod +x "$reg_bin"

  git init -q --bare -b main "$g0_remote"
  git clone -q "$g0_remote" "$g0_repo" 2>/dev/null
  (
    set -e
    cd "$g0_repo"
    git config user.name "Tier0 G0"
    git config user.email "g0@example.invalid"
    mkdir -p scripts/lib scripts/hooks registries tools/registry-check crates/fa/src
    cp "$SOURCE_ROOT/scripts/tier0.sh" scripts/tier0.sh
    cp "$SOURCE_ROOT/scripts/install-hooks.sh" scripts/install-hooks.sh
    cp "$SOURCE_ROOT/scripts/hooks/pre-push" scripts/hooks/pre-push
    cp "$SOURCE_ROOT/scripts/lib/gate_verdict.sh" scripts/lib/gate_verdict.sh
    chmod +x scripts/*.sh scripts/hooks/pre-push
    printf 'id = "FA-INV-01"\n' > registries/invariants.toml
    cat > Cargo.toml <<'TOML'
[workspace]
resolver = "2"
members = ["crates/fa"]
TOML
    cat > crates/fa/Cargo.toml <<'TOML'
[package]
name = "fa"
version = "0.1.0"
edition = "2024"
TOML
    cat > crates/fa/src/lib.rs <<'RS'
#![forbid(unsafe_code)]

pub const fn ok() -> u32 {
    1
}
RS
    cat > README.md <<'MD'
# Fixture Book

This paragraph documents our proof discipline under FA-INV-01.
MD
    git add -A
    git commit -q -m "fixture: clean G0 docs with live FA-INV-01 citation"
  ) || {
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — fixture setup failed"
    return 1
  }
  bash "$SOURCE_ROOT/scripts/install-hooks.sh" --repository "$g0_repo" >/dev/null

  # 1. Positive control: clean README with live FA-INV-01 citation passes g0-docs-registry and allows push
  rc=0
  (
    cd "$g0_repo" || exit 1
    FA_CARGO_BIN="$REAL_CARGO_FOR_FIXTURE" FA_REGISTRY_CHECK_BIN="$reg_bin" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/g0-pass-logs"
  ) > "$base/g0-pass.out" 2> "$base/g0-pass.err" || rc=$?
  head_sha="$(git -C "$g0_repo" rev-parse HEAD)"
  note="$(git -C "$g0_repo" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
  if [ "$rc" -ne 0 ] \
    || ! grep -Eq '^PASS g0-docs-registry tier0 PASS step=g0-docs-registry .* duration_ms=[0-9]+' "$base/g0-pass.out" \
    || ! grep -Fxq 'g0_status=PASS' <<< "$note" \
    || ! grep -Fq '"step":"g0-docs-registry"' "$base/g0-pass-logs/step-verdicts.jsonl"; then
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — positive control failed (rc=$rc: $(cat "$base/g0-pass.out" "$base/g0-pass.err"))"
    return 1
  fi
  if ! FA_REGISTRY_CHECK_BIN="$reg_bin" git -C "$g0_repo" push -q origin main 2>"$base/g0-push-ok.err"; then
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — pre-push refused clean G0 commit ($(cat "$base/g0-push-ok.err"))"
    return 1
  fi

  # 2. Planted negative control 1: unbacked `proof` prose in paragraph 2 fails g0-docs-registry (exit 1)
  cat > "$g0_repo/README.md" <<'MD'
# Fixture Book

From a clean checkout, retain a full gate proof without naming any invariant.
MD
  git -C "$g0_repo" add README.md
  git -C "$g0_repo" commit -q -m "fixture: planted unbacked proof prose"
  rc=0
  (
    cd "$g0_repo" || exit 1
    FA_CARGO_BIN="$REAL_CARGO_FOR_FIXTURE" FA_REGISTRY_CHECK_BIN="$reg_bin" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/g0-unbacked-logs"
  ) > "$base/g0-unbacked.out" 2> "$base/g0-unbacked.err" || rc=$?
  head_sha="$(git -C "$g0_repo" rev-parse HEAD)"
  head_tree="$(git -C "$g0_repo" rev-parse 'HEAD^{tree}')"
  note="$(git -C "$g0_repo" notes --ref=fa-tier0 show "$head_sha" 2>/dev/null || true)"
  if [ "$rc" -ne 1 ] \
    || ! grep -Eq '^FAIL g0-docs-registry tier0 FAIL step=g0-docs-registry doc_file=README\.md paragraph=2 trigger=proof exit_code=1 duration_ms=[0-9]+' "$base/g0-unbacked.out" \
    || grep -Fxq 'verdict=pass' <<< "$note"; then
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — unbacked proof control failed (rc=$rc: $(cat "$base/g0-unbacked.out" "$base/g0-unbacked.err"))"
    return 1
  fi

  # 3. Planted negative control 3: pre-push refuses a tier0 PASS note lacking g0_status=PASS when README.md changed
  git -C "$g0_repo" notes --ref=fa-tier0 add -f \
    -m "$(printf 'tier0 v1\nverdict=pass\ncommit=%s\ntree=%s\ng0_status=SKIP\n' "$head_sha" "$head_tree")" \
    "$head_sha"
  if FA_REGISTRY_CHECK_BIN="$reg_bin" git -C "$g0_repo" push -q origin main 2>"$base/g0-push-nog0.err"; then
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — pre-push allowed doc-changing push without g0_status=PASS"
    return 1
  fi
  if ! grep -Fq 'g0-docs-registry' "$base/g0-push-nog0.err"; then
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — pre-push refusal omitted g0-docs-registry ($(cat "$base/g0-push-nog0.err"))"
    return 1
  fi

  # 4. Planted negative control 2: unregistered FA-INV-99 fails g0-docs-registry (exit 1)
  cat > "$g0_repo/README.md" <<'MD'
# Fixture Book

This paragraph cites unregistered marker FA-INV-99 as proof.
MD
  git -C "$g0_repo" add README.md
  git -C "$g0_repo" commit -q -m "fixture: planted unregistered FA-INV-99"
  rc=0
  (
    cd "$g0_repo" || exit 1
    FA_CARGO_BIN="$REAL_CARGO_FOR_FIXTURE" FA_REGISTRY_CHECK_BIN="$reg_bin" \
      bash scripts/tier0.sh --publish-note --log-dir "$base/g0-unknown-logs"
  ) > "$base/g0-unknown.out" 2> "$base/g0-unknown.err" || rc=$?
  if [ "$rc" -ne 1 ] || ! grep -Eq '^FAIL g0-docs-registry tier0 FAIL step=g0-docs-registry ' "$base/g0-unknown.out"; then
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — unregistered FA-INV-99 was not refused (rc=$rc: $(cat "$base/g0-unknown.out" "$base/g0-unknown.err"))"
    return 1
  fi

  # 5. Planted negative control 4: RCH_REQUIRE_REMOTE=1 refusal during registry-check compilation reports UNRUN (exit 2), never FAIL or PASS
  rc=0
  (
    cd "$g0_repo" || exit 1
    unset FA_REGISTRY_CHECK_BIN
    FAKE_RCH_MODE=refuse RCH_REQUIRE_REMOTE=1 FA_CARGO_BIN="$REAL_CARGO_FOR_FIXTURE" \
      bash scripts/tier0.sh --full --publish-note --log-dir "$base/g0-unrun-logs"
  ) > "$base/g0-unrun.out" 2> "$base/g0-unrun.err" || rc=$?
  if [ "$rc" -ne 2 ] \
    || ! grep -Eq '^UNRUN g0-docs-registry tier0 UNRUN step=g0-docs-registry ' "$base/g0-unrun.out" \
    || grep -Eq '^FAIL g0-docs-registry tier0 FAIL ' "$base/g0-unrun.out" \
    || ! grep -Fxq 'g0_status=UNRUN' "$base/g0-unrun-logs/tier0-summary.txt" \
    || ! grep -Fxq 'verdict=unrun' "$base/g0-unrun-logs/tier0-summary.txt"; then
    gate_fail "tier0_fast_g0_preflight_catches_unbacked_proof_prose — RCH refusal under RCH_REQUIRE_REMOTE was not UNRUN (rc=$rc: $(cat "$base/g0-unrun.out" "$base/g0-unrun.err"))"
    return 1
  fi

  gate_pass "scripts::tests::tier0_fast_g0_preflight_catches_unbacked_proof_prose (positive G0 PASS + pre-push, unbacked proof paragraph=2 FAIL, unregistered FA-INV-99 FAIL, missing g0_status=PASS pre-push refusal, RCH refusal UNRUN)"
  return 0
}

# 15. Fast zero-compile acceptance-readiness gate (fa-r8zg.30):
#     When .beads/issues.jsonl and scripts/close_bead.sh are present, tier0.sh
#     runs acceptance-readiness before fmt/check, passes when fa-wwip's closure
#     blocks are valid, and fails fast (exit 1, readiness_status=FAIL) on a
#     refused acceptance block in fa-wwip's closure.
tier0_acceptance_readiness_fails_fast_on_refused_block() {
  local rd_repo="$base/rd-repo"
  mkdir -p "$rd_repo/scripts/lib" "$rd_repo/scripts/tests" "$rd_repo/.beads" "$rd_repo/crates/fa-mini/src"
  cp "$SOURCE_ROOT/scripts/tier0.sh" "$rd_repo/scripts/tier0.sh"
  cp "$SOURCE_ROOT/scripts/close_bead.sh" "$rd_repo/scripts/close_bead.sh"
  cp "$SOURCE_ROOT/scripts/acceptance_tests.py" "$rd_repo/scripts/acceptance_tests.py"
  cp "$SOURCE_ROOT/scripts/lib/gate_verdict.sh" "$rd_repo/scripts/lib/gate_verdict.sh"
  chmod +x "$rd_repo/scripts/"*.sh

  cat > "$rd_repo/Cargo.toml" <<'TOML'
[workspace]
resolver = "2"
members = ["crates/fa-mini"]
TOML
  cat > "$rd_repo/crates/fa-mini/Cargo.toml" <<'TOML'
[package]
name = "fa-mini"
version = "0.1.0"
edition = "2024"
TOML
  cat > "$rd_repo/crates/fa-mini/src/lib.rs" <<'RS'
#![forbid(unsafe_code)]
#[must_use]
pub const fn ok() -> bool {
    true
}
#[test]
fn mini_check() {
    assert!(ok());
}
RS
  cat > "$rd_repo/scripts/tests/test_mini_py.py" <<'PYT'
import unittest
class MiniPy(unittest.TestCase):
    def test_ok(self):
        pass
PYT
  python3 -B - "$rd_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-wwip", "status": "open", "description": "Root.\n\n```acceptance-tests\nmini_py::ok\n```\n", "dependencies": [{"issue_id": "fa-wwip", "depends_on_id": "fa-child", "type": "blocks"}]},
    {"id": "fa-child", "status": "in_progress", "description": "Child.\n\n```acceptance-tests\nfa-mini::mini_check\n```\n", "dependencies": []},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY
  (
    cd "$rd_repo" || exit 1
    git init -q -b main
    git config user.name "Tier0 RD"
    git config user.email "rd@example.invalid"
    "$REAL_CARGO_FOR_FIXTURE" fmt --all
    git add -A
    git commit -q -m "init clean readiness fixture"
  )

  local rc=0
  (
    cd "$rd_repo" || exit 1
    FA_CARGO_BIN="$REAL_CARGO_FOR_FIXTURE" bash scripts/tier0.sh --no-note --log-dir "$base/rd-pass-logs"
  ) >"$base/rd-pass.out" 2>"$base/rd-pass.err" || rc=$?
  if [ "$rc" -ne 0 ] \
    || ! grep -Eq '^PASS acceptance-readiness tier0 PASS step=acceptance-readiness ' "$base/rd-pass.out" \
    || ! grep -Fxq 'readiness_status=PASS' "$base/rd-pass-logs/tier0-summary.txt"; then
    gate_fail "tier0_acceptance_readiness_fails_fast_on_refused_block — clean closure failed tier0 (rc=$rc: $(cat "$base/rd-pass.out" "$base/rd-pass.err"))"
    return 1
  fi

  # Plant a refused bare acceptance name in fa-child (inside fa-wwip's blocking closure)
  python3 -B - "$rd_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-wwip", "status": "open", "description": "Root.\n\n```acceptance-tests\nmini_py::ok\n```\n", "dependencies": [{"issue_id": "fa-wwip", "depends_on_id": "fa-child", "type": "blocks"}]},
    {"id": "fa-child", "status": "in_progress", "description": "Child.\n\n```acceptance-tests\nbare_invalid_name\n```\n", "dependencies": []},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY
  git -C "$rd_repo" add .beads/issues.jsonl
  git -C "$rd_repo" commit -q -m "plant refused acceptance block"
  rc=0
  (
    cd "$rd_repo" || exit 1
    FA_CARGO_BIN="$REAL_CARGO_FOR_FIXTURE" bash scripts/tier0.sh --no-note --log-dir "$base/rd-fail-logs"
  ) >"$base/rd-fail.out" 2>"$base/rd-fail.err" || rc=$?
  if [ "$rc" -ne 1 ] \
    || ! grep -Eq '^FAIL acceptance-readiness tier0 FAIL step=acceptance-readiness ' "$base/rd-fail.out" \
    || ! grep -Fxq 'readiness_status=FAIL' "$base/rd-fail-logs/tier0-summary.txt" \
    || ! grep -Fxq 'verdict=red' "$base/rd-fail-logs/tier0-summary.txt"; then
    gate_fail "tier0_acceptance_readiness_fails_fast_on_refused_block — refused closure block was not rejected (rc=$rc: $(cat "$base/rd-fail.out" "$base/rd-fail.err"))"
    return 1
  fi

  gate_pass "tier0_acceptance_readiness_fails_fast_on_refused_block (clean closure PASS; planted refused block FAIL with readiness_status=FAIL)"
  return 0
}

# 16. registry-check on a worker (fa-r8zg.1): rch copies the repository to a
#     folder of its own choosing, so a path of this host may name nothing there.
#     The stubs model such a worker. Nothing is compiled.
tier0_registry_check_reads_the_copy_on_the_worker() {
  local rw_repo="$base/rw-repo" case_name want rc
  mkdir -p "$base/rw-bin" "$rw_repo/scripts/lib" "$rw_repo/registries" "$rw_repo/tools/registry-check"
  cp "$SOURCE_ROOT/scripts/tier0.sh" "$rw_repo/scripts/tier0.sh"
  cp "$SOURCE_ROOT/scripts/lib/gate_verdict.sh" "$rw_repo/scripts/lib/gate_verdict.sh"
  printf '[workspace]\n' > "$rw_repo/Cargo.toml"
  printf 'id = "FA-INV-01"\n' > "$rw_repo/registries/invariants.toml"

  cat > "$base/rw-bin/rch" <<'WORKER_RCH'
#!/usr/bin/env bash
set -uo pipefail
shift 2
host="$PWD"
worker="$(mktemp -d "$RW_WORKERS/worker.XXXXXX")"
cp -R "$host/." "$worker"
cd "$worker" || exit 97
printf '[RCH] Selected worker: hz2 at 10.0.0.2\n'
RW_HOST="$host" "$@"
rc=$?
printf 'Remote command finished: exit=%s\n' "$rc"
exit "$rc"
WORKER_RCH
  cat > "$base/rw-bin/cargo" <<'WORKER_CARGO'
#!/usr/bin/env bash
set -uo pipefail
if [ "${1:-}" = check ]; then
  printf '    Finished `dev` profile\n'
fi
[ "${1:-}" = run ] || exit 0
while [ "$#" -gt 1 ] && [ "$1" != --root ]; do shift; done
root="${2:-.}"
if [ -n "${RW_HOST:-}" ] && [ "$root" = "$RW_HOST" ]; then
  printf 'FAIL registry-check — this worker has no folder %s\n' "$root"
  exit 1
fi
if ! grep -Fq FA-INV-01 "$root/registries/invariants.toml"; then
  printf 'FAIL registry-check — FA-INV-01 is not registered\n'
  exit 1
fi
printf 'registry-check: ok (1 TOML files, 1/1 live invariant clauses)\n'
WORKER_CARGO
  chmod +x "$base/rw-bin/rch" "$base/rw-bin/cargo"
  mkdir -p "$base/rw-workers"
  git init -q -b main "$rw_repo"
  git -C "$rw_repo" config user.name "Tier0 RW"
  git -C "$rw_repo" config user.email "rw@example.invalid"

  for case_name in sound broken; do
    want=0
    if [ "$case_name" = broken ]; then
      want=1
      printf 'id = "FA-INV-99"\n' > "$rw_repo/registries/invariants.toml"
    fi
    git -C "$rw_repo" add -A
    git -C "$rw_repo" commit -q -m "fixture: $case_name registry"
    rc=0
    (
      cd "$rw_repo" || exit 1
      unset FA_REGISTRY_CHECK_BIN
      CARGO_TARGET_DIR="$base/rw-target" RW_WORKERS="$base/rw-workers" \
        FA_RCH_BIN="$base/rw-bin/rch" FA_CARGO_BIN="$base/rw-bin/cargo" \
        bash scripts/tier0.sh --full --no-note --log-dir "$base/rw-$case_name-logs"
    ) >"$base/rw-$case_name.out" 2>"$base/rw-$case_name.err" || rc=$?
    if [ "$rc" -ne "$want" ] \
      || ! grep -Eq "^(PASS|FAIL) g0-docs-registry tier0 .* exit_code=$want .* lane=remote " "$base/rw-$case_name.out"; then
      gate_fail "tier0_registry_check_reads_the_copy_on_the_worker — $case_name registry ended $rc, wanted $want ($(cat "$base/rw-$case_name.out" "$base/rw-$case_name.err" "$base/rw-$case_name-logs/g0-docs-registry.log"))"
      return 1
    fi
  done

  gate_pass "tier0_registry_check_reads_the_copy_on_the_worker (a worker without this host's path: sound registry PASS, broken registry FAIL)"
  return 0
}

if [ "$#" -ne 1 ] || { [ "$1" != landing_lease_binds_live_holder ] \
  && [ "$1" != tier0_registry_check_reads_the_copy_on_the_worker ]; }; then
  setup_fixture_repo
fi

if [ "$#" -gt 0 ]; then
  for fn in "$@"; do
    case "$fn" in
      forced_color_preserves_completion_and_forwarded_inputs|\
      folds_two_green_trains_and_updates_main|\
      refuses_test_target_syntax_error|\
      refuses_lib_type_error|\
      pre_push_requires_tier0_note|\
      fetch_preserves_unpublished_verification_notes|\
      falls_back_to_local_lane_on_rch_refusal|\
      unexecuted_transport_failure_is_unrun|\
      unconfirmed_remote_completion_never_replays_locally|\
      unrun_refuses_to_fold_without_ejecting|\
      publishes_note_after_the_remote_notes_ref_moved|\
      rch_shim_bypass_refusal_under_require_remote_is_unrun_not_red|\
      landing_lease_binds_live_holder|\
      tier0_fast_g0_preflight_catches_unbacked_proof_prose|\
      tier0_acceptance_readiness_fails_fast_on_refused_block|\
      tier0_registry_check_reads_the_copy_on_the_worker|\
      local_fallback_resolves_real_cargo_only_when_permitted)
        "$fn"
        ;;
      *)
        gate_die "tier0-selftest: unknown test function $fn"
        ;;
    esac
  done
else
  forced_color_preserves_completion_and_forwarded_inputs
  folds_two_green_trains_and_updates_main
  refuses_test_target_syntax_error
  refuses_lib_type_error
  pre_push_requires_tier0_note
  fetch_preserves_unpublished_verification_notes
  falls_back_to_local_lane_on_rch_refusal
  unexecuted_transport_failure_is_unrun
  unconfirmed_remote_completion_never_replays_locally
  unrun_refuses_to_fold_without_ejecting
  publishes_note_after_the_remote_notes_ref_moved
  rch_shim_bypass_refusal_under_require_remote_is_unrun_not_red
  local_fallback_resolves_real_cargo_only_when_permitted
  landing_lease_binds_live_holder
  tier0_fast_g0_preflight_catches_unbacked_proof_prose
  tier0_acceptance_readiness_fails_fast_on_refused_block
  tier0_registry_check_reads_the_copy_on_the_worker
fi

gate_verdict
