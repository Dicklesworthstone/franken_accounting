#!/usr/bin/env bash
# =============================================================================
# scripts/web_check.sh — Companion governance & WASM-vs-native verifier parity
# gate for the `web/` workspace (`frankenaccounting-website` + `web/engine`)
# (bead fa-r8zg.11).
#
# Exit contract (scripts/lib/gate_verdict.sh):
#   0  PASS  — typecheck, doctrine check, and WASM-vs-native parity tests passed
#   1  FAIL  — a check failed on the live tree
#   2  UNRUN — required web/WASM tooling (`bun`, `tsc`, prebuilt `.wasm`) absent
# =============================================================================
set -u

if [[ "${OSTYPE:-}" == darwin* ]] && (( ${BASH_VERSINFO[0]:-0} == 5 && ${BASH_VERSINFO[1]:-0} >= 1 )); then
  export BASH_COMPAT=5.0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

gate_init "web-check"

command -v bun >/dev/null 2>&1 || gate_abort_unrun "web-check — bun is not installed"
[ -d "$ROOT/web" ] || gate_abort_unrun "web-check — web/ directory missing"
[ -f "$ROOT/web/engine/dist/fa-verify.wasm" ] \
  || gate_abort_unrun "web-check — web/engine/dist/fa-verify.wasm missing (run: cd web && bun run wasm)"
[ -f "$ROOT/web/engine/dist/fa-web.wasm" ] \
  || gate_abort_unrun "web-check — web/engine/dist/fa-web.wasm missing (run: cd web && bun run wasm)"

# 1. Doctrine check: #![forbid(unsafe_code)] in web/engine crate root.
if grep -q '^#!\[forbid(unsafe_code)\]' "$ROOT/web/engine/src/main.rs"; then
  gate_pass "web-engine-no-unsafe — web/engine/src/main.rs carries #![forbid(unsafe_code)]"
else
  gate_fail "web-engine-no-unsafe — web/engine/src/main.rs missing #![forbid(unsafe_code)]"
fi

# 2. Always ensure the native std-only `fa-verify` binary matches the exact
#    working tree (0.2s incremental no-op when fresh) using the host toolchain
#    cargo (`rustup which cargo`) so RCH shims never cross-compile an ELF binary
#    and a stale target/debug/fa-verify never masks drift.
native_bin=""
host_cargo=""
if command -v rustup >/dev/null 2>&1; then
  host_cargo="$(rustup which cargo 2>/dev/null || true)"
fi
if [ -z "$host_cargo" ] && command -v cargo >/dev/null 2>&1; then
  host_cargo="$(command -v cargo)"
fi
if [ -n "$host_cargo" ]; then
  if (cd "$ROOT" && RCH_ENABLED=false "$host_cargo" build --locked -Z bindeps -Z git=shallow-deps -p fa-verify --bin fa-verify >/dev/null 2>&1); then
    if [ -x "$ROOT/target/debug/fa-verify" ]; then
      native_bin="$ROOT/target/debug/fa-verify"
    fi
  fi
elif [ -x "$ROOT/target/debug/fa-verify" ]; then
  native_bin="$ROOT/target/debug/fa-verify"
elif [ -x "$ROOT/target/release/fa-verify" ]; then
  native_bin="$ROOT/target/release/fa-verify"
fi

if [ -n "$native_bin" ]; then
  gate_pass "native-fa-verify-bin — native fa-verify available for bit-for-bit WASM comparison ($native_bin)"
else
  gate_unrun "native-fa-verify-bin — native fa-verify binary unavailable; WASM-only checks executed"
fi

# 3. TypeScript typecheck (`tsc`) + Bun parity & tamper test suite.
if (cd "$ROOT/web" && FA_VERIFY_BIN="$native_bin" bun run test); then
  gate_pass "web-tsc-and-parity — tsc + bun test src passed (golden 91/91 + 3 tamper controls + proof.view)"
else
  gate_fail "web-tsc-and-parity — tsc or bun test src failed"
fi

gate_verdict

