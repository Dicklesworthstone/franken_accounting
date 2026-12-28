#!/usr/bin/env bash
# =============================================================================
# scripts/mutants_execute.sh — execute the named kernel-law mutations
#
# Usage: scripts/mutants_execute.sh --out <new folder> [--at <commit>] [MUT-id ...]
#        scripts/mutants_execute.sh --record <new folder> [--landed-commit <commit>] <run folder>...
#
# registries/mutants.toml names each mutation: its file, the exact `find`
# text, the replacement, and the tests that must kill it. `xtask mutants`
# only anchors that ledger (each `find` occurs exactly once). This gate
# executes it, for every row or for the ids named.
#
# This checkout is never edited. The commit (default HEAD) is exported with
# `git archive` to <new folder>/src, and one `rch exec --job` runs all named
# mutants on a worker's copy of that export (scripts/mutants_ledger.py run).
# One call is one place in the build queue. To finish a campaign sooner, start
# several calls at once with different ids and a folder each.
#
# --record writes kernel_laws.results and kernel_laws.toml from the folders of
# a full campaign. They replace the files in evidence/mutation, and
# `cargo test -p xtask mutants` judges them. If the runs exported a commit that
# was still to land, --landed-commit names the landed one; the record is refused
# unless both have the same tree.
#
# Verdicts (scripts/lib/gate_verdict.sh), one per mutant:
#   PASS  every killed_by test passed unmutated and failed mutated
#   FAIL  the mutant survived: a killed_by test passed or matched no test, or
#         the mutated tree does not compile (the row tests nothing), or the
#         `find` text does not occur exactly once
#   UNRUN a test did not run, or is not green unmutated, so it cannot judge
#         the mutant; or the job was refused or stopped
#
# No-claim boundary: a kill proves the named tests notice this one mutation at
# this revision; it does not prove they cover the law.
# =============================================================================
set -u

if [[ "${OSTYPE:-}" == darwin* ]] && (( ${BASH_VERSINFO[0]:-0} < 4 || (${BASH_VERSINFO[0]:-0} == 5 && ${BASH_VERSINFO[1]:-0} >= 1) )); then
  export BASH_COMPAT=5.0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "${1:-}" = "--record" ]; then
  shift
  exec python3 -B "$ROOT/scripts/mutants_ledger.py" "${1:?--record needs a new folder}" record "${@:2}"
fi
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

# The subject is an exported commit that nobody edits, so the library's watch
# on the current checkout is started outside any checkout.
START="$PWD"
cd / || exit 2
gate_init "mutants-execute"

OUT=""
AT="HEAD"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) OUT="${2:-}"; shift 2 || gate_abort_unrun "mutants-execute — --out needs a new folder" ;;
    --at) AT="${2:-}"; shift 2 || gate_abort_unrun "mutants-execute — --at needs a commit" ;;
    MUT-*) break ;;
    *) gate_abort_unrun "mutants-execute — unknown argument $1" ;;
  esac
done
case "$OUT" in
  "") gate_abort_unrun "mutants-execute — --out <new folder> is required" ;;
  /*) ;;
  *) OUT="$START/$OUT" ;;
esac
COMMIT="$(git -C "$ROOT" rev-parse --verify "$AT^{commit}" 2>/dev/null)" \
  || gate_abort_unrun "mutants-execute — no commit $AT"
mkdir "$OUT" "$OUT/src" || gate_abort_unrun "mutants-execute — $OUT must be a new folder"
if ! git -C "$ROOT" archive --format=tar -o "$OUT/src.tar" "$COMMIT" || ! tar -xf "$OUT/src.tar" -C "$OUT/src"; then
  gate_abort_unrun "mutants-execute — could not export $COMMIT"
fi

if [ "$#" -gt 0 ]; then
  IDS=("$@")
else
  mapfile -t IDS < <(python3 -B "$OUT/src/scripts/mutants_ledger.py" "$OUT/src" ids)
fi
[ "${#IDS[@]}" -gt 0 ] || gate_abort_unrun "mutants-execute — no mutants in registries/mutants.toml"

# rch stops a job after an hour by default; a mutant can rebuild half the workspace.
(cd "$OUT/src" && RCH_REQUIRE_REMOTE=1 RCH_QUEUE_WHEN_BUSY=1 RCH_BUILD_TIMEOUT_SEC="${RCH_BUILD_TIMEOUT_SEC:-14400}" \
  rch exec --job -- python3 -B scripts/mutants_ledger.py . run "${IDS[@]}") > "$OUT/job.log" 2>&1
rc=$?
gate_diag "mutants-execute: the job ended with exit $rc, log $OUT/job.log"

while IFS=$'\t' read -r verdict id reason; do
  case "$verdict" in
    KILLED) gate_pass "$id — killed by all of its tests" ;;
    SURVIVED) gate_fail "$id — $reason" ;;
    *) gate_unrun "$id — $reason" ;;
  esac
done < <(python3 -B "$ROOT/scripts/mutants_ledger.py" "$OUT" collect "$COMMIT" \
  "$(git -C "$ROOT" rev-parse "$COMMIT^{tree}")" "$rc" "${IDS[@]}")

gate_verdict
