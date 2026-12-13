#!/usr/bin/env bash
# =============================================================================
# scripts/invariants_check.sh — the runtime half of the invariant cross-check
# (bead fa-37f)
#
# Usage: scripts/invariants_check.sh <invariants.toml> <test-transcript>
#
# AGENTS.md: no subsystem ships against an unenforced invariant, and CI
# cross-checks that every live clause has a live checker. registries/
# invariants.toml names, per live clause, its checker and negative tests as
# `crate::target::path`. This gate reads the libtest transcript of the SAME
# gate run (scripts/check.sh step `test`) and requires every one of them to
# appear exactly once as `test <path> ... ok`. Without a second build, it
# proves the named tests exist and passed in the run that is being judged.
# fa-registry's own tests are the static half: each name resolves to a
# `#[test]` fn in the file it names.
#
# Verdicts, per the contract in scripts/lib/gate_verdict.sh:
#   PASS  a live clause whose every checker and negative ran and passed
#   FAIL  a named test that is missing (renamed, removed, never run), ignored,
#         or ambiguous (its path matches more than one test)
#   UNRUN the transcript is absent, holds no passing binary, or shows a failed
#         test run (fail-fast cargo stops at the first failing binary, so later
#         binaries' tests would be missing for reasons that are not this
#         gate's to judge)
#
# No-claim boundary: a PASS proves each checker exists, is referenced, and
# passed — not that it is sufficient for its clause.
# =============================================================================
set -u

# macOS Homebrew Bash 5.1-5.3 deadlocks on 16-64 KiB pipe-backed heredocs/here-strings.
if [[ "${OSTYPE:-}" == darwin* ]] && (( ${BASH_VERSINFO[0]:-0} < 4 || (${BASH_VERSINFO[0]:-0} == 5 && ${BASH_VERSINFO[1]:-0} >= 1) )); then
  export BASH_COMPAT=5.0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

TARGET_GATE=""
if [ "$#" -ge 2 ] && [ "$1" = "--gate" ]; then
  case "$2" in
    g1|G1) TARGET_GATE="G1" ;;
    g2|G2) TARGET_GATE="G2" ;;
    g3|G3) TARGET_GATE="G3" ;;
    g4|G4) TARGET_GATE="G4" ;;
    *)
      printf 'FAIL invariants_check.sh: unknown gate `%s` (expected g1|g2|g3|g4)\n' "$2"
      exit 1
      ;;
  esac
  shift 2
fi

if [ "$#" -ne 2 ]; then
  printf 'FAIL invariants_check.sh: usage: invariants_check.sh [--gate g1|g2|g3|g4] <invariants.toml> <test-transcript>\n'
  exit 1
fi
REGISTRY="$1"
TRANSCRIPT="$2"

gate_init "invariants"

[ -r "$REGISTRY" ] || gate_abort_unrun "invariants — no registry at $REGISTRY"
[ -r "$TRANSCRIPT" ] || gate_abort_unrun "invariants — no test transcript at $TRANSCRIPT (the test step did not run)"

# Single-pass POSIX awk cross-check over the transcript and registry.
# Reads files directly (no multi-KB here-strings, which deadlock macOS Bash 5.3,
# and no GNU-only sed \x1b escapes), stripping ANSI sequences and matching
# `crate::target::path` checkers against libtest outcome lines (including
# ` - should panic` and `ignored, <reason>`).
SAW_SENTINEL=0
while IFS=$'\t' read -r kind msg; do
  case "$kind" in
    ABORT)
      gate_abort_unrun "$msg"
      ;;
    PASS)
      gate_pass "$msg"
      ;;
    FAIL)
      gate_fail "$msg"
      ;;
    NOTE)
      printf '%s\n' "$msg"
      ;;
    DONE)
      SAW_SENTINEL=1
      ;;
  esac
done < <(awk -v target_gate="$TARGET_GATE" -v registry_path="$REGISTRY" '
  function str(line) {
    sub(/^[a-z_]+ = "/, "", line)
    sub(/"$/, "", line)
    return line
  }
  function add_clause_items(cid, st, role, line,   n, parts, i, s, idx) {
    if (!(cid in live_seen)) {
      live_seen[cid] = 1
      clause_order[++n_clauses] = cid
    }
    clause_strength[cid] = st
    sub(/^[a-z_]+ = \[/, "", line)
    sub(/\]$/, "", line)
    if (line == "") {
      idx = ++clause_item_count[cid]
      clause_item_role[cid, idx] = role
      clause_item_val[cid, idx] = "-"
      return
    }
    n = split(line, parts, /", "/)
    for (i = 1; i <= n; i++) {
      s = parts[i]
      gsub(/"/, "", s)
      idx = ++clause_item_count[cid]
      clause_item_role[cid, idx] = role
      clause_item_val[cid, idx] = s
    }
  }
  function flush_clause(   cid, st, act) {
    if (!in_clause) return
    cid = inv "." id
    if (status == "live") {
      st = (strength == "" ? "-" : strength)
      if (checkers == "") checkers = "checkers = []"
      if (negatives == "") negatives = "negatives = []"
      add_clause_items(cid, st, "checker", checkers)
      add_clause_items(cid, st, "negative", negatives)
    } else if (status == "dormant") {
      act = activating
      sub(/^activating = \[/, "", act)
      sub(/\]$/, "", act)
      gsub(/"/, "", act)
      dormant_cid[++n_dormant] = cid
      dormant_gate[n_dormant] = gate
      dormant_act[n_dormant] = act
    }
  }
  phase == "transcript" {
    gsub(/\r/, "")
    gsub(/\033\[[0-9;]*[A-Za-z]/, "")
    if ($0 ~ /^test result: FAILED|^error: test failed|^error: [0-9]+ targets? failed/) {
      has_failed = 1
    }
    if ($0 ~ /^test result: ok\./) {
      has_ok = 1
    }
    if ($0 ~ /^test [^ ]+( - should panic)? \.\.\. (ok|FAILED|ignored(, .*)?)$/) {
      line = $0
      sub(/^test /, "", line)
      sp = index(line, " ")
      tpath = substr(line, 1, sp - 1)
      rest_line = substr(line, sp + 1)
      sub(/^(- should panic )?\.\.\. /, "", rest_line)
      sub(/, .*/, "", rest_line)
      outcome_count[tpath]++
      outcome_status[tpath] = rest_line
    }
    next
  }
  phase == "registry" {
    gsub(/\r/, "")
    if ($0 ~ /^\[\[clause\]\]/) {
      flush_clause()
      in_clause = 1
      in_sc = 0
      inv = ""; id = ""; status = ""; strength = ""; checkers = ""; negatives = ""; gate = ""; activating = ""
      next
    }
    if ($0 ~ /^\[shipped_capabilities\]/) {
      flush_clause()
      in_clause = 0
      in_sc = 1
      next
    }
    if ($0 ~ /^\[/) {
      flush_clause()
      in_clause = 0
      in_sc = 0
      next
    }
    if (in_clause) {
      if ($0 ~ /^invariant = /) inv = str($0)
      else if ($0 ~ /^id = /) id = str($0)
      else if ($0 ~ /^status = /) status = str($0)
      else if ($0 ~ /^checker_strength = /) strength = str($0)
      else if ($0 ~ /^checkers = /) checkers = $0
      else if ($0 ~ /^negatives = /) negatives = $0
      else if ($0 ~ /^first_gate = /) gate = str($0)
      else if ($0 ~ /^activating = /) activating = $0
      next
    }
    if (in_sc && $0 ~ /^[a-z0-9_-]+ = \[/) {
      cap = $0
      sub(/ = \[.*/, "", cap)
      arr = $0
      sub(/^[a-z0-9_-]+ = \[/, "", arr)
      sub(/\]$/, "", arr)
      n = split(arr, parts, /", "/)
      for (i = 1; i <= n; i++) {
        c = parts[i]
        gsub(/"/, "", c)
        if (c != "") {
          shipped_cap[++n_shipped] = cap
          shipped_clause[n_shipped] = c
        }
      }
    }
    next
  }
  END {
    if (has_failed) {
      printf "ABORT\tinvariants — the test run failed, so its transcript may omit later binaries; checkers are judged only over a green run (the test step\047s own verdict is the failure)\n"
      exit 0
    }
    if (!has_ok) {
      printf "ABORT\tinvariants — the transcript holds no passing test binary; nothing to judge\n"
      exit 0
    }
    flush_clause()
    if (n_clauses == 0) {
      printf "FAIL\tinvariants — %s has no live clause; nothing was cross-checked\n", registry_path
      printf "DONE\t\n"
      exit 0
    }
    for (ci = 1; ci <= n_clauses; ci++) {
      clause = clause_order[ci]
      bad = 0
      count = clause_item_count[clause] + 0
      st = clause_strength[clause]
      for (ji = 1; ji <= count; ji++) {
        role = clause_item_role[clause, ji]
        checker = clause_item_val[clause, ji]
        if (checker == "-") {
          printf "FAIL\t%s — a live clause names no %s\n", clause, role
          bad = 1
          continue
        }
        p1 = index(checker, "::")
        if (p1 == 0) {
          printf "FAIL\t%s — %s `%s` is not crate::target::path\n", clause, role, checker
          bad = 1
          continue
        }
        rest = substr(checker, p1 + 2)
        p2 = index(rest, "::")
        if (p2 == 0) {
          printf "FAIL\t%s — %s `%s` is not crate::target::path\n", clause, role, checker
          bad = 1
          continue
        }
        tpath = substr(rest, p2 + 2)
        n = outcome_count[tpath] + 0
        if (n == 0) {
          printf "FAIL\t%s — %s `%s` is not in the test transcript (renamed, removed, or never run)\n", clause, role, checker
          bad = 1
        } else if (n > 1) {
          printf "FAIL\t%s — %s `%s` is ambiguous: %d tests are named `%s`\n", clause, role, checker, n, tpath
          bad = 1
        } else if (outcome_status[tpath] != "ok") {
          printf "FAIL\t%s — %s `%s` did not pass (status: %s)\n", clause, role, checker, outcome_status[tpath]
          bad = 1
        }
      }
      if (st == "-" || st == "smoke") {
        printf "FAIL\t%s — live clause checker_strength must be > smoke (found: %s)\n", clause, st
        bad = 1
      }
      if (bad == 0) {
        printf "PASS\t%s (strength: %s) — %d checker and negative tests ran and passed\n", clause, st, count
      }
    }
    if (n_shipped == 0) {
      printf "FAIL\tinvariants — %s has no [shipped_capabilities] entries\n", registry_path
    } else {
      for (si = 1; si <= n_shipped; si++) {
        req_clause = shipped_clause[si]
        if (!(req_clause in live_seen)) {
          printf "FAIL\tclause=%s shipped_by=%s — shipped capability depends on dormant or unknown clause\n", req_clause, shipped_cap[si]
        }
      }
    }
    if (target_gate != "") {
      for (di = 1; di <= n_dormant; di++) {
        if (dormant_gate[di] != "" && dormant_gate[di] <= target_gate) {
          printf "FAIL\tgate %s blocked by %s %s (%s)\n", target_gate, dormant_cid[di], dormant_gate[di], dormant_act[di]
        }
      }
    } else {
      for (di = 1; di <= n_dormant; di++) {
        if (dormant_gate[di] == "G1") {
          printf "NOTE\t  note: gate G1 is blocked by %s (dormant; activating %s)\n", dormant_cid[di], dormant_act[di]
        }
      }
    }
    printf "DONE\t\n"
  }
' phase=transcript "$TRANSCRIPT" phase=registry "$REGISTRY")

[ "$SAW_SENTINEL" -eq 1 ] || gate_abort_unrun "invariants — failed to parse transcript or registry"

gate_verdict
