#!/usr/bin/env bash
# =============================================================================
# scripts/tests/gate_evidence_negative.sh — planted negatives for gate
# evidence hardening (bead fa-czx)
#
# Usage: scripts/tests/gate_evidence_negative.sh <repo-root> <workdir>
#
# Verifies that the gate evidence checks and compiling-step guards cannot
# silently pass on incomplete or weakened evidence:
#   0. positive control: matching listed/executed tests with completion markers
#      and intact assert/negative counts -> PASS (exit 0);
#   1. stub rch / log exiting 0 without `Remote command finished: exit=0` ->
#      UNRUN (exit 2);
#   2. stub test run executing zero tests (`0 passed`) -> UNRUN (exit 2);
#   3. stub test run dropping one listed test -> FAIL (exit 1);
#   3c. a documentation test that ran counts under its listed name; one that is
#      missing or failed is dropped -> FAIL (fa-7rhw);
#   4. commit removing an `assert` (or negative test) without a
#      `Weakened-tests:` / `Retired-tests:` trailer -> FAIL (exit 1), and with
#      the matching trailer -> PASS (exit 0);
#   4b. a test is negative by its name or by a refusal check in its own body,
#      from `fn` to the brace that closes it: removing a check after line 60
#      FAILs, the next test's text does not count, a `'\\'` literal or a lone
#      `}` in a raw string does not move the body's end, and reordering tests
#      is no weakening;
#   5. a landing of several commits: a test removed in any of them -> FAIL,
#      unless that test is named exactly; the baseline is a commit whose
#      verdict note records gate-evidence PASS, and an unreadable baseline is
#      UNRUN (fa-dcfo); a baseline archive that outlives tar is still read,
#      and one that tar could not write in full is UNRUN (fa-46mj).
#
# The documentation, body and landing cases report themselves through doc_case,
# body_case and expect_case, so their names are written out here for the
# acceptance-test inventory:
#   - scripts/tests/gate_evidence_negative.sh::a_documentation_test_that_ran_counts_as_run
#   - scripts/tests/gate_evidence_negative.sh::a_documentation_test_that_did_not_run_is_dropped
#   - scripts/tests/gate_evidence_negative.sh::a_documentation_test_that_failed_is_dropped
#   - scripts/tests/gate_evidence_negative.sh::only_a_documentation_test_loses_the_ending
#   - scripts/tests/gate_evidence_negative.sh::a_negative_test_is_judged_by_its_own_body
#   - scripts/tests/gate_evidence_negative.sh::a_refusal_check_after_line_60_is_protected
#   - scripts/tests/gate_evidence_negative.sh::a_backslash_char_literal_does_not_stretch_the_body
#   - scripts/tests/gate_evidence_negative.sh::a_lone_brace_inside_a_raw_string_does_not_end_the_body
#   - scripts/tests/gate_evidence_negative.sh::moving_a_test_away_from_its_neighbour_is_not_a_weakening
#   - scripts/tests/gate_evidence_negative.sh::a_test_removed_in_an_earlier_commit_of_the_landing_fails
#   - scripts/tests/gate_evidence_negative.sh::a_failed_verdict_is_not_a_baseline
#   - scripts/tests/gate_evidence_negative.sh::a_pass_that_never_counted_tests_is_not_a_baseline
#   - scripts/tests/gate_evidence_negative.sh::the_newest_commit_whose_tests_were_counted_is_the_baseline
#   - scripts/tests/gate_evidence_negative.sh::a_landing_of_one_commit_is_compared_with_its_parent
#   - scripts/tests/gate_evidence_negative.sh::a_trailer_that_names_only_the_crate_or_a_similar_name_excuses_no_removal
#   - scripts/tests/gate_evidence_negative.sh::a_retired_test_named_in_that_commit_passes
#   - scripts/tests/gate_evidence_negative.sh::a_landing_without_a_readable_baseline_is_unrun
#   - scripts/tests/gate_evidence_negative.sh::a_baseline_archive_that_outlives_tar_is_read
#   - scripts/tests/gate_evidence_negative.sh::a_baseline_tar_could_not_write_in_full_is_unrun
# =============================================================================
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

if [ "$#" -ne 2 ]; then
  printf 'FAIL gate_evidence_negative.sh: usage: gate_evidence_negative.sh <repo-root> <workdir>\n'
  exit 1
fi

REPO_ROOT="$1"
WORK="$2"

gate_init "gate-evidence-negative"
mkdir -p "$WORK" || gate_abort_unrun "gate-evidence-negative — cannot create $WORK"
WORK="$(cd "$WORK" && pwd)"

CHECK="$ROOT/scripts/gate_evidence_check.sh"

# Build a small synthetic crate fixture for baseline/ratchet tests.
BASE_TREE="$WORK/base_tree"
CURR_TREE="$WORK/curr_tree"
mkdir -p "$BASE_TREE/crates/fa-sample/src" "$CURR_TREE/crates/fa-sample/src"

cat >"$BASE_TREE/crates/fa-sample/src/lib.rs" <<'RS'
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn refuses_bad_input() {
        let res: Result<u32, &'static str> = Err("FA-REF-001");
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), "FA-REF-001");
    }

    #[test]
    fn computes_exact_balance() {
        assert_eq!(2 + 2, 4);
    }
}
RS
cp "$BASE_TREE/crates/fa-sample/src/lib.rs" "$CURR_TREE/crates/fa-sample/src/lib.rs"

cat >"$WORK/valid-list.log" <<'LOG'
alpha::computes_exact_balance: test
alpha::refuses_bad_input: test
alpha::retains_lineage: test

3 tests, 0 benchmarks
Remote command finished: exit=0
LOG

cat >"$WORK/valid-test.log" <<'LOG'
running 3 tests
test alpha::computes_exact_balance ... ok
test alpha::refuses_bad_input ... ok
test alpha::retains_lineage ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

Remote command finished: exit=0
LOG

: >"$WORK/empty-msg.txt"

run_case() {
  local name="$1"; shift
  OUT="$WORK/$name.transcript"
  bash "$CHECK" "$@" >"$OUT" 2>"$WORK/$name.stderr"
  RC=$?
}

# 0. Positive control.
run_case positive "$CURR_TREE" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-positive" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 0 ] && [ -s "$WORK/case-positive/test-inventory.txt" ] && [ -s "$WORK/case-positive/evidence-ratchet.tsv" ]; then
  gate_pass "gate-evidence-negative — positive control passes and writes inventory + ratchet witnesses"
else
  gate_fail "gate-evidence-negative — positive control failed (exit $RC); see $OUT"
fi

# 1. Stub exiting 0 without `Remote command finished: exit=0` -> UNRUN.
cat >"$WORK/no-remote-finish.log" <<'LOG'
running 3 tests
test alpha::computes_exact_balance ... ok
test alpha::refuses_bad_input ... ok
test alpha::retains_lineage ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
LOG

run_case no-remote-finish "$CURR_TREE" "$WORK/valid-list.log" "$WORK/no-remote-finish.log" "$WORK/case-no-remote" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 2 ] && grep -q '^UNRUN ' "$OUT" && grep -Fq 'Remote command finished: exit=0' "$OUT"; then
  gate_pass "gate-evidence-negative — planted missing 'Remote command finished: exit=0' produces UNRUN"
else
  gate_fail "gate-evidence-negative — missing 'Remote command finished: exit=0' gave exit $RC (expected UNRUN exit 2); see $OUT"
fi

# 2. Stub that "runs" zero tests -> UNRUN.
cat >"$WORK/zero-tests.log" <<'LOG'
running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

Remote command finished: exit=0
LOG

run_case zero-tests "$CURR_TREE" "$WORK/valid-list.log" "$WORK/zero-tests.log" "$WORK/case-zero-tests" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 2 ] && grep -q '^UNRUN ' "$OUT"; then
  gate_pass "gate-evidence-negative — planted zero-executed-tests log produces UNRUN"
else
  gate_fail "gate-evidence-negative — zero-executed-tests log gave exit $RC (expected UNRUN exit 2); see $OUT"
fi

# 3. Stub that drops one listed test -> FAIL.
cat >"$WORK/dropped-one.log" <<'LOG'
running 2 tests
test alpha::computes_exact_balance ... ok
test alpha::refuses_bad_input ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

Remote command finished: exit=0
LOG

run_case dropped-one "$CURR_TREE" "$WORK/valid-list.log" "$WORK/dropped-one.log" "$WORK/case-dropped-one" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 1 ] && grep -q '^FAIL ' "$OUT" && grep -Fq 'alpha::retains_lineage' "$OUT"; then
  gate_pass "gate-evidence-negative — planted dropped listed test 'alpha::retains_lineage' produces FAIL"
else
  gate_fail "gate-evidence-negative — dropped listed test gave exit $RC (expected FAIL exit 1); see $OUT"
fi

# 3b. Real Rust libtest forms: `#[should_panic]` and `#[ignore = "reason"]` pass,
#     while `FAILED` and malformed `ignored_forged` still FAIL.
cat >"$WORK/reason-and-panic.log" <<'LOG'
running 3 tests
test alpha::computes_exact_balance ... ok
test alpha::refuses_bad_input - should panic ... ok
test alpha::retains_lineage ... ignored, tier-2 timing artifact: release profile

test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s

Remote command finished: exit=0
LOG

run_case reason-and-panic "$CURR_TREE" "$WORK/valid-list.log" "$WORK/reason-and-panic.log" "$WORK/case-reason-and-panic" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 0 ]; then
  gate_pass "gate-evidence-negative — libtest should-panic and ignored-with-reason lines match listed inventory"
else
  gate_fail "gate-evidence-negative — libtest should-panic/ignored-with-reason gave exit $RC (expected PASS); see $OUT"
fi

cat >"$WORK/forged-ignored-status.log" <<'LOG'
running 3 tests
test alpha::computes_exact_balance ... ok
test alpha::refuses_bad_input ... ok
test alpha::retains_lineage ... ignored_forged

test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s

Remote command finished: exit=0
LOG

run_case forged-ignored-status "$CURR_TREE" "$WORK/valid-list.log" "$WORK/forged-ignored-status.log" "$WORK/case-forged-ignored" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 1 ] && grep -q '^FAIL ' "$OUT" && grep -Fq 'alpha::retains_lineage' "$OUT"; then
  gate_pass "gate-evidence-negative — malformed status 'ignored_forged' is rejected as dropped"
else
  gate_fail "gate-evidence-negative — malformed status 'ignored_forged' gave exit $RC (expected FAIL exit 1); see $OUT"
fi

# 3c. Documentation tests. A run adds ` - compile fail` or ` - compile` to the
#     name, a listing does not. One that ran counts; one that is missing or
#     failed, and a unit test whose name has such an ending, is dropped.
cat >"$WORK/doc-list.log" <<'LOG'
alpha::computes_exact_balance: test
crates/fa-sample/src/lib.rs - Rate (line 85): test
crates/fa-sample/src/lib.rs - Book::open (line 12): test

3 tests, 0 benchmarks
Remote command finished: exit=0
LOG
doc_case() { # <case> <expected exit> <text the transcript must hold> <name shown>; run lines on stdin
  {
    cat
    printf '\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n'
    printf '\nRemote command finished: exit=0\n'
  } >"$WORK/doc-$1.log"
  run_case "doc-$1" "$CURR_TREE" "$WORK/doc-list.log" "$WORK/doc-$1.log" "$WORK/case-doc-$1" \
    --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
  if [ "$RC" -eq "$2" ] && grep -Fq -- "$3" "$OUT"; then
    gate_pass "gate_evidence_negative.sh::$4"
  else
    gate_fail "gate_evidence_negative.sh::$4 — exit $RC (expected $2 and '$3'); see $OUT"
  fi
}
doc_case ran 0 '3/3 listed tests executed' a_documentation_test_that_ran_counts_as_run <<'LOG'
test alpha::computes_exact_balance ... ok
test crates/fa-sample/src/lib.rs - Rate (line 85) - compile fail ... ok
test crates/fa-sample/src/lib.rs - Book::open (line 12) - compile ... ok
LOG
doc_case missing 1 'Rate (line 85)' a_documentation_test_that_did_not_run_is_dropped <<'LOG'
test alpha::computes_exact_balance ... ok
test crates/fa-sample/src/lib.rs - Book::open (line 12) - compile ... ok
LOG
doc_case failed 1 'Rate (line 85)' a_documentation_test_that_failed_is_dropped <<'LOG'
test alpha::computes_exact_balance ... ok
test crates/fa-sample/src/lib.rs - Rate (line 85) - compile fail ... FAILED
test crates/fa-sample/src/lib.rs - Book::open (line 12) - compile ... ok
LOG
doc_case unit-test 1 'alpha::computes_exact_balance' only_a_documentation_test_loses_the_ending <<'LOG'
test alpha::computes_exact_balance - compile fail ... ok
test crates/fa-sample/src/lib.rs - Rate (line 85) - compile fail ... ok
test crates/fa-sample/src/lib.rs - Book::open (line 12) - compile ... ok
LOG

# 4. Commit removing an assert without a `Weakened-tests:` trailer -> FAIL;
#    with `Weakened-tests:` trailer -> PASS.
WEAK_TREE="$WORK/weak_tree"
mkdir -p "$WEAK_TREE/crates/fa-sample/src"
cat >"$WEAK_TREE/crates/fa-sample/src/lib.rs" <<'RS'
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn refuses_bad_input() {
        let res: Result<u32, &'static str> = Err("FA-REF-001");
        assert!(res.is_err());
    }

    #[test]
    fn computes_exact_balance() {
        assert_eq!(2 + 2, 4);
    }
}
RS

run_case weakened-no-trailer "$WEAK_TREE" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-weakened-no-trailer" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 1 ] && grep -q '^FAIL ' "$OUT" && grep -Fq 'fa-sample' "$OUT" && grep -Fq 'assert_sites' "$OUT"; then
  gate_pass "gate-evidence-negative — planted removed assert without Weakened-tests: trailer produces FAIL"
else
  gate_fail "gate-evidence-negative — removed assert without trailer gave exit $RC (expected FAIL exit 1); see $OUT"
fi

cat >"$WORK/weakened-trailer-msg.txt" <<'MSG'
refactor(sample): consolidate duplicate error assertion

Weakened-tests: fa-sample::refuses_bad_input (consolidated duplicate assert)
MSG

run_case weakened-with-trailer "$WEAK_TREE" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-weakened-with-trailer" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/weakened-trailer-msg.txt"
if [ "$RC" -eq 0 ]; then
  gate_pass "gate-evidence-negative — removed assert accompanied by Weakened-tests: trailer passes"
else
  gate_fail "gate-evidence-negative — removed assert with Weakened-tests: trailer gave exit $RC (expected 0); see $OUT"
fi

# 5. Commit removing a #[test] without a `Retired-tests:` trailer -> FAIL;
#    with `Retired-tests:` trailer -> PASS.
RETIRED_TREE="$WORK/retired_tree"
mkdir -p "$RETIRED_TREE/crates/fa-sample/src"
cat >"$RETIRED_TREE/crates/fa-sample/src/lib.rs" <<'RS'
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn refuses_bad_input() {
        let res: Result<u32, &'static str> = Err("FA-REF-001");
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), "FA-REF-001");
        assert_eq!(2 + 2, 4);
    }
}
RS

run_case retired-no-trailer "$RETIRED_TREE" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-retired-no-trailer" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 1 ] && grep -q '^FAIL ' "$OUT" && grep -Fq 'fa-sample::computes_exact_balance' "$OUT"; then
  gate_pass "gate-evidence-negative — planted removed test without Retired-tests: trailer produces FAIL"
else
  gate_fail "gate-evidence-negative — removed test without trailer gave exit $RC (expected FAIL exit 1); see $OUT"
fi

cat >"$WORK/retired-trailer-msg.txt" <<'MSG'
refactor(sample): fold computes_exact_balance into refuses_bad_input

Retired-tests: fa-sample::computes_exact_balance
MSG

run_case retired-with-trailer "$RETIRED_TREE" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-retired-with-trailer" \
  --base-root "$BASE_TREE" --commit-msg-file "$WORK/retired-trailer-msg.txt"
if [ "$RC" -eq 0 ]; then
  gate_pass "gate-evidence-negative — removed test accompanied by Retired-tests: trailer passes"
else
  gate_fail "gate-evidence-negative — removed test with Retired-tests: trailer gave exit $RC (expected 0); see $OUT"
fi

# 4b. A test is negative by its name or by a refusal check in its own body, from
#     `fn` to the brace that closes it. Each pair keeps the assert count, so only
#     negative_tests can move, and no test name says "refuse" or the like.
body_tree() { # <case> <base|curr>; lib.rs comes on stdin
  mkdir -p "$WORK/body-$1/$2/crates/fa-sample/src"
  cat >"$WORK/body-$1/$2/crates/fa-sample/src/lib.rs"
}
body_case() { # <case> <expected exit> <text the transcript must hold> <name shown>
  run_case "body-$1" "$WORK/body-$1/curr" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-body-$1" \
    --base-root "$WORK/body-$1/base" --commit-msg-file "$WORK/empty-msg.txt"
  if [ "$RC" -eq "$2" ] && grep -Fq -- "$3" "$OUT"; then
    gate_pass "gate_evidence_negative.sh::$4"
  else
    gate_fail "gate_evidence_negative.sh::$4 — exit $RC (expected $2 and '$3'); see $OUT"
  fi
}
two_tests_rs() { # <body of parses_amounts> <body of reads_the_ledger> [swap]
  local first second
  first="$(printf '    #[test]\n    fn parses_amounts() {\n%s\n    }\n' "$1")"
  second="$(printf '    #[test]\n    fn reads_the_ledger() {\n%s\n    }\n' "$2")"
  if [ "${3:-}" = swap ]; then
    printf '#![forbid(unsafe_code)]\n\n#[cfg(test)]\nmod tests {\n%s\n\n%s\n}\n' "$second" "$first"
  else
    printf '#![forbid(unsafe_code)]\n\n#[cfg(test)]\nmod tests {\n%s\n\n%s\n}\n' "$first" "$second"
  fi
}
LEDGER_CHECKED='        let res: Result<u32, &'"'"'static str> = Err("no ledger");
        assert!(res.is_err());'
PARSE_CHECKED='        let res: Result<u32, std::num::ParseIntError> = "x".parse::<u32>();
        assert!(res.is_err());'
PARSE_UNCHECKED='        let res: Result<u32, std::num::ParseIntError> = "x".parse::<u32>();
        assert!(res.unwrap_or(1) > 0);'

# The next test's check no longer counts for the one above it (60 lines did).
two_tests_rs "$PARSE_CHECKED" "$LEDGER_CHECKED" | body_tree own-body base
two_tests_rs "$PARSE_UNCHECKED" "$LEDGER_CHECKED" | body_tree own-body curr
body_case own-body 1 "negative_tests decreased from 2 to 1" a_negative_test_is_judged_by_its_own_body

# A check after line 60 of a long test is protected (the 60-line window missed it).
long_test_rs() { # <last line of the test>
  printf '#![forbid(unsafe_code)]\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn settles_a_long_batch() {\n'
  printf '        let res: Result<u32, &str> = Err("short");\n'
  for n in $(seq 1 64); do printf '        let _step_%d = %d;\n' "$n" "$n"; done
  printf '        %s\n    }\n}\n' "$1"
}
long_test_rs 'assert!(res.is_err());' | body_tree after-line-60 base
long_test_rs 'assert!(res.unwrap_or(1) > 0);' | body_tree after-line-60 curr
body_case after-line-60 1 "negative_tests decreased from 1 to 0" a_refusal_check_after_line_60_is_protected

# '\\' is one char literal: a lexer that takes the escaped backslash for an escape
# runs the body on into the next test and counts that test's check.
ESC_CHECKED='        let res: Result<u32, char> = Err('"'\\\\'"');
        assert!(res.is_err());'
ESC_UNCHECKED='        let res: Result<u32, char> = Err('"'\\\\'"');
        assert!(res.unwrap_or(1) > 0);'
two_tests_rs "$ESC_CHECKED" "$LEDGER_CHECKED" | body_tree backslash base
two_tests_rs "$ESC_UNCHECKED" "$LEDGER_CHECKED" | body_tree backslash curr
body_case backslash 1 "negative_tests decreased from 2 to 1" a_backslash_char_literal_does_not_stretch_the_body

# A line holding only `}` at the test's indentation, inside a raw string, does not
# end the body: the check after the string still counts.
raw_test_rs() { # <last line of the test>
  printf '#![forbid(unsafe_code)]\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn renders_a_rule() {\n'
  printf '        let src = r#"\nrule close {\n    debit "1100"\n    }\n"#;\n'
  printf '        let res: Result<u32, &str> = Err(src);\n        %s\n    }\n}\n' "$1"
}
raw_test_rs 'assert!(res.is_err());' | body_tree raw-brace base
raw_test_rs 'assert!(res.unwrap_or(1) > 0);' | body_tree raw-brace curr
body_case raw-brace 1 "negative_tests decreased from 1 to 0" a_lone_brace_inside_a_raw_string_does_not_end_the_body

# Moving a test away from the one it follows changes no count (60 lines lost one).
PARSE_PLAIN='        let res: Result<u32, std::num::ParseIntError> = "12".parse::<u32>();
        assert!(res.unwrap_or(0) > 0);'
two_tests_rs "$PARSE_PLAIN" "$LEDGER_CHECKED" | body_tree reorder base
two_tests_rs "$PARSE_PLAIN" "$LEDGER_CHECKED" swap | body_tree reorder curr
body_case reorder 0 "2 source tests, 1 negative tests" moving_a_test_away_from_its_neighbour_is_not_a_weakening

# 5b. Landings of several commits (fa-dcfo), in a throwaway repository:
#     start -> removal of a test -> unrelated last commit.
LAND="$WORK/landing-repo"
land_git() {
  git -C "$LAND" -c user.name=selftest -c user.email=selftest@invalid \
    -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}
land_commit() { # <message file> <lib.rs>; prints the new commit
  cp "$2" "$LAND/crates/fa-sample/src/lib.rs"
  land_git add -A crates >/dev/null
  land_git commit -q --allow-empty -F "$1"
  land_git rev-parse HEAD
}
verdict_note() { # <commit> <verdict> <gate-evidence status>
  printf 'tree_stable=true\nverdict=%s\nstep_verdict={"step":"gate-evidence","status":"%s","tree_hash":"0"}\n' "$2" "$3" \
    >"$WORK/note.txt"
  land_git notes --ref=fa-verdict add -f -F "$WORK/note.txt" "$1" 2>/dev/null
}
landing_case() { # <name> <commit>
  run_case "$1" "$LAND" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-$1" --landing "$LAND" "$2"
}
expect_case() { # <expected exit> <text the transcript must hold> <what is shown>
  if [ "$RC" -eq "$1" ] && grep -Fq -- "$2" "$OUT"; then
    gate_pass "gate_evidence_negative.sh::$3"
  else
    gate_fail "gate_evidence_negative.sh::$3 — exit $RC (expected $1 and '$2'); see $OUT"
  fi
}
printf 'chore: start\n' >"$WORK/start-msg.txt"
printf 'docs: last commit of the landing\n' >"$WORK/last-msg.txt"
printf 'refactor: other\n\nRetired-tests: fa-sample-two::other fa-sample (crate only)\nWeakened-tests: fa-sample\n' >"$WORK/near-msg.txt"
REMOVED="source test \`fa-sample::computes_exact_balance\` was removed"
KEPT_RS="$BASE_TREE/crates/fa-sample/src/lib.rs"
GONE_RS="$RETIRED_TREE/crates/fa-sample/src/lib.rs"
mkdir -p "$LAND/crates/fa-sample/src"
land_git init -q -b main
land_commit "$WORK/start-msg.txt" "$KEPT_RS" >/dev/null
START="$(land_git rev-parse HEAD)"
land_git update-ref refs/remotes/origin/main "$START"
SILENT="$(land_commit "$WORK/start-msg.txt" "$GONE_RS")"
LAST="$(land_commit "$WORK/last-msg.txt" "$GONE_RS")"

landing_case landing-silent "$LAST"
expect_case 1 "$REMOVED" "a_test_removed_in_an_earlier_commit_of_the_landing_fails"
verdict_note "$SILENT" red FAIL
landing_case landing-failed-note "$LAST"
expect_case 1 "$REMOVED" "a_failed_verdict_is_not_a_baseline"
printf 'tree_stable=true\nverdict=pass\nstep_verdict={"step":"shellcheck","status":"PASS","tree_hash":"0"}\n' >"$WORK/note.txt"
land_git notes --ref=fa-verdict add -f -F "$WORK/note.txt" "$SILENT" 2>/dev/null
landing_case landing-partial-note "$LAST"
expect_case 1 "$REMOVED" "a_pass_that_never_counted_tests_is_not_a_baseline"
verdict_note "$SILENT" red PASS
landing_case landing-covered "$LAST"
expect_case 0 "baseline ${SILENT:0:12} (newest verdict note with gate-evidence PASS; 1 commit(s)" \
  "the_newest_commit_whose_tests_were_counted_is_the_baseline"
land_git update-ref -d refs/notes/fa-verdict
land_git update-ref refs/remotes/origin/main "$LAST"
landing_case landing-single "$SILENT"
expect_case 1 "$REMOVED" "a_landing_of_one_commit_is_compared_with_its_parent"

land_git update-ref refs/remotes/origin/main "$START"
land_git checkout -q --detach "$START"
land_commit "$WORK/near-msg.txt" "$GONE_RS" >/dev/null
landing_case landing-near-name "$(land_commit "$WORK/last-msg.txt" "$GONE_RS")"
expect_case 1 "$REMOVED" "a_trailer_that_names_only_the_crate_or_a_similar_name_excuses_no_removal"
land_git checkout -q --detach "$START"
land_commit "$WORK/retired-trailer-msg.txt" "$GONE_RS" >/dev/null
landing_case landing-named "$(land_commit "$WORK/last-msg.txt" "$GONE_RS")"
expect_case 0 "2 commit(s) in the landing" "a_retired_test_named_in_that_commit_passes"
landing_case landing-no-commit 0123456789abcdef0123456789abcdef01234567
expect_case 2 "no baseline to compare with" "a_landing_without_a_readable_baseline_is_unrun"

# 5c. Reading the baseline (fa-46mj). macOS tar exits at the archive's end marker, so git archive
#     met a closed pipe writing its trailing padding and the landing read as UNRUN although every
#     file had arrived. A stub `git` writes 256 KiB more after the archive, more than a pipe
#     holds, as that padding did: the baseline must still be read. And a baseline tar could not
#     write in full is UNRUN even though crates/ exists. LAST's baseline is START here.
STUB_GIT="$WORK/stub-git"
mkdir -p "$STUB_GIT"
REAL_GIT="$(command -v git)"
cat >"$STUB_GIT/git" <<SH
#!/usr/bin/env bash
for arg in "\$@"; do
  if [ "\$arg" = archive ]; then
    "$REAL_GIT" "\$@" || exit
    head -c 262144 /dev/zero || exit
    exit 0
  fi
done
exec "$REAL_GIT" "\$@"
SH
chmod +x "$STUB_GIT/git"
PATH="$STUB_GIT:$PATH" landing_case landing-late-padding "$LAST"
expect_case 1 "$REMOVED" "a_baseline_archive_that_outlives_tar_is_read"
PARTIAL="$WORK/case-landing-partial-tree/base-tree-${START:0:12}/crates/fa-sample"
mkdir -p "$PARTIAL"
chmod a-w "$PARTIAL"
landing_case landing-partial-tree "$LAST"
chmod u+w "$PARTIAL"
expect_case 2 "cannot read crates/ of baseline" "a_baseline_tar_could_not_write_in_full_is_unrun"

# 6. Direct check of `cargo_build` in scripts/check.sh against a stub `rch` on PATH:
#    (a) stub `rch` exits 0 without `Remote command finished: exit=0` -> UNRUN;
#    (b) stub `rch` exits 0 with `Remote command finished: exit=0` and `0 passed` -> UNRUN.
STUB_BIN="$WORK/stub-bin"
mkdir -p "$STUB_BIN" "$WORK/stub-logs"
cat >"$WORK/cargo_build_fn.sh" <<'HDR'
STEP_MANIFEST="${CHECK_STEP_MANIFEST:-$LOG_DIR/step-verdicts.jsonl}"
: >"$STEP_MANIFEST"
CHECK_TREE_HASH="0123456789abcdef0123456789abcdef01234567"
CHECK_TOOLCHAIN="rustc 1.100.0-nightly"
HDR
sed -n '/^hash_file() {/,/^gate_init /{ /^gate_init /!p; }' "$ROOT/scripts/check.sh" >>"$WORK/cargo_build_fn.sh"
sed -n '/^run_step() {/,/^run_gate() {/{ /^run_gate() {/!p; }' "$ROOT/scripts/check.sh" >>"$WORK/cargo_build_fn.sh"

cat >"$STUB_BIN/rch" <<'SH'
#!/usr/bin/env bash
printf '    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.01s\n'
exit 0
SH
chmod +x "$STUB_BIN/rch"

bash -c '
  set -u
  . "$1/scripts/lib/gate_verdict.sh"
  LOG_DIR="$2"
  CHECK_STEP_MANIFEST="$2/no-finish-verdicts.jsonl"
  CHECK_JOBS=1
  . "$3"
  gate_init "stub-check"
  PATH="$4:$PATH" cargo_build "check" check --workspace
  gate_verdict
' _ "$ROOT" "$WORK/stub-logs" "$WORK/cargo_build_fn.sh" "$STUB_BIN" \
  >"$WORK/stub-rch-no-finish.out" 2>"$WORK/stub-rch-no-finish.err"
STUB_RC=$?
if [ "$STUB_RC" -eq 2 ] \
  && grep -q '^UNRUN ' "$WORK/stub-rch-no-finish.out" \
  && grep -Fq "Remote command finished: exit=0" "$WORK/stub-rch-no-finish.out" \
  && grep -Fq '"status":"UNRUN"' "$WORK/stub-logs/no-finish-verdicts.jsonl"; then
  gate_pass "gate-evidence-negative — check.sh cargo_build classifies stub rch without 'Remote command finished: exit=0' as UNRUN"
else
  gate_fail "gate-evidence-negative — check.sh cargo_build stub rch without completion marker gave exit $STUB_RC; see $WORK/stub-rch-no-finish.out and $WORK/stub-rch-no-finish.err"
fi

cat >"$STUB_BIN/rch" <<'SH'
#!/usr/bin/env bash
printf 'running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\nRemote command finished: exit=0\n'
exit 0
SH
chmod +x "$STUB_BIN/rch"

bash -c '
  set -u
  . "$1/scripts/lib/gate_verdict.sh"
  LOG_DIR="$2"
  CHECK_STEP_MANIFEST="$2/zero-tests-verdicts.jsonl"
  CHECK_JOBS=1
  . "$3"
  gate_init "stub-test"
  PATH="$4:$PATH" cargo_build "test" test --workspace
  gate_verdict
' _ "$ROOT" "$WORK/stub-logs" "$WORK/cargo_build_fn.sh" "$STUB_BIN" \
  >"$WORK/stub-rch-zero-tests.out" 2>"$WORK/stub-rch-zero-tests.err"
STUB_RC=$?
if [ "$STUB_RC" -eq 2 ] \
  && grep -q '^UNRUN ' "$WORK/stub-rch-zero-tests.out" \
  && grep -Fq "test result: ok. N passed" "$WORK/stub-rch-zero-tests.out" \
  && grep -Fq '"status":"UNRUN"' "$WORK/stub-logs/zero-tests-verdicts.jsonl"; then
  gate_pass "gate-evidence-negative — check.sh cargo_build classifies stub rch with zero passed tests as UNRUN"
else
  gate_fail "gate-evidence-negative — check.sh cargo_build stub rch with zero passed tests gave exit $STUB_RC; see $WORK/stub-rch-zero-tests.out and $WORK/stub-rch-zero-tests.err"
fi

# 7. Workspace test-binary coverage controls (fa-0hs4.2):
#    (a) complete coverage of all workspace lib + integration test binaries -> PASS;
#    (b) dropping one integration test binary from BOTH test-list.log and test.log
#        (so listed == executed still matches) -> FAIL naming that binary.
WS_BIN_TREE="$WORK/ws-bin-tree"
mkdir -p "$WS_BIN_TREE/crates/fa-alpha/src" "$WS_BIN_TREE/crates/fa-alpha/tests" \
  "$WS_BIN_TREE/crates/fa-beta/src" "$WS_BIN_TREE/crates/fa-beta/tests"
cat >"$WS_BIN_TREE/Cargo.toml" <<'TOML'
[workspace]
members = ["crates/fa-alpha", "crates/fa-beta"]
TOML
cat >"$WS_BIN_TREE/crates/fa-alpha/Cargo.toml" <<'TOML'
[package]
name = "fa-alpha"
version = "0.1.0"
TOML
cat >"$WS_BIN_TREE/crates/fa-alpha/src/lib.rs" <<'RS'
#[test]
fn alpha_unit() { assert_eq!(1, 1); }
RS
cat >"$WS_BIN_TREE/crates/fa-alpha/tests/alpha_int.rs" <<'RS'
#[test]
fn alpha_integration() { assert_eq!(2, 2); }
RS
cat >"$WS_BIN_TREE/crates/fa-beta/Cargo.toml" <<'TOML'
[package]
name = "fa-beta"
version = "0.1.0"
TOML
cat >"$WS_BIN_TREE/crates/fa-beta/src/lib.rs" <<'RS'
#[test]
fn beta_unit() { assert_eq!(3, 3); }
RS
cat >"$WS_BIN_TREE/crates/fa-beta/tests/beta_int.rs" <<'RS'
#[test]
fn beta_integration() { assert_eq!(4, 4); }
RS

cat >"$WORK/ws-complete-list.log" <<'LOG'
alpha_unit: test
alpha_integration: test
beta_unit: test
beta_integration: test
Remote command finished: exit=0
LOG
cat >"$WORK/ws-complete-test.log" <<'LOG'
     Running unittests src/lib.rs (target/debug/deps/fa_alpha-0123456789abcdef)
running 1 test
test alpha_unit ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/alpha_int.rs (target/debug/deps/alpha_int-0123456789abcdef)
running 1 test
test alpha_integration ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/lib.rs (target/debug/deps/fa_beta-0123456789abcdef)
running 1 test
test beta_unit ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/beta_int.rs (target/debug/deps/beta_int-0123456789abcdef)
running 1 test
test beta_integration ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

Remote command finished: exit=0
LOG

run_case ws-bin-complete "$WS_BIN_TREE" "$WORK/ws-complete-list.log" "$WORK/ws-complete-test.log" \
  "$WORK/case-ws-bin-complete" --require-binary-coverage --base-root "$WS_BIN_TREE" \
  --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 0 ] \
  && grep -Fq 'PASS gate_evidence_check::inventory_covers_every_workspace_test_binary' "$OUT" \
  && [ -s "$WORK/case-ws-bin-complete/binary-coverage.tsv" ]; then
  gate_pass "gate-evidence-negative — complete workspace binary coverage passes and emits named witness"
else
  gate_fail "gate-evidence-negative — complete workspace binary coverage failed (exit $RC); see $OUT"
fi

cat >"$WORK/ws-omitted-list.log" <<'LOG'
alpha_unit: test
alpha_integration: test
beta_unit: test
Remote command finished: exit=0
LOG
cat >"$WORK/ws-omitted-test.log" <<'LOG'
     Running unittests src/lib.rs (target/debug/deps/fa_alpha-0123456789abcdef)
running 1 test
test alpha_unit ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/alpha_int.rs (target/debug/deps/alpha_int-0123456789abcdef)
running 1 test
test alpha_integration ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running unittests src/lib.rs (target/debug/deps/fa_beta-0123456789abcdef)
running 1 test
test beta_unit ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

Remote command finished: exit=0
LOG

run_case ws-bin-omitted "$WS_BIN_TREE" "$WORK/ws-omitted-list.log" "$WORK/ws-omitted-test.log" \
  "$WORK/case-ws-bin-omitted" --require-binary-coverage --base-root "$WS_BIN_TREE" \
  --commit-msg-file "$WORK/empty-msg.txt"
if [ "$RC" -eq 1 ] && grep -q '^FAIL ' "$OUT" && grep -Fq 'fa-beta::tests/beta_int.rs' "$OUT"; then
  gate_pass "gate-evidence-negative — omitted workspace test binary fails even when listed and executed match"
else
  gate_fail "gate-evidence-negative — omitted workspace test binary gave exit $RC (expected FAIL exit 1 naming fa-beta::tests/beta_int.rs); see $OUT"
fi

# Also verify real workspace source scan succeeds.
if [ -d "$REPO_ROOT/crates" ]; then
  run_case workspace-source "$REPO_ROOT" "$WORK/valid-list.log" "$WORK/valid-test.log" "$WORK/case-workspace"
  if [ "$RC" -eq 0 ] && [ -s "$WORK/case-workspace/evidence-ratchet.tsv" ]; then
    gate_pass "gate-evidence-negative — real workspace source inventory and ratchet scan succeeds"
  else
    gate_fail "gate-evidence-negative — real workspace source scan failed (exit $RC); see $OUT"
  fi
fi

if TMPDIR="$WORK" python3 -B "$ROOT/scripts/tests/test_release_work_graph.py"; then
  gate_pass "gate-evidence-negative — release graph controls"
else
  gate_fail "gate-evidence-negative — release graph controls failed"
fi

if TMPDIR="$WORK" python3 -B "$ROOT/scripts/tests/test_composed_candidate.py"; then
  gate_pass "gate-evidence-negative — composed candidate integration controls"
else
  gate_fail "gate-evidence-negative — composed candidate integration controls failed"
fi

gate_verdict
