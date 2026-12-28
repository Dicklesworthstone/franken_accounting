#!/bin/sh
# Cargo's `runner` for scripts/conformance_mutation.sh (fa-yuc4): starts one test
# binary once for its list of tests, once as it is, and once per test with that
# test's expectation inverted through FA_CONFORMANCE_INVERT, which only
# crates/fa-conformance/tests/substrate.rs reads. All runs use the same binary,
# so the whole takes one build and one place in the build queue.
#
# It exits 0 when the tests passed as they are and each inverted run failed its
# own test and no other. `judge_inversions` of scripts/test_shard_plan.py reads
# the marked output again and decides the verdict.
[ "$#" -eq 1 ] || exit 2
binary=$1

run() { # <what this run is> <test to invert, or nothing> [argument of the binary]
  what=$1
  inverse=$2
  shift 2
  output=$(FA_CONFORMANCE_INVERT="$inverse" "$binary" "$@" 2>&1 </dev/null)
  rc=$?
  printf '\n==== %s begins\n%s\n==== %s ends (exit %s)\n' "$what" "$output" "$what" "$rc"
  return "$rc"
}

run list "" --list || exit
tests=$(printf '%s\n' "$output" | sed -n 's/: test$//p')
run baseline "" || exit
wrong=0
for test in $tests; do
  run "inverted $test" "$test"
  failed=$(printf '%s\n' "$output" | sed -n 's/^test \([^ ]*\).* \.\.\. FAILED$/\1/p')
  if [ "$rc" -ne 101 ] || [ "$failed" != "$test" ]; then
    wrong=101
  fi
done
exit "$wrong"
