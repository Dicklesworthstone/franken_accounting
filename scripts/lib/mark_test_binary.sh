#!/bin/sh
# Cargo's `runner` for the test jobs of scripts/check.sh (fa-0hs4.2): runs one
# test binary and marks its begin and its end in the binary's own output.
# Cargo names the binary it starts on stderr and the results come on stdout.
# rch carries the two separately, so a job with several binaries comes back
# with a name in the middle of another binary's results. `order-log` of
# scripts/test_shard_plan.py moves each name to its mark.
printf '\n==== test binary begins: %s\n' "$1"
"$@"
rc=$?
printf '\n==== test binary ends: %s (exit %s)\n' "$1" "$rc"
exit "$rc"
