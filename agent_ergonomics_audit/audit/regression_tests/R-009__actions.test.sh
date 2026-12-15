#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_case_run.CaseRunTests.test_wrong_action_never_substitutes_an_unrelated_local_flag \
  scripts.tests.test_forensic_case_run.CaseRunTests.test_misplaced_flags_preserve_the_action_and_skip_values \
  scripts.tests.test_forensic_case_run.CaseRunTests.test_typo_routes_to_help_without_running_or_echoing_other_arguments
