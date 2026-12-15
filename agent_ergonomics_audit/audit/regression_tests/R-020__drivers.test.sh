#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_intake.IntakeTests.test_json_help_matches_each_driver_without_accessing_a_book_or_echoing_values \
  scripts.tests.test_forensic_case_run.CaseRunTests.test_typo_routes_to_help_without_running_or_echoing_other_arguments
