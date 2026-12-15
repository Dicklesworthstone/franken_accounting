#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_case_run.CaseRunTests.test_selector_argv_replays_every_page_with_the_original_trust_context \
  scripts.tests.test_forensic_case_run.CaseRunTests.test_magnify_reaches_all_changed_accounts_without_repeating_flat_ones
