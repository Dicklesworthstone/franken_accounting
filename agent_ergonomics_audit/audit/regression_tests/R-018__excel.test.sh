#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_intake.IntakeTests.test_bom_and_excel_separator_keep_original_rows_and_never_promote_converted_bytes \
  scripts.tests.test_forensic_intake.IntakeTests.test_declared_formats_are_checked_and_unmarked_input_is_not_guessed \
  scripts.tests.test_forensic_intake.IntakeTests.test_balanced_csv_import_handoff
