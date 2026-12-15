#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_intake.IntakeTests.test_retained_exhibit_csv_to_cited_change_without_book_or_pdf \
  scripts.tests.test_forensic_case_run.CaseRunTests.test_csv_scan_refuses_changed_selection_or_unpinned_rows
