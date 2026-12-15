#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_intake.IntakeTests.test_inventory_pages_complete_entries_without_a_book \
  scripts.tests.test_forensic_book.ForensicBook.test_group_replay_retains_interleaved_rows_and_refuses_drift
