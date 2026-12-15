#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export FA_FORENSIC_NATIVE=1
exec python3 -B -m unittest \
  scripts.tests.test_forensic_book.ForensicBook.test_intake_hands_off_only_pinned_interpretations_before_book_access \
  scripts.tests.test_forensic_book.ForensicBook.test_agent_rehearses_then_appends_without_touching_trunk
