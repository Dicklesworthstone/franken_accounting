#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_intake.IntakeTests.test_selector_recovery_without_guessing_bank_direction \
  scripts.tests.test_forensic_intake.IntakeTests.test_manifest_syntax_is_usage_before_io_and_drift_is_verification \
  scripts.tests.test_forensic_book.ForensicBook.test_precise_input_recovery_never_echoes_sensitive_values \
  scripts.tests.test_forensic_book.ForensicBook.test_native_envelope_and_recovery_never_mangle_the_token_flag
