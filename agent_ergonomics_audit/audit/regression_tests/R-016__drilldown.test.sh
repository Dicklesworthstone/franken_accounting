#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest \
  scripts.tests.test_forensic_intake.IntakeTests.test_pinned_actions_keep_untrusted_ids_separate_from_controls \
  scripts.tests.test_forensic_intake.IntakeTests.test_source_pinned_entry_drill_down \
  scripts.tests.test_forensic_intake.IntakeTests.test_unit_pin_precedes_interpretation_and_errors_omit_private_paths \
  scripts.tests.test_forensic_intake.IntakeTests.test_invoice_reference_is_evidence_not_cash
