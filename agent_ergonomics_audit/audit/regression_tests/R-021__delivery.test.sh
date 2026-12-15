#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B -m unittest scripts.tests.test_forensic_intake.IntakeTests.test_closed_pipeline_preserves_refusals_and_reports_incomplete_success
