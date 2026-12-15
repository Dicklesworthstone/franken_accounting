#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec python3 -B agent_ergonomics_audit/audit/regression_tests/discovery.py "${FA_BIN:-target/debug/fa}"
