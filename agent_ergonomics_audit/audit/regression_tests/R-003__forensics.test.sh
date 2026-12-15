#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Requires a built debug fa in this workspace's Cargo target directory.
export FA_FORENSIC_NATIVE=1
exec python3 -B -m unittest discover -s scripts/tests -p 'test_forensic*.py' -v
