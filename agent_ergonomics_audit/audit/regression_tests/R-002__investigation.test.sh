#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Exercise the current checkout. The workspace gate separately checks the complete inventory.
exec rch exec --require-remote -- cargo test --locked -j 2 \
  --config profile.dev.debug=false --config profile.test.debug=false \
  -p fa-cli --lib --test cli_events_contract --test cli_subledger_ops --test read_scope \
  --test cli --test polish_bar --test robot_schema -p fa-mcp --test parity --no-fail-fast
