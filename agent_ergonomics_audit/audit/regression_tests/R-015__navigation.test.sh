#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
exec rch exec --require-remote -- cargo test --locked -j 2 \
  --config profile.dev.debug=false --config profile.test.debug=false \
  -p fa-cli --test cli_events_contract help_resolves_registered_tools_without_invoking_them
