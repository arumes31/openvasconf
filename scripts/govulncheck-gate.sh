#!/usr/bin/env bash
# govulncheck -json exits 0 even when it reports called vulnerabilities, so the
# gate status comes from replaying the saved stream through text mode (exit 3
# on called vulnerabilities). An empty or foreign stream fails closed.
set -euo pipefail

report="${1:?usage: govulncheck-gate.sh <govulncheck.json>}"

if ! jq -es 'map(select(.config.scanner_name == "govulncheck")) | length == 1' "$report" > /dev/null; then
  echo "govulncheck report $report is empty, invalid, or not a single govulncheck scan" >&2
  exit 2
fi

"${GOVULNCHECK:-govulncheck}" -mode=convert < "$report"
