#!/usr/bin/env bash
# Self-check for govulncheck-gate.sh; needs jq and the pinned govulncheck.
set -uo pipefail

gate="$(dirname "$0")/govulncheck-gate.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failed=0

expect() { # <name> <want: zero|nonzero|exit code> <file>
  bash "$gate" "$3" > /dev/null 2>&1
  local got=$?
  case "$2" in
    nonzero) [[ $got -ne 0 ]] ;;
    *) [[ $got -eq $2 ]] ;;
  esac || { echo "FAIL $1: exit $got, want $2"; failed=1; return; }
  echo "ok   $1 (exit $got)"
}

config='{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.7.0","scan_level":"symbol","scan_mode":"source"}}'
called='{"finding":{"osv":"GO-2021-0113","fixed_version":"v0.3.7","trace":[{"module":"golang.org/x/text","version":"v0.3.5","package":"golang.org/x/text/language","function":"Parse"},{"module":"example.com/vuln","package":"example.com/vuln","function":"main"}]}}'
required='{"finding":{"osv":"GO-2021-0113","fixed_version":"v0.3.7","trace":[{"module":"golang.org/x/text","version":"v0.3.5"}]}}'

printf '%s\n%s\n' "$config" "$called" > "$work/findings.json"
printf '%s\n' "$config" > "$work/clean.json"
printf '%s\n%s\n' "$config" "$required" > "$work/uncalled.json"
: > "$work/empty.json"
printf '{}\n' > "$work/no-config.json"
printf 'this is not json {{{\n' > "$work/garbage.json"
printf '%s\n{"finding":{"osv":' "$config" > "$work/truncated.json"
printf '%s\n%s\n' "$config" "$config" > "$work/two-scans.json"

expect "called vulnerability fails" 3 "$work/findings.json"
expect "clean scan passes" 0 "$work/clean.json"
expect "uncalled vulnerability passes like text mode" 0 "$work/uncalled.json"
expect "empty report fails" nonzero "$work/empty.json"
expect "report without config fails" nonzero "$work/no-config.json"
expect "garbage fails" nonzero "$work/garbage.json"
expect "truncated stream fails" nonzero "$work/truncated.json"
expect "concatenated scans fail" nonzero "$work/two-scans.json"
expect "missing file fails" nonzero "$work/missing.json"

exit "$failed"
