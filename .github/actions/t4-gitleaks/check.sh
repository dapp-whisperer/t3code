#!/usr/bin/env bash
# Only the rule, relative path and digest of the exact match leave Gitleaks.
# Never persist matches, print scanner diagnostics or accept a partial report.
set -euo pipefail
umask 077
here=$(dirname "$0")
tmp=$(mktemp -d "$RUNNER_TEMP/t4-credentials.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
case "$1" in
  dir) prefix="$2/" ;;
  git) prefix="" ;;
  *) exit 2 ;;
esac
status=0
"$RUNNER_TEMP/gitleaks" "$@" --config .github/t4-gitleaks.toml --no-banner \
  --ignore-gitleaks-allow --exit-code 10 --redact=0 --report-format template \
  --report-template "$here/matches.tmpl" --report-path "$tmp/report" >/dev/null 2>&1 || status=$?
[[ "$status" == 0 || "$status" == 10 ]]
jq -er --arg prefix "$prefix" --rawfile reviewed "$here/reviewed.txt" --argjson status "$status" '
  if type != "array" or ((length == 0) != ($status == 0)) then error("Missing evidence") else . end |
  ($reviewed | split("\n")) as $known |
  [ .[] | . as [$file, $rule, $digest] |
    if ($file | startswith($prefix) | not) or ($digest | test("^[a-f0-9]{64}$") | not)
    then error("Invalid match") else . end |
    ($digest + " " + $rule + " " + ($file | ltrimstr($prefix))) as $id |
    select($known | index($id) == null)
  ] | length
' "$tmp/report"
