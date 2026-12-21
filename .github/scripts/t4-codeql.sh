#!/usr/bin/env bash
set -euo pipefail
status=error
summary="Missing analysis"
finish() {
  echo "T4_EVIDENCE $(jq -cn --arg tool "CodeQL-$LANGUAGE" --arg status "$status" --arg summary "$summary" '{schema:1,$tool,$status,$summary}')"
}
trap finish EXIT
[[ "$COMPLETE" == success ]]

# release.yml:56 restricts resolve_commit to pingdotgg/t3code. Both preflight
# and build_bundle require its success. Revisit the six unreachable paths if
# any part of that reviewed workflow or either composite action changes.
upstream=false
if [[ "$LANGUAGE" == actions && "$GITHUB_REPOSITORY" == dapp-whisperer/t3code ]] &&
  sha256sum -c --status <<'HASHES'
e819d1e5781f5c3cf8cd7406085b42553d44466464f967bf7538b6de86dd1699  .github/workflows/release.yml
fc35dfce09d9d525a4bbfc20cfe5322917f76743117937fb8c0c77f00990b248  .github/actions/setup-apt-mirrors/action.yml
d601cc6ec2d2a80dff2e575a0b53ba6b59d3ae40b8349e2df301f3235c6abb9b  .github/actions/setup-ci-deps/action.yml
HASHES
then
  upstream=true
fi

counts=$(jq -ser --argjson upstream "$upstream" '
  def location: .physicalLocation | [.artifactLocation.uri, .region.startLine];
  def unreachable:
    (.locations[0] | location) as $sink |
    $upstream and .ruleId == "actions/cache-poisoning/poisonable-step" and
    (.relatedLocations[0] | location) == [".github/workflows/release.yml", 568] and
    (.locations | length == 1) and
    ([
      [".github/actions/setup-apt-mirrors/action.yml", 6],
      [".github/actions/setup-ci-deps/action.yml", 161],
      [".github/workflows/release.yml", 583],
      [".github/workflows/release.yml", 604],
      [".github/workflows/release.yml", 615],
      [".github/workflows/release.yml", 657]
    ] | any(. == $sink));
  if length > 0 and all(.[]; (.runs | length) > 0 and all(.runs[];
    .tool.driver.name == "CodeQL" and (.results | type == "array") and
    all(.invocations[]?; .executionSuccessful == true)))
  then [.[] | .runs[].results[]] | [length, (map(select(unreachable)) | length)] | @tsv
  else error("Missing analysis") end
' "$RUNNER_TEMP"/results/*.sarif 2>/dev/null)
read -r total reviewed <<<"$counts"
[[ "$total" =~ ^[0-9]+$ && "$reviewed" =~ ^[0-9]+$ ]]
summary="$total findings, $reviewed upstream-only"
status=blocked
if ((total != reviewed || reviewed > 6)); then exit 1; fi
status=pass
if ((reviewed)); then status=review; fi
