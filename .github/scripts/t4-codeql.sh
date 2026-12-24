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

counts=$(jq -ser --arg retain "${T4_RETAIN:-}" --argjson upstream "$upstream" '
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
  # SARIF can put rules on the driver or in language-specific extensions.
  def decision($rules):
    . as $result |
    if unreachable then "upstream"
    elif (.ruleId | type != "string" or length == 0) then error("Missing rule")
    else
      [$rules[] | select(.id == $result.ruleId)] as $definitions |
      if ($definitions | length) != 1 then error("Unresolved rule") else $definitions[0] end |
      .properties["security-severity"] as $score |
      ($result.level // .defaultConfiguration.level // "warning") as $level |
      if $level == "error" or (.id | test("secret|credential|password|integrity"; "i")) then "block"
      elif ($level != "warning" and $level != "note") then error("Unknown result level")
      elif $score != null then
        ($score | tonumber) as $value |
        if ($value >= 0 and $value < 7) then "review"
        elif ($value >= 7 and $value <= 10) then "block"
        else error("Invalid score") end
      elif (.properties.tags | type == "array" and
        all(.[]; type == "string") and index("security") == null and
        (index("maintainability") != null or index("correctness") != null or index("reliability") != null))
      then "review"
      else error("Missing security severity") end
    end;
  if length > 0 and all(.[]; (.runs | type == "array" and length > 0) and all(.runs[];
    .tool.driver.name == "CodeQL" and (.results | type == "array") and
    all(.invocations[]?; .executionSuccessful == true)))
  then [.[] | .runs[] |
    [.tool.driver.rules[]?, .tool.extensions[]?.rules[]?] as $rules |
    .results[] | {status: decision($rules), rule: .ruleId, where: (.locations[0] | location)}] |
    ([length, (map(select(.status == "block")) | length), (map(select(.status == "upstream")) | length)] | @tsv),
    (if $retain == "true" then
      {findings: [.[] | select(.status == "block") |
        select(.rule | strings | test("^[a-zA-Z0-9_./-]{1,160}$")) |
        {rule, file: (.where[0] | if type == "string" and
          test("^[a-zA-Z0-9_.@+-][a-zA-Z0-9_./@+-]{0,511}$") and
          (split("/") | index("..") == null) then . else null end),
         line: (.where[1] | if type == "number" and . > 0 and floor == . then . else null end)}]} | @json
     else empty end)
  else error("Missing analysis") end
' "$RUNNER_TEMP"/results/*.sarif 2>/dev/null)
read -r total blocked upstream_count <<<"$counts"
[[ "$total" =~ ^[0-9]+$ && "$blocked" =~ ^[0-9]+$ && "$upstream_count" =~ ^[0-9]+$ ]]
((upstream_count <= 6))
if ((blocked)); then
  summary="$blocked findings require security review"
  status=blocked
  if [[ "${T4_RETAIN:-}" == true ]]; then
    tail -n +2 <<<"$counts" | bash "$(dirname "$0")/t4-seal.sh" "codeql-$LANGUAGE"
  fi
  exit 1
elif ((total)); then
  summary="Lower-severity or upstream-only findings for review"
  status=review
else
  summary="No findings"
  status=pass
fi
