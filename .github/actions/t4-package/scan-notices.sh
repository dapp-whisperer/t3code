#!/usr/bin/env bash
set -euo pipefail
umask 077
tmp=$2
mkdir "$tmp/notices"
bom="$tmp/notices/bom.cdx.json"

# The notice tree can miss inlined build dependencies. Include the exact versions from the bundle graph.
jq -se --slurpfile bundled "$tmp/bundled.json" '
  select(length == 1) | .[0] |
  select(.schemaVersion == 1 and (.entries | type == "array")) |
  select(all(.entries[]; .kind == "package" or .kind == "custom")) |
  [.entries[] | select(.kind == "package")] |
  select(([.[].bundles[]] | unique) == ["desktop", "server", "web"]) |
  select(($bundled | length) == 1 and ($bundled[0] | type == "array")) |
  (. + $bundled[0]) |
  map(
    if (.name | test("^(@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+$")) and
       (.version | test("^[0-9]+[.][0-9]+[.][0-9]+([-+][a-zA-Z0-9.+-]+)?$"))
    then {type: "library", name, version,
          purl: ("pkg:npm/" + (.name | split("/") | map(@uri) | join("/")) + "@" + (.version | @uri))}
    else error("Invalid package notice") end
  ) | unique_by([.name, .version]) | {bomFormat: "CycloneDX", specVersion: "1.5", version: 1, components: .}
' "$1" >"$bom"

# Download the public database and keep package identities on the runner.
status=0
osv-scanner scan source --offline --download-offline-databases --all-packages \
  --format json "$tmp/notices" >"$tmp/osv.json" || status=$?
[[ "$status" == 0 || "$status" == 1 ]]
counts=$(jq -ser --slurpfile bom "$bom" --argjson status "$status" '
  select(length == 1) | .[0] |
  select((.results | length) == 1 and .results[0].source.type == "sbom") |
  .results[0].packages |
  select(all(.[]; .package.ecosystem == "npm" and
    (has("vulnerabilities") == false or (.vulnerabilities | type == "array")))) |
  select((map(.package | [.name, .version]) | sort) ==
         ($bom[0].components | map([.name, .version]) | sort)) |
  (map(select(.vulnerabilities | length > 0)) | length) as $affected |
  select($affected > 0 or $status == 0) |
  [length, $affected] | @tsv
' "$tmp/osv.json")
read -r declared affected <<<"$counts"
state=pass
if [[ "$affected" != 0 ]]; then state=blocked; fi
echo "T4_EVIDENCE $(jq -cn --arg tool "$3" --arg status "$state" --arg summary "$affected of $declared npm package versions matched OSV advisories" '{schema:1,$tool,$status,$summary}')"
[[ "$state" == pass ]]
