#!/usr/bin/env bash
set -euo pipefail
umask 077
tmp=$(mktemp -d "$RUNNER_TEMP/cli-scan.XXXXXXXX")
inventory="$RUNNER_TEMP/t4-cli"
trap 'rm -rf "$tmp" "$inventory"' EXIT
incomplete() {
  echo 'T4_EVIDENCE {"schema":1,"tool":"cli-inventory","status":"incomplete","summary":"Could not verify the CLI archive"}'
}
trap incomplete ERR
mkdir "$tmp/unpacked"
archives=(release-cli/*)
[[ ${#archives[@]} == 1 ]]
archive=${archives[0]}
case "$PLATFORM" in
  linux) binary=t3; tar -xzf "$archive" -C "$tmp/unpacked" ;;
  win) binary=t3.exe; unzip -qq "$archive" -d "$tmp/unpacked" ;;
  *) exit 1 ;;
esac
roots=("$tmp/unpacked"/*)
[[ ${#roots[@]} == 1 && -d "${roots[0]}" && ! -L "${roots[0]}" ]]
root=${roots[0]}
test -z "$(find "$tmp/unpacked" \( -name '.env*' -o -iname '*.p12' -o -iname '*.key' -o -iname '*.p8' -o -iname '*.sqlite*' \) -print -quit)"
for dir in "$tmp/unpacked" "$inventory/chunks"; do
  test "$(bash .github/actions/t4-gitleaks/check.sh dir "$dir")" = 0
done
echo 'T4_EVIDENCE {"schema":1,"tool":"cli","status":"pass","summary":"Expanded CLI and embedded sources checked for credentials"}'
node .github/scripts/t4-bundles.mjs --cli "$inventory" "$root/$binary" apps/t4-inventory >"$tmp/embedded"
syft "dir:$root" -q --select-catalogers +javascript-package-cataloger -o "syft-json=$tmp/runtime"
jq -e --slurpfile embedded "$tmp/embedded" '
  [.artifacts[] | select(.type == "npm") | {name,version}] |
  select(any(.[]; .name == "node-pty")) | (. + $embedded[0]) | unique_by([.name,.version])
' "$tmp/runtime" >"$tmp/bundled.json"
bash .github/actions/t4-package/scan-notices.sh "$root/client/third-party-licenses.json" "$tmp" cli-inventory
if [[ "$PLATFORM" == linux ]]; then
  # Windows embeds this same archive. Preserve its digest and identities for later live scans.
  jq -c --arg sha "$(sha256sum "$archive" | cut -d' ' -f1)" '{sha256:$sha,packages:.}' \
    "$tmp/bundled.json" >release-cli/t4-wsl.json
fi
