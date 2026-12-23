#!/usr/bin/env bash
# Never launch a downloaded installer, its helper programs, or tagged source.
set -euo pipefail
[[ "$PLATFORM" == linux || "$PLATFORM" == win || ( "$PLATFORM" == mac && "$LIVE" == false ) ]]
tmp=$(mktemp -d "$RUNNER_TEMP/inventory.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root"
evidence() {
  echo "T4_EVIDENCE $(jq -cn --arg tool "$1" --arg status "$2" --arg summary "$3" '{schema:1,$tool,$status,$summary}')"
}

rev=HEAD
if [[ "$LIVE" == true ]]; then
  api="https://api.github.com/repos/$GITHUB_REPOSITORY/releases/latest"
  curl -fsSL --retry 3 "$api" -o "$tmp/release"
  tag=$(jq -er .tag_name "$tmp/release")
  [[ $tag =~ ^v4\.0\.[0-9]+$ ]]
  git fetch --quiet --no-tags --depth=1 origin "refs/tags/$tag"
  rev=$(git rev-parse 'FETCH_HEAD^{commit}')
  asset=T4-Code-x86_64.AppImage
  if [[ "$PLATFORM" == win ]]; then asset=T4-Code-${tag#v}-x64.exe; fi
  digest=$(jq -er --arg asset "$asset" '.assets[]|select(.name==$asset)|.digest' "$tmp/release")
  [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]]
  curl -fsSL --retry 3 "https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/$asset" -o "$tmp/$asset"
  echo "${digest#sha256:}  $tmp/$asset" | sha256sum --check --status
  evidence download pass "$tag $PLATFORM verified against GitHub digest"
  if [[ "$PLATFORM" == win ]]; then
    archive=$(command -v 7zz || command -v 7z)
    "$archive" e -y "-o$tmp" "$tmp/$asset" '$PLUGINSDIR/app-64.7z' >/dev/null
    "$archive" x -y "-o$root/desktop" "$tmp/app-64.7z" >/dev/null
  else
    # The AppImage's Zstd SquashFS starts immediately after the ELF section table.
    # Read the offset without executing the runtime or relying on 7-Zip codec support.
    if ! command -v unsquashfs >/dev/null; then
      (cd "$tmp" && apt-get download squashfs-tools >/dev/null && dpkg-deb -x squashfs-tools_*.deb tools)
      export PATH="$tmp/tools/usr/bin:$PATH"
    fi
    offset=$(LC_ALL=C readelf -h "$tmp/$asset" | awk '
      /Start of section headers:/ { start=$5 }
      /Size of section headers:/ { size=$5 }
      /Number of section headers:/ { count=$5 }
      END { if (!(start && size && count)) exit 1; print start + size * count }
    ')
    unsquashfs -no-progress -no-xattrs -offset "$offset" -dest "$root/desktop" "$tmp/$asset" >/dev/null
  fi
elif [[ "$PLATFORM" == mac ]]; then
  staged=("${TMPDIR:-/tmp}"/t3code-desktop-mac-stage-*/app/dist/mac*/*.app)
  [[ ${#staged[@]} == 1 && -d "${staged[0]}" ]]
  cp -a "${staged[0]}" "$root/desktop"
  # The credential review keys include the relative path of the same ASAR on every platform.
  mv "$root/desktop/Contents/Resources" "$root/desktop/resources"
else
  staged=("${TMPDIR:-/tmp}"/t3code-desktop-"$PLATFORM"-stage-*/app/dist/"$UNPACKED_DIR")
  [[ ${#staged[@]} == 1 && -d "${staged[0]}" ]]
  cp -a --reflink=auto "${staged[0]}" "$root/desktop"
fi

resources="$root/desktop/resources"
asar=scripts/node_modules/.bin/asar
"$asar" extract "$resources/app.asar" "$root/app" >/dev/null
if [[ "$LIVE" == true ]]; then
  jq -e --arg v "${tag#v}" --arg sha "${rev:0:12}" \
    '.version==$v and .t3codeCommitHash==$sha' "$root/app/package.json" >/dev/null
  evidence unpack pass "$tag $PLATFORM version and commit verified"
else
  jq -e --arg v "$VERSION" --arg sha "$(git rev-parse --short=12 HEAD)" \
    '.version==$v and .t3codeCommitHash==$sha' "$root/app/package.json" >/dev/null
fi
if [[ "$PLATFORM" == win ]]; then
  "$asar" extract "$resources/server.asar" "$root/server" >/dev/null
  mkdir "$root/wsl"
  tar xzf "$resources/wsl-runtime.tar.gz" -C "$root/wsl" --no-same-owner --no-same-permissions
fi
find "$root" \( -iname '.env*' -o -iname '*.key' -o -iname '*.p12' -o -iname '*.p8' -o -iname '*.sqlite*' \) -print -quit >"$tmp/sensitive"
count=$(bash .github/actions/t4-gitleaks/check.sh dir "$root")
if [[ -s "$tmp/sensitive" || "$count" != 0 ]]; then
  evidence gitleaks-package blocked "$count unreviewed matches or unexpected files"
  exit 1
fi
evidence gitleaks-package pass "Unpacked $PLATFORM payload checked"

desktop="$root/app/apps/desktop/dist-electron"
server="$root/app/apps/server/dist"
if [[ "$PLATFORM" == win ]]; then server="$root/server/apps/server/dist"; fi
inventory="$desktop/t4-inventory"
failed=0
if [[ "$LIVE" == true && "$tag" == v4.0.1 && ! -e "$inventory" && ! -L "$inventory" ]]; then
  evidence bundles incomplete "Legacy installer has no module inventory. Checking notices and locks."
  failed=1
  # Both digest-verified v4.0.1 installers shipped the same notices.
  notices="$server/client/third-party-licenses.json"
  test "$(sha256sum "$notices" | cut -d' ' -f1)" = 8039f5d9ce5bdde143d0a7794203e5261a9c778e29451c300a73fafd9be2aec8
  echo '[]' >"$tmp/bundled.json"
elif [[ ! -d "$inventory" || -L "$inventory" ]]; then
  evidence bundles incomplete "Missing $PLATFORM module inventory"
  exit 1
else
  if [[ "$LIVE" != true ]]; then diff -qr apps/t4-inventory "$inventory" >/dev/null; fi
  node .github/scripts/t4-bundles.mjs "$inventory" "$desktop" "$server" >"$tmp/bundled.json"
  if [[ "$PLATFORM" == win ]]; then
    if [[ "$LIVE" != true ]]; then cmp -s wsl-runtime/t4-wsl.json "$desktop/t4-wsl.json"; fi
    sha=$(sha256sum "$resources/wsl-runtime.tar.gz" | cut -d' ' -f1)
    jq -se --arg sha "$sha" '
      select(length == 2 and .[1].sha256 == $sha and (.[1].packages | type == "array" and length > 0)) |
      .[0] + .[1].packages
    ' "$tmp/bundled.json" "$desktop/t4-wsl.json" >"$tmp/combined"
    mv "$tmp/combined" "$tmp/bundled.json"
  fi
  evidence bundles pass "Packaged $PLATFORM JavaScript matched the build inventory"
fi
bash "$GITHUB_ACTION_PATH/scan-notices.sh" "$server/client/third-party-licenses.json" "$tmp" bundled-npm || failed=1

# Retain conservative lock coverage for native helpers and installed dependencies.
files=(pnpm-lock.yaml native/resource-monitor/Cargo.lock)
if [[ "$PLATFORM" == linux ]]; then
  files+=(native/kde-snap-shot/Cargo.lock native/hyprland-snap-shot/Cargo.lock)
fi
for file in "${files[@]}"; do
  mkdir -p "$root/source/$(dirname "$file")"
  git show "$rev:$file" >"$root/source/$file"
done
# Directory scans otherwise skip installed node_modules, including ASAR contents.
syft "dir:$root" -q --select-catalogers +javascript-package-cataloger -o "syft-json=$tmp/sbom"
count=$(jq -er '
  .artifacts | select(any(.[]; .type=="npm" and .foundBy=="javascript-package-cataloger" and .name=="t4code")
    and any(.[]; .type=="rust-crate")
    and any(.[]; .foundBy=="javascript-lock-cataloger")) | length' "$tmp/sbom")
evidence syft review "$count components including conservative lockfile matches."
grype "sbom:$tmp/sbom" -q -o json >"$tmp/report"
date=$(jq -er '.descriptor.db.status | select(.valid==true)|.built|select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T"))|.[0:10]' "$tmp/report")
total=$(jq -er '.matches|select(type=="array")|length' "$tmp/report")
blocked=$(jq -r 'any(.matches[].vulnerability;
  (.severity!="Low" and .severity!="Negligible") or ((.knownExploited // [])|length)>0)' "$tmp/report")
if [[ "$blocked" != false ]]; then
  evidence grype blocked "$total matches requiring triage, DB $date"
  exit 1
fi
evidence grype review "$total non-blocking matches, DB $date"
exit "$failed"
