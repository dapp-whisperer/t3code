#!/usr/bin/env bash
# Never launch a downloaded installer, its helper programs, or tagged source.
set -euo pipefail
[[ "$PLATFORM" == linux || "$PLATFORM" == win ]]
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
fi
if [[ "$PLATFORM" == win ]]; then
  "$asar" extract "$resources/server.asar" "$root/server" >/dev/null
  mkdir "$root/wsl"
  tar xzf "$resources/wsl-runtime.tar.gz" -C "$root/wsl" --no-same-owner --no-same-permissions
fi
find "$root" \( -iname '.env*' -o -iname '*.key' -o -iname '*.p12' -o -iname '*.p8' -o -iname '*.sqlite*' \) -print -quit >"$tmp/sensitive"
if [[ -s "$tmp/sensitive" ]] ||
  ! "$RUNNER_TEMP/gitleaks" dir --config .github/t4-gitleaks.toml --redact --no-banner \
    --ignore-gitleaks-allow "$root" >/dev/null; then
  evidence gitleaks-package blocked "Credential check failed"
  exit 1
fi
evidence gitleaks-package pass "Unpacked $PLATFORM payload checked"

# Recover bundled package versions conservatively. The source lock is a superset
# of bundled JS, so report incomplete attribution even if there are no matches.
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
evidence syft review "$count components including conservative lockfile matches. Bundled coverage incomplete."
grype "sbom:$tmp/sbom" -q -o json >"$tmp/report"
date=$(jq -er '.descriptor.db.status | select(.valid==true)|.built|select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T"))|.[0:10]' "$tmp/report")
total=$(jq -er '.matches|select(type=="array")|length' "$tmp/report")
blocked=$(jq -r 'any(.matches[].vulnerability;
  (.severity!="Low" and .severity!="Negligible") or ((.knownExploited // [])|length)>0)' "$tmp/report")
if [[ "$blocked" != false ]]; then
  evidence grype blocked "$total matches requiring triage, DB $date"
  exit 1
fi
evidence grype review "$total non-blocking matches, DB $date. Verify bundle coverage."
# A lockfile is a superset. Never issue a clean publication decision from it.
if [[ "${PUBLISHING:-false}" == true ]]; then
  evidence syft blocked "Bundled dependency attribution is still incomplete"
  exit 1
fi
