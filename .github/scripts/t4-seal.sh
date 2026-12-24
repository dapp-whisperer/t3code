#!/usr/bin/env bash
# Accept only the reduced JSON produced by the gate. No raw scanner files.
set -euo pipefail
umask 077
case "$1" in
  runtime|codeql-actions|codeql-javascript-typescript|codeql-rust) ;;
  *) exit 1 ;;
esac
here=$(dirname "$0")
tmp=$(mktemp "$RUNNER_TEMP/t4-sealed.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
jq -ces --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" --arg check "$1" '
  select(length == 1 and (.[0] | type == "object")) |
  {schema: 1, $sha, $run, $attempt, $check, summary: .[0]}
' | openssl cms -encrypt -binary -outform DER -aes-256-gcm \
  -recip "$here/../t4-evidence.pem" -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -out "$tmp"
mv "$tmp" "$RUNNER_TEMP/t4-$1.cms"
