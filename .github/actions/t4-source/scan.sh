#!/usr/bin/env bash
# Pre-install checks. Never forward raw scanner output to the public Actions log.
set -euo pipefail
umask 077
tool=$1
status=incomplete
summary="Missing or invalid scanner evidence"
dir=$(mktemp -d "$RUNNER_TEMP/t4-XXXXXX")
finish() {
  rm -rf "$dir"
  echo "T4_EVIDENCE $(jq -cn --arg tool "$tool" --arg status "$status" --arg summary "$summary" '{schema:1,$tool,$status,$summary}')"
}
trap finish EXIT
exec 2>"$dir/diagnostics"

# Most scanners use 1 for findings. Require a valid report as well as a recognized exit code.
scan() {
  result=0
  "$@" >"$dir/report" || result=$?
  [[ "$result" -le 1 ]]
}

# Only allow advisory identifiers into evidence. Fail closed on missing severity.
case "$tool" in
  gitleaks)
    mkdir "$dir/source"
    git archive HEAD -- . ':(exclude).repos/' | tar -xC "$dir/source"
    scan "$RUNNER_TEMP/gitleaks" dir --config .github/t4-gitleaks.toml --redact --no-banner \
      --ignore-gitleaks-allow --exit-code 1 --report-format json --report-path "$dir/leaks" "$dir/source"
    count=$(jq -er 'if type=="array" then length else error("invalid") end' "$dir/leaks")
    summary="$count potential leaks"
    if ((count)); then status=blocked; exit 1; fi
    [[ "$result" == 0 ]]
    ;;
  pnpm|pnpm-production)
    flags=()
    if [[ "$tool" == pnpm-production ]]; then flags+=(--production); fi
    scan vp pm audit --json "${flags[@]}"
    jq -e '.metadata.totalDependencies > 0 and (.advisories|type=="object") and
      (.metadata.vulnerabilities|[.low,.moderate,.high,.critical]|all(type=="number"))' "$dir/report" >/dev/null
    count=$(jq '.advisories|length' "$dir/report")
    summary="$count advisory matches"
    if jq -e 'any(.advisories[]; .severity!="low" and .severity!="info")' "$dir/report" >/dev/null; then
      status=blocked
      exit 1
    fi
    if ((count)); then status=review; exit 0; fi
    [[ "$result" == 0 ]]
    ;;
  osv)
    git ls-files -z -- 'native/*/Cargo.lock' >"$dir/locks"
    mapfile -d '' -t locks <"$dir/locks"
    (("${#locks[@]}" > 0))
    flags=(-L pnpm-lock.yaml)
    for file in "${locks[@]}"; do flags+=(-L "$file"); done
    scan osv-scanner scan source --format json --all-packages "${flags[@]}"
    jq -e --arg root "$PWD/" --args '
      ([.results[].source.path | ltrimstr($root)] | sort) == ($ARGS.positional | sort) and
      all(.results[]; .source.type == "lockfile" and (.packages|length)>0)
    ' pnpm-lock.yaml "${locks[@]}" <"$dir/report" >/dev/null
    curl -fsSL --retry 3 https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json -o "$dir/kev"
    date=$(jq -er 'select(.count>0 and .count==(.vulnerabilities|length))|.dateReleased|select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}"))|.[0:10]' "$dir/kev")
    policy=0
    node .github/scripts/t4-policy.mjs "$dir/report" "$dir/kev" .github/t4-exceptions.json >"$dir/decisions" || policy=$?
    cat "$dir/decisions"
    count=$(wc -l <"$dir/decisions")
    summary="$count advisory decisions, KEV $date"
    if ((policy)); then status=blocked; exit 1; fi
    if ((count)); then status=review; exit 0; fi
    [[ "$result" == 0 ]]
    ;;
  cargo-audit)
    git ls-files -z -- 'native/*/Cargo.lock' >"$dir/locks"
    mapfile -d '' -t locks <"$dir/locks"
    (("${#locks[@]}" > 0))
    flags=()
    db=
    count=0
    warnings=0
    for file in "${locks[@]}"; do
      scan cargo-audit audit --db "$dir/db" --file "$file" --json "${flags[@]}"
      if [[ -z "$db" ]]; then
        db=$(jq -er '.database["last-commit"] | select(test("^[a-f0-9]{40}$")) | .[:8]' "$dir/report")
      fi
      flags=(--no-fetch)
      jq -e '.database["advisory-count"] > 0 and .lockfile["dependency-count"] > 0 and
        (.vulnerabilities.count|type=="number")' "$dir/report" >/dev/null
      n=$(jq '.vulnerabilities.count' "$dir/report")
      ((n || result == 0))
      count=$((count + n))
      warnings=$((warnings + $(jq '[.warnings[][]]|length' "$dir/report")))
    done
    summary="${#locks[@]} lockfiles, $count vulnerabilities, $warnings warnings, DB $db"
    if ((count)); then status=blocked; exit 1; fi
    if ((warnings)); then status=review; exit 0; fi
    ;;
  electron)
    electron=$(jq -er '.dependencies.electron|select(test("^[0-9]+[.][0-9]+[.][0-9]+$"))' apps/desktop/package.json)
    curl -fsSL --retry 3 https://releases.electronjs.org/releases.json -o "$dir/releases"
    runtime=$(jq -er --arg version "$electron" '
      .[]|select(.version==$version)|[.chrome,.node]|select(all(.[];test("^[0-9]+([.][0-9]+){2,3}$")))|@tsv
    ' "$dir/releases")
    read -r chrome node <<<"$runtime"
    # Chromium findings matched via Chrome require applicability review.
    printf '%s\n' "cpe:/a:electronjs:electron:$electron" "cpe:/a:google:chrome:$chrome" "cpe:/a:nodejs:node.js:$node" >"$dir/cpes"
    grype "cpes:$dir/cpes" -o json >"$dir/report"
    jq -e '(.matches|type=="array") and .descriptor.db.status.valid==true' "$dir/report" >/dev/null
    db=$(jq -er '.descriptor.db.status.built|select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}"))|.[:10]' "$dir/report")
    count=$(jq '.matches|length' "$dir/report")
    known=$(jq '[.matches[]|select(.vulnerability.knownExploited|length>0)]|length' "$dir/report")
    summary="$electron Chromium $chrome Node $node, $count CPE candidates ($known KEV) need review, DB $db"
    if ((known)) || jq -e 'any(.matches[]; .vulnerability.severity!="Low" and .vulnerability.severity!="Negligible")' "$dir/report" >/dev/null; then
      status=blocked
      exit 1
    fi
    if ((count)); then status=review; exit 0; fi
    ;;
  *) exit 1 ;;
esac
status=pass
