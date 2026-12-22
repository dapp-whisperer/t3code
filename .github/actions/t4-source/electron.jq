def exploited: (.knownExploited | length) > 0;

# Google Chrome CPEs use the first fixed Chrome release, even for fixes
# already in Electron's branch. Never transfer this review to a new build.
def verifiedFix:
  $electron == "45.8.2" and $chrome == "156.0.8078.159" and $node == "24.24.0" and
  .artifact.name == "chrome" and .artifact.version == $chrome and
  .artifact.cpes == ["cpe:2.3:a:google:chrome:" + $chrome + ":*:*:*:*:*:*:*"] and
  .vulnerability.namespace == "nvd:cpe" and (.vulnerability.urls | type == "array") and
  (.vulnerability |
    [.urls[]? | select(startswith("https://issues.chromium.org/issues/"))] as $issues |
    # Chromium issue 582442907: cabfd9f86d24cac5d80b14fe5922086df8517f4d contains
    # third_party/libxslt/chromium/0008-Fix-use-after-free-in-direct-pattern-match-cache.patch.
    if .id == "CVE-2026-125350" then
      $issues == ["https://issues.chromium.org/issues/582442907"] and
      all(.knownExploited[]?; .cve == "CVE-2026-125350")
    else
      # Each entry binds a CVE to the Fixed issue of an enabled patch under
      # electron/electron@v45.8.2/patches/. A new KEV designation requires review.
      $patches[0][.id] as $patch |
      (exploited | not) and $patch != null and
      $issues == ["https://issues.chromium.org/issues/" + $patch[0]]
    end);

select(($patches | length) == 1 and ($patches[0] | type == "object") and
  all($patches[0] | to_entries[];
    (.key | test("^CVE-[0-9]{4}-[0-9]{4,}$")) and
    (.value | type == "array" and length == 2) and
    (.value[0] | test("^[0-9]{9}$")) and
    (.value[1] | test("^(chromium|v8)/cherry-pick-[a-f0-9]{12}[.]patch$")))) |
select(length == 1) | .[0] |
select(.descriptor.db.status.valid == true and (.matches | type == "array")) |
(.descriptor.db.status.built | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T")) | .[:10]) as $db |
select(all(.matches[];
  (.vulnerability.id | type == "string" and length > 0) and
  (.vulnerability.severity | type == "string" and length > 0) and
  (.vulnerability.knownExploited | . == null or type == "array"))) |
.matches as $all |
[$all[] | select(verifiedFix | not) | .vulnerability] |
[length, (map(select(exploited)) | length),
 (map(select(exploited or (.severity != "Low" and .severity != "Negligible"))) | length),
 (($all | length) - length), $db] | @tsv
