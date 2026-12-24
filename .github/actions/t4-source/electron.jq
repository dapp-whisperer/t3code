def exploited: (.knownExploited | length) > 0;

# Each CVE starts with the Chromium issue and Grype's reported fix version.
# Backports then list commit pairs (component/local=upstream).
# The left side is in Chromium 156.0.8078.159 or its DEPS pins
# (patch/ refers to electron/electron@v45.8.2 patches/<component>/.patches).
# The right side is in the fixed release. Compare original commits or Gerrit
# Change-Ids as well as issue IDs. A Bug trailer alone is insufficient.
# For CVE-2026-141691 and CVE-2026-141841 the M158 ANGLE fixes were reverted.
# Compare against the M159 fixes pinned by Chrome 159.0.8154.58 instead.
def mobile: . == "Android" or . == "iOS";

# Scope rows name the affected paths, advisory subject and upstream fix commits.
# Check each changed implementation file against electron/electron@v45.8.2
# BUILD.gn and chromium_src/BUILD.gn, then cross-check FILE records in all
# three SHA256-verified symbols archives. Electron includes parts of chrome/browser.
# Electron links webapps_client, a separate GN target from the browser source
# set that builds WebAppUrlLoader and the Chrome installer that uses it.
# The vpython fix changes only the build environment's Brotli wheel pin.
# None of the three prebuilt runtime archives ships that Python environment.
def scoped:
  . == "chrome/browser" or . == "remoting" or . == "ios" or . == "components/autofill/ios" or
  . == "chrome/browser/web_applications + components/webapps/browser/web_contents" or
  . == "vpython.toml + vpython.toml.uv.lock";

def validEvidence:
  (.key | test("^CVE-[0-9]{4}-[0-9]{4,}$")) and
  (.value | type == "array" and length >= 3 and
    (.[0] | test("^[0-9]{8,9}$")) and (.[1] | test("^[0-9]+([.][0-9]+){3}$")) and
    ((length == 3 and (.[2] | mobile)) or
     (length >= 5 and (.[2] | scoped) and (.[3] | type == "string" and length > 0) and
      all(.[4:][]; test("^[a-f0-9]{12}$"))) or
     all(.[2:][]; test("^(chromium|v8|angle|dawn|ffmpeg|icu|libvpx|pdfium|skia|webrtc)/(patch/)?[a-f0-9]{12}=[a-f0-9]{12}$"))));

# Chromium pins PDFium 8b21800ddb53. Its third_party/libopenjpeg/README.pdfium
# pins OpenJPEG 2.5.4 (6c4a29b00211), a descendant of r2997 (2d24b6000d56).
def fixedOpenJpeg:
  .id == "CVE-2015-1239" and (exploited | not) and .fix.versions == [] and
  .description == "Double free vulnerability in the j2k_read_ppm_v3 function in OpenJPEG before r2997, as used in PDFium in Google Chrome, allows remote attackers to cause a denial of service (process crash) via a crafted PDF." and
  (.urls | sort) == [
    "https://bugs.chromium.org/p/chromium/issues/detail?id=430891",
    "https://bugs.chromium.org/p/chromium/issues/detail?id=457493",
    "https://lists.debian.org/debian-lts-announce/2018/07/msg00025.html"
  ];

# Google Chrome is a proxy for Electron's embedded Chromium. A product-version
# match alone cannot establish which browser features or patches Electron has.
def chromeProxy:
  .artifact.name == "chrome" and .artifact.version == $chrome and
  .artifact.cpes == ["cpe:2.3:a:google:chrome:" + $chrome + ":*:*:*:*:*:*:*"] and
  .vulnerability.namespace == "nvd:cpe";

def reviewedTargets:
  ($targets | length) == 1 and
  ($targets[0] | map([.platform, .arch, .key]) | sort) ==
    [["linux", "x64", "linux-x64"], ["mac", "arm64", "darwin-arm64"], ["win", "x64", "win32-x64"]];

def disposition:
  if $electron != "45.8.2" or $chrome != "156.0.8078.159" or $node != "24.24.0" or
     (chromeProxy | not) or (.vulnerability.urls | type != "array")
  then "review"
  else .vulnerability |
    $patches[0][.id] as $row |
    if fixedOpenJpeg then "fixed"
    elif $row == null or .fix.state != "fixed" or (.fix.versions | type != "array") or
         (.fix.versions | unique) != [$row[1]] or
         [.urls[] | select(startswith("https://issues.chromium.org/issues/"))] !=
         ["https://issues.chromium.org/issues/" + $row[0]] then "review"
    # A new KEV designation needs review, even for a previously scoped platform.
    elif exploited and (.id != "CVE-2026-125350" or any(.knownExploited[]; .cve != "CVE-2026-125350")) then "review"
    elif ($row[2] | mobile) then
      # The Chrome advisories literally say "on on Android" or "on on iOS".
      if (.description | type == "string" and
          (test("Windows|Linux|Mac|desktop|ChromeOS"; "i") | not) and
          contains(" in Google Chrome on on " + $row[2] + " prior to " + $row[1] + " allowed "))
      then "excluded" else "review" end
    elif ($row[2] | scoped) then
      if reviewedTargets and .severity == "Critical" and
         (.urls | length == 2 and any(.[]; startswith("https://chromereleases.googleblog.com/"))) and
         (.description | type == "string" and
          startswith($row[3] + " in Google Chrome prior to " + $row[1] + " allowed ") and
          (test("Electron|Windows|Linux|macOS|desktop|ChromeOS"; "i") | not))
      then "excluded" else "review" end
    else "fixed" end
  end;

select(($patches | length) == 1 and ($patches[0] | type == "object" and length > 0) and
  all($patches[0] | to_entries[]; validEvidence)) |
select(length == 1) | .[0] |
select(.descriptor.db.status.valid == true and (.matches | type == "array")) |
(.descriptor.db.status.built | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T")) | .[:10]) as $db |
select(all(.matches[];
  (.vulnerability.id | type == "string" and length > 0) and
  (.vulnerability.severity | type == "string" and length > 0) and
  (.vulnerability.knownExploited | . == null or type == "array"))) |
(.matches | group_by(disposition) | map({key: (.[0] | disposition), value: .}) | from_entries) as $groups |
($groups.review // []) |
# A critical Chrome rating sets the review priority. It does not establish
# that the pinned Electron build is affected. Keep KEV independent of scope.
def decision:
  (.vulnerability.severity | ascii_downcase) as $severity |
  if (.vulnerability | exploited) then "known"
  elif $severity == "critical" and chromeProxy then "unresolved"
  elif $severity == "low" or $severity == "negligible" then "review"
  elif ($severity == "medium" or $severity == "high") and chromeProxy then "review"
  else "block" end;
map({status: decision, id: .vulnerability.id}) |
([length, (map(select(.status == "known")) | length),
  (map(select(.status == "block")) | length),
  ($groups.fixed | length), ($groups.excluded | length), $db,
  (map(select(.status == "unresolved")) | length)] | @tsv),
(if $ARGS.named.retain == "true" then
  {electron: $electron, chromium: $chrome, node: $node, database: $db,
   advisories: [ .[] | select(.status != "review") |
     select(.id | test("^CVE-[0-9]{4}-[0-9]{4,12}$")) ] | unique} | @json
 else empty end)
