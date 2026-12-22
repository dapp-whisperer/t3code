import * as NodeAssert from "node:assert";
import * as NodeChildProcess from "node:child_process";
import * as NodeTest from "node:test";
import { findings } from "./t4-policy.mjs";
import { changedFile, identify, validateRefs, verifyLock } from "./t4-repair.mjs";

const pkg = { name: "example", ecosystem: "npm", version: "1.2.3" };
const advisory = {
  id: "GHSA-abcd-efgh-ijkl",
  aliases: ["CVE-2026-12345"],
  database_specific: { severity: "LOW" },
  affected: [{ package: pkg, ranges: [{ events: [{ fixed: "1.2.4" }] }] }],
};
const report = (p, vulnerabilities = []) => ({
  results: [{ packages: [{ package: p, vulnerabilities }] }],
});
const base = report(pkg, [advisory]);
const fixed = report({ ...pkg, version: "1.2.4" });
const kev = {
  count: 1,
  dateReleased: "2026-12-21",
  vulnerabilities: [{ cveID: "CVE-2026-11111" }],
};
const repo = { full_name: "dapp-whisperer/t3code" };
const pr = {
  user: { login: "dependabot[bot]", id: 49699333 },
  state: "open",
  base: { sha: "a", ref: "fork", repo },
  head: { sha: "b", ref: "dependabot/npm_and_yarn/example", repo },
  merge_commit_sha: "c",
};

NodeTest.test("patch proof binds identity, exact refs, registry bytes and one lock", () => {
  validateRefs(pr, "a", "b", "c");
  for (const args of [
    ["new", "b", "c"],
    ["a", "new", "c"],
    ["a", "b", "new"],
  ])
    NodeAssert.strict.throws(() => validateRefs(pr, ...args));
  NodeAssert.strict.throws(() =>
    validateRefs({ ...pr, user: { ...pr.user, id: 7 } }, "a", "b", "c"),
  );
  NodeAssert.strict.throws(() => changedFile("pnpm-lock.yaml\0.github/workflows/t4-desktop.yml\0"));
  NodeAssert.strict.throws(() => changedFile(".repos/test/pnpm-lock.yaml\0"));
  NodeAssert.strict.equal(changedFile("pnpm-lock.yaml\0"), "pnpm-lock.yaml");
  const update = identify(base, fixed);
  const digest = (x) => "sha512-" + x.repeat(86) + "==";
  const lock = (v, x) =>
    "packages:\n  example@" +
    v +
    ":\n    resolution: {integrity: " +
    digest(x) +
    "}\nsnapshots:\n  example@" +
    v +
    ":\n      example: " +
    v +
    "\n";
  const before = lock("1.2.3", "a");
  const after = lock("1.2.4", "b");
  verifyLock(before, after, update, digest("b"));
  NodeAssert.strict.throws(() => verifyLock(before, after, update, digest("c")));
  NodeAssert.strict.throws(() =>
    verifyLock(before, after + "      other: 2.0.0\n", update, digest("b")),
  );
});
NodeTest.test(
  "missing findings, Electron, minors, partial scans and residual advisories need review",
  () => {
    NodeAssert.strict.throws(() => identify(report(pkg), fixed));
    NodeAssert.strict.throws(() => identify(base, report({ ...pkg, version: "1.3.0" })));
    NodeAssert.strict.throws(() =>
      identify(base, report({ ...pkg, version: "1.2.4" }, [advisory])),
    );
    NodeAssert.strict.throws(() => identify(base, { results: [] }));
    NodeAssert.strict.throws(() =>
      identify(
        report({ ...pkg, name: "electron" }, [advisory]),
        report({ ...pkg, version: "1.2.4", name: "electron" }),
      ),
    );
    NodeAssert.strict.throws(() => findings(base, {}, []));
    NodeAssert.strict.throws(() => findings({}, kev, []));
    NodeAssert.strict.throws(() => findings(report({}), kev, []));
    NodeAssert.strict.throws(() => findings(report(pkg, null), kev, []));
    NodeAssert.strict.throws(() => findings(base, { ...kev, vulnerabilities: [{}] }, []));
  },
);
NodeTest.test("an exploited low severity alias blocks despite a time-limited exception", () => {
  const exception = {
    ...pkg,
    package: pkg.name,
    advisory: advisory.id,
    expires: "2030-01-01",
    reason: "reviewed",
    owner: "maintainer",
  };
  const time = Date.parse("2026-12-22");
  const medium = { ...advisory, database_specific: { severity: "MODERATE" } };
  const data = report(pkg, [medium, { ...advisory, id: advisory.aliases[0], aliases: [] }]);
  NodeAssert.strict.equal(findings(data, kev, [], time).length, 1);
  NodeAssert.strict.equal(findings(data, kev, [], time)[0].status, "blocked");
  NodeAssert.strict.equal(findings(data, kev, [exception], time)[0].status, "review");
  NodeAssert.strict.throws(() => findings(data, kev, [exception], Date.parse("2030-01-01")));
  NodeAssert.strict.throws(() =>
    findings(data, kev, [{ ...exception, expires: "2027-02-31" }], time),
  );
  NodeAssert.strict.equal(
    findings(data, kev, [{ ...exception, version: "1.2.4" }], time)[0].status,
    "blocked",
  );
  const unrelated = {
    package: { ...pkg, name: "other" },
    database_specific: { informational: "unmaintained" },
  };
  const unknown = { ...advisory, database_specific: {}, affected: [unrelated] };
  NodeAssert.strict.equal(findings(report(pkg, [unknown]), kev, [])[0].status, "blocked");
  NodeAssert.strict.equal(
    findings(
      base,
      { ...kev, vulnerabilities: [{ cveID: advisory.aliases[0] }] },
      [exception],
      time,
    )[0].status,
    "blocked",
  );
});

NodeTest.test("Electron patch evidence applies only to the reviewed runtime, CPE and issue", () => {
  const chrome = "156.0.8078.159";
  const artifact = {
    name: "chrome",
    version: chrome,
    cpes: [`cpe:2.3:a:google:chrome:${chrome}:*:*:*:*:*:*:*`],
  };
  const backport = {
    namespace: "nvd:cpe",
    severity: "Medium",
    id: "CVE-2026-121038",
    urls: ["https://issues.chromium.org/issues/568903801"],
  };
  const exploited = {
    ...backport,
    id: "CVE-2026-125350",
    urls: ["https://issues.chromium.org/issues/582442907"],
    knownExploited: [{ cve: "CVE-2026-125350" }],
  };
  const scan = (matches, electron = "45.8.2", node = "24.24.0") =>
    NodeChildProcess.execFileSync(
      "jq",
      [
        "-ser",
        "--arg",
        "electron",
        electron,
        "--arg",
        "chrome",
        chrome,
        "--arg",
        "node",
        node,
        "--slurpfile",
        "patches",
        "electron-45.8.2.json",
        "-f",
        "electron.jq",
      ],
      {
        cwd: new URL("../actions/t4-source/", import.meta.url),
        input: JSON.stringify({
          descriptor: { db: { status: { valid: true, built: "2026-12-22T06:20:55Z" } } },
          matches,
        }),
        encoding: "utf8",
      },
    ).trim();
  const verified = [
    { artifact, vulnerability: backport },
    { artifact, vulnerability: exploited },
  ];
  NodeAssert.strict.equal(scan(verified), "0\t0\t0\t2\t2026-12-22");
  NodeAssert.strict.equal(scan(verified, "45.8.3"), "2\t1\t2\t0\t2026-12-22");
  NodeAssert.strict.equal(scan(verified, "45.8.2", "24.25.0"), "2\t1\t2\t0\t2026-12-22");
  NodeAssert.strict.equal(
    scan([
      { artifact: { ...artifact, cpes: [] }, vulnerability: backport },
      { artifact, vulnerability: { ...backport, namespace: "github:npm" } },
      { artifact, vulnerability: { ...backport, knownExploited: [{ cve: backport.id }] } },
      { artifact, vulnerability: { ...exploited, urls: backport.urls } },
      { artifact, vulnerability: { ...exploited, knownExploited: [{ cve: backport.id }] } },
      { artifact, vulnerability: { ...backport, urls: [...backport.urls, ...exploited.urls] } },
      { artifact, vulnerability: { ...backport, id: "CVE-2026-99999", severity: "Low" } },
    ]),
    "7\t3\t6\t0\t2026-12-22",
  );
  NodeAssert.strict.throws(() => scan(null));
  NodeAssert.strict.throws(() =>
    scan([{ artifact, vulnerability: { ...backport, severity: null } }]),
  );
});
