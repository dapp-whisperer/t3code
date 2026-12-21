import * as NodeAssert from "node:assert";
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
