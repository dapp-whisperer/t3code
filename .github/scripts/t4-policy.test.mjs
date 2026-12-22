import * as NodeAssert from "node:assert";
import * as NodeChildProcess from "node:child_process";
import * as NodeCrypto from "node:crypto";
import * as NodeFSP from "node:fs/promises";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeTest from "node:test";
import { verifyBundles, verifyCli } from "./t4-bundles.mjs";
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
    fix: { state: "fixed", versions: ["157.0.8103.38"] },
    urls: ["https://issues.chromium.org/issues/568903801"],
  };
  const exploited = {
    ...backport,
    id: "CVE-2026-125350",
    fix: { state: "fixed", versions: ["157.0.8103.50"] },
    urls: ["https://issues.chromium.org/issues/582442907"],
    knownExploited: [{ cve: "CVE-2026-125350" }],
  };
  const chromium = {
    ...backport,
    id: "CVE-2026-121102",
    urls: ["https://issues.chromium.org/issues/40059500"],
  };
  const android = {
    ...backport,
    id: "CVE-2026-147913",
    fix: { state: "fixed", versions: ["159.0.8154.58"] },
    urls: ["https://issues.chromium.org/issues/577360319"],
    description:
      "Use after free in ANGLE in Google Chrome on on Android prior to 159.0.8154.58 allowed a remote attacker to execute code.",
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
  const verified = [backport, exploited, chromium, android].map((vulnerability) => ({
    artifact,
    vulnerability,
  }));
  NodeAssert.strict.equal(scan(verified), "0\t0\t0\t3\t1\t2026-12-22");
  NodeAssert.strict.equal(scan(verified, "45.8.3"), "4\t1\t4\t0\t0\t2026-12-22");
  NodeAssert.strict.equal(scan(verified, "45.8.2", "24.25.0"), "4\t1\t4\t0\t0\t2026-12-22");
  NodeAssert.strict.equal(
    scan([
      { artifact: { ...artifact, cpes: [] }, vulnerability: backport },
      { artifact, vulnerability: { ...backport, namespace: "github:npm" } },
      { artifact, vulnerability: { ...backport, knownExploited: [{ cve: backport.id }] } },
      { artifact, vulnerability: { ...exploited, urls: backport.urls } },
      { artifact, vulnerability: { ...exploited, knownExploited: [{ cve: backport.id }] } },
      { artifact, vulnerability: { ...backport, urls: [...backport.urls, ...exploited.urls] } },
      { artifact, vulnerability: { ...chromium, fix: exploited.fix } },
      {
        artifact,
        vulnerability: {
          ...backport,
          id: "CVE-2026-147873",
          fix: android.fix,
          urls: ["https://issues.chromium.org/issues/578048203"],
        },
      },
      { artifact, vulnerability: { ...android, knownExploited: [{ cve: android.id }] } },
      {
        artifact,
        vulnerability: {
          ...android,
          description: android.description.replace("Android", "Windows"),
        },
      },
      {
        artifact,
        vulnerability: { ...android, description: android.description + " Also affects Linux." },
      },
      { artifact, vulnerability: { ...backport, id: "CVE-2026-99999", severity: "Low" } },
    ]),
    "12\t4\t11\t0\t0\t2026-12-22",
  );
  NodeAssert.strict.throws(() => scan(null));
  NodeAssert.strict.throws(() =>
    scan([{ artifact, vulnerability: { ...backport, severity: null } }]),
  );
});

NodeTest.test("packaged scripts, workers and embedded CLI must match their build", async (t) => {
  const root = await NodeFSP.mkdtemp(NodePath.join(NodeOS.tmpdir(), "t4-bundles-"));
  t.after(() => NodeFSP.rm(root, { recursive: true, force: true }));
  const inventory = NodePath.join(root, "inventory");
  const desktop = NodePath.join(root, "desktop");
  const server = NodePath.join(root, "server");
  const client = NodePath.join(server, "client");
  const binary = NodePath.join(server, "t3");
  const hash = (bytes) => NodeCrypto.createHash("sha256").update(bytes).digest("hex");
  const verify = () => verifyBundles(inventory, desktop, server);
  const cli = () => verifyCli(root, binary, inventory);
  for (const dir of [
    inventory,
    desktop,
    server,
    client,
    NodePath.join(root, "chunks"),
    NodePath.join(root, "records"),
  ])
    await NodeFSP.mkdir(dir);
  for (const [surface, dir, file] of [
    ["desktop", desktop, "main.cjs"],
    ["server", server, "bin.mjs"],
    ["web", client, "client.js"],
    ["worker", client, "worker.js"],
    ["bootstrap", null, "bootstrap.mjs"],
    ["cli", null, "module.mjs"],
  ]) {
    const record = JSON.stringify({
      surface,
      files: [{ sha256: hash(surface), path: file }],
      packages: [pkg],
    });
    await NodeFSP.writeFile(
      NodePath.join(dir ? inventory : NodePath.join(root, "records"), hash(record) + ".json"),
      record,
    );
    await NodeFSP.writeFile(
      dir ? NodePath.join(dir, file) : NodePath.join(root, "chunks", hash(surface)),
      surface,
    );
  }
  await NodeFSP.writeFile(binary, "header\0bootstrap\0cli\0");
  NodeAssert.deepStrictEqual(await verify(), [pkg, pkg, pkg, pkg]);
  NodeAssert.deepStrictEqual(await cli(), [pkg, pkg, pkg, pkg]);
  await NodeFSP.writeFile(binary, "header\0bootstrap\0");
  await NodeAssert.rejects(cli, /does not contain/);
  await NodeFSP.writeFile(NodePath.join(client, "duplicate.js"), "web");
  await NodeAssert.rejects(verify, /Unattributed/);
  await NodeFSP.rm(NodePath.join(client, "duplicate.js"));
  await NodeFSP.writeFile(NodePath.join(client, "worker.js"), "different");
  await NodeAssert.rejects(verify, /Unattributed/);
  await NodeFSP.rm(NodePath.join(client, "worker.js"));
  await NodeAssert.rejects(verify, /missing an inventoried chunk/);
  await NodeFSP.writeFile(NodePath.join(inventory, "forged.json"), "{}");
  await NodeAssert.rejects(verify, /Mismatched inventory/);
});
