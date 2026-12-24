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
NodeTest.test("source review cannot override an exploited, high, critical or unknown alias", () => {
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
  NodeAssert.strict.equal(findings(data, kev, [], time)[0].status, "review");
  for (const severity of ["HIGH", "CRITICAL", "UNKNOWN"]) {
    const bridge = { ...advisory, aliases: [...advisory.aliases, "CVE-2026-22222"] };
    const other = { id: "CVE-2026-22222", database_specific: { severity } };
    const rows = findings(report(pkg, [medium, other, bridge]), kev, [exception], time);
    NodeAssert.strict.equal(rows.length, 1);
    NodeAssert.strict.equal(rows[0].status, "blocked");
    NodeAssert.strict.equal(rows[0].summary.startsWith("critical "), severity === "CRITICAL");
  }
  NodeAssert.strict.equal(findings(data, kev, [exception], time)[0].status, "review");
  NodeAssert.strict.throws(() => findings(data, kev, [exception], Date.parse("2030-01-01")));
  NodeAssert.strict.throws(() =>
    findings(data, kev, [{ ...exception, expires: "2027-02-31" }], time),
  );
  NodeAssert.strict.equal(
    findings(data, kev, [{ ...exception, version: "1.2.4" }], time)[0].summary.includes(
      "exception",
    ),
    false,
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
  const scan = (
    matches,
    electron = "45.8.2",
    node = "24.24.0",
    targets = "../../t4-desktop-targets.json",
  ) =>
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
        "targets",
        targets,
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
  NodeAssert.strict.equal(scan(verified), "0\t0\t0\t3\t1\t2026-12-22\t0");
  NodeAssert.strict.equal(scan(verified, "45.8.3"), "4\t1\t0\t0\t0\t2026-12-22\t0");
  NodeAssert.strict.equal(scan(verified, "45.8.2", "24.25.0"), "4\t1\t0\t0\t0\t2026-12-22\t0");
  const scoped = {
    ...backport,
    id: "CVE-2026-121077",
    severity: "Critical",
    urls: [
      "https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop.html",
      "https://issues.chromium.org/issues/570026368",
    ],
    description:
      "Use after free in Mobile in Google Chrome prior to 157.0.8103.38 allowed an attacker to execute code.",
  };
  const excluded = [{ artifact, vulnerability: scoped }];
  NodeAssert.strict.equal(scan(excluded), "0\t0\t0\t0\t1\t2026-12-22\t0");
  NodeAssert.strict.equal(
    scan(excluded, "45.8.2", "24.24.0", NodeOS.devNull),
    "1\t0\t0\t0\t0\t2026-12-22\t1",
  );
  NodeAssert.strict.equal(
    scan([
      {
        artifact,
        vulnerability: { ...scoped, description: scoped.description + " Also affects Electron." },
      },
      {
        artifact,
        vulnerability: { ...scoped, description: scoped.description.replace("Mobile", "Network") },
      },
      { artifact, vulnerability: { ...scoped, knownExploited: [{ cve: scoped.id }] } },
      { artifact, vulnerability: { ...scoped, urls: scoped.urls.slice(1) } },
    ]),
    "4\t1\t0\t0\t0\t2026-12-22\t3",
  );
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
    "12\t4\t2\t0\t0\t2026-12-22\t0",
  );
  const high = { ...backport, id: "CVE-2026-99999", severity: "High" };
  NodeAssert.strict.equal(
    scan([{ artifact, vulnerability: high }]),
    "1\t0\t0\t0\t0\t2026-12-22\t0",
  );
  NodeAssert.strict.equal(
    scan([
      { artifact: { ...artifact, name: "electron" }, vulnerability: high },
      { artifact: { ...artifact, name: "node.js" }, vulnerability: high },
      { artifact, vulnerability: { ...high, severity: "Critical" } },
      {
        artifact: { ...artifact, name: "electron" },
        vulnerability: { ...high, severity: "Critical" },
      },
      {
        artifact,
        vulnerability: { ...high, severity: "Critical", knownExploited: [{ cve: high.id }] },
      },
      { artifact, vulnerability: { ...high, severity: "Unknown" } },
      { artifact, vulnerability: { ...high, severity: "Low", knownExploited: [{ cve: high.id }] } },
    ]),
    "7\t2\t4\t0\t0\t2026-12-22\t1",
  );
  NodeAssert.strict.throws(() => scan(null));
  NodeAssert.strict.throws(() =>
    scan([{ artifact, vulnerability: { ...backport, severity: null } }]),
  );
});

NodeTest.test(
  "CodeQL checks both rule locations and fails closed on incomplete evidence",
  async (t) => {
    const root = await NodeFSP.mkdtemp(NodePath.join(NodeOS.tmpdir(), "t4-codeql-"));
    t.after(() => NodeFSP.rm(root, { recursive: true, force: true }));
    await NodeFSP.mkdir(NodePath.join(root, "results"));
    const rule = (score) => ({
      id: "test",
      properties: { tags: ["security"], "security-severity": score },
    });
    const check = async (
      expected,
      rules,
      {
        extension = false,
        level = "warning",
        success = true,
        retain = false,
        results = [{ ruleId: "test", level }],
      } = {},
    ) => {
      const run = {
        tool: {
          driver: { name: "CodeQL", rules: extension ? [] : rules },
          extensions: extension ? [{ rules }] : [],
        },
        invocations: [{ executionSuccessful: success }],
        results,
      };
      await NodeFSP.writeFile(
        NodePath.join(root, "results", "test.sarif"),
        JSON.stringify({ runs: [run] }),
      );
      const result = NodeChildProcess.spawnSync("bash", ["t4-codeql.sh"], {
        cwd: new URL("./", import.meta.url),
        env: {
          ...process.env,
          LANGUAGE: "javascript-typescript",
          COMPLETE: "success",
          T4_RETAIN: String(retain),
          GITHUB_SHA: "a".repeat(40),
          GITHUB_RUN_ID: "123",
          GITHUB_RUN_ATTEMPT: "1",
          RUNNER_TEMP: root,
        },
        encoding: "utf8",
      });
      NodeAssert.strict.equal(
        JSON.parse(result.stdout.slice("T4_EVIDENCE ".length)).status,
        expected,
      );
      NodeAssert.strict.equal(result.status === 0, expected === "pass" || expected === "review");
      NodeAssert.doesNotMatch(result.stdout + result.stderr, /private-rule|private-message/);
    };
    await check("pass", [], { results: [] });
    await check("review", [rule("6.9")]);
    await check("review", [{ id: "test", properties: { tags: ["maintainability"] } }]);
    await check("blocked", [rule(7)], { extension: true });
    await check("blocked", [rule("9.8")]);
    await check("blocked", [rule("3.0")], { level: "error" });
    for (const id of ["test/secret", "test/invalid-integrity"]) {
      await check("blocked", [{ ...rule("3.0"), id }], { results: [{ ruleId: id }] });
    }
    await check("error", []);
    await check("error", [rule(undefined)]);
    await check("error", [rule("invalid")]);
    await check("error", [rule("10.1")]);
    await check("error", [rule(1)], { success: false });
    const sealed = NodePath.join(root, "t4-codeql-javascript-typescript.cms");
    await NodeAssert.rejects(NodeFSP.stat(sealed), { code: "ENOENT" });
    const id = "test/private-rule";
    await check("blocked", [{ ...rule(8), id }], {
      retain: true,
      results: [{ ruleId: id, message: { text: "private-message" } }],
    });
    const ciphertext = await NodeFSP.readFile(sealed);
    NodeAssert.ok(ciphertext.length > 0);
    NodeAssert.strict.equal(ciphertext.includes(id), false);
    NodeAssert.strict.equal(ciphertext.includes("private-message"), false);
  },
);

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
