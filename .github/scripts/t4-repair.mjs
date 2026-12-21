// This bootstrap check runs from the PR base before installing any candidate dependency.
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";
import { advisoryId, evidence, packages, patch } from "./t4-policy.mjs";

function requireCheck(condition, reason) {
  if (!condition) throw new Error(reason);
}

export function validateRefs(pr, base, head, merge) {
  requireCheck(
    pr.user.id === 49699333 &&
      pr.user.login === "dependabot[bot]" &&
      pr.head.repo.full_name === "dapp-whisperer/t3code" &&
      pr.base.repo.full_name === pr.head.repo.full_name &&
      pr.base.ref === "fork" &&
      pr.head.ref.startsWith("dependabot/") &&
      pr.state === "open" &&
      !pr.draft,
    "Untrusted update",
  );
  requireCheck(
    pr.base.sha === base && pr.head.sha === head && pr.merge_commit_sha === merge,
    "Stale merge",
  );
}

const key = (p) => JSON.stringify([p.ecosystem, p.name, p.version]);
export function identify(before, after) {
  const from = packages(before);
  const to = packages(after);
  const diff = (a, b) => {
    const keys = new Set(b.map((x) => key(x.package)));
    return a.filter((x) => !keys.has(key(x.package)));
  };
  const removed = diff(from, to);
  const added = diff(to, from);
  requireCheck(removed.length === 1 && added.length === 1, "Dependency graph changed");
  const old = removed[0].package;
  const next = added[0].package;
  requireCheck(
    old.name === next.name &&
      old.ecosystem === next.ecosystem &&
      /^(?:@[a-z0-9_-]+\/)?[a-z0-9][a-z0-9_.-]*$/.test(old.name) &&
      !/(?:^|\/)electron(?:$|[-.])/.test(old.name) &&
      patch(old.version, next.version),
    "Manual update",
  );
  const advisories = removed[0].vulnerabilities;
  requireCheck(
    advisories?.length &&
      advisories.every(
        (v) =>
          advisoryId.test(v.id) &&
          v.affected?.some(
            (a) =>
              a.package?.name === old.name &&
              a.package.ecosystem === old.ecosystem &&
              !a.database_specific?.informational &&
              a.ranges?.some((r) =>
                r.events.some(
                  (e) =>
                    e.fixed === next.version ||
                    (patch(old.version, e.fixed) && patch(e.fixed, next.version)),
                ),
              ),
          ),
      ) &&
      !(added[0].vulnerabilities ?? []).length,
    "No verified security patch",
  );
  return { ...old, next: next.version, ids: advisories.map((v) => v.id) };
}

async function registry({ ecosystem, name, next }) {
  const get = async (url) => {
    const r = await fetch(url, { signal: AbortSignal.timeout(20000), redirect: "error" });
    requireCheck(r.ok, "Registry unavailable");
    return r;
  };
  if (ecosystem === "npm") {
    const meta = await (
      await get("https://registry.npmjs.org/" + encodeURIComponent(name) + "/" + next)
    ).json();
    requireCheck(
      meta.name === name &&
        meta.version === next &&
        !meta.deprecated &&
        !["preinstall", "install", "postinstall"].some((s) => meta.scripts?.[s]) &&
        /^sha512-[A-Za-z0-9+/]{86}==$/.test(meta.dist.integrity),
      "Unsupported registry package",
    );
    return meta.dist.integrity;
  }
  requireCheck(ecosystem === "crates.io" && /^[a-z0-9_-]+$/.test(name), "Unknown registry");
  const prefix =
    name.length < 3
      ? String(name.length)
      : name.length === 3
        ? "3/" + name[0]
        : name.slice(0, 2) + "/" + name.slice(2, 4);
  const index = await (await get("https://index.crates.io/" + prefix + "/" + name)).text();
  const row = index
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line))
    .find((r) => r.vers === next);
  requireCheck(
    row?.name === name && row.yanked === false && /^[a-f0-9]{64}$/.test(row.cksum),
    "Unknown crate",
  );
  return row.cksum;
}

// Reconstruct only simple substitutions from trusted bytes. New transitive edges,
// a reordered lockfile, peer variants or a manifest change need human review.
export function verifyLock(before, after, { name, version, next, ecosystem }, digest) {
  let expected;
  if (ecosystem === "crates.io") {
    const start =
      'name = "' +
      name +
      '"\nversion = "' +
      version +
      '"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "';
    const at = before.indexOf(start);
    requireCheck(at >= 0 && before.indexOf(start, at + 1) < 0, "Unknown crate entry");
    const checksum = at + start.length;
    requireCheck(/^[a-f0-9]{64}"\n/.test(before.slice(checksum)), "Missing checksum");
    expected =
      before.slice(0, at) +
      start.replace('"' + version + '"', '"' + next + '"') +
      digest +
      before.slice(checksum + 64);
    expected = expected.replaceAll(
      '\n "' + name + " " + version + '",',
      '\n "' + name + " " + next + '",',
    );
  } else {
    const label = (v) =>
      "  " + (name.startsWith("@") ? "'" + name + "@" + v + "'" : name + "@" + v) + ":";
    const prefix = label(version) + "\n    resolution: {integrity: ";
    const at = before.indexOf("\n" + prefix);
    requireCheck(at >= 0, "Non-registry resolution");
    const hash = at + 1 + prefix.length;
    const previous = before.slice(hash).match(/^sha512-[A-Za-z0-9+/]{86}==(?=\}\n)/);
    requireCheck(previous, "Missing integrity");
    expected = (before.slice(0, hash) + digest + before.slice(hash + previous[0].length))
      .split("\n")
      .map((line) => {
        if (line === label(version)) return label(next);
        const dep = name.startsWith("@") ? "'" + name + "'" : name;
        if (line === "      " + dep + ": " + version) return "      " + dep + ": " + next;
        return line;
      })
      .join("\n");
  }
  requireCheck(expected === after && expected !== before, "Unexpected edits");
}

const locks =
  /^(pnpm-lock\.yaml|native\/(?:resource-monitor|hyprland-snap-shot|kde-snap-shot|t4-rollouts)\/Cargo\.lock)$/;
export function changedFile(raw) {
  const [file, ...other] = raw.split("\0");
  requireCheck(
    other.length === 1 && other[0] === "" && locks.test(file),
    "Only one application lockfile is eligible",
  );
  return file;
}

function scan(dir, file, data) {
  const path = NodePath.join(dir, NodePath.basename(file));
  NodeFS.writeFileSync(path, data);
  const result = NodeChildProcess.spawnSync(
    "osv-scanner",
    ["scan", "source", "--format", "json", "--all-packages", "-L", path],
    { encoding: "utf8", maxBuffer: 32 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] },
  );
  requireCheck(result.status === 0 || result.status === 1, "Scanner unavailable");
  const report = JSON.parse(result.stdout);
  requireCheck(
    result.status === 0 || packages(report).some((x) => x.vulnerabilities?.length),
    "Missing findings",
  );
  return report;
}

export async function checkFiles(file, before, after) {
  const dir = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "t4-check-"));
  try {
    const update = identify(scan(dir, file, before), scan(dir, file, after));
    verifyLock(before, after, update, await registry(update));
    return update;
  } finally {
    NodeFS.rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === NodeURL.pathToFileURL(process.argv[1]).href) {
  try {
    const { BASE, HEAD, MERGE, PR_FILE } = process.env;
    validateRefs(JSON.parse(NodeFS.readFileSync(PR_FILE, "utf8")), BASE, HEAD, MERGE);
    if (process.argv[2] === "final") {
      evidence("repair", "review", "Checks passed. Manual merge required.");
    } else {
      const git = (...args) =>
        NodeChildProcess.execFileSync("git", args, {
          encoding: "utf8",
          maxBuffer: 8 * 1024 * 1024,
        });
      requireCheck(
        git("rev-parse", "HEAD").trim() === BASE &&
          git("show", "-s", "--format=%P", MERGE).trim() === BASE + " " + HEAD,
        "Unexpected merge parents",
      );
      const file = changedFile(git("diff", "--name-only", "-z", BASE, MERGE));
      for (const ref of [BASE, MERGE])
        requireCheck(git("ls-tree", ref, "--", file).startsWith("100644 blob "), "Unexpected mode");
      const u = await checkFiles(
        file,
        git("show", BASE + ":" + file),
        git("show", MERGE + ":" + file),
      );
      evidence("repair", "review", [file, u.name, u.version, "to", u.next, ...u.ids].join(" "));
    }
  } catch {
    evidence("repair", "blocked", "Patch proof unavailable or changes need manual review");
    process.exitCode = 1;
  }
}
