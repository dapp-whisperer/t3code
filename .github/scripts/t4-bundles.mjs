// Compare shipped JavaScript with the same build's module graph without loading it.
import * as NodeCrypto from "node:crypto";
import * as NodeFSP from "node:fs/promises";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";

const digest = (data) => NodeCrypto.createHash("sha256").update(data).digest("hex");

async function entries(root) {
  if (!(await NodeFSP.lstat(root)).isDirectory()) throw new Error("Expected directory");
  return NodeFSP.readdir(root, { withFileTypes: true });
}

async function readInventory(inventory, surfaces, webOnly = false) {
  const pending = new Map(surfaces.map((surface) => [surface, new Map()]));
  const packages = [];
  const attributed = new Set();
  for (const file of await entries(inventory)) {
    if (!file.isFile()) throw new Error("Expected inventory file");
    const bytes = await NodeFSP.readFile(NodePath.join(inventory, file.name));
    if (file.name !== digest(bytes) + ".json") throw new Error("Mismatched inventory record");
    const record = JSON.parse(bytes.toString("utf8"));
    const chunks = pending.get(record.surface);
    if (
      !chunks ||
      !Array.isArray(record.files) ||
      !record.files.length ||
      !Array.isArray(record.packages)
    )
      throw new Error("Invalid bundle inventory");
    for (const { path: name, sha256: hash } of record.files) {
      if (
        typeof name !== "string" ||
        !/\.[cm]?js$/i.test(name) ||
        typeof hash !== "string" ||
        !/^[a-f0-9]{64}$/.test(hash) ||
        (chunks.has(name) && chunks.get(name) !== hash)
      )
        throw new Error("Invalid chunk");
      chunks.set(name, hash);
    }
    if (record.packages.length) attributed.add(record.surface);
    if (!webOnly || record.surface === "web" || record.surface === "worker")
      packages.push(...record.packages);
  }
  for (const [surface, files] of pending) {
    if (!files.size || !attributed.has(surface)) throw new Error("Missing bundle inventory");
  }
  return { pending, packages };
}

async function verifyTree(root, files, skipClient = false) {
  const remaining = new Map(files);
  async function visit(dir, prefix) {
    for (const entry of await entries(dir)) {
      if (skipClient && !prefix && entry.name === "client") continue;
      const path = NodePath.join(dir, entry.name);
      const name = prefix + entry.name;
      if (entry.isDirectory()) await visit(path, name + "/");
      else if (!entry.isFile()) throw new Error("Unexpected entry in bundle");
      else if (/\.[cm]?js$/i.test(name)) {
        if (remaining.get(name) !== digest(await NodeFSP.readFile(path)))
          throw new Error("Unattributed JavaScript in package");
        remaining.delete(name);
      }
    }
  }
  await visit(root, "");
  if (remaining.size) throw new Error("Package is missing an inventoried chunk");
}

async function verifyClient(client, pending) {
  const web = new Map(pending.get("web"));
  for (const [name, hash] of pending.get("worker")) {
    if (web.has(name) && web.get(name) !== hash) throw new Error("Conflicting worker digest");
    web.set(name, hash);
  }
  await verifyTree(client, web);
}

export async function verifyCli(inventory, executable, webInventory) {
  const { pending, packages } = await readInventory(NodePath.join(inventory, "records"), [
    "cli",
    "bootstrap",
  ]);
  const chunks = NodePath.join(inventory, "chunks");
  if (!(await NodeFSP.lstat(executable)).isFile()) throw new Error("Missing CLI executable");
  const binary = await NodeFSP.readFile(executable);
  const expected = new Set([...pending.get("cli").values(), ...pending.get("bootstrap").values()]);
  for (const file of await entries(chunks)) {
    if (!file.isFile() || !expected.delete(file.name)) throw new Error("Unexpected CLI chunk");
    const bytes = await NodeFSP.readFile(NodePath.join(chunks, file.name));
    if (!bytes.length || digest(bytes) !== file.name || !binary.includes(bytes))
      throw new Error("CLI executable does not contain the inventoried JavaScript");
  }
  if (expected.size) throw new Error("Missing CLI chunk");
  const web = await readInventory(webInventory, ["desktop", "server", "web", "worker"], true);
  await verifyClient(NodePath.join(NodePath.dirname(executable), "client"), web.pending);
  return packages.concat(web.packages);
}

export async function verifyBundles(inventory, desktop, server) {
  const { pending, packages } = await readInventory(inventory, [
    "desktop",
    "server",
    "web",
    "worker",
  ]);
  await verifyTree(desktop, pending.get("desktop"));
  await verifyTree(server, pending.get("server"), true);
  await verifyClient(NodePath.join(server, "client"), pending);
  return packages;
}

if (process.argv[1] === NodeURL.fileURLToPath(import.meta.url)) {
  const [, , ...args] = process.argv;
  const packages =
    args[0] === "--cli" ? await verifyCli(...args.slice(1)) : await verifyBundles(...args);
  process.stdout.write(JSON.stringify(packages));
}
