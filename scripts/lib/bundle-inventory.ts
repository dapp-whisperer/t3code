// oxlint-disable effecttsgo/node-builtin-import -- Rolldown runs this hook outside an Effect runtime.
import * as NodeCrypto from "node:crypto";
import * as NodeFSP from "node:fs/promises";
import * as NodePath from "node:path";
import * as NodeURL from "node:url";

import type { Rolldown } from "vite-plus/pack";

type Surface = "desktop" | "server" | "web" | "worker" | "cli" | "bootstrap";

function packageDirectory(id: string): string | undefined {
  const source = id.replaceAll("\0", "").split(/[?#]/, 1)[0]!;
  const path = (source.startsWith("file:") ? NodeURL.fileURLToPath(source) : source)
    .replaceAll("\\", "/")
    .replace(/^\/@fs\//, "");
  const marker = "/node_modules/";
  const index = path.lastIndexOf(marker);
  if (index === -1) {
    if (path.startsWith("node_modules/")) throw new Error("Unresolved bundled dependency");
    return undefined;
  }
  const start = index + marker.length;
  const name = path
    .slice(start)
    .split("/", path[start] === "@" ? 2 : 1)
    .join("/");
  if (
    !NodePath.isAbsolute(path) ||
    !/^(@[\w.-]+\/)?[\w.-]+$/.test(name) ||
    name === "." ||
    name === ".." ||
    name === ".pnpm"
  )
    throw new Error("Invalid package directory in bundle");
  return path.slice(0, start) + name;
}

const digest = (bytes: string | Uint8Array) =>
  NodeCrypto.createHash("sha256").update(bytes).digest("hex");

// Only CI builds request an inventory. Worker bundles are generated in memory by Vite.
type WorkerRecord = {
  files: Record<string, string>;
  packages: Array<{ name: string; version: string }>;
};

export function webBundleInventory(directory: string | undefined) {
  const workers: WorkerRecord[] = [];
  return {
    web: bundleInventory("web", directory, workers),
    worker: () => bundleInventory("worker", directory, workers),
  };
}

export function bundleInventory(
  surface: Surface,
  directory: string | undefined,
  workers: WorkerRecord[] = [],
) {
  if (!directory) return [];
  const embedded = surface === "cli" || surface === "bootstrap";
  const records = embedded ? NodePath.join(directory, "records") : directory;
  const save = async (surface: Surface, { files, packages }: WorkerRecord) => {
    // Keep paths separate from hashes. A path containing "token" used as a key looks like a credential.
    const record = JSON.stringify({
      surface,
      files: Object.entries(files).map(([path, sha256]) => ({ sha256, path })),
      packages,
    });
    await NodeFSP.mkdir(records, { recursive: true });
    await NodeFSP.writeFile(NodePath.join(records, digest(record) + ".json"), record);
  };
  const recordBundle = async (options: { dir?: string }, bundle: Rolldown.OutputBundle) => {
    const roots = new Set<string>();
    const files: Record<string, string> = {};
    for (const output of Object.values(bundle)) {
      if (output.type === "asset") {
        // Vite copies ?url imports such as PDF.js workers without creating a chunk.
        if (!/\.[cm]?js$/i.test(output.fileName)) continue;
        for (const source of output.originalFileNames) {
          const root = packageDirectory(NodePath.resolve(source));
          if (!root) continue;
          roots.add(root);
          files[output.fileName] = digest(output.source);
        }
        continue;
      }
      const ids = output.moduleIds;
      // Rolldown can emit empty facade chunks that only re-export other chunks.
      if (!ids.length && !output.imports.length) throw new Error("Missing chunk module list");
      const bytes =
        surface === "worker"
          ? output.code
          : await NodeFSP.readFile(NodePath.resolve(options.dir!, output.fileName));
      const hash = digest(bytes);
      files[output.fileName] = hash;
      if (embedded) {
        // SEA embeds the source bytes. Retain them only in runner temp until the archive scan.
        const chunks = NodePath.join(directory, "chunks");
        await NodeFSP.mkdir(chunks, { recursive: true });
        await NodeFSP.writeFile(NodePath.join(chunks, hash), bytes);
      }
      for (const id of ids) {
        const root = packageDirectory(id);
        if (root) roots.add(root);
      }
    }
    if (!Object.keys(files).length) return;
    const packages: Array<{ name: string; version: string }> = [];
    for (const root of [...roots].sort()) {
      const pkg: unknown = JSON.parse(
        await NodeFSP.readFile(NodePath.join(root, "package.json"), "utf8"),
      );
      if (
        !pkg ||
        typeof pkg !== "object" ||
        !("name" in pkg) ||
        typeof pkg.name !== "string" ||
        !("version" in pkg) ||
        typeof pkg.version !== "string"
      )
        throw new Error("Bundled dependency has no identity");
      if (
        !/^(@[\w.-]+\/)?[\w.-]+$/.test(pkg.name) ||
        !/^\d+\.\d+\.\d+([-+][\w.+-]+)?$/.test(pkg.version)
      )
        throw new Error("Invalid bundled dependency identity");
      packages.push({ name: pkg.name, version: pkg.version });
    }
    if (surface === "worker") {
      workers.push({ files, packages });
      return;
    }
    // Vite's parent build drops unreferenced workers before writing assets.
    for (const worker of workers) {
      const kept = Object.fromEntries(
        Object.entries(worker.files).filter(([name]) => Object.hasOwn(bundle, name)),
      );
      if (Object.keys(kept).length)
        await save("worker", { files: kept, packages: worker.packages });
    }
    await save(surface, { files, packages });
  };
  return [
    {
      name: "t4:bundle-inventory",
      ...(surface === "worker" ? { generateBundle: recordBundle } : { writeBundle: recordBundle }),
    },
  ];
}
