// Runs before installation. Only public advisory identifiers and package coordinates
// may cross the boundary from raw scanner reports into Actions logs.
import * as NodeFS from "node:fs";
import * as NodeURL from "node:url";

export const advisoryId = /^(CVE|GHSA|RUSTSEC)-[A-Za-z0-9-]{1,48}$/;
const release = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

export function patch(old, next) {
  const a = release.exec(old);
  const b = release.exec(next);
  return !!(a && b && a[1] === b[1] && a[2] === b[2] && BigInt(a[3]) < BigInt(b[3]));
}

export function evidence(tool, status, summary) {
  console.log("T4_EVIDENCE " + JSON.stringify({ schema: 1, tool, status, summary }));
}

export function packages(report) {
  if (!Array.isArray(report.results) || !report.results.length) throw new Error("Missing scan");
  return report.results.flatMap(({ packages }) => {
    if (!Array.isArray(packages) || !packages.length) throw new Error("Empty inventory");
    for (const entry of packages) {
      const p = entry.package;
      if (
        !p?.name?.trim() ||
        !p.version?.trim() ||
        !["npm", "crates.io"].includes(p.ecosystem) ||
        (entry.vulnerabilities !== undefined && !Array.isArray(entry.vulnerabilities))
      )
        throw new Error("Invalid inventory");
    }
    return packages;
  });
}

export function findings(report, catalog, reviews, now = Date.now()) {
  const kev = new Set(catalog.vulnerabilities.map((v) => v.cveID));
  if (
    !kev.size ||
    kev.size !== catalog.count ||
    kev.size !== catalog.vulnerabilities.length ||
    [...kev].some((id) => !/^CVE-\d{4}-\d{4,}$/.test(id)) ||
    !Number.isFinite(Date.parse(catalog.dateReleased))
  )
    throw new Error("Missing KEV catalog");
  const approved = reviews.map((r) => {
    if (
      !r.package?.trim() ||
      !r.version?.trim() ||
      !["npm", "crates.io"].includes(r.ecosystem) ||
      !advisoryId.test(r.advisory) ||
      !r.owner?.trim() ||
      !r.reason?.trim() ||
      !/^\d{4}-\d{2}-\d{2}$/.test(r.expires) ||
      !Number.isFinite(Date.parse(r.expires)) ||
      new Date(r.expires).toISOString().slice(0, 10) !== r.expires ||
      Date.parse(r.expires) <= now
    )
      throw new Error("Invalid or expired exception");
    return r;
  });
  const groups = [];
  for (const entry of packages(report)) {
    const { name, version, ecosystem } = entry.package;
    for (const v of entry.vulnerabilities ?? []) {
      const ids = new Set([v.id, ...(v.aliases ?? [])].filter((x) => advisoryId.test(x)));
      if (
        !ids.size ||
        !/^(?:@[\w.-]+\/)?[\w.-]+$/.test(name) ||
        !/^[\w.+-]+$/.test(version) ||
        !["npm", "crates.io"].includes(ecosystem)
      )
        throw new Error("Unrecognized advisory");
      const group = {
        name,
        version,
        ecosystem,
        ids,
        fixes: new Set(),
        critical: v.database_specific?.severity === "CRITICAL",
        reviewOnly:
          ["LOW", "MODERATE", "MEDIUM"].includes(v.database_specific?.severity) ||
          (!v.database_specific?.severity &&
            v.affected?.some(
              (a) =>
                a.package?.name === name &&
                a.package.ecosystem === ecosystem &&
                a.database_specific?.informational === "unmaintained",
            ) === true),
      };
      for (const a of v.affected ?? []) {
        if (a.package?.name !== name || a.package.ecosystem !== ecosystem) continue;
        for (const range of a.ranges ?? [])
          for (const event of range.events ?? []) {
            if (event.fixed && patch(version, event.fixed)) group.fixes.add(event.fixed);
          }
      }
      // Merge alias bridges as well as repeated matches across lockfiles.
      for (let i = groups.length - 1; i >= 0; i--) {
        const g = groups[i];
        if (
          g.name !== name ||
          g.version !== version ||
          g.ecosystem !== ecosystem ||
          ![...g.ids].some((id) => ids.has(id))
        )
          continue;
        for (const id of g.ids) ids.add(id);
        for (const fix of g.fixes) group.fixes.add(fix);
        group.critical ||= g.critical;
        group.reviewOnly &&= g.reviewOnly;
        groups.splice(i, 1);
      }
      groups.push(group);
    }
  }
  return groups.map(({ name, version, ecosystem, ids, fixes, reviewOnly, critical }) => {
    const exploited = [...ids].some((id) => kev.has(id));
    const exception = approved.find(
      (r) =>
        r.ecosystem === ecosystem &&
        r.package === name &&
        r.version === version &&
        ids.has(r.advisory),
    );
    const status = exploited || !reviewOnly ? "blocked" : "review";
    const next = [...fixes].sort((a, b) => a.localeCompare(b, "en", { numeric: true })).at(-1);
    const decision = exploited
      ? "KEV"
      : exception && reviewOnly
        ? "exception expires " + exception.expires
        : "";
    return {
      status,
      summary: [
        critical ? "critical" : "",
        ecosystem,
        name,
        version,
        [...ids].sort().join(" "),
        decision,
        next ? "check patch " + next : "manual triage",
      ]
        .filter(Boolean)
        .join(" "),
    };
  });
}

if (process.argv[1] && import.meta.url === NodeURL.pathToFileURL(process.argv[1]).href) {
  const [report, catalog, reviews] = process.argv
    .slice(2)
    .map((file) => JSON.parse(NodeFS.readFileSync(file, "utf8")));
  const rows = findings(report, catalog, reviews);
  for (const { status, summary } of rows) evidence("advisory", status, summary);
  if (rows.some((r) => r.status === "blocked")) process.exitCode = 1;
}
