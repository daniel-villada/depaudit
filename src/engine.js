import path from 'node:path';
import { adapterById, detectLockfiles } from './adapters/index.js';
import { DiskCache } from './cache.js';
import { fetchVulnDetails, normalizeVuln, queryVulnIds } from './osv.js';
import { evaluate, SEVERITY_ORDER, STATUS } from './policy.js';
import { mapLimit, unique } from './util.js';

const STATUS_ORDER = Object.values(STATUS);

export async function runAudit({ target = '.', cooldownHours = 48, cacheDir, now = Date.now() }) {
  const warnings = [];
  const lockfiles = await detectLockfiles(target);
  const cache = new DiskCache(cacheDir);

  const byPurl = new Map();
  for (const { adapter, file } of lockfiles) {
    const source = path.basename(file);
    for (const p of await adapter.parseLockfile(file)) {
      if (!adapter.isValidName(p.name) || !adapter.isValidVersion(p.version)) {
        warnings.push(`${source}: entrada ignorada por nombre o versión no válidos (${p.name}@${p.version}).`);
        continue;
      }
      const purl = adapter.purl(p.name, p.version);
      const prev = byPurl.get(purl);
      if (prev) {
        prev.direct ||= p.direct;
        prev.dev &&= p.dev;
        if (!prev.sources.includes(source)) prev.sources.push(source);
        continue;
      }
      byPurl.set(purl, { ...p, purl, adapter, ecosystem: adapter.id, sources: [source] });
    }
  }
  const packages = [...byPurl.values()];

  const ids = await queryVulnIds(
    packages.map((p) => ({
      key: p.purl,
      ecosystem: p.adapter.OSV_ECOSYSTEM,
      name: p.name,
      version: p.version,
    })),
    cache,
    warnings,
  );
  const allIds = unique([...ids.values()].filter(Array.isArray).flat());
  const details = await fetchVulnDetails(allIds, cache, warnings);

  const metaKeys = unique(packages.map((p) => `${p.ecosystem}\u0000${p.name}`));
  const timesByKey = new Map();
  await mapLimit(metaKeys, 6, async (key) => {
    const [ecoId, name] = key.split('\u0000');
    timesByKey.set(key, await adapterById(ecoId).fetchPublishTimes(name, { cache, warnings }));
  });

  const findings = packages.map((p) => {
    const vulnIds = ids.get(p.purl);
    const failed = vulnIds === null || vulnIds === undefined;
    const times = timesByKey.get(`${p.ecosystem}\u0000${p.name}`) ?? null;
    const publishedAt = times?.get(p.adapter.versionKey(p.version)) ?? p.lockPublishedAt ?? null;
    const localWarnings = [];
    if (!publishedAt) localWarnings.push('Sin fecha de publicación: cooldown no evaluado.');
    if (failed) localWarnings.push('Consulta OSV fallida.');

    return evaluate(
      {
        ...p,
        vulns: (vulnIds ?? []).map((id) => normalizeVuln(id, details.get(id), p.name)),
        queryFailed: failed,
        publishedAt,
        publishTimes: times,
        warnings: localWarnings,
      },
      { cooldownHours, now },
    );
  });

  findings.sort(
    (a, b) =>
      STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) ||
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      a.name.localeCompare(b.name),
  );

  const byStatus = Object.fromEntries(
    STATUS_ORDER.map((s) => [s, findings.filter((f) => f.status === s).length]),
  );
  const direct = packages.filter((p) => p.direct).length;

  return {
    generatedAt: new Date(now).toISOString(),
    target: path.resolve(target),
    cooldownHours,
    lockfiles: lockfiles.map((l) => path.basename(l.file)),
    totals: { packages: packages.length, direct, transitive: packages.length - direct, byStatus },
    findings,
    warnings: unique([...warnings, ...findings.flatMap((f) => f.warnings)]),
  };
}
