import { requestJson } from './http.js';
import { mapLimit } from './util.js';
import { cvss3BaseScore, scoreToSeverity } from './cvss.js';

const API = 'https://api.osv.dev/v1';
const MAX_BATCH = 500;
const QUERY_TTL = 6 * 3600e3;
const VULN_TTL = 7 * 24 * 3600e3;
const LABELS = { CRITICAL: 'CRITICAL', HIGH: 'HIGH', MODERATE: 'MEDIUM', MEDIUM: 'MEDIUM', LOW: 'LOW' };

export async function queryVulnIds(queries, cache, warnings) {
  const result = new Map();
  const misses = [];

  for (const q of queries) {
    const cacheKey = `${q.ecosystem}|${q.name}|${q.version}`;
    const hit = await cache.get('osv-query', cacheKey, QUERY_TTL);
    if (hit?.fresh && Array.isArray(hit.value)) {
      result.set(q.key, hit.value);
    } else {
      misses.push({ ...q, cacheKey, stale: Array.isArray(hit?.value) ? hit.value : null });
    }
  }

  for (let start = 0; start < misses.length; start += MAX_BATCH) {
    const chunk = misses.slice(start, start + MAX_BATCH);
    let response;
    try {
      response = await requestJson(`${API}/querybatch`, {
        method: 'POST',
        body: {
          queries: chunk.map((q) => ({
            package: { name: q.name, ecosystem: q.ecosystem },
            version: q.version,
          })),
        },
      });
    } catch (err) {
      warnings.push(`OSV (querybatch) no disponible: ${err.message}.`);
      for (const q of chunk) result.set(q.key, q.stale);
      continue;
    }

    await mapLimit(chunk.map((q, i) => ({ q, r: response.results?.[i] ?? {} })), 6, async ({ q, r }) => {
      const ids = (r.vulns ?? []).map((v) => v.id);
      let token = r.next_page_token;
      let complete = true;

      while (token) {
        try {
          const page = await requestJson(`${API}/query`, {
            method: 'POST',
            body: {
              package: { name: q.name, ecosystem: q.ecosystem },
              version: q.version,
              page_token: token,
            },
          });
          ids.push(...(page.vulns ?? []).map((v) => v.id));
          token = page.next_page_token;
        } catch (err) {
          complete = false;
          warnings.push(`OSV: paginación incompleta para ${q.name}@${q.version} (${err.message}).`);
          break;
        }
      }

      if (complete) {
        const unique = [...new Set(ids)];
        result.set(q.key, unique);
        await cache.set('osv-query', q.cacheKey, unique);
      } else {
        result.set(q.key, q.stale);
      }
    });
  }
  return result;
}

export async function fetchVulnDetails(ids, cache, warnings) {
  const details = new Map();
  await mapLimit([...ids], 8, async (id) => {
    const hit = await cache.get('osv-vuln', id, VULN_TTL);
    if (hit?.fresh) {
      details.set(id, hit.value);
      return;
    }
    try {
      const vuln = await requestJson(`${API}/vulns/${encodeURIComponent(id)}`);
      details.set(id, vuln);
      await cache.set('osv-vuln', id, vuln);
    } catch (err) {
      if (hit?.value) {
        details.set(id, hit.value);
      } else {
        details.set(id, null);
        warnings.push(`No se pudo obtener el detalle de ${id} (${err.message}).`);
      }
    }
  });
  return details;
}

function classifySeverity(raw) {
  for (const label of [raw.database_specific?.severity, raw.ecosystem_specific?.severity]) {
    const mapped = typeof label === 'string' ? LABELS[label.toUpperCase()] : undefined;
    if (mapped) return mapped;
  }
  for (const s of raw.severity ?? []) {
    if (s.type === 'CVSS_V3') {
      const score = cvss3BaseScore(s.score);
      if (score !== null) return scoreToSeverity(score);
    }
  }
  return 'UNKNOWN';
}

function collectFixed(raw, pkgName) {
  const all = raw.affected ?? [];
  const matching = all.filter((a) => !a.package || a.package.name?.toLowerCase() === pkgName.toLowerCase());
  const out = new Set();
  for (const a of matching.length ? matching : all) {
    for (const r of a.ranges ?? []) {
      if (r.type === 'GIT') continue;
      for (const e of r.events ?? []) if (e.fixed) out.add(e.fixed);
    }
  }
  return [...out];
}

export function normalizeVuln(id, raw, pkgName) {
  const realId = raw?.id ?? id;
  const ids = [realId, ...(raw?.aliases ?? [])];
  return {
    id: realId,
    cves: ids.filter((x) => /^CVE-\d/i.test(x)),
    ghsas: ids.filter((x) => /^GHSA-/i.test(x)),
    summary: raw ? (raw.summary || raw.details || '').split('\n')[0].slice(0, 240) : 'Detalle no disponible',
    severity: raw ? classifySeverity(raw) : 'UNKNOWN',
    malicious: ids.some((x) => x.startsWith('MAL-')),
    fixedVersions: raw ? collectFixed(raw, pkgName) : [],
    url: `https://osv.dev/vulnerability/${encodeURIComponent(realId)}`,
  };
}
