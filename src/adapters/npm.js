import fs from 'node:fs/promises';
import path from 'node:path';
import { requestJson } from '../http.js';
import { timeObjectToMap } from '../util.js';

export const id = 'npm';
export const LOCKFILE = 'package-lock.json';
export const OSV_ECOSYSTEM = 'npm';

const DAY = 24 * 3600e3;
const NODE_MODULES = 'node_modules/';
const NAME_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i;
const VERSION_RE = /^\d[0-9A-Za-z.+-]*$/;

export const isValidName = (name) => name.length <= 214 && NAME_RE.test(name);
export const isValidVersion = (version) => VERSION_RE.test(version);
export const versionKey = (version) => version;

export function purl(name, version) {
  const encoded = name.startsWith('@')
    ? '%40' + name.slice(1).split('/').map(encodeURIComponent).join('/')
    : encodeURIComponent(name);
  return `pkg:npm/${encoded}@${encodeURIComponent(version)}`;
}

async function readJsonIfExists(file) {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8'));
  } catch {
    return null;
  }
}

function walkV1(deps, out, direct, depth) {
  for (const [name, meta] of Object.entries(deps)) {
    if (meta.version) {
      out.push({ name, version: meta.version, dev: !!meta.dev, direct: depth === 0 && direct.has(name) });
    }
    if (meta.dependencies) walkV1(meta.dependencies, out, direct, depth + 1);
  }
}

export async function parseLockfile(file) {
  const lock = JSON.parse(await fs.readFile(file, 'utf8'));
  const pkgJson = await readJsonIfExists(path.join(path.dirname(file), 'package.json'));
  const rootEntry = lock.packages?.[''] ?? pkgJson ?? {};
  const direct = new Set(Object.keys({
    ...rootEntry.dependencies,
    ...rootEntry.devDependencies,
    ...rootEntry.optionalDependencies,
  }));

  const out = [];
  if (lock.packages) {
    for (const [key, meta] of Object.entries(lock.packages)) {
      // Skip the root entry, workspace links and non-registry sources.
      if (!key || meta.link || !meta.version || !/^\d/.test(meta.version)) continue;
      const i = key.lastIndexOf(NODE_MODULES);
      if (i === -1) continue;
      const alias = key.slice(i + NODE_MODULES.length);
      out.push({
        name: meta.name ?? alias,
        version: meta.version,
        dev: !!meta.dev,
        direct: i === 0 && direct.has(alias),
      });
    }
  } else if (lock.dependencies) {
    walkV1(lock.dependencies, out, direct, 0);
  }
  return out;
}

export async function fetchPublishTimes(name, { cache, warnings }) {
  const hit = await cache.get('npm-time', name, DAY);
  if (hit?.fresh) return timeObjectToMap(hit.value);
  try {
    const doc = await requestJson(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { timeout: 30000 });
    const time = doc.time ?? {};
    await cache.set('npm-time', name, time);
    return timeObjectToMap(time);
  } catch (err) {
    if (hit?.value) {
      warnings.push(`npm: se usa caché caducada de fechas para ${name}.`);
      return timeObjectToMap(hit.value);
    }
    warnings.push(`npm: sin fecha de publicación para ${name} (${err.message}).`);
    return null;
  }
}
