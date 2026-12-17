import fs from 'node:fs/promises';
import path from 'node:path';
import { requestJson } from '../http.js';
import { timeObjectToMap } from '../util.js';

export const id = 'composer';
export const LOCKFILE = 'composer.lock';
export const OSV_ECOSYSTEM = 'Packagist';

const DAY = 24 * 3600e3;
const NAME_RE = /^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/;
const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]*$/;

export const normalizeName = (name) => String(name).toLowerCase();
export const isValidName = (name) => name.length <= 255 && NAME_RE.test(name);
export const isValidVersion = (version) => VERSION_RE.test(version);
export const versionKey = (version) => (/^v\d/i.test(version) ? version.slice(1) : version);

export function purl(name, version) {
  return `pkg:composer/${normalizeName(name)}@${encodeURIComponent(versionKey(version))}`;
}

async function readJsonIfExists(file) {
  try {
    return JSON.parse(await fs.readFile(file, 'utf8'));
  } catch {
    return null;
  }
}

// Packagist may publish minified metadata ("composer/2.0"): each entry only lists
// the keys that changed, and "__unset" removes a key.
function expandMinified(list) {
  const out = [];
  let prev = {};
  for (const entry of list) {
    const cur = { ...prev, ...entry };
    for (const [k, v] of Object.entries(entry)) if (v === '__unset') delete cur[k];
    out.push(cur);
    prev = cur;
  }
  return out;
}

export async function parseLockfile(file) {
  const lock = JSON.parse(await fs.readFile(file, 'utf8'));
  const json = await readJsonIfExists(path.join(path.dirname(file), 'composer.json'));
  const direct = new Set(
    Object.keys({ ...json?.require, ...json?.['require-dev'] }).map(normalizeName),
  );

  const out = [];
  for (const [listKey, dev] of [['packages', false], ['packages-dev', true]]) {
    for (const p of lock[listKey] ?? []) {
      if (!p.name || !p.version) continue;
      const name = normalizeName(p.name);
      const lockDate = p.time ? new Date(p.time) : null;
      out.push({
        name,
        version: versionKey(p.version),
        dev,
        direct: direct.has(name),
        lockPublishedAt: lockDate && !Number.isNaN(lockDate.getTime()) ? lockDate : null,
      });
    }
  }
  return out;
}

export async function fetchPublishTimes(name, { cache, warnings }) {
  const hit = await cache.get('packagist-time', name, DAY);
  if (hit?.fresh) return timeObjectToMap(hit.value);
  try {
    const doc = await requestJson(`https://repo.packagist.org/p2/${name}.json`, { timeout: 30000 });
    const list = doc.packages?.[name] ?? [];
    const entries = doc.minified === 'composer/2.0' ? expandMinified(list) : list;
    const time = {};
    for (const e of entries) if (e.version && e.time) time[versionKey(e.version)] = e.time;
    await cache.set('packagist-time', name, time);
    return timeObjectToMap(time);
  } catch (err) {
    if (hit?.value) {
      warnings.push(`Packagist: se usa caché caducada de fechas para ${name}.`);
      return timeObjectToMap(hit.value);
    }
    warnings.push(`Packagist: sin fecha de publicación para ${name} (${err.message}).`);
    return null;
  }
}
