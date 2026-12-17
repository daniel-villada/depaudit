import fs from 'node:fs/promises';
import path from 'node:path';
import * as npm from './npm.js';
import * as composer from './composer.js';

export const ADAPTERS = [npm, composer];

export function adapterById(adapterId) {
  const adapter = ADAPTERS.find((a) => a.id === adapterId);
  if (!adapter) throw new Error(`Adaptador desconocido: ${adapterId}`);
  return adapter;
}

async function exists(file) {
  try {
    await fs.access(file);
    return true;
  } catch {
    return false;
  }
}

// Accepts a project folder (looks for every supported lockfile) or a lockfile path.
export async function detectLockfiles(target) {
  const abs = path.resolve(target);
  let stat;
  try {
    stat = await fs.stat(abs);
  } catch {
    throw new Error(`La ruta no existe: ${target}`);
  }

  if (stat.isFile()) {
    const base = path.basename(abs);
    const adapter = ADAPTERS.find((a) => a.LOCKFILE === base);
    if (!adapter) throw new Error(`Lockfile no soportado: ${base}`);
    return [{ adapter, file: abs }];
  }

  const found = [];
  for (const adapter of ADAPTERS) {
    const file = path.join(abs, adapter.LOCKFILE);
    if (await exists(file)) found.push({ adapter, file });
  }
  if (!found.length) {
    throw new Error(`No se encontró ${ADAPTERS.map((a) => a.LOCKFILE).join(' ni ')} en ${abs}`);
  }
  return found;
}
