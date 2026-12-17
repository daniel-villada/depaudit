import { promises as fs } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export class DiskCache {
  constructor(dir) {
    this.dir = dir;
  }

  file(ns, key) {
    const hash = crypto.createHash('sha256').update(`${ns}\0${key}`).digest('hex');
    return path.join(this.dir, ns, hash.slice(0, 2), `${hash}.json`);
  }

  async get(ns, key, ttlMs) {
    if (!this.dir) return null;
    try {
      const raw = JSON.parse(await fs.readFile(this.file(ns, key), 'utf8'));
      return { value: raw.value, fresh: Date.now() - raw.ts < ttlMs };
    } catch {
      return null;
    }
  }

  async set(ns, key, value) {
    if (!this.dir) return;
    try {
      const file = this.file(ns, key);
      await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
      const tmp = `${file}.${process.pid}.tmp`;
      await fs.writeFile(tmp, JSON.stringify({ ts: Date.now(), value }), { mode: 0o600 });
      await fs.rename(tmp, file);
    } catch {
      // The cache is best effort: a failed write must not stop the audit.
    }
  }
}
