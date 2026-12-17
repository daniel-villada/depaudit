export async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

export function timeObjectToMap(time = {}) {
  const meta = new Set(['created', 'modified', 'unpublished']);
  const map = new Map();
  for (const [version, iso] of Object.entries(time)) {
    if (meta.has(version)) continue;
    const date = new Date(iso);
    if (!Number.isNaN(date.getTime())) map.set(version, date);
  }
  return map;
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const unique = (items) => [...new Set(items)];
