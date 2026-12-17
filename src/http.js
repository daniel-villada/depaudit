import { sleep } from './util.js';

const USER_AGENT = 'depaudit';
const MAX_BODY_BYTES = 64 * 1024 * 1024;

export class HttpError extends Error {
  constructor(status, url, retryable = false) {
    super(`HTTP ${status} desde ${new URL(url).host}`);
    this.name = 'HttpError';
    this.status = status;
    this.retryable = retryable;
  }
}

export async function requestJson(url, { method = 'GET', body, timeout = 15000, retries = 3 } = {}) {
  let lastError;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const res = await fetch(url, {
        method,
        signal: controller.signal,
        headers: {
          accept: 'application/json',
          'user-agent': USER_AGENT,
          ...(body ? { 'content-type': 'application/json' } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
      if (res.status === 429 || res.status >= 500) throw new HttpError(res.status, url, true);
      if (!res.ok) throw new HttpError(res.status, url, false);
      const declared = Number(res.headers.get('content-length') ?? 0);
      if (declared > MAX_BODY_BYTES) throw new Error('respuesta demasiado grande');
      const text = await res.text();
      if (text.length > MAX_BODY_BYTES) throw new Error('respuesta demasiado grande');
      return JSON.parse(text);
    } catch (err) {
      lastError = err.name === 'AbortError' ? new Error(`sin respuesta tras ${timeout} ms`) : err;
      if (err instanceof HttpError && !err.retryable) break;
      if (attempt < retries) await sleep(500 * 2 ** attempt + Math.random() * 250);
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError;
}
