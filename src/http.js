import { setTimeout as sleep } from 'node:timers/promises';

export const wait = sleep;

/** One request. Never follows a redirect: the key goes to the address the workflow names, and nowhere else. */
export async function request(url, { headers = {}, timeout = 60_000, ...options } = {}) {
  let res;
  try {
    res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(timeout), headers, ...options });
    const text = await res.text();
    let body = null;
    try {
      body = JSON.parse(text);
    } catch {
      // not JSON: a proxy's page, for example
    }
    return { status: res.status, headers: res.headers, body, text };
  } catch (error) {
    return { status: 0, headers: new Headers(), body: null, text: String(error?.cause?.code ?? error?.message ?? error) };
  }
}

export const passing = (status) => status === 0 || status === 408 || status === 429 || status >= 500;

/** Seconds to wait before trying again: what the server asks for, else longer each time. */
export function pause(res, attempt, base = 5) {
  const asked = Number(res.headers.get('retry-after'));
  if (Number.isFinite(asked) && asked > 0) return Math.min(asked, 120);
  return Math.min(base * 2 ** (attempt - 1), 60);
}
