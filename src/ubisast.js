// The part of the UbiSAST API a check needs: start, follow, read the report, pass on false alarms, cancel.
import { openAsBlob } from 'node:fs';
import { NotChecked } from './outcomes.js';
import { passing, pause, request, wait } from './http.js';
import { log } from './actions.js';

const said = (res) => {
  const d = res.body?.detail;
  if (d?.message) return `${d.message} (${d.code})`;
  if (Array.isArray(d)) return d.map((e) => `${(e.loc ?? []).slice(1).join('.')}: ${e.msg}`).join('; ').slice(0, 500);
  return res.status ? `HTTP ${res.status}` : res.text.slice(0, 200);
};

function refused(res) {
  if (res.status === 401 || res.status === 403) return new NotChecked('key_refused', said(res));
  // Without an answer of UbiSAST's own, it is another server or another path.
  if (res.status === 404 && res.body?.detail?.code === 'not_found') return new NotChecked('unknown_system');
  if (res.status === 404 || (res.status >= 300 && res.status < 400)) {
    return new NotChecked('refused', `HTTP ${res.status}: there is no UbiSAST at api-url.`);
  }
  if (res.status === 413) return new NotChecked('too_large', said(res));
  return new NotChecked('refused', said(res));
}

export class UbiSAST {
  constructor(url, key, { base = 5, tries = 5 } = {}) {
    this.url = url;
    this.headers = { Authorization: `Bearer ${key}`, 'User-Agent': 'ubisast-check/1' };
    this.base = base;
    this.tries = tries;
  }

  async start(fields, zip) {
    for (let attempt = 1; ; attempt += 1) {
      const form = new FormData();
      for (const [k, v] of Object.entries(fields)) if (v) form.set(k, v);
      form.set('file', await openAsBlob(zip, { type: 'application/zip' }), 'code.zip');
      // A second start after a lost answer does no harm: a check changes nothing.
      const res = await request(`${this.url}/v1/scans`, {
        method: 'POST',
        headers: this.headers,
        body: form,
        timeout: 15 * 60_000,
      });
      if (res.status === 202 && res.body?.id) return res.body;
      if (!passing(res.status)) {
        throw res.status === 202 ? new NotChecked('bad_answer', 'The scan has no ID.') : refused(res);
      }
      if (attempt >= this.tries) throw new NotChecked('unreachable', said(res));
      const s = pause(res, attempt, this.base);
      log(`Could not start the check (${said(res)}). Trying again in ${s} s.`);
      await wait(s * 1000);
    }
  }

  /** Follow the scan until it ends or `deadline` (ms) passes. */
  async result(id, deadline, every, progress = () => {}) {
    let lost = 0;
    let bare = 0;
    for (;;) {
      if (Date.now() >= deadline) throw new NotChecked('timeout');
      const res = await request(`${this.url}/v1/scans/${encodeURIComponent(id)}`, { headers: this.headers });
      let s = every;
      if (res.status === 200 && res.body) {
        lost = 0;
        const { status, change } = res.body;
        if (status === 'failed' || status === 'cancelled') return res.body;
        // The answer is written with the end of the scan; give a slow server a moment before calling it missing.
        if (status === 'completed' && (change || (bare += 1) > 3)) return res.body;
        if (status !== 'completed') progress(res.body);
      } else if (passing(res.status)) {
        lost += 1;
        if (lost > 10) throw new NotChecked('unreachable', said(res));
        s = Math.max(every, pause(res, lost, this.base));
        log(`No answer (${said(res)}). Asking again in ${s} s.`);
      } else if (res.status === 404) {
        throw new NotChecked('scan_failed', 'UbiSAST no longer has this check.');
      } else {
        throw refused(res);
      }
      await wait(Math.min(s * 1000, Math.max(deadline - Date.now(), 0)));
    }
  }

  /** What the report says about each finding: fingerprint -> finding. Null without one: the answer stands alone. */
  async report(id) {
    for (let attempt = 1; ; attempt += 1) {
      const res = await request(`${this.url}/v1/scans/${encodeURIComponent(id)}/report`, { headers: this.headers });
      const found = res.status === 200 && Array.isArray(res.body?.findings) ? res.body.findings : null;
      if (found) return new Map(found.filter((f) => typeof f?.fingerprint === 'string').map((f) => [f.fingerprint, f]));
      if (!passing(res.status) || attempt >= 3) {
        log(`The report could not be read (${said(res)}), so the comments hold less detail.`);
        return null;
      }
      await wait(pause(res, attempt, this.base) * 1000);
    }
  }

  /** The check answers again without these findings: [{fingerprint, reason}]. Throws unless it did. */
  async falseAlarms(id, findings) {
    for (let attempt = 1; ; attempt += 1) {
      const res = await request(`${this.url}/v1/scans/${encodeURIComponent(id)}/false-alarms`, {
        method: 'PUT',
        headers: { ...this.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ findings }),
        timeout: 30_000,
      });
      if (res.status === 200 && Array.isArray(res.body?.change?.false_alarms)) return res.body;
      if (!passing(res.status) || attempt >= this.tries) throw new Error(said(res));
      await wait(pause(res, attempt, this.base) * 1000);
    }
  }

  async cancel(id) {
    return request(`${this.url}/v1/scans/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      headers: this.headers,
      timeout: 5_000,
    });
  }
}
