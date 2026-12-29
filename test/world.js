// A small world to run the action in: a git repository, a UbiSAST and a GitHub that answer as the real ones do.
import { execFileSync, spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..', 'src');
export const KEY = 'ubs_test-key-of-the-test-world';

export function repo(files, setup = () => {}) {
  const dir = mkdtempSync(join(tmpdir(), 'uc-repo-'));
  const git = (...a) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'core.autocrlf=false', ...a], {
      cwd: dir,
      stdio: ['pipe', 'pipe', 'pipe'],
    }).toString();
  git('init', '-q');
  for (const [name, data] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), data);
  }
  git('add', '-A', '-f');
  setup(git, dir);
  git('commit', '-q', '-m', 'one', '--allow-empty');
  return { dir, git, head: git('rev-parse', 'HEAD').trim() };
}

export function unzip(buffer) {
  const out = {};
  let at = 0;
  while (buffer.readUInt32LE(at) === 0x04034b50) {
    const method = buffer.readUInt16LE(at + 8);
    const packed = buffer.readUInt32LE(at + 18);
    const n = buffer.readUInt16LE(at + 26);
    const name = buffer.subarray(at + 30, at + 30 + n).toString();
    const data = buffer.subarray(at + 30 + n, at + 30 + n + packed);
    out[name] = method ? inflateRawSync(data) : Buffer.from(data);
    at += 30 + n + packed;
  }
  return out;
}

const read = async (req) => {
  const parts = [];
  for await (const c of req) parts.push(c);
  return Buffer.concat(parts);
};
const listen = (handler) =>
  new Promise((resolve) => {
    const s = createServer(handler).listen(0, '127.0.0.1', () =>
      resolve({ url: `http://127.0.0.1:${s.address().port}`, close: () => (s.closeAllConnections(), s.close()) }),
    );
  });
const send = (res, status, body, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
const error = (code, message = code) => ({ detail: { code, message } });

export const finding = (more = {}) => ({
  fingerprint: 'f1',
  title: 'SQL built from user input',
  severity: 'high',
  cwe: 'CWE-89',
  place: 'app/db.py:7',
  location: { file: 'app/db.py', line_start: 7, line_end: 8 },
  confirmed: true,
  fix: 'Use query parameters.',
  ...more,
});
export const change = (more = {}) => ({
  verdict: 'pass', incomplete: [], block_on: 'high', blocking: 0, new: [], fixed: [], unchanged: 0, elsewhere: 0, covered: true,
  ...more,
});

/** Run the action. `answers` are the bodies of GET /v1/scans/{id}, the last one repeated; numbers are bare statuses. */
export async function run({
  files = { 'app/db.py': 'x = 1\n', 'README.md': 'hi\n' },
  setup,
  answers = [{ status: 'completed', change: change() }],
  starts = [202],
  changed = [{ filename: 'app/db.py', status: 'modified' }],
  changedStatus = 200,
  comments = [],
  commentStatus = 201,
  inputs = {},
  event = {},
  eventName = 'pull_request',
  sha,
  killAfterStart = false,
} = {}) {
  const r = repo(files, setup);
  const seen = { starts: [], polls: 0, cancels: 0, comments: [], patched: [], keys: new Set() };
  const id = '11111111-2222-3333-4444-555555555555';
  let started;
  const startedOnce = new Promise((resolve) => (started = resolve));
  const ubisast = await listen(async (req, res) => {
    seen.keys.add(req.headers.authorization);
    if (req.method === 'POST' && req.url === '/v1/scans') {
      const body = await read(req);
      const status = starts[Math.min(seen.starts.length, starts.length - 1)];
      seen.starts.push({ type: req.headers['content-type'], body });
      if (status === 202) {
        send(res, 202, { id, status: 'queued', is_check: true });
        return void started();
      }
      if (typeof status === 'object') return send(res, status.status, status.body, status.headers);
      return send(res, status, {});
    }
    if (req.method === 'POST' && req.url.endsWith('/cancel')) {
      seen.cancels += 1;
      return send(res, 200, { id, status: 'cancelled' });
    }
    const a = answers[Math.min(seen.polls, answers.length - 1)];
    seen.polls += 1;
    if (typeof a === 'number') return send(res, a, a === 404 ? error('not_found') : {});
    return send(res, 200, { id, is_check: true, error_code: '', ...a });
  });
  const github = await listen(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.endsWith('/files')) {
      const page = Number(url.searchParams.get('page'));
      return send(res, changedStatus, changedStatus === 200 ? changed.slice((page - 1) * 100, page * 100) : {});
    }
    if (req.method === 'GET') return send(res, 200, comments);
    const body = JSON.parse((await read(req)).toString());
    if (req.method === 'PATCH') {
      seen.patched.push([url.pathname, body.body]);
      return send(res, 200, {});
    }
    seen.comments.push(body.body);
    return send(res, commentStatus, {});
  });

  const temp = mkdtempSync(join(tmpdir(), 'uc-run-'));
  const file = (name, text = '') => (writeFileSync(join(temp, name), text), join(temp, name));
  const pr = {
    number: 7,
    title: 'Add search',
    changed_files: changed.length,
    head: { sha: r.head, ref: 'feature', repo: { full_name: 'acme/app' } },
    ...event,
  };
  const all = {
    'api-key': KEY, 'api-url': ubisast.url, 'system-id': 'acme-app', 'block-on': 'high', 'timeout-minutes': '60',
    comment: 'true', 'github-token': 'ghs_test', ...inputs,
  };
  const env = {
    PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, HOME: temp, TEMP: temp, TMPDIR: temp,
    ...Object.fromEntries(Object.entries(all).map(([k, v]) => [`INPUT_${k.toUpperCase()}`, v])),
    GITHUB_API_URL: github.url, GITHUB_REPOSITORY: 'acme/app', GITHUB_EVENT_NAME: eventName, GITHUB_WORKSPACE: r.dir,
    GITHUB_SHA: sha ?? r.head, GITHUB_WORKFLOW: 'security', GITHUB_JOB: 'ubisast', RUNNER_TEMP: temp,
    GITHUB_EVENT_PATH: file('event.json', JSON.stringify(eventName === 'push' ? {} : { pull_request: pr })),
    GITHUB_OUTPUT: file('output'), GITHUB_STATE: file('state'), GITHUB_STEP_SUMMARY: file('summary'),
    UBISAST_CHECK_POLL_SECONDS: '0.02', UBISAST_CHECK_BASE_SECONDS: '0.001',
  };
  const node = (script, more = {}, after) =>
    new Promise((resolve) => {
      const p = spawn(process.execPath, [join(SRC, script)], { env: { ...env, ...more } });
      let out = '';
      p.stdout.on('data', (d) => (out += d));
      p.stderr.on('data', (d) => (out += d));
      p.on('close', (code) => resolve({ code, out }));
      after?.(p);
    });
  const pairs = (name) =>
    Object.fromEntries(
      [...readFileSync(join(temp, name), 'utf8').matchAll(/^(.+?)<<(end_.+)\n([\s\S]*?)\n\2$/gm)].map((m) => [m[1], m[3]]),
    );
  const main = await node('main.js', {}, killAfterStart ? (p) => startedOnce.then(() => setTimeout(() => p.kill('SIGKILL'), 300)) : undefined);
  const saved = pairs('state');
  const post = await node('post.js', Object.fromEntries(Object.entries(saved).map(([k, v]) => [`STATE_${k}`, v])));
  const result = {
    ...main, post, seen, id, head: r.head, outputs: pairs('output'), summary: readFileSync(join(temp, 'summary'), 'utf8'),
  };
  const first = seen.starts.at(-1);
  if (first) {
    const form = await new Response(first.body, { headers: { 'Content-Type': first.type } }).formData();
    result.form = Object.fromEntries([...form].filter(([k]) => k !== 'file'));
    result.zipBytes = Buffer.from(await form.get('file').arrayBuffer());
    result.zip = unzip(result.zipBytes);
  }
  ubisast.close();
  github.close();
  for (const d of [temp, r.dir]) {
    try {
      chmodSync(d, 0o700);
      rmSync(d, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      // Windows keeps a file a moment longer; the system cleans its temp folder
    }
  }
  return result;
}
export { error };
