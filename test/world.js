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

export const read = async (req) => {
  const parts = [];
  for await (const c of req) parts.push(c);
  return Buffer.concat(parts);
};
export const listen = (handler) =>
  new Promise((resolve) => {
    const s = createServer(handler).listen(0, '127.0.0.1', () =>
      resolve({ url: `http://127.0.0.1:${s.address().port}`, close: () => (s.closeAllConnections(), s.close()) }),
    );
  });
export const send = (res, status, body, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
};
/** The line numbers of the new file in each part of a diff. */
const hunks = (patch = '') =>
  patch.split(/^(?=@@ )/m).filter(Boolean).map((part) => {
    const from = Number(/\+(\d+)/.exec(part)[1]);
    return part.split('\n').slice(1).filter((l) => /^[ +]/.test(l)).map((_, i) => from + i);
  });
/** The diff of a new file. */
export const added = (text) => {
  const lines = text.replace(/\n$/, '').split('\n');
  return `@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join('\n')}`;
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

/** Roles and edits as GitHub tells them. True when the request was one of these. */
export async function people(req, res, url, { roles, edits }) {
  const login = /\/collaborators\/([^/]+)\/permission$/.exec(url.pathname)?.[1];
  if (login) {
    const role = roles[decodeURIComponent(login)];
    if (typeof role === 'number') send(res, role, {});
    else if (!role) send(res, 404, {});
    // "maintain" reads as "write" in the old field, as on GitHub.
    else send(res, 200, { permission: role === 'maintain' ? 'write' : role, role_name: role, user: { permissions: { maintain: ['maintain', 'admin'].includes(role) } } });
    return true;
  }
  if (url.pathname === '/graphql') {
    const { variables } = JSON.parse((await read(req)).toString());
    if (edits === 'broken') send(res, 200, { errors: [{ message: 'no' }], data: { node: null } });
    else send(res, 200, { data: { node: { id: variables.id, lastEditedAt: edits[variables.id] ?? null } } });
    return true;
  }
  return false;
}
/** What the server does with false alarms: the findings move, and it answers again. */
const without = (c, said, blockOn) => {
  const reasons = new Map(said.map((f) => [f.fingerprint, f.reason]));
  const left = c.new.filter((f) => !reasons.has(f.fingerprint));
  const blocking = left.filter((f) => ['critical', 'high'].includes(f.severity)).length;
  return {
    ...c, new: left, blocking, block_on: blockOn, verdict: blocking || c.incomplete.length ? 'block' : 'pass',
    false_alarms: c.new.filter((f) => reasons.has(f.fingerprint)).map((f) => ({ ...f, reason: reasons.get(f.fingerprint) })),
  };
};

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
  lineComments = [],
  lineStatus = 200,
  report = 404,
  roles = {},
  edits = {},
  falseAlarmStatus = 200,
  inputs = {},
  event = {},
  eventName = 'pull_request',
  sha,
  killAfterStart = false,
} = {}) {
  const r = repo(files, setup);
  const seen = { starts: [], polls: 0, cancels: 0, comments: [], patched: [], reviews: [], lines: [], keys: new Set(), falseAlarms: [] };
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
    if (req.method === 'PUT' && req.url.endsWith('/false-alarms')) {
      const { findings } = JSON.parse((await read(req)).toString());
      seen.falseAlarms.push(findings);
      const done = answers.at(-1);
      if (falseAlarmStatus !== 200) return send(res, falseAlarmStatus, error('not_found'));
      return send(res, 200, { id, is_check: true, error_code: '', ...done, change: without(done.change, findings, 'high') });
    }
    if (req.url.endsWith('/report')) {
      return typeof report === 'number' ? send(res, report, error('no_report')) : send(res, 200, { findings: report });
    }
    const a = answers[Math.min(seen.polls, answers.length - 1)];
    seen.polls += 1;
    if (typeof a === 'number') return send(res, a, a === 404 ? error('not_found') : {});
    return send(res, 200, { id, is_check: true, error_code: '', ...a });
  });
  const github = await listen(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    if (await people(req, res, url, { roles, edits })) return undefined;
    if (url.pathname.endsWith('/files')) {
      const page = Number(url.searchParams.get('page'));
      return send(res, changedStatus, changedStatus === 200 ? changed.slice((page - 1) * 100, page * 100) : {});
    }
    if (commentStatus === 403 && req.method !== 'GET') return send(res, 403, {});
    const page = Number(url.searchParams.get('page'));
    const list = (all) => send(res, 200, all.slice((page - 1) * 100, page * 100));
    const [, , , , kind, number, sub, review] = url.pathname.split('/');
    if (req.method === 'GET') {
      if (kind === 'issues') return list(comments);
      if (sub === 'reviews') return list(seen.lines.filter((c) => c.review === Number(review)));
      return list([...lineComments, ...seen.lines]);
    }
    const body = JSON.parse((await read(req)).toString());
    if (req.method === 'PATCH') {
      seen.patched.push([url.pathname, body.body]);
      return send(res, 200, {});
    }
    if (kind === 'issues') {
      seen.comments.push(body.body);
      // Written once more with links: GitHub now has it.
      comments = [...comments, { id: 900 + seen.comments.length, user: { type: 'Bot' }, body: body.body }];
      return send(res, 201, {});
    }
    // As GitHub does: a comment outside the lines of the diff refuses everything that was sent with it.
    const taken = (c) => {
      const file = changed.find((f) => f.filename === c.path);
      const hunk = hunks(file?.patch).find((h) => h.includes(c.line));
      return c.side === 'RIGHT' && c.body && hunk && (c.start_line === undefined || (c.start_line < c.line && hunk.includes(c.start_line)));
    };
    const add = (c, of) => {
      const id = 500 + seen.lines.length;
      seen.lines.push({ ...c, id, review: of, user: { type: 'Bot' }, html_url: `https://github.example/pull/${number}#r${id}` });
      return seen.lines.at(-1);
    };
    if (sub === 'reviews') {
      seen.reviews.push(body);
      if (lineStatus !== 200) return send(res, lineStatus, {});
      if (!body.comments.every(taken)) return send(res, 422, {});
      for (const c of body.comments) add(c, 77);
      return send(res, 200, { id: 77 });
    }
    return taken(body) ? send(res, 201, add(body, 78)) : send(res, 422, {});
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
    comment: 'true', 'line-comments': 'true', 'github-token': 'ghs_test', ...inputs,
  };
  const env = {
    PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, HOME: temp, TEMP: temp, TMPDIR: temp,
    ...Object.fromEntries(Object.entries(all).map(([k, v]) => [`INPUT_${k.toUpperCase()}`, v])),
    GITHUB_API_URL: github.url, GITHUB_GRAPHQL_URL: `${github.url}/graphql`, GITHUB_RUN_ID: '4242', GITHUB_SERVER_URL: 'https://github.example', GITHUB_REPOSITORY: 'acme/app', GITHUB_EVENT_NAME: eventName, GITHUB_WORKSPACE: r.dir,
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
