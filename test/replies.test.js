// "/ubisast false alarm": who may say it, what counts, and that nothing else opens the way to a merge.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { commandIn } from '../src/replies.js';
import { added, change, finding, listen, people, read, run, send } from './world.js';

const at = { concurrency: 6 };
const CODE = 'def a(name):\n    return run(name)\n';
const bad = finding({ severity: 'high', title: 'Command built from input', place: 'app.py:2', location: { file: 'app.py', line_start: 2, line_end: 2 } });
const other = finding({ ...bad, fingerprint: 'f2', title: 'Another one', place: 'app.py:1', location: { file: 'app.py', line_start: 1, line_end: 1 } });
const world = (found, more = {}) => ({
  files: { 'app.py': CODE },
  changed: [{ filename: 'app.py', status: 'added', patch: added(CODE) }],
  answers: [{ status: 'completed', change: change({ verdict: 'block', blocking: found.length, new: found }) }],
  roles: { ann: 'admin', max: 'maintain', wes: 'write' },
  ...more,
});
let first; // the comments of the check before anybody replied
const start = () => (first ??= run(world([bad, other])));
const reply = (to, body, by = 'max', more = {}) => ({
  id: 9000 + Math.floor(Math.random() * 900), node_id: `N${body}${by}`, in_reply_to_id: to.id, body, user: { type: 'User', login: by }, path: to.path, line: to.line, ...more,
});
/** The check again, with these replies below the comments of the first one. */
async function again(replies, found = [bad, other], more = {}) {
  const lines = (await start()).seen.lines.map((c) => ({ ...c }));
  return run(world(found, { lineComments: [...lines, ...replies(...lines)], ...more }));
}
const last = (r) => [...r.seen.comments, ...r.seen.patched.filter(([p]) => p.includes('/issues/')).map(([, b]) => b)].at(-1);

describe('a reply "/ubisast false alarm"', at, () => {
  it('is read with its reason, and only as a command', () => {
    assert.deepEqual(commandIn('/ubisast false alarm the name is\na constant'), { id: null, reason: 'the name is a constant' });
    assert.deepEqual(commandIn('  /UbiSAST false-alarm: 0123456789abcdef, not reachable'), { id: '0123456789abcdef', reason: 'not reachable' });
    assert.deepEqual(commandIn('/ubisast false alarm'), { id: null, reason: '' });
    for (const no of ['is this a /ubisast false alarm ?', '> /ubisast false alarm x', '/ubisast falsealarming x', '/ubisast', '', null, undefined]) assert.equal(commandIn(no), null, String(no));
  });

  it('takes the problem out of the answer, and says who said it and why', async () => {
    const r = await again((a, b) => [reply(a, '/ubisast false alarm The name is a constant.'), reply(b, '/ubisast false alarm Only in tests', 'ann')]);
    assert.equal(r.code, 0, r.out);
    assert.deepEqual([r.outputs.verdict, r.outputs.blocking, r.outputs['false-alarms']], ['pass', '0', '2']);
    assert.deepEqual(r.seen.falseAlarms[0].map((f) => f.reason).sort(), ['Only in tests', 'The name is a constant.']);
    const c = last(r);
    assert.match(c, /### UbiSAST passed this change/);
    assert.match(c, /\*\*Called a false alarm: 2\.\*\* They do not block/);
    assert.match(c, /Command built from input\. \w+: /);
    assert.doesNotMatch(c, /No new problems/);
    const said = r.seen.patched.filter(([p]) => p.includes('/pulls/')).map(([, b]) => b);
    assert.equal(said.length, 2);
    for (const b of said) assert.match(b, /^<!-- [^\n]+ -->\n\*\*False alarm, says (max|ann):\*\* [^\n]+\n\n\*\*🟠 High: /);
    assert.match(r.summary, /Called a false alarm: 2/);
  });

  it('leaves the other problems as they are', async () => {
    const r = await again((a) => [reply(a, '/ubisast false alarm not reachable')]);
    assert.equal(r.code, 1);
    assert.deepEqual([r.outputs.verdict, r.outputs.blocking, r.outputs['false-alarms']], ['block', '1', '1']);
    assert.match(last(r), /\*\*1 new problem at high or above\*\*/);
  });

  for (const [what, by, more, world2, words] of [
    ['somebody who may write but not maintain', 'wes', {}, {}, /The reply of wes does not count: only people with the role maintain or admin/],
    ['a stranger', 'eve', {}, {}, /The reply of eve does not count: only people/],
    ['a bot', 'max', { user: { type: 'Bot', login: 'max' } }, {}, /does not count: it is not from a person/],
    ['a comment somebody edited', 'max', { node_id: 'E' }, { edits: { E: '2026-12-29T10:00:00Z' } }, /does not count: it was edited\. Write a new one/],
    ['an unknown role', 'max', {}, { roles: { max: 500 } }, /GitHub did not say which role/],
    ['an unknown history', 'max', {}, { edits: 'broken' }, /GitHub did not say whether it was edited/],
  ]) {
    it(`does not count from ${what}`, async () => {
      const r = await again((a) => [reply(a, '/ubisast false alarm not real', by, more)], [bad], world2);
      assert.equal(r.code, 1, r.out);
      assert.equal(r.seen.falseAlarms.length, 0);
      assert.match(last(r).replace(/\u200b/g, ''), words);
    });
  }

  it('needs a reason', async () => {
    const r = await again((a) => [reply(a, '/ubisast false alarm')], [bad]);
    assert.equal(r.code, 1);
    assert.match(last(r), /does not count: it gives no reason/);
  });

  it('counts from the second reply when the first did not', async () => {
    const r = await again((a) => [reply(a, '/ubisast false alarm'), reply(a, '/ubisast false alarm a constant')], [bad]);
    assert.equal(r.code, 0, r.out);
    assert.doesNotMatch(last(r), /does not count/);
  });

  it('says nothing about another problem, and is not taken from a comment people wrote themselves', async () => {
    const elsewhere = await again((a) => [reply(a, '/ubisast false alarm a constant')], [finding({ ...bad, fingerprint: 'new-one' })]);
    assert.equal(elsewhere.code, 1);
    assert.equal(elsewhere.seen.falseAlarms.length, 0);
    const lines = (await start()).seen.lines;
    const copy = { ...lines[0], id: 1, user: { type: 'User', login: 'wes' } };
    const r = await run(world([bad, other], { lineComments: [copy, reply(copy, '/ubisast false alarm a constant')] }));
    assert.equal(r.code, 1);
    assert.equal(r.seen.falseAlarms.length, 0);
  });

  it('works in the conversation with the ID, for a problem without a comment on its line', async () => {
    const hidden = finding({ place: 'big.lock', location: { file: 'big.lock' } });
    const one = await run(world([hidden]));
    const id = /\/ubisast false alarm (\w{16})<\/code> and why/.exec(last(one))?.[1];
    assert.ok(id, last(one));
    const say = (body) => ({ id: 1, node_id: 'T', user: { type: 'User', login: 'ann' }, body });
    const r = await run(world([hidden], { comments: [say(`/ubisast false alarm ${id} we do not ship it`)] }));
    assert.equal(r.code, 0, r.out);
    assert.equal(r.seen.falseAlarms[0][0].reason, 'we do not ship it');
    const none = await run(world([hidden], { comments: [say('/ubisast false alarm we do not ship it')] }));
    assert.equal(none.code, 1);
    assert.match(last(none), /does not name a problem of this check/);
  });

  it('never passes when UbiSAST does not say so', async () => {
    const say = (a) => [reply(a, '/ubisast false alarm a constant')];
    const old = await again(say, [bad], { falseAlarmStatus: 404 });
    assert.equal(old.code, 1);
    assert.match(last(old), /could not be used, so no false alarm counts/);
    assert.match(last(old), /\*\*1 new problem at high or above\*\*/, 'the answer from before stands');
    const stopped = change({ verdict: 'block', blocking: 1, new: [bad], incomplete: ['ai_review did not finish'] });
    const half = await again(say, [bad], { answers: [{ status: 'completed', change: stopped }] });
    assert.equal(half.code, 1);
    assert.match(last(half), /did not finish, so this is not a pass/);
  });

  it('for a package holds for the vulnerabilities known then', async () => {
    const cve = (id) => [
      finding({ fingerprint: id, title: id, place: 'x 1.0', location: { file: 'requirements.txt' } }),
      { fingerprint: id, layer: 'dependencies', rule_id: id, package: { name: 'x', version: '1.0', ecosystem: 'python', fixed_in: '2.0', locations: ['requirements.txt'] } },
    ];
    const with_ = (...ids) => ({
      files: { 'requirements.txt': 'x==1.0\n' },
      changed: [{ filename: 'requirements.txt', status: 'added', patch: added('x==1.0\n') }],
      answers: [{ status: 'completed', change: change({ verdict: 'block', blocking: ids.length, new: ids.map((i) => cve(i)[0]) }) }],
      report: ids.map((i) => cve(i)[1]),
      roles: { max: 'maintain' },
    });
    const one = await run(with_('CVE-2020-1', 'CVE-2020-2'));
    const lines = one.seen.lines.map((c) => ({ ...c }));
    assert.equal(lines.length, 1);
    const said = [...lines, reply(lines[0], '/ubisast false alarm we do not call it')];
    const same = await run({ ...with_('CVE-2020-2', 'CVE-2020-1'), lineComments: said });
    assert.equal(same.code, 0, same.out);
    assert.equal(same.seen.falseAlarms[0].length, 2);
    const more = await run({ ...with_('CVE-2020-1', 'CVE-2020-2', 'CVE-2026-9'), lineComments: said });
    assert.equal(more.code, 1);
    assert.equal(more.seen.falseAlarms.length, 0);
    assert.match(more.seen.patched.find(([p]) => p.includes('/pulls/'))[1], /\*\*Replaced by the newer comment\.\*\*/);
  });

  it('taken back by deleting it, the problem is explained again', async () => {
    const r = await again((a) => [reply(a, '/ubisast false alarm a constant')], [bad]);
    const [, body] = r.seen.patched.find(([p]) => p.includes('/pulls/'));
    const [line] = (await start()).seen.lines;
    const back = await run(world([bad], { lineComments: [{ ...line, body }] }));
    assert.equal(back.code, 1);
    assert.match(back.seen.patched.find(([p]) => p.endsWith(`/comments/${line.id}`))[1], /\*\*How to fix:\*\*/);
    assert.equal(back.seen.reviews.length, 0, 'in the same comment');
  });
});

// ── start the check again ───────────────────────────────────────────────────────────────────────────────────────────

const HASH = 'a'.repeat(16);
async function recheck({ body = '/ubisast false alarm a constant', by = 'max', eventName = 'pull_request_review_comment', to = 50, edits = {}, runs = {}, status = 201, talk, action = 'created', onPull = true } = {}) {
  const seen = { reactions: [], started: [] };
  const known = { 4242: { event: 'pull_request', head_sha: 'abc', status: 'completed', conclusion: 'failure' }, ...runs };
  const comments = talk ?? [{ id: 1, user: { type: 'Bot' }, body: `<!-- ubisast-check ${HASH} -->\n### x\n<!-- run 4242 -->` }];
  const github = await listen(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    if (await people(req, res, url, { roles: { max: 'maintain', wes: 'write' }, edits })) return undefined;
    const path = url.pathname.replace('/repos/acme/app', '');
    if (path.endsWith('/reactions')) {
      seen.reactions.push([path, JSON.parse((await read(req)).toString()).content]);
      return send(res, 201, {});
    }
    const [, id] = /^\/actions\/runs\/(\d+)/.exec(path) ?? [];
    if (path.endsWith('/rerun-failed-jobs')) {
      seen.started.push(id);
      return send(res, status, {});
    }
    if (id) return known[id] ? send(res, 200, known[id]) : send(res, 404, {});
    if (path === '/pulls/7') return send(res, 200, { head: { sha: 'abc' } });
    if (path === '/issues/7/comments') return send(res, 200, comments);
    if (path === '/pulls/comments/50') return send(res, 200, { user: { type: 'Bot' }, body: `<!-- ubisast-check ${HASH} ${'b'.repeat(16)} -->\n**x**` });
    return send(res, 200, { user: { type: 'User' }, body: 'hello' });
  });
  const temp = mkdtempSync(join(tmpdir(), 'uc-again-'));
  const onLine = eventName === 'pull_request_review_comment';
  const event = {
    action, comment: { id: 60, node_id: 'N', body, user: { type: 'User', login: by }, ...(onLine ? { in_reply_to_id: to } : {}) },
    ...(onLine ? { pull_request: { number: 7 } } : { issue: { number: 7, ...(onPull ? { pull_request: {} } : {}) } }),
  };
  writeFileSync(join(temp, 'event.json'), JSON.stringify(event));
  const p = spawn(process.execPath, [fileURLToPath(new URL('../src/recheck.js', import.meta.url))], {
    env: {
      PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, 'INPUT_GITHUB-TOKEN': 'ghs_test', GITHUB_API_URL: github.url, GITHUB_GRAPHQL_URL: `${github.url}/graphql`,
      GITHUB_REPOSITORY: 'acme/app', GITHUB_EVENT_NAME: eventName, GITHUB_EVENT_PATH: join(temp, 'event.json'),
    },
  });
  let out = '';
  p.stdout.on('data', (d) => (out += d));
  p.stderr.on('data', (d) => (out += d));
  const code = await new Promise((resolve) => p.on('close', resolve));
  github.close();
  rmSync(temp, { recursive: true, force: true, maxRetries: 3 });
  return { code, out, ...seen };
}

describe('the action that starts the check again', at, () => {
  it('starts the failed check and marks the reply as seen', async () => {
    const r = await recheck();
    assert.equal(r.code, 0, r.out);
    assert.deepEqual(r.started, ['4242']);
    assert.deepEqual(r.reactions, [['/pulls/comments/60/reactions', 'eyes']]);
    const talk = await recheck({ eventName: 'issue_comment', body: `/ubisast false alarm ${'b'.repeat(16)} a constant` });
    assert.deepEqual([talk.started, talk.reactions], [['4242'], [['/issues/comments/60/reactions', 'eyes']]]);
  });

  it('starts nothing for other comments and other people', async () => {
    for (const more of [{ body: 'thanks' }, { action: 'edited' }, { eventName: 'issue_comment', onPull: false }]) {
      const r = await recheck(more);
      assert.deepEqual([r.code, r.started, r.reactions], [0, [], []], JSON.stringify(more));
    }
    for (const more of [{ by: 'wes' }, { by: 'eve' }, { edits: { N: '2026-12-29' } }, { to: 51 }, { to: null }]) {
      const r = await recheck(more);
      assert.deepEqual([r.code, r.started, r.reactions[0]?.[1]], [0, [], 'confused'], JSON.stringify(more));
    }
  });

  it('starts only a failed check of the newest commit', async () => {
    const run4 = (more) => ({ runs: { 4242: { event: 'pull_request', head_sha: 'abc', status: 'completed', conclusion: 'failure', ...more } } });
    for (const more of [{ head_sha: 'old' }, { event: 'workflow_dispatch' }, { status: 'in_progress', conclusion: null }, { conclusion: 'success' }]) {
      assert.deepEqual((await recheck(run4(more))).started, [], JSON.stringify(more));
    }
    const faked = [{ id: 1, user: { type: 'User' }, body: `<!-- ubisast-check ${HASH} -->\n<!-- run 4242 -->` }];
    assert.deepEqual((await recheck({ talk: faked })).started, []);
  });

  it('says what is missing when GitHub refuses', async () => {
    const r = await recheck({ status: 403 });
    assert.equal(r.code, 1);
    assert.match(r.out, /actions: write/);
  });
});
