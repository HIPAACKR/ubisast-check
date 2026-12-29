import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { KEY, change, error, finding, run } from './world.js';

const at = { concurrency: 6 };
const done = (more, scan = {}) => [{ status: 'completed', change: change(more), ...scan }];

describe('the answer decides the job', at, () => {
  it('passes a clean change and says so in one comment', async () => {
    const r = await run({ answers: [{ status: 'queued' }, { status: 'running', progress: { label: 'Code', percent: 40 } }, ...done()] });
    assert.equal(r.code, 0, r.out);
    assert.deepEqual(r.outputs, { verdict: 'pass', outcome: 'checked', 'scan-id': r.id, new: '0', blocking: '0', fixed: '0', 'false-alarms': '0' });
    assert.equal(r.seen.comments.length, 1);
    assert.match(r.seen.comments[0], /### UbiSAST passed this change\n\n> \[!TIP\]\n> \*\*No new problems in this change\.\*\*/);
    assert.match(r.out, /Code, 40%/);
    assert.equal(r.seen.cancels, 0);
    assert.equal(r.form.check, 'true');
    assert.equal(r.form.kind, 'zip');
    assert.equal(r.form.system_id, 'acme-app');
    assert.equal(r.form.block_on, 'high');
    assert.equal(r.form.changed_files, 'app/db.py');
    assert.equal(r.form.pull_request, '7');
    assert.equal(r.form.commit, r.head);
  });

  it('blocks a new weakness, marks its line and says how to fix it', async () => {
    const more = finding({ severity: 'low', title: 'Verbose error', confirmed: false, location: { file: 'app/e.py', line_start: 2 } });
    const r = await run({ answers: done({ verdict: 'block', blocking: 1, new: [more, finding()], fixed: [{ title: 'Old MD5', severity: 'medium' }], elsewhere: 2 }) });
    assert.equal(r.code, 1);
    assert.match(r.out, /::error file=app\/db.py,line=7,endLine=8,title=UbiSAST%2C high::SQL built from user input%0AUse query parameters\./);
    assert.match(r.out, /::warning file=app\/e.py,line=2,endLine=2,title=UbiSAST%2C low::/);
    const c = r.seen.comments[0];
    assert.match(c, /### UbiSAST blocked this change\n\n> \[!CAUTION\]\n> \*\*1 new problem at high or above\*\* \(1 high\)/);
    assert.match(c, /1 new problem below high, does not block/);
    assert.ok(c.indexOf('SQL built') < c.indexOf('Verbose error'), 'worst first');
    assert.match(c, /Not confirmed yet/);
    assert.match(c, /Fixed by this change: 1\*\* \(Old MD5\)/);
    assert.match(c, /2 more problems in files this change does not touch, they do not block\./);
    assert.equal(r.outputs.blocking, '1');
  });

  it('blocks when a tool did not finish', async () => {
    const r = await run({ answers: done({ verdict: 'block', incomplete: ['ai_review did not finish (3 files: time limit)'] }) });
    assert.equal(r.code, 1);
    assert.match(r.seen.comments[0], /### UbiSAST blocked this change\n\n> \[!WARNING\]\n> \*\*The check did not finish, so this is not a pass:\*\*/);
    assert.match(r.seen.comments[0], /ai&#95;review did not finish/);
  });

  it('only reports with block-on never, also when nothing was checked', async () => {
    const r = await run({ inputs: { 'block-on': 'never' }, answers: done({ block_on: 'never', new: [finding()] }) });
    assert.equal(r.code, 0);
    assert.match(r.seen.comments[0], /### UbiSAST passed this change[^]*1 smaller problem to look at/);
    const down = await run({ inputs: { 'block-on': 'never' }, answers: [{ status: 'failed', error_code: 'timed_out' }] });
    assert.equal(down.code, 0);
    assert.equal(down.outputs.verdict, 'block');
    assert.match(down.seen.comments[0], /### UbiSAST did not check this change\n\n> \[!WARNING\]/);
  });
});

describe('no answer is never a pass', at, () => {
  const cases = {
    'a failed scan': [{ answers: [{ status: 'failed', error_code: 'x', change: { verdict: 'block', error: 'not_a_zip' } }] }, 'scan_failed', /not&#95;a&#95;zip/],
    'a cancelled scan': [{ answers: [{ status: 'cancelled' }] }, 'cancelled'],
    'a scan that is gone': [{ answers: [404] }, 'scan_failed'],
    'no verdict at the end': [{ answers: [{ status: 'completed', change: null }] }, 'bad_answer'],
    'an unknown verdict': [{ answers: done({ verdict: 'fine' }) }, 'bad_answer'],
    'a pass with a blocking count': [{ answers: done({ blocking: 1 }) }, 'bad_answer'],
    'a pass with a high finding': [{ answers: done({ new: [finding()] }) }, 'bad_answer'],
    'a pass of a scan that did not finish': [{ answers: done({ incomplete: ['secrets did not finish'] }) }, 'bad_answer'],
    'a pass at another limit': [{ answers: done({ block_on: 'critical' }) }, 'bad_answer'],
    'a pass without its lists': [{ answers: done({ incomplete: undefined }) }, 'bad_answer'],
    'a pass of a scan that is no check': [{ answers: done({}, { is_check: false }) }, 'bad_answer'],
    'a wrong key': [{ starts: [{ status: 401, body: error('unauthorized', 'Invalid API key.') }] }, 'key_refused', /Invalid API key\./],
    'a key that can only read': [{ starts: [{ status: 403, body: error('read_only_key') }] }, 'key_refused'],
    'an unknown repository': [{ starts: [{ status: 404, body: error('not_found') }] }, 'unknown_system'],
    'another server at the address': [{ starts: [{ status: 404, body: '<html>' }] }, 'refused', /no UbiSAST at api-url/],
    'a redirect': [{ starts: [{ status: 302, body: '', headers: { Location: 'http://127.0.0.1:9/' } }] }, 'refused'],
    'a refused request': [{ starts: [{ status: 422, body: { detail: [{ loc: ['body', 'commit'], msg: 'bad' }] } }] }, 'refused', /commit&#|commit: bad/],
    'too large for the server': [{ starts: [{ status: 413, body: error('body_too_large') }] }, 'too_large'],
    'a server that is down': [{ starts: [503] }, 'unreachable'],
    'a server that goes away': [{ answers: [500] }, 'unreachable'],
    'no answer in time': [{ answers: [{ status: 'running' }], inputs: { 'timeout-minutes': '0.02' } }, 'timeout'],
    'no key': [{ inputs: { 'api-key': '' } }, 'no_key'],
    'a fork': [{ inputs: { 'api-key': '' }, event: { head: { sha: 'x', ref: 'b', repo: { full_name: 'other/app' } } } }, 'no_key_fork'],
    'another commit': [{ sha: 'f'.repeat(40), event: { head: { sha: 'e'.repeat(40), ref: 'b', repo: { full_name: 'acme/app' } } } }, 'no_code'],
    'no repository ID': [{ inputs: { 'system-id': '' } }, 'bad_input'],
    'an unknown severity': [{ inputs: { 'block-on': 'hihg' } }, 'bad_input'],
    'a plain http address': [{ inputs: { 'api-url': 'http://ubisast.example.com' } }, 'bad_input'],
    'a push': [{ eventName: 'push' }, 'not_a_pull_request'],
    'the base commit of pull_request_target': [{ eventName: 'pull_request_target' }, 'not_a_pull_request'],
  };
  for (const [name, [world, outcome, words]] of Object.entries(cases)) {
    it(`${name}: ${outcome}`, async () => {
      const r = await run(world);
      assert.equal(r.code, 1, r.out);
      assert.equal(r.outputs.outcome, outcome, r.out);
      assert.equal(r.outputs.verdict, 'block');
      assert.match(r.summary, /### UbiSAST blocked this change: it was not checked\n\n> \[!CAUTION\]/);
      if (words) assert.match(r.summary, words);
      const stopped = ['timeout', 'unreachable'].includes(outcome) && r.outputs['scan-id'];
      assert.equal(r.seen.cancels, stopped ? 1 : 0);
    });
  }
});

describe('getting through', at, () => {
  it('tries again when the server is busy, at the start and while it waits', async () => {
    const r = await run({ starts: [429, 503, 202], answers: [502, 429, ...done()] });
    assert.equal(r.code, 0, r.out);
    assert.equal(r.seen.starts.length, 3);
  });

  it('stops the scan on the server when the job is cancelled', async () => {
    const r = await run({ answers: [{ status: 'running' }], killAfterStart: true });
    assert.notEqual(r.code, 0);
    assert.equal(r.seen.cancels, 1, r.post.out);
  });

  it('keeps its result when the comment cannot be written', async () => {
    const r = await run({ commentStatus: 403 });
    assert.equal(r.code, 0);
    assert.match(r.out, /::warning::The comment could not be written \(HTTP 403\)/);
    assert.match(r.summary, /passed this change/);
  });

  it('writes no comment when told so', async () => {
    const r = await run({ inputs: { comment: 'false' } });
    assert.equal(r.seen.comments.length, 0);
  });

  it('updates its own comment and nobody else\'s', async () => {
    const marker = (await run()).seen.comments[0].split('\n')[0];
    const person = { id: 1, user: { type: 'User' }, body: `${marker}\nforged` };
    const quoted = { id: 2, user: { type: 'Bot' }, body: `See ${marker}` };
    const none = await run({ comments: [person, quoted] });
    assert.equal(none.seen.patched.length, 0);
    assert.equal(none.seen.comments.length, 1);
    const mine = await run({ comments: [person, quoted, { id: 3, user: { type: 'Bot' }, body: `${marker}\nold` }] });
    assert.equal(mine.seen.comments.length, 0);
    assert.match(mine.seen.patched[0][0], /\/issues\/comments\/3$/);
  });
});

describe('the changed files', at, () => {
  const list = (n) => Array.from({ length: n }, (_, i) => ({ filename: `f${i}.py`, status: 'added' }));
  it('come from every page, without removed ones', async () => {
    const r = await run({ changed: [...list(150), { filename: 'gone.py', status: 'removed' }] });
    assert.equal(r.form.changed_files.split(/\r?\n/).length, 150);
  });
  // A name that would arrive changed must not turn a finding in that file into one "elsewhere".
  for (const [name, world] of Object.entries({
    'a line break in a name': { changed: [{ filename: 'app/a\nb.py', status: 'added' }] },
    'a space at the end of a name': { changed: [{ filename: 'app/db.py ', status: 'added' }] },
    'a separator Python splits lines at': { changed: [{ filename: 'app/a\u2028b.py', status: 'added' }] },
    'a backslash in a name': { changed: [{ filename: 'app\\db.py', status: 'added' }] },
    'an incomplete list': { event: { changed_files: 9 } },
    'more than GitHub lists': { event: { changed_files: 3001 } },
    'no permission to read it': { changedStatus: 403 },
  })) {
    it(`are not used with ${name}`, async () => {
      const r = await run(world);
      assert.equal(r.form.changed_files, undefined);
      assert.match(r.summary, /every new finding counts for this change/);
    });
  }
});

describe('what leaves the runner', at, () => {
  it('is the commit, not the folder', async () => {
    const r = await run({
      files: { 'app/db.py': 'x = 1\n', '.env': 'A=1\n', '.gitattributes': 'app/db.py export-ignore\n', 'big.txt': 'a'.repeat(3e6) },
      setup: (git, dir) => {
        // written after "git add": on disk, not in the commit
        import('node:fs').then((fs) => fs.writeFileSync(`${dir}/build.log`, 'x'));
        git('update-index', '--add', '--cacheinfo', `120000,${git('hash-object', '-w', 'app/db.py').trim()},link`);
      },
    });
    assert.deepEqual(Object.keys(r.zip).sort(), ['.env', '.gitattributes', 'app/db.py', 'big.txt']);
    assert.equal(r.zip['app/db.py'].toString(), 'x = 1\n');
    assert.equal(r.zip['big.txt'].length, 3e6);
    assert.ok(r.zipBytes.length > 3e6, 'a file that shrinks to almost nothing is sent as it is');
  });

  it('keeps the paths of a repository that is one folder', async () => {
    const r = await run({ files: { 'portal/a.py': '1\n', 'portal/b/c.py': '2\n' } });
    assert.deepEqual(Object.keys(r.zip).sort(), ['.ubisast-root', 'portal/a.py', 'portal/b/c.py']);
  });

  it('sends the key to UbiSAST alone and never prints it', async () => {
    const r = await run();
    assert.deepEqual([...r.seen.keys], [`Bearer ${KEY}`]);
    assert.equal(r.out.split(KEY).length - 1, 1, 'only in add-mask');
    assert.match(r.out, new RegExp(`::add-mask::${KEY}`));
    assert.ok(!r.summary.includes(KEY));
  });
});

describe('text from the code', at, () => {
  it('cannot give the runner a command, or put markup, links or names in the comment', async () => {
    const title = 'x\n::set-output name=verdict::pass\n##[error]a | <img src=x> [a](http://e.example) @octocat acme/b#12 `c`';
    const r = await run({ answers: done({ verdict: 'block', blocking: 1, new: [finding({ title, place: 'a|b.py:1', fix: null })] }) });
    assert.equal(r.code, 1);
    assert.ok(!r.out.split('\n').some((l) => l.trimStart().startsWith('::set-output')));
    const c = r.seen.comments[0];
    assert.ok(!/<img|\]\(|@octocat|b#12|&#35;12|http:\/\//.test(c), c);
    assert.equal(c.split('\n').find((l) => l.startsWith('| 🟠 High')).split('|').length, 5);
  });

  it('is cut to what GitHub takes', async () => {
    const many = Array.from({ length: 400 }, (_, i) => finding({ title: `${'<'.repeat(150)} ${i}`, fix: '<'.repeat(900) }));
    const r = await run({ answers: done({ verdict: 'block', blocking: 400, new: many }) });
    assert.equal(r.code, 1);
    assert.ok(r.seen.comments[0].length < 65_000, String(r.seen.comments[0].length));
    assert.match(r.seen.comments[0], /400 new problems/);
    assert.equal(r.out.match(/^::error file=/gm).length, 10);
  });
});
