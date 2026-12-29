// How the answer looks on the pull request. The findings are those of a real check (29 Dec 2026), shortened.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { block, locate, patched, shown } from '../src/place.js';
import { problems } from '../src/findings.js';
import { added, change, finding, run } from './world.js';

const at = { concurrency: 6 };
const SHOP = `import subprocess

@bp.get("/search")
def search():
    item = request.args.get("item", "")
    rows = db.execute(
        f"SELECT id FROM orders WHERE item LIKE '%{item}%'"
    )
    return rows
`;
const PATCH = `--- a/shop.py
+++ b/shop.py
@@ -4,6 +4,7 @@
 def search():
     item = request.args.get("item", "")
     rows = db.execute(
-        f"SELECT id FROM orders WHERE item LIKE '%{item}%'"
+        "SELECT id FROM orders WHERE item LIKE ?",
+        (f"%{item}%",),
     )
     return rows
`;
const sql = finding({
  fingerprint: 'sql', severity: 'critical', title: 'SQL statement built from strings', place: 'shop.py:7',
  location: { file: 'shop.py', line_start: 7, line_end: 7 }, fix: 'Pass the values as query parameters.',
});
const sqlMore = {
  fingerprint: 'sql', layer: 'code', rule_id: 'sql_built_from_strings',
  evidence: { proof_steps: ["Line 7 puts `item` into the SQL text.", 'line 5: item = request.args.get("item", "")'] },
  fix: { text: 'x', patch: PATCH },
};
const vuln = (id, severity, fixed_in, more = {}) => [
  finding({ fingerprint: id, severity, title: `pyyaml 5.3 has a known vulnerability (${id})`, cwe: null, place: 'pyyaml 5.3', location: { file: 'requirements.txt' }, fix: `Upgrade pyyaml to ${fixed_in} or later.` }),
  { fingerprint: id, layer: 'dependencies', rule_id: id, evidence: {}, package: { name: 'pyyaml', version: '5.3', ecosystem: 'python', fixed_in, locations: ['requirements.txt'], known_exploited: false, ...more } },
];
const REQS = 'Flask==3.1.3\nPyYAML==5.3  # config\n';
const world = (more = {}) => {
  const [a, aMore] = vuln('CVE-2020-1747', 'critical', '5.3.1');
  const [b, bMore] = vuln('CVE-2020-14343', 'critical', '5.4');
  return {
    files: { 'shop.py': SHOP, 'requirements.txt': REQS },
    changed: [
      { filename: 'shop.py', status: 'added', patch: added(SHOP) },
      { filename: 'requirements.txt', status: 'modified', patch: '@@ -1 +1,2 @@\n Flask==3.1.3\n+PyYAML==5.3  # config' },
    ],
    answers: [{ status: 'completed', change: change({ verdict: 'block', blocking: 3, new: [a, sql, b] }) }],
    report: [aMore, sqlMore, bMore],
    ...more,
  };
};

describe('comments on the lines of the change', at, () => {
  it('explain each problem where it is, with a fix GitHub can apply', async () => {
    const r = await run(world());
    assert.equal(r.code, 1, r.out);
    assert.equal(r.seen.reviews.length, 1, 'one review, one mail');
    assert.equal(r.seen.reviews[0].commit_id, r.head);
    assert.equal(r.seen.reviews[0].event, 'COMMENT');
    const [reqs, code] = [...r.seen.lines].sort((x, y) => (x.path < y.path ? -1 : 1));
    assert.deepEqual([code.path, code.line, code.start_line], ['shop.py', 7, undefined]);
    assert.match(code.body, /^<!-- ubisast-check \w{16} \w{16} -->\n\*\*🔴 Critical: SQL statement built from strings\*\*\n/);
    assert.match(code.body, /Line 7 puts <code>item<\/code> into the SQL text\./);
    assert.match(code.body, /- Line 5: <code>item = request\.args\.get&#40;/);
    assert.ok(code.body.includes('```suggestion\n        "SELECT id FROM orders WHERE item LIKE ?",\n        (f"%{item}%",),\n```'), code.body);
    assert.match(code.body, /Read it before you use it/);
    for (const c of r.seen.lines) assert.match(c.body, /<sub>\*\*Found by UbiSAST\.\*\* Blocks this pull request\./);
    assert.deepEqual([reqs.path, reqs.line], ['requirements.txt', 2]);
    assert.match(reqs.body, /pyyaml 5\.3 has 2 known vulnerabilities/);
    assert.match(reqs.body, /Upgrade pyyaml to 5\.4 or later\./);
    assert.ok(reqs.body.includes('```suggestion\nPyYAML==5.4  # config\n```'), reqs.body);
  });

  it('are linked from the comment, which counts problems and not vulnerabilities', async () => {
    const r = await run(world());
    assert.equal(r.seen.comments.length, 1);
    assert.equal(r.seen.patched.length, 1);
    const [, c] = r.seen.patched[0];
    assert.match(c, /\*\*2 new problems at high or above\*\* \(2 critical\)\. Each one is explained on its line/);
    assert.equal(c.match(/<a href="https:\/\/github\.example\/pull\/7#r50\d">/g).length, 2);
    assert.ok(!c.includes('Details'), 'not said twice');
    assert.equal(r.outputs.new, '3');
    assert.ok(!/^::error file=/m.test(r.out), 'no second mark on the same line');
    assert.match(r.summary, /Details and fixes[^]*```diff/);
    assert.match(r.summary, /Details and fixes[^]*nvd\.nist\.gov\/vuln\/detail\/CVE-2020-1747/);
  });

  it('are not repeated on the next push, and say when a problem is gone', async () => {
    const first = await run(world());
    const lines = first.seen.lines.map((c) => ({ ...c }));
    const again = await run(world({ lineComments: lines }));
    assert.equal(again.seen.reviews.length, 0);
    assert.equal(again.seen.patched.filter(([p]) => p.includes('/pulls/')).length, 0);
    const [reqs] = lines.filter((c) => c.path === 'requirements.txt');
    const fixed = await run(world({ lineComments: lines, answers: [{ status: 'completed', change: change({ verdict: 'block', blocking: 1, new: [sql] }) }] }));
    const said = fixed.seen.patched.filter(([p]) => p.includes('/pulls/'));
    assert.equal(said.length, 1);
    assert.match(said[0][0], new RegExp(`/pulls/comments/${reqs.id}$`));
    assert.match(said[0][1], /^<!-- [^\n]+ -->\n\*\*No longer found in \w{7}\.\*\*\n\n\*\*🔴 Critical: pyyaml 5\.3 has 2 known vulnerabilities\*\*$/);
    const later = await run(world({ lineComments: [{ ...reqs, body: said[0][1] }], answers: [{ status: 'completed', change: change() }] }));
    assert.equal(later.seen.patched.length, 0, 'said once');
  });

  it('say nothing is gone when the check did not finish', async () => {
    const first = await run(world());
    const r = await run(world({ lineComments: first.seen.lines, answers: [{ status: 'completed', change: change({ verdict: 'block', incomplete: ['dependencies did not finish'] }) }] }));
    assert.equal(r.seen.patched.filter(([p]) => p.includes('/pulls/')).length, 0);
  });

  it('leave comments of people alone, also with the marker copied into them', async () => {
    const first = await run(world());
    const forged = first.seen.lines.map((c) => ({ ...c, user: { type: 'User' } }));
    const r = await run(world({ lineComments: forged }));
    assert.equal(r.seen.reviews.length, 1);
    assert.equal(r.seen.patched.filter(([p]) => p.includes('/pulls/')).length, 0);
  });

  it('follow a line that a later push moved', async () => {
    const first = await run(world());
    const outdated = first.seen.lines.map((c) => ({ ...c, line: null }));
    const r = await run(world({ lineComments: outdated }));
    assert.equal(r.seen.reviews[0].comments.length, 2);
    assert.match(r.seen.patched.find(([p]) => p.includes('/pulls/'))[1], /\*\*Moved, see the newer comment\.\*\*/);
  });

  it('fall back to the comment and the marks for a line the diff does not show', async () => {
    const r = await run(world({ changed: [{ filename: 'shop.py', status: 'modified', patch: '@@ -1,2 +1,2 @@\n-import os\n+import subprocess\n ' }] }));
    assert.equal(r.seen.reviews.length, 0);
    assert.match(r.seen.comments[0], /How to fix each one is below/);
    assert.match(r.seen.comments[0], /Suggested change[^]*```diff/);
    assert.match(r.seen.comments[0], /<a href="https:\/\/github\.example\/acme\/app\/blob\/\w{40}\/shop\.py#L7">/);
    assert.match(r.out, /^::error file=shop\.py,line=7/m);
  });

  it('are off with line-comments false, and a refusal changes nothing else', async () => {
    const off = await run(world({ inputs: { 'line-comments': 'false' } }));
    assert.equal(off.seen.reviews.length, 0);
    assert.match(off.seen.comments[0], /How to fix each one is below/);
    const refused = await run(world({ lineStatus: 403 }));
    assert.equal(refused.code, 1);
    assert.match(refused.out, /::warning::The comments on the changed lines could not be written/);
    assert.match(refused.out, /^::error file=shop\.py/m);
    const one = await run(world({ lineStatus: 422 }));
    assert.equal(one.seen.lines.length, 2, 'one by one when GitHub refuses the review');
  });

  it('work without the report, with less detail', async () => {
    const r = await run(world({ report: 500 }));
    assert.equal(r.code, 1);
    assert.equal(r.outputs.outcome, 'checked');
    assert.match(r.out, /The report could not be read/);
    assert.equal(r.seen.lines.length, 1);
    assert.ok(!r.seen.lines[0].body.includes('suggestion'));
  });

  it('never show what is next to a secret, and hold text of the code as text', async () => {
    const secret = finding({ fingerprint: 's', title: 'Password `x` @octocat <b>', place: 'shop.py:5', location: { file: 'shop.py', line_start: 5, line_end: 5 } });
    const r = await run(world({
      answers: [{ status: 'completed', change: change({ verdict: 'block', blocking: 1, new: [secret] }) }],
      report: [{ fingerprint: 's', layer: 'secrets', evidence: { proof_steps: ['It is Hunter2-xx.'], snippet_masked: 'Hunter2-xx' }, fix: { text: 'x', patch: PATCH } }],
    }));
    const all = r.seen.lines[0].body + r.seen.comments[0] + r.summary;
    assert.ok(!all.includes('Hunter2'));
    assert.ok(!all.includes('suggestion\n'));
    assert.ok(!/@octocat|<b>/.test(all));
  });
});

describe('a suggestion', at, () => {
  const lines = SHOP.replace(/\n$/, '').split('\n');
  it('goes to the line with the checked text, or nowhere', () => {
    assert.deepEqual(locate(lines, shown(added(SHOP)), 7), { from: 7, to: 7 });
    assert.deepEqual(locate(lines, shown(added(`# one more\n${SHOP}`)), 7), { from: 8, to: 8 }, 'the branch is a line behind');
    assert.equal(locate(lines, shown(added(SHOP.replace('LIKE', 'like'))), 7), null, 'other text');
    assert.equal(locate(['x', 'a', 'a'], shown(added('b\na\nc\na')), 1), null);
    assert.equal(locate(['a'], shown(added('b\na\nc\na')), 1), null, 'two places');
    assert.equal(locate(lines, shown('@@ -1,2 +1,2 @@\n a\n b\n@@ -7 +7 @@\n c'), 2, 7), null, 'two parts of the diff');
  });
  it('is only made from a patch that fits the file', () => {
    const after = patched(lines, PATCH);
    assert.deepEqual(block(lines, after, 7), { from: 7, to: 7, text: ['        "SELECT id FROM orders WHERE item LIKE ?",', '        (f"%{item}%",),'] });
    assert.equal(patched(lines, PATCH.replace('def search', 'def find')), null);
    assert.equal(patched(lines, 'no patch'), null);
    assert.deepEqual(block(['a', 'b'], ['a', 'new', 'b'], 2), { from: 2, to: 2, text: ['new', 'b'] }, 'added lines take their neighbour along');
    assert.deepEqual(block(['a', 'a', 'b'], ['a', 'b'], 1), { from: 1, to: 2, text: ['a'] });
    assert.equal(block(['a'], ['a'], 1), null);
    assert.equal(block(Array.from({ length: 60 }, (_, i) => `${i}`), Array.from({ length: 60 }, (_, i) => `x${i}`), 5), null, 'too long to review');
  });
  it('cannot be ended by the code in it', async () => {
    const text = 'a = 1\nb = "```"\n';
    const patch = '--- a/n.py\n+++ b/n.py\n@@ -1,2 +1,2 @@\n a = 1\n-b = "```"\n+b = "````"\n';
    const f = finding({ fingerprint: 'n', place: 'n.py:2', location: { file: 'n.py', line_start: 2, line_end: 2 } });
    const r = await run({
      files: { 'n.py': text }, changed: [{ filename: 'n.py', status: 'added', patch: added(text) }],
      answers: [{ status: 'completed', change: change({ verdict: 'block', blocking: 1, new: [f] }) }],
      report: [{ fingerprint: 'n', layer: 'code', evidence: {}, fix: { patch } }],
    });
    assert.ok(r.seen.lines[0].body.includes('`````suggestion\nb = "````"\n`````'), r.seen.lines[0].body);
  });
});

describe('packages', at, () => {
  const group = (...list) => problems(list.map(([f]) => f), new Map(list.map(([f, more]) => [f.fingerprint, more])), 'high');
  it('are one problem with the version that fixes all of it', () => {
    const [p, ...rest] = group(vuln('CVE-1-1', 'medium', '5.9'), vuln('CVE-1-2', 'high', '5.10'), vuln('CVE-1-3', 'low', null));
    assert.equal(rest.length, 0);
    assert.equal(p.severity, 'high');
    assert.equal(p.blocks, true);
    assert.equal(p.fix, 'Upgrade pyyaml to 5.10 or later. 1 of the 3 have no fixed version yet.');
  });
  it('name every version when two cannot be compared', () => {
    const [p] = group(vuln('CVE-1-1', 'high', '6.0-rc1'), vuln('CVE-1-2', 'high', '6.0'));
    assert.match(p.fix, /highest of these versions or later: 6\.0-rc1, 6\.0\./);
    assert.equal(p.package.to, null);
  });
  it('say when attackers use one', () => {
    const [p] = group(vuln('CVE-1-1', 'high', '6.0', { known_exploited: true }));
    assert.deepEqual(p.why, ['Attackers are known to use it.']);
  });
});
