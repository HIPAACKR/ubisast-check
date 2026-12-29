// What people read: the comment, the comments on the lines, the job summary, the marks in the job.
import { createHash } from 'node:crypto';
import { SEVERITIES } from './findings.js';
import { OUTCOMES } from './outcomes.js';

const MOST_TEXT = 60_000; // GitHub refuses a comment over 65,536
const MOST_ROWS = 50;
const MOST_CARDS = 20;
const NO_WIDTH = '\u200b';

/** Text from the code or the server as plain text: no markup, no links, nobody is notified by an "@name". */
export function text(value, most = 300) {
  const s = String(value ?? '').replace(/\s+/g, ' ').trim();
  const cut = s.length > most ? `${s.slice(0, most - 1)}…` : s;
  // GitHub looks for "@name", "#12" and addresses in the finished text, after entities are read, so those get a
  // character without width behind their first sign.
  return cut
    .replace(/[&<>\\`*_{}[\]()#|~!]/g, (c) => `&#${c.charCodeAt(0)};${c === '#' ? NO_WIDTH : ''}`)
    .replace(/@/g, `@${NO_WIDTH}`)
    .replace(/:\/\//g, `:${NO_WIDTH}//`)
    .replace(/\bwww\./gi, `www${NO_WIDTH}.`);
}
export const code = (value, most = 200) => {
  const s = String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, most);
  return s ? `<code>${text(s, most)}</code>` : '';
};

/** Text in which `words` between backticks read as code. */
const prose = (value, most) =>
  String(value ?? '').slice(0, most).split(/`([^`\n]+)`/).map((part, i) => {
    if (i % 2) return code(part);
    const [, before, inner, after] = /^(\s*)([^]*?)(\s*)$/.exec(part);
    return `${before && ' '}${text(inner, most)}${after && ' '}`;
  }).join('').trim();

export const markerOf = (...parts) =>
  `<!-- ubisast-check ${createHash('sha256').update(parts.join('\n')).digest('hex').slice(0, 16)} -->`;

const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const SIGNS = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵' };
const severityOf = (s) => `${SIGNS[s] ?? '⚪'} ${text(capital(s ?? 'unknown'))}`;
const box = (kind, ...lines) => [`> [!${kind}]`, ...lines.map((l) => `> ${l}`), ''];
const folded = (title, lines) => [`<details><summary>${title}</summary>`, '', ...lines, '</details>', ''];

/** Code as it is, in a fence longer than any in it, so nothing in it can end the block. */
function fence(kind, lines) {
  const longest = Math.max(2, ...lines.flatMap((l) => (l.match(/`+/g) ?? []).map((run) => run.length)));
  const mark = '`'.repeat(longest + 1);
  return [`${mark}${kind}`, ...lines, mark];
}

// Addresses are only made here, from an ID or a path: none is taken over from the answer.
const link = (url, inner) => (url ? `<a href="${url}">${inner}</a>` : inner);
const cweLink = (id) => (/^CWE-\d+$/.test(id ?? '') ? link(`https://cwe.mitre.org/data/definitions/${id.slice(4)}.html`, id) : '');
const advisory = (id) => {
  if (/^CVE-\d{4}-\d+$/.test(id ?? '')) return link(`https://nvd.nist.gov/vuln/detail/${id}`, id);
  if (/^GHSA(-[0-9a-z]{4}){3}$/.test(id ?? '')) return link(`https://github.com/advisories/${id}`, id);
  return text(id ?? 'unknown', 60);
};
function fileLink(p, blob) {
  if (!p.file || !blob) return code(p.place);
  const lines = p.from ? `#L${p.from}${p.to > p.from ? `-L${p.to}` : ''}` : '';
  return link(`${blob}/${p.file.split('/').map(encodeURIComponent).join('/')}${lines}`, code(p.place));
}

function tally(list) {
  const each = SEVERITIES.map((s) => [list.filter((p) => p.severity === s).length, s]).filter(([n]) => n);
  return each.map(([n, s]) => `${n} ${s}`).join(', ');
}

const COMMAND = '<code>/ubisast false alarm</code>';

/** What stands on the comment of a problem somebody called a false alarm. One line: the title follows it. */
export const settled = (p) => `**False alarm, says ${text(p.called.by, 60)}:** ${text(p.called.reason, 500)}`;

/** One problem in full. The first line is its title: it stays when the problem is gone (github.js). */
export function card(p, r, { inline = false } = {}) {
  const out = [`**${severityOf(p.severity)}: ${text(p.title, 200)}**`, ''];
  if (!inline) out.push(`Where: ${fileLink(p, r.blob)}`, '');
  if (p.why.length) out.push(...p.why.slice(0, 3).flatMap((w) => [prose(w, 700), '']));
  if (p.fix) out.push(`**How to fix:** ${prose(p.fix, 900)}`, '');
  const suggestion = inline ? p.at?.suggestion : null;
  const checked = 'The suggested change was checked by UbiSAST but not run. Read it before you use it.';
  if (suggestion) out.push(...fence('suggestion', suggestion), '');
  else if (p.patch) out.push(...folded('Suggested change', [...fence('diff', p.patch.trimEnd().split('\n')), '', checked, '']));
  if (p.seen.length) out.push(...folded('What UbiSAST saw', [...p.seen.slice(0, 6).map((s) => s.replace(/^line (\d+):\s*([^]*)$/, (_, n, seen) => `- Line ${n}: ${code(seen, 300)}`)), '']));
  if (p.advisories.length) {
    const rows = p.advisories.slice(0, 30).map(
      (a) => `- ${advisory(a.id)}, ${text(a.severity ?? 'unknown')}: ${a.fixed ? `fixed in ${text(a.fixed, 60)}` : 'no fixed version yet'}`,
    );
    if (p.advisories.length > 30) rows.push(`- and ${p.advisories.length - 30} more`);
    out.push(...folded(count(p.advisories.length, 'known vulnerability', 'known vulnerabilities'), [...rows, '']));
  }
  const foot = [
    // GitHub signs the comment as github-actions, so it says itself who found this.
    `**Found by UbiSAST.** ${p.blocks ? 'Blocks this pull request.' : 'Does not block.'}`,
    p.confirmed ? '' : 'Not confirmed yet: read the code before you change it.',
    suggestion ? (p.package ? 'Test the new version before you merge.' : checked) : '',
    cweLink(p.cwe) && `${cweLink(p.cwe)}.`,
  ];
  out.push(`<sub>${foot.filter(Boolean).join(' ')}</sub>`);
  if (p.blocks) {
    const how = inline ? `reply ${COMMAND} and why` : `comment ${COMMAND.replace('</code>', ` ${p.key}</code>`)} and why`;
    out.push('', `<sub>Not a real problem? Someone with the role maintain or admin can ${how}.</sub>`);
  }
  return out.join('\n');
}

function table(list, r) {
  const out = ['| Severity | Problem | Where |', '|---|---|---|'];
  for (const p of list.slice(0, MOST_ROWS)) {
    const more = p.confirmed ? '' : '<br><sub>Not confirmed yet</sub>';
    const at = p.at ? `${p.at.path}:${p.at.from}` : p.place;
    const where = p.url ? link(p.url, code(at)) : fileLink(p, r.blob);
    out.push(`| ${severityOf(p.severity)} | ${text(p.title, 160)}${more} | ${where} |`);
  }
  if (list.length > MOST_ROWS) out.push('', `And ${list.length - MOST_ROWS} more, less severe or equal.`);
  return [...out, ''];
}

function answer(r, { full }) {
  const { change, problems } = r;
  const out = [];
  const stop = problems.filter((p) => p.blocks);
  const rest = problems.filter((p) => !p.blocks);
  const passed = r.verdict === 'pass';
  const onLines = problems.some((p) => p.url);
  if (stop.length) {
    const next = onLines ? 'Each one is explained on its line of the change.' : 'How to fix each one is below.';
    out.push(...box('CAUTION', `**${count(stop.length, 'new problem')} at ${r.blockOn} or above** (${tally(stop)}). ${next} Push the fix and this check runs again.`));
  } else if (!passed && !change.incomplete.length) {
    out.push(...box('CAUTION', 'UbiSAST answered "block" without a reason this action knows.'));
  } else if (!change.incomplete.length) {
    out.push(...box('TIP', rest.length ? `**Nothing that blocks.** ${count(rest.length, 'smaller problem')} to look at (${tally(rest) || 'severity unknown'}).` : r.called.length ? '**Nothing that blocks.**' : '**No new problems in this change.**'));
  }
  if (change.incomplete.length) {
    out.push(...box('WARNING', `**The check did not finish${passed ? '' : ', so this is not a pass'}:**`, ...change.incomplete.slice(0, 10).map((l) => `- ${text(l, 400)}`)));
  }
  if (stop.length) out.push(...table(stop, r));
  if (rest.length) {
    const title = r.blockOn === 'never' ? count(rest.length, 'new problem') : `${count(rest.length, 'new problem')} below ${r.blockOn}, ${rest.length === 1 ? 'does' : 'do'} not block`;
    out.push(...(stop.length ? folded(title, table(rest, r)) : table(rest, r)));
  }
  const cards = problems.filter((p) => full || !p.url).slice(0, MOST_CARDS);
  if (cards.length && !r.short) {
    const title = onLines && !full ? 'Details of the problems outside the changed lines' : 'Details and fixes';
    out.push(...folded(title, cards.flatMap((p) => [card(p, r), '', '---', '']).slice(0, -2)));
  }
  if (r.called.length) {
    out.push(`**Called a false alarm: ${r.called.length}.** ${r.called.length === 1 ? 'It does' : 'They do'} not block this pull request.`, '');
    const one = (p) => `- ${p.url ? link(p.url, code(p.place)) : fileLink(p, r.blob)} ${text(p.title, 160)}. ${text(p.called.by, 60)}: ${text(p.called.reason, 500)}`;
    out.push(...r.called.slice(0, MOST_ROWS).map(one), '');
    if (r.called.length > MOST_ROWS) out.push(`And ${r.called.length - MOST_ROWS} more.`, '');
  }
  if (change.fixed.length) {
    const names = change.fixed.slice(0, 5).map((f) => text(f.title, 120)).join('; ');
    out.push(`✅ **Fixed by this change: ${change.fixed.length}** (${names}${change.fixed.length > 5 ? '; …' : ''})`, '');
  }
  if (change.elsewhere) {
    out.push(`${capital(count(change.elsewhere, 'more problem'))} in files this change does not touch, ${change.elsewhere === 1 ? 'it does' : 'they do'} not block.`, '');
  }
  return out;
}

function headline(r) {
  if (r.outcome !== 'checked') return r.blockOn === 'never' ? 'UbiSAST did not check this change' : 'UbiSAST blocked this change: it was not checked';
  if (r.verdict === 'pass') return r.change.incomplete.length ? 'UbiSAST could not check all of this change' : 'UbiSAST passed this change';
  return 'UbiSAST blocked this change';
}

/** The comment; with `full` the job summary, which holds every detail because it has no comments on lines. */
export function markdown(r, { full = false } = {}) {
  const out = [`### ${headline(r)}`, ''];
  if (r.outcome === 'checked') {
    out.push(...answer(r, { full }));
  } else {
    const [why, next] = OUTCOMES[r.outcome];
    const lines = [`**${text(capital(why))}.** ${text(next, 600)}`];
    if (r.detail) lines.push('', text(r.detail, 600));
    out.push(...box(r.blockOn === 'never' ? 'WARNING' : 'CAUTION', ...lines), 'This says nothing about the code itself.', '');
  }
  if (r.notes?.length) out.push(...r.notes.map((n) => `- ${text(n, 600)}`), '');
  const foot = [];
  if (r.commit) foot.push(`Commit ${code(r.commit.slice(0, 7))}`);
  foot.push(r.blockOn === 'never' ? 'Report only' : `Blocks on ${r.blockOn} or above`);
  if (r.scanId) foot.push(`Scan ${code(r.scanId)}`);
  out.push(`<sub>${foot.join('. ')}.</sub>`);
  const body = out.join('\n');
  if (body.length <= MOST_TEXT || r.short) return body;
  return markdown({ ...r, short: true }, { full });
}

/** GitHub shows ten errors and ten warnings of a step on the changed lines. Not for what has its own comment there. */
export function marks(r) {
  if (r.outcome !== 'checked') return [];
  const out = { error: [], warning: [] };
  for (const p of r.problems) {
    const level = p.blocks ? 'error' : 'warning';
    const file = p.at?.path ?? p.file;
    if (p.url || !file || out[level].length >= 10) continue;
    out[level].push([
      level,
      [p.title, p.fix].filter(Boolean).join('\n').slice(0, 2000),
      { file, line: p.from ?? p.at?.from, endLine: p.to ?? p.at?.to, title: `UbiSAST, ${p.severity}` },
    ]);
  }
  return [...out.error, ...out.warning];
}
