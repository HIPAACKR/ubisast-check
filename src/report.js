// What people read: the comment, the job summary, the marks on the changed lines.
import { createHash } from 'node:crypto';
import { OUTCOMES } from './outcomes.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const MOST_TEXT = 60_000; // GitHub refuses a comment over 65,536
const MOST_ROWS = 50;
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

export const markerOf = (...parts) =>
  `<!-- ubisast-check ${createHash('sha256').update(parts.join('\n')).digest('hex').slice(0, 16)} -->`;

const rank = (f) => (SEVERITIES.includes(f.severity) ? SEVERITIES.indexOf(f.severity) : SEVERITIES.length);
export const blocks = (f, blockOn) => rank(f) <= SEVERITIES.indexOf(blockOn);
export const worstFirst = (findings) => [...findings].sort((a, b) => rank(a) - rank(b));
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function headline(r) {
  if (r.outcome !== 'checked') {
    const why = OUTCOMES[r.outcome][0];
    return r.blockOn === 'never' ? `UbiSAST did not check this change: ${why}` : `UbiSAST blocked this change, it was not checked: ${why}`;
  }
  const { change } = r;
  if (r.verdict === 'pass') {
    if (change.incomplete.length) return 'UbiSAST could not check all of this change';
    if (change.new.length) return `UbiSAST passed this change: ${count(change.new.length, 'new finding')} to look at`;
    return 'UbiSAST passed this change: no new findings';
  }
  if (change.blocking) return `UbiSAST blocked this change: ${count(change.blocking, 'new finding')} at ${r.blockOn} or above`;
  return 'UbiSAST blocked this change: the check did not finish';
}

export function markdown(r) {
  const out = [`## ${text(headline(r))}`, ''];
  const foot = [];
  if (r.outcome !== 'checked') {
    if (r.detail) out.push(text(r.detail, 600), '');
    out.push(text(OUTCOMES[r.outcome][1], 600), '', 'This says nothing about the code itself.', '');
  } else {
    const { change } = r;
    if (change.incomplete.length) {
      out.push('**Not finished, so not a pass:**', '', ...change.incomplete.slice(0, 10).map((l) => `- ${text(l, 400)}`), '');
    }
    const rows = worstFirst(change.new);
    if (rows.length) {
      out.push('| Severity | New finding | Where | Proof |', '|---|---|---|---|');
      for (const f of rows.slice(0, MOST_ROWS)) {
        const severity = blocks(f, r.blockOn) ? `**${text(capital(f.severity))}**` : text(capital(f.severity ?? 'unknown'));
        out.push(`| ${severity} | ${text(f.title, 160)} | ${code(f.place)} | ${f.confirmed ? 'Confirmed' : 'Not confirmed yet'} |`);
      }
      if (rows.length > MOST_ROWS) out.push('', `And ${rows.length - MOST_ROWS} more, less severe or equal.`);
      out.push('');
      const fixes = rows.slice(0, 20).filter((f) => f.fix);
      if (fixes.length) {
        out.push('<details><summary>How to fix</summary>', '');
        for (const f of fixes) out.push(`**${text(f.title, 160)}** (${code(f.place)})<br>${text(f.fix, 900)}`, '');
        out.push('</details>', '');
      }
    }
    if (change.fixed.length) {
      const names = change.fixed.slice(0, 5).map((f) => text(f.title, 120)).join('; ');
      out.push(`Fixed by this change: ${change.fixed.length} (${names}${change.fixed.length > 5 ? '; …' : ''}).`, '');
    }
    if (change.elsewhere) {
      out.push(`${capital(count(change.elsewhere, 'more finding'))} in files this change does not touch. They do not block.`, '');
    }
  }
  if (r.notes?.length) out.push(...r.notes.map((n) => `- ${text(n, 600)}`), '');
  if (r.commit) foot.push(`Commit ${code(r.commit.slice(0, 7))}`);
  foot.push(r.blockOn === 'never' ? 'Report only' : `Blocks on ${r.blockOn} or above`);
  if (r.scanId) foot.push(`Scan ${code(r.scanId)}`);
  out.push(`<sub>${foot.join('. ')}.</sub>`);
  const body = out.join('\n');
  if (body.length <= MOST_TEXT) return body;
  return markdown({ ...r, change: { ...r.change, new: worstFirst(r.change.new).slice(0, 15).map((f) => ({ ...f, fix: null })) } });
}

/** GitHub shows ten errors and ten warnings of a step on the changed lines. */
export function marks(r) {
  if (r.outcome !== 'checked') return [];
  const out = { error: [], warning: [] };
  for (const f of worstFirst(r.change.new)) {
    const level = blocks(f, r.blockOn) ? 'error' : 'warning';
    if (!f.location?.file || out[level].length >= 10) continue;
    out[level].push([
      level,
      [f.title, f.fix].filter(Boolean).join('\n').slice(0, 2000),
      { file: f.location.file, line: f.location.line_start, endLine: f.location.line_end, title: `UbiSAST, ${f.severity}` },
    ]);
  }
  return [...out.error, ...out.warning];
}
