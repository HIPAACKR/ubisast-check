// Where a finding sits in the diff GitHub shows, and what a suggested change looks like there.
const MOST_LINES = 25; // a longer suggestion is hard to review next to the code
const same = (a, b) => a !== undefined && b !== undefined && a.trimEnd() === b.trimEnd();

/** The lines of the new file that the diff shows: number -> { text, hunk, added }. Only these take a comment. */
export function shown(patch) {
  const out = new Map();
  let line = 0;
  let hunk = 0;
  for (const raw of String(patch ?? '').split('\n')) {
    const at = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (at) {
      line = Number(at[1]);
      hunk += 1;
    } else if (hunk && (raw[0] === '+' || raw[0] === ' ')) {
      out.set(line, { text: raw.slice(1), hunk, added: raw[0] === '+' });
      line += 1;
    }
  }
  return out;
}

/** Lines from..to of the checked file as line numbers of the diff, or null when the diff does not show them.
 * The checked commit is GitHub's trial merge, so its line numbers can differ from those of the branch. The text
 * decides: a comment, and above all a suggestion, on another line than the one that was checked does harm. */
export function locate(lines, diff, from, to = from) {
  if (!diff?.size || !(from >= 1) || to < from || to > lines.length) return null;
  const fits = (shift) => {
    for (let n = from; n <= to; n += 1) {
      const d = diff.get(n + shift);
      if (!d || d.hunk !== diff.get(from + shift).hunk || !same(d.text, lines[n - 1])) return false;
    }
    return true;
  };
  if (fits(0)) return { from, to };
  const shifts = [...diff.keys()].map((n) => n - from).filter(fits);
  return shifts.length === 1 ? { from: from + shifts[0], to: to + shifts[0] } : null;
}

/** The file after a unified diff, or null when a line of it does not match the file. */
export function patched(lines, patch) {
  const out = [];
  const body = String(patch ?? '').replace(/\n$/, '').split('\n');
  let at = 0;
  let hunks = 0;
  for (const raw of body) {
    const start = /^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@/.exec(raw);
    if (start) {
      const next = Math.max(Number(start[1]) - 1, 0);
      if (next < at || next > lines.length) return null;
      out.push(...lines.slice(at, next));
      at = next;
      hunks += 1;
    } else if (hunks && !raw.startsWith('\\')) {
      const [sign, rest] = [raw[0] ?? ' ', raw.slice(1)];
      if (sign === '+') out.push(rest);
      else if (!' -'.includes(sign) || !same(lines[at], rest)) return null;
      else {
        if (sign === ' ') out.push(lines[at]);
        at += 1;
      }
    }
  }
  return hunks ? [...out, ...lines.slice(at)] : null;
}

/** The one block of lines a change replaces, with at least the lines first..last in it: { from, to, text }. */
export function block(before, after, first, last = first) {
  let top = 0;
  while (top < before.length && top < after.length && before[top] === after[top]) top += 1;
  let end = 0;
  while (end < before.length - top && end < after.length - top && before.at(-1 - end) === after.at(-1 - end)) end += 1;
  if (top === before.length && top === after.length) return null;
  top = Math.min(top, first - 1);
  end = Math.min(end, before.length - last);
  const out = { from: top + 1, to: before.length - end, text: after.slice(top, after.length - end) };
  return out.to - out.from < MOST_LINES && out.text.length <= MOST_LINES ? out : null;
}
