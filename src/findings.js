// One entry per problem to fix: the findings of the check, with what its report knows about them.
import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { block, locate, patched, shown } from './place.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const rank = (f) => (SEVERITIES.includes(f.severity) ? SEVERITIES.indexOf(f.severity) : SEVERITIES.length);
export const blocks = (f, blockOn) => rank(f) <= SEVERITIES.indexOf(blockOn);
export const worstFirst = (findings) => [...findings].sort((a, b) => rank(a) - rank(b));

const MASKED = '\u2022\u2022\u2022'; // how UbiSAST writes a hidden secret
const LONG = 10; // a comment on more lines than this goes to the first one
const hash = (...parts) => createHash('sha256').update(parts.join('\n')).digest('hex').slice(0, 16);
const strings = (list) => (Array.isArray(list) ? list.filter((s) => typeof s === 'string' && s) : []);

/** The higher of two versions, or null when one does not read as a version. */
function higher(a, b) {
  const [x, y] = [a, b].map((v) => /^v?(\d+(?:\.\d+)*)(.*)$/.exec(v));
  if (!x || !y) return null;
  const [n, m] = [x, y].map((v) => v[1].split('.').map(Number));
  for (let i = 0; i < Math.max(n.length, m.length); i += 1) {
    if ((n[i] ?? 0) !== (m[i] ?? 0)) return (n[i] ?? 0) > (m[i] ?? 0) ? a : b;
  }
  return x[2] === y[2] ? a : null; // 1.0-rc1 or 1.0? Name both.
}

function single(f) {
  const steps = strings(f.evidence?.proof_steps);
  const secret = f.layer === 'secrets'; // nothing next to a secret is repeated
  return {
    key: hash(f.fingerprint),
    fingerprints: [f.fingerprint],
    title: f.title,
    severity: f.severity,
    confirmed: f.confirmed,
    cwe: f.cwe,
    place: f.place,
    file: f.location?.file ?? null,
    from: f.location?.line_start ?? null,
    to: f.location?.line_end ?? f.location?.line_start ?? null,
    why: secret ? [] : steps.filter((s) => !/^line \d+: /.test(s)),
    seen: secret ? [] : steps.filter((s) => /^line \d+: /.test(s)),
    fix: f.fix,
    patch: secret ? null : f.patch,
    advisories: [],
    package: null,
  };
}

/** All vulnerabilities of one package version are one problem with one fix: a newer version. */
function ofPackage(members) {
  const [first] = members;
  const p = first.package;
  const versions = [...new Set(members.map((m) => m.package.fixed_in).filter(Boolean))];
  const best = versions.reduce((a, b) => (a === null ? null : higher(a, b)), versions[0] ?? null);
  const open = members.filter((m) => !m.package.fixed_in).length;
  const fix = !versions.length
    ? first.fix
    : `${best ? `Upgrade ${p.name} to ${best} or later.` : `Upgrade ${p.name} to the highest of these versions or later: ${versions.join(', ')}.`}${
        open ? ` ${open} of the ${members.length} have no fixed version yet.` : ''
      }`;
  const used = members.filter((m) => m.package.known_exploited).length;
  return {
    ...single(first),
    // With its vulnerabilities: what somebody said about these does not hold for one that is found later.
    key: hash('package', p.ecosystem, p.name, p.version, first.location?.file ?? '', ...members.map((m) => m.fingerprint).sort()),
    fingerprints: members.map((m) => m.fingerprint),
    title: `${p.name} ${p.version} has ${members.length === 1 ? 'a known vulnerability' : `${members.length} known vulnerabilities`}`,
    confirmed: members.every((m) => m.confirmed),
    place: first.location?.file ?? first.place,
    why: used ? [`Attackers are known to use ${members.length === 1 ? 'it' : `${used} of them`}.`] : [],
    seen: [],
    fix,
    patch: null,
    advisories: members.map((m) => ({ id: m.rule_id, severity: m.severity, fixed: m.package.fixed_in })),
    package: { name: p.name, version: p.version, to: best, files: [...new Set([first.location?.file, ...strings(p.locations)].filter(Boolean))] },
  };
}

/** `found` is what the check says is new; `report` (fingerprint -> finding) only adds to it, and may be null. */
export function problems(found, report, blockOn) {
  const groups = new Map();
  for (const f of worstFirst(found)) {
    const more = report?.get(f.fingerprint);
    const full = {
      ...f,
      layer: more?.layer,
      rule_id: more?.rule_id,
      evidence: more?.evidence,
      patch: typeof more?.fix?.patch === 'string' ? more.fix.patch : null,
      package: more?.layer === 'dependencies' && more.package?.name && more.package?.version ? more.package : null,
    };
    const p = full.package;
    const key = p ? `${p.ecosystem}\n${p.name}\n${p.version}\n${f.location?.file ?? ''}` : Symbol(f.fingerprint);
    groups.set(key, [...(groups.get(key) ?? []), full]);
  }
  return [...groups.values()].map((members) => ({
    ...(members[0].package ? ofPackage(members) : single(members[0])),
    blocks: blocks(members[0], blockOn),
    count: members.length,
    at: null,
    url: null,
    called: null,
  }));
}

// ── where a problem sits on the pull request ─────────────────────────────────────────────────────────────────────

const WRITTEN_IN = {
  'package-lock.json': 'package.json', 'npm-shrinkwrap.json': 'package.json', 'yarn.lock': 'package.json',
  'pnpm-lock.yaml': 'package.json', 'poetry.lock': 'pyproject.toml', 'uv.lock': 'pyproject.toml',
  'pdm.lock': 'pyproject.toml', 'Pipfile.lock': 'Pipfile', 'composer.lock': 'composer.json',
  'Gemfile.lock': 'Gemfile', 'Cargo.lock': 'Cargo.toml', 'go.sum': 'go.mod',
};
const quoted = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The line that asks for the package: in the file people edit before the lock file, a line of the change first. */
function lineOfPackage(p, diffs) {
  const name = new RegExp(`(^|[^\\w.-])${quoted(p.name).replace(/[-_]|\\\./g, '[-_.]')}($|[^\\w.-])`, 'i');
  const version = new RegExp(`(^|[^\\w.])v?${quoted(p.version)}($|[^\\w.])`);
  const edited = p.files.map((f) => WRITTEN_IN[posix.basename(f)] && posix.join(posix.dirname(f), WRITTEN_IN[posix.basename(f)]));
  let best = null;
  for (const [i, file] of [...new Set([...edited.filter(Boolean), ...p.files])].entries()) {
    for (const [n, line] of diffs(file)) {
      if (!name.test(line.text)) continue;
      const score = (version.test(line.text) ? 4 : 0) + (line.added ? 2 : 0) - i / 100;
      if (!best || score > best.score) best = { score, path: file, from: n, to: n, text: line.text };
    }
  }
  if (!best) return null;
  const pin = new RegExp(`^(\\s*${quoted(p.name).replace(/[-_]|\\\./g, '[-_.]')}\\s*(?:\\[[^\\]]*\\])?\\s*==\\s*)${quoted(p.version)}(\\s*(?:[;#].*)?)$`, 'i');
  const plain = p.to && /requirements[^/]*\.txt$/.test(best.path) && pin.exec(best.text.trimEnd());
  return { path: best.path, from: best.from, to: best.to, suggestion: plain ? [`${plain[1]}${p.to}${plain[2]}`] : null };
}

/**
 * Give every problem its lines in the diff (`at`), with the replacement GitHub can apply, where there is one.
 * `patches`: file -> its part of the diff. `read`: file -> its lines in the checked commit.
 */
export async function place(list, patches, read) {
  const cache = new Map();
  const diffs = (file) => cache.get(file) ?? cache.set(file, shown(patches.get(file))).get(file);
  for (const p of list) {
    if (p.package) {
      p.at = lineOfPackage(p.package, diffs);
      continue;
    }
    if (!p.file || !p.from || !diffs(p.file).size) continue;
    const lines = await read(p.file);
    if (!lines) continue;
    const to = p.to - p.from > LONG ? p.from : p.to;
    const spot = locate(lines, diffs(p.file), p.from, to) ?? locate(lines, diffs(p.file), p.from);
    if (!spot) continue;
    p.at = { path: p.file, ...spot, suggestion: null };
    const after = p.patch && patched(lines, p.patch);
    const change = after && block(lines, after, p.from, to);
    const where = change && locate(lines, diffs(p.file), change.from, change.to);
    if (where && !change.text.some((l) => l.includes(MASKED))) p.at = { path: p.file, ...where, suggestion: change.text };
  }
  return list;
}
