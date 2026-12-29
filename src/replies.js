// "/ubisast false alarm <why>": a person who looked at a problem says it is none. Who may say so, and what counts.
const COMMAND = /^\s*\/ubisast\s+false[ -]?alarms?\b[\s:,.-]*([^]*)$/i;
const ID = /^([0-9a-f]{16})\b[\s:,.-]*([^]*)$/i;
const SHORTEST = 3;

/** {id, reason} of a reply that holds the command, or null. An ID names the problem where there is no line to reply on. */
export function commandIn(body) {
  const said = COMMAND.exec(String(body ?? '').replace(/\0/g, ''));
  if (!said) return null;
  const [, id, rest] = ID.exec(said[1]) ?? [null, null, said[1]];
  return { id: id?.toLowerCase() ?? null, reason: rest.replace(/\s+/g, ' ').trim().slice(0, 500) };
}

/**
 * Why a reply does not count, or null when it does. In doubt it does not: a reply that counts can open the way to a
 * merge. People who may write can edit the comments of others, so an edited one does not count, whoever it is from.
 */
export async function refusal(github, comment) {
  if (comment.user?.type !== 'User') return 'it is not from a person';
  const role = await github.role(comment.user.login);
  if (role === null) return 'GitHub did not say which role they have here';
  if (!['admin', 'maintain'].includes(role)) return 'only people with the role maintain or admin can do this';
  const edited = await github.edited(comment.node_id);
  if (edited === null) return 'GitHub did not say whether it was edited';
  if (edited) return 'it was edited. Write a new one';
  return null;
}

/**
 * What people called a false alarm: { called: problem key -> {by, reason}, notes }. `keys` are the problems of this
 * check, `marker` is that of its comments.
 */
export async function calledFalse(github, number, marker, keys) {
  const lead = `${marker.replace(/ -->$/, '')} `;
  const [onLines, inTalk] = await Promise.all([github.all(`/pulls/${number}/comments`), github.all(`/issues/${number}/comments`)]);
  if (!onLines || !inTalk) throw new Error('GitHub did not list the comments');
  const about = new Map();
  for (const c of onLines) {
    if (c.user?.type === 'Bot' && c.body?.startsWith(lead)) about.set(c.id, c.body.slice(lead.length).split(' ')[0]);
  }
  const called = new Map();
  const notes = []; // [problem key, what to say]
  for (const c of [...onLines, ...inTalk]) {
    const said = commandIn(c.body);
    if (!said) continue;
    const key = c.in_reply_to_id ? about.get(c.in_reply_to_id) : said.id;
    // About another problem, an older one, or another check: nothing to say here.
    if (key && !keys.has(key)) continue;
    const who = `The reply of ${c.user?.login ?? 'somebody'}`;
    if (!key) {
      if (!c.in_reply_to_id) notes.push([null, `${who} does not name a problem of this check. Reply below its comment, or add its ID.`]);
      continue;
    }
    if (called.has(key)) continue;
    const no = said.reason.length < SHORTEST ? 'it gives no reason' : await refusal(github, c);
    if (no) notes.push([key, `${who} does not count: ${no}.`]);
    else called.set(key, { by: c.user.login, reason: said.reason });
  }
  return { called, notes: [...new Set(notes.filter(([key]) => !called.has(key)).map(([, n]) => n))].slice(0, 5) };
}
