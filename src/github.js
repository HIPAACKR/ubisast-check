// The changed files of the pull request, the one comment, and the comments on its lines.
import { request } from './http.js';

const MOST_FILES = 3000; // GitHub lists no more than this
const MOST_NAMED = 5000; // UbiSAST takes no more than this
const MOST_TEXT = 200_000;
const SETTLED = /^\*\*(No longer found|Moved|Replaced|False alarm)/; // how a comment starts whose problem is not open

/** A name that would not arrive as it is (a line break, a space at its end, a backslash). Sent anyway, a finding in
 * that file would count as "in another file" and not block. */
// eslint-disable-next-line no-control-regex
const plain = (name) => !/[\u0000-\u001f\u007f\u0085\u2028\u2029\ufffd\\]|^\s|\s$|^\.?\//.test(name);

export class GitHub {
  constructor(token, repo, api = 'https://api.github.com', graphql = 'https://api.github.com/graphql') {
    this.base = `${api.replace(/\/$/, '')}/repos/${repo}`;
    this.graphql = graphql;
    this.headers = {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'ubisast-check',
    };
  }

  call(method, path, body) {
    return request(`${this.base}${path}`, {
      method,
      headers: body ? { ...this.headers, 'Content-Type': 'application/json' } : this.headers,
      body: body && JSON.stringify(body),
      timeout: 30_000,
    });
  }

  /** admin, maintain or another role of this person in the repository, or null when GitHub did not say. */
  async role(login) {
    const res = await this.call('GET', `/collaborators/${encodeURIComponent(login)}/permission`);
    if (res.status === 404) return 'none';
    if (res.status !== 200 || !res.body?.permission) return null;
    const { permission, role_name: name, user } = res.body;
    if (permission === 'admin') return 'admin';
    // "permission" says write for maintain, and a role of the organization's own has a name of its own.
    return name === 'maintain' || user?.permissions?.maintain === true ? 'maintain' : permission;
  }

  /** Whether somebody edited the comment; null when GitHub did not say. Its REST answer cannot tell: a comment written
   * as part of a review also has a later "updated_at". */
  async edited(node) {
    const res = await request(this.graphql, {
      method: 'POST',
      headers: { ...this.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'query($id: ID!) { node(id: $id) { ... on Comment { id lastEditedAt } } }', variables: { id: node } }),
      timeout: 30_000,
    });
    const found = res.status === 200 && !res.body?.errors ? res.body?.data?.node : null;
    return found?.id && 'lastEditedAt' in found ? found.lastEditedAt !== null : null;
  }

  /** Every entry of a list, or null when GitHub did not give all of it. */
  async all(path) {
    const out = [];
    for (let page = 1; page <= 30; page += 1) {
      const res = await this.call('GET', `${path}?per_page=100&page=${page}`);
      if (res.status !== 200 || !Array.isArray(res.body)) return null;
      out.push(...res.body);
      if (res.body.length < 100) return out;
    }
    return null;
  }

  /** {files, patches} or {why}: without a complete list none is used, and every new finding counts for the change. */
  async changedFiles(number, expected) {
    if (expected > MOST_FILES) return { why: `the change touches ${expected} files` };
    const files = [];
    for (let page = 1; files.length < MOST_FILES; page += 1) {
      const res = await this.call('GET', `/pulls/${number}/files?per_page=100&page=${page}`);
      if (res.status !== 200 || !Array.isArray(res.body)) return { why: `GitHub did not list them (HTTP ${res.status})` };
      files.push(...res.body);
      if (res.body.length < 100) break;
    }
    if (expected && files.length < expected) return { why: 'GitHub listed only some of them' };
    const names = files.filter((f) => f.status !== 'removed').map((f) => f.filename);
    if (!names.every(plain)) return { why: 'a changed file has a name that cannot be sent' };
    if (names.length > MOST_NAMED || names.join('\n').length > MOST_TEXT) return { why: 'the list is too long' };
    // No patch for a binary or a very large file: nothing in it can take a comment.
    return { files: names, patches: new Map(files.filter((f) => f.patch).map((f) => [f.filename, f.patch])) };
  }

  /** Write the comment, or update the one this check wrote before. */
  async comment(number, marker, body) {
    // The marker alone is no proof: anyone can write it, and a token may edit other people's comments.
    const mine = (await this.all(`/issues/${number}/comments`))?.find(
      (c) => c.user?.type === 'Bot' && c.body?.startsWith(marker),
    );
    if (mine) {
      const res = await this.call('PATCH', `/issues/comments/${mine.id}`, { body });
      if (res.status === 200) return res;
    }
    return this.call('POST', `/issues/${number}/comments`, { body });
  }

  /**
   * One comment per problem on the line it is about: new ones as one review (one mail for people), those that are
   * there already updated, those of problems that are gone marked as gone.
   *
   * `wanted`: [{ key, path, from, to, body }]. `still`: the keys of every problem the check found, or null when it
   * did not finish and so cannot say that anything is gone. `called`: key -> what to say on the comment of a problem
   * somebody called a false alarm. Returns the address of each comment by key, or null when
   * GitHub refused.
   */
  async lineComments(number, commit, marker, wanted, still, called = new Map()) {
    const lead = `${marker.replace(/ -->$/, '')} `;
    const there = await this.all(`/pulls/${number}/comments`);
    if (!there) return null;
    const keyOf = (c) => (c.body?.startsWith(lead) ? c.body.slice(lead.length).split(' ')[0] : null);
    const mine = there.filter((c) => c.user?.type === 'Bot' && keyOf(c));
    const written = (w) => `${lead}${w.key} -->\n${w.body}`;
    const urls = new Map();
    const used = new Set();
    const fresh = [];
    for (const w of wanted) {
      // "line" is null once a later push changed the line under the comment.
      const old = mine.find((c) => keyOf(c) === w.key && c.path === w.path && c.line === w.to);
      if (!old) {
        fresh.push(w);
        continue;
      }
      used.add(old.id);
      if (old.body !== written(w)) await this.call('PATCH', `/pulls/comments/${old.id}`, { body: written(w) });
      urls.set(w.key, old.html_url);
    }
    let refused = false;
    if (fresh.length) {
      const asked = fresh.map((w) => ({
        path: w.path,
        side: 'RIGHT',
        line: w.to,
        ...(w.from < w.to ? { start_line: w.from, start_side: 'RIGHT' } : {}),
        body: written(w),
      }));
      const review = await this.call('POST', `/pulls/${number}/reviews`, { commit_id: commit, event: 'COMMENT', comments: asked });
      let posted = [];
      if (review.status === 200) {
        posted = (await this.all(`/pulls/${number}/reviews/${review.body?.id}/comments`)) ?? [];
        for (const w of fresh) urls.set(w.key, urls.get(w.key) ?? null);
      } else if (review.status === 422) {
        // One line GitHub does not take refuses the whole review.
        for (const c of asked) {
          const res = await this.call('POST', `/pulls/${number}/comments`, { commit_id: commit, ...c });
          if (res.status === 201) posted.push(res.body);
        }
      } else {
        refused = true;
      }
      for (const c of posted) if (keyOf(c ?? {})) urls.set(keyOf(c), c.html_url);
    }
    for (const c of mine) {
      const [first, title = '', , under = ''] = c.body.split('\n');
      const settled = SETTLED.test(title);
      if (called.has(keyOf(c))) {
        const body = `${first}\n${called.get(keyOf(c))}\n\n${settled ? under : title}`;
        if (c.body !== body) await this.call('PATCH', `/pulls/comments/${c.id}`, { body });
        urls.set(keyOf(c), c.html_url);
        continue;
      }
      if (used.has(c.id) || !still || settled) continue;
      const replaced = wanted.some((w) => c.path === w.path && c.line === w.to && fresh.includes(w));
      const words = still.has(keyOf(c)) ? 'Moved, see the newer comment' : replaced ? 'Replaced by the newer comment' : `No longer found in ${commit.slice(0, 7)}`;
      if (still.has(keyOf(c)) && !urls.has(keyOf(c))) continue;
      await this.call('PATCH', `/pulls/comments/${c.id}`, { body: `${first}\n**${words}.**\n\n${title}` });
    }
    return refused ? null : urls;
  }
}
