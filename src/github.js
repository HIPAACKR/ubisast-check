// The changed files of the pull request, and the one comment.
import { request } from './http.js';

const MOST_FILES = 3000; // GitHub lists no more than this
const MOST_NAMED = 5000; // UbiSAST takes no more than this
const MOST_TEXT = 200_000;

/** A name that would not arrive as it is (a line break, a space at its end, a backslash). Sent anyway, a finding in
 * that file would count as "in another file" and not block. */
// eslint-disable-next-line no-control-regex
const plain = (name) => !/[\u0000-\u001f\u007f\u0085\u2028\u2029\ufffd\\]|^\s|\s$|^\.?\//.test(name);

export class GitHub {
  constructor(token, repo, api = 'https://api.github.com') {
    this.base = `${api.replace(/\/$/, '')}/repos/${repo}`;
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

  /** {files} or {why}: without a complete list none is used, and every new finding counts for the change. */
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
    return { files: names };
  }

  /** Write the comment, or update the one this check wrote before. */
  async comment(number, marker, body) {
    let mine = null;
    for (let page = 1; page <= 20 && !mine; page += 1) {
      const res = await this.call('GET', `/issues/${number}/comments?per_page=100&page=${page}`);
      if (res.status !== 200 || !Array.isArray(res.body)) break;
      // The marker alone is no proof: anyone can write it, and a token may edit other people's comments.
      mine = res.body.find((c) => c.user?.type === 'Bot' && c.body?.startsWith(marker));
      if (res.body.length < 100) break;
    }
    if (mine) {
      const res = await this.call('PATCH', `/issues/comments/${mine.id}`, { body });
      if (res.status === 200) return res;
    }
    return this.call('POST', `/issues/${number}/comments`, { body });
  }
}
