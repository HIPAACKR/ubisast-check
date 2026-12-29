// A reply "/ubisast false alarm" starts the check of the pull request again. The check itself reads the reply and
// decides whether it counts; this only saves people the click on "Re-run jobs".
import { readFile } from 'node:fs/promises';
import * as gh from './actions.js';
import { GitHub } from './github.js';
import { commandIn, refusal } from './replies.js';

const MARKER = /^<!-- ubisast-check ([0-9a-f]{16})( [0-9a-f]{16})? -->/;

async function main(env) {
  const event = JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8'));
  const onLine = env.GITHUB_EVENT_NAME === 'pull_request_review_comment';
  const number = onLine ? event.pull_request?.number : event.issue?.pull_request && event.issue.number;
  const { comment } = event;
  if (!number || event.action !== 'created') return gh.log('Not a new comment on a pull request.');
  if (!commandIn(comment?.body)) return gh.log('The comment holds no command for UbiSAST.');

  const token = gh.input('github-token', env);
  gh.mask(token);
  const github = new GitHub(token, env.GITHUB_REPOSITORY, env.GITHUB_API_URL, env.GITHUB_GRAPHQL_URL);
  const react = (content) => github.call('POST', `/${onLine ? 'pulls' : 'issues'}/comments/${comment.id}/reactions`, { content });
  // Asked here too: otherwise anybody who can comment could start jobs.
  const no = await refusal(github, comment);
  if (no) {
    await react('confused');
    return gh.warn(`The reply does not count: ${no}.`);
  }

  // The check that wrote the comment they replied on, or every check of this pull request.
  const root = onLine && comment.in_reply_to_id ? (await github.call('GET', `/pulls/comments/${comment.in_reply_to_id}`)).body : null;
  const which = root?.user?.type === 'Bot' ? MARKER.exec(root.body ?? '')?.[1] : null;
  if (onLine && !which) {
    await react('confused');
    return gh.warn('The reply is not below a comment of UbiSAST.');
  }
  const pr = await github.call('GET', `/pulls/${number}`);
  const comments = await github.all(`/issues/${number}/comments`);
  if (pr.status !== 200 || !comments) throw new Error('GitHub did not give the pull request');
  const runs = new Set();
  for (const c of comments) {
    const mine = c.user?.type === 'Bot' && MARKER.exec(c.body ?? '');
    if (mine && (!which || mine[1] === which)) runs.add(/<!-- run (\d+) -->\s*$/.exec(c.body)?.[1]);
  }
  runs.delete(undefined);
  await react('eyes');
  for (const id of runs) {
    const { body: run } = await github.call('GET', `/actions/runs/${id}`);
    // The comment names the run, and people can edit a comment: only a failed check of this very commit is started.
    if (run?.event !== 'pull_request' || run.head_sha !== pr.body.head.sha) gh.log(`Run ${id} is not of the newest commit.`);
    else if (run.status !== 'completed') gh.log(`Run ${id} has not finished. It reads the reply at its end.`);
    else if (run.conclusion === 'success') gh.log(`Run ${id} passed already.`);
    else {
      const res = await github.call('POST', `/actions/runs/${id}/rerun-failed-jobs`);
      if (res.status === 201) gh.log(`Started run ${id} again.`);
      else throw new Error(`run ${id} answered HTTP ${res.status}. The job needs "actions: write". Until then, use "Re-run jobs" on the check`);
    }
  }
  if (!runs.size) gh.warn('No check to start again was found. Use "Re-run jobs" on the check.');
  return undefined;
}

await main(process.env).catch((error) => {
  gh.fail(`The check could not be started again: ${error?.message ?? error}.`);
  process.exitCode = 1;
});
