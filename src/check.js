// One check, from the pull request to the answer. It passes only on an explicit, complete "pass" of the server.
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as gh from './actions.js';
import { GitHub } from './github.js';
import { NotChecked, OUTCOMES } from './outcomes.js';
import { headOf, pack } from './pack.js';
import { SEVERITIES, blocks, markdown, markerOf, marks } from './report.js';
import { UbiSAST } from './ubisast.js';

export const LEVELS = [...SEVERITIES, 'never'];

export function addressOf(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new NotChecked('bad_input', 'api-url is not an address.');
  }
  const here = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && here)) {
    throw new NotChecked('bad_input', 'api-url must start with https://.');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new NotChecked('bad_input', 'api-url must be the address alone.');
  }
  return url.href.replace(/\/+$/, '');
}

function inputs(env) {
  const minutes = Number(gh.input('timeout-minutes', env) || 60);
  if (!Number.isFinite(minutes) || minutes <= 0 || minutes > 360) {
    throw new NotChecked('bad_input', 'timeout-minutes must be a number from 1 to 360.');
  }
  const system = gh.input('system-id', env);
  if (!system) throw new NotChecked('bad_input', 'system-id is empty.');
  return { url: addressOf(gh.input('api-url', env)), system, minutes, leaveOut: gh.input('leave-out', env) };
}

/** The server's answer, or NotChecked. Anything but a complete, known answer is not a pass. */
export function answerOf(scan, blockOn) {
  const { change } = scan;
  if (scan.status === 'cancelled') throw new NotChecked('cancelled');
  if (scan.status === 'failed') {
    throw new NotChecked('scan_failed', `Reason: ${change?.error || scan.error_code || 'unknown'}.`);
  }
  if (scan.is_check !== true || !change) throw new NotChecked('bad_answer', 'There is no verdict.');
  if (change.error) throw new NotChecked('scan_failed', `Reason: ${change.error}.`);
  if (!['pass', 'block'].includes(change.verdict)) throw new NotChecked('bad_answer', 'The verdict is unknown.');
  if (change.block_on !== blockOn) throw new NotChecked('bad_answer', 'It used another severity limit.');
  for (const list of ['new', 'fixed', 'incomplete']) {
    if (!Array.isArray(change[list])) throw new NotChecked('bad_answer', `"${list}" is missing.`);
  }
  if (!Number.isInteger(change.blocking)) throw new NotChecked('bad_answer', '"blocking" is missing.');
  const reasons = change.blocking || change.incomplete.length || change.new.some((f) => blocks(f, blockOn));
  if (change.verdict === 'pass' && blockOn !== 'never' && reasons) {
    throw new NotChecked('bad_answer', 'It passes and blocks at once.');
  }
  return change;
}

async function look(env, r) {
  const event = JSON.parse(await readFile(env.GITHUB_EVENT_PATH, 'utf8').catch(() => '{}'));
  const pr = event.pull_request;
  if (env.GITHUB_EVENT_NAME !== 'pull_request' || !pr) throw new NotChecked('not_a_pull_request');
  r.pr = pr;
  r.commit = pr.head.sha;

  const { url, system, minutes, leaveOut } = inputs(env);
  const key = gh.input('api-key', env);
  if (!key) throw new NotChecked(pr.head.repo?.full_name === env.GITHUB_REPOSITORY ? 'no_key' : 'no_key_fork');
  if (/[^\x21-\x7e]/.test(key)) throw new NotChecked('bad_input', 'api-key holds a character no key has.');

  // The commit to check is the merge GitHub tests, or the head of the branch. Any other checkout would be
  // answered for code that is not this change.
  const cwd = env.GITHUB_WORKSPACE || process.cwd();
  const head = await headOf(cwd);
  if (!head) throw new NotChecked('no_code');
  if (head !== env.GITHUB_SHA && head !== pr.head.sha) {
    throw new NotChecked('no_code', `The checked-out commit ${head.slice(0, 7)} is not the one of this pull request.`);
  }

  const work = await mkdtemp(join(env.RUNNER_TEMP || tmpdir(), 'ubisast-'));
  const server = new UbiSAST(url, key, { base: Number(env.UBISAST_CHECK_BASE_SECONDS) || 5 });
  try {
    const zip = join(work, 'code.zip');
    const packed = await pack(cwd, head, zip).catch((error) => {
      for (const line of error.largest ?? []) gh.log(`  ${line}`);
      throw error;
    });
    gh.log(`Packed ${packed.files} files (${(packed.bytes / 1024 / 1024).toFixed(1)} MB).`);
    if (packed.over.length) r.notes.push(`Not checked, over 50 MB: ${packed.over.slice(0, 10).join(', ')}`);

    const changed = await r.github.changedFiles(pr.number, pr.changed_files);
    if (changed.why) {
      r.notes.push(`The list of changed files is not used (${changed.why}), so every new finding counts for this change.`);
    }
    const scan = await server.start(
      {
        system_id: system,
        kind: 'zip',
        check: 'true',
        block_on: r.blockOn,
        changed_files: changed.files?.join('\n'),
        leave_out: leaveOut,
        commit: pr.head.sha,
        branch: pr.head.ref.slice(0, 200),
        message: pr.title.replace(/\0/g, '').slice(0, 500),
        pull_request: String(pr.number),
      },
      zip,
    );
    r.scanId = String(scan.id).replace(/[^\w-]/g, '').slice(0, 64);
    gh.saveState('scan', r.scanId);
    gh.log(`Check ${r.scanId} started.`);

    let shown = '';
    try {
      const done = await server.result(
        r.scanId,
        Date.now() + minutes * 60_000,
        Number(env.UBISAST_CHECK_POLL_SECONDS) || 10,
        ({ status, progress }) => {
          const now = status === 'queued' ? 'Waiting for a free place.' : `${progress?.label ?? progress?.stage ?? 'Running'}, ${progress?.percent ?? 0}%`;
          if (now !== shown) gh.log((shown = now));
        },
      );
      r.change = answerOf(done, r.blockOn);
    } catch (error) {
      if (['timeout', 'unreachable'].includes(error.outcome)) await server.cancel(r.scanId);
      throw error;
    }
    r.outcome = 'checked';
    r.verdict = r.change.verdict;
  } finally {
    await rm(work, { recursive: true, force: true }).catch(() => {});
  }
}

/** Run the check, tell people, and return the exit code. */
export async function main(env = process.env) {
  const wanted = gh.input('block-on', env).toLowerCase() || 'high';
  const known = LEVELS.includes(wanted);
  const r = { outcome: 'action_error', verdict: 'block', blockOn: known ? wanted : 'high', notes: [], change: null };
  const token = gh.input('github-token', env);
  gh.mask(gh.input('api-key', env));
  gh.mask(token);
  r.github = new GitHub(token, env.GITHUB_REPOSITORY, env.GITHUB_API_URL);
  try {
    if (!known) throw new NotChecked('bad_input', `block-on must be one of ${LEVELS.join(', ')}.`);
    await look(env, r);
  } catch (error) {
    const plain = error instanceof NotChecked;
    r.outcome = plain ? error.outcome : 'action_error';
    r.verdict = 'block';
    r.change = null;
    r.detail = plain ? error.detail : '';
    if (!plain) gh.log(`The action failed: ${error?.stack ?? error}`);
  }
  gh.saveState('ended', 'yes');

  const body = markdown(r);
  for (const [level, message, where] of marks(r)) gh.command(level, message, where);
  gh.summary(body);
  if (gh.input('comment', env).toLowerCase() !== 'false' && r.pr) {
    const marker = markerOf(env.GITHUB_WORKFLOW ?? '', env.GITHUB_JOB ?? '', gh.input('system-id', env));
    const res = await r.github.comment(r.pr.number, marker, `${marker}\n${body}`);
    if (![200, 201].includes(res.status)) {
      gh.warn(`The comment could not be written (HTTP ${res.status}). It needs "pull-requests: write"; the result is in the job summary.`);
    }
  }
  gh.output('verdict', r.verdict);
  gh.output('outcome', r.outcome);
  gh.output('scan-id', r.scanId);
  gh.output('new', r.change?.new.length);
  gh.output('blocking', r.change?.blocking);
  gh.output('fixed', r.change?.fixed.length);

  const line = r.outcome === 'checked' ? `UbiSAST: ${r.verdict}.` : `Not checked: ${OUTCOMES[r.outcome][0]}. ${r.detail ?? ''}`;
  if (r.verdict === 'pass' && r.outcome === 'checked') {
    gh.log(line);
    return 0;
  }
  if (r.blockOn === 'never') {
    gh.warn(`${line} block-on is never, so the job passes.`);
    return 0;
  }
  gh.fail(line);
  return 1;
}
