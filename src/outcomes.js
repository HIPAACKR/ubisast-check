// Every way a check can end without an answer. Each one blocks, says why, and says what to do.
export const OUTCOMES = {
  not_a_pull_request: [
    'the workflow did not start from a pull request',
    'Start the workflow with "on: pull_request".',
  ],
  bad_input: ['an input of the action is missing or wrong', 'Correct the workflow file.'],
  no_key_fork: [
    'the pull request comes from a fork, and GitHub gives no secrets to forks',
    'A maintainer can push the branch to this repository and open the pull request from there.',
  ],
  no_key: [
    'the api-key input is empty',
    'Add the secret and pass it as api-key. Pull requests of Dependabot read the Dependabot secrets, so add it there too.',
  ],
  no_code: [
    'the code of the pull request is not checked out',
    'Put actions/checkout before this action, without a ref of your own.',
  ],
  too_large: ['the code is over the size limit', 'Remove large files from the repository. The job log lists the largest.'],
  key_refused: ['UbiSAST refused the key', 'Check the secret. The key needs the scope "scan".'],
  unknown_system: [
    'UbiSAST does not know this repository',
    'Add the repository in UbiSAST and check system-id. The key must belong to the same organization.',
  ],
  refused: ['UbiSAST refused the request', 'The job log has its answer.'],
  unreachable: ['UbiSAST did not answer', 'Run the job again. If it repeats, check api-url and the network of the runner.'],
  timeout: ['there was no answer in time', 'Run the job again, or raise timeout-minutes.'],
  scan_failed: ['the scan did not finish', 'Run the job again. If it repeats, contact support with the scan ID.'],
  cancelled: ['the scan was cancelled', 'Run the job again.'],
  bad_answer: [
    'UbiSAST sent an answer this action does not understand',
    'Update the action. If it repeats, contact support with the scan ID.',
  ],
  action_error: ['the action itself failed', 'Run the job again. If it repeats, contact support with the job log.'],
};

/** Ends the check without an answer. */
export class NotChecked extends Error {
  constructor(outcome, detail = '') {
    super(detail || OUTCOMES[outcome][0]);
    this.outcome = outcome;
    this.detail = detail;
  }
}
