# UbiSAST check

Scans the code of a pull request with UbiSAST and blocks the merge when the change adds a security weakness: in the
code, a password or key left in it, a vulnerable package, or a Terraform, Kubernetes or Docker file.

- One comment on the pull request, updated on every push: what is new, where, and what the change fixed.
- A comment on the line of each new problem: why it is one and how to fix it. Where UbiSAST has a fix it could check,
  GitHub shows it with a button to apply it. Read it first: it was checked, not run.
- All known vulnerabilities of a package are one problem, with the one version that fixes them.
- Only what the change adds can block. Findings that were there before do not, nor do accepted risks and false positives.
- It never passes on silence: no key, no answer, an unfinished scan or an answer it does not know all block.

## Set up

1. Add the repository in UbiSAST and **scan its main branch once**. The check compares with that scan; without it every
   weakness in a changed file counts as new.
2. Create an API key with the scope `scan`. Such a key can start and cancel scans, read results and pass on false
   alarms of its own checks, and nothing else.
   Save it as the secret `UBISAST_API_KEY`. For Dependabot, save it under the Dependabot secrets too.
3. Copy [examples/ubisast.yml](examples/ubisast.yml) to `.github/workflows/ubisast.yml` and change the marked lines.
   They name the action by the commit of a release, so nobody can change what runs in your job. Dependabot proposes newer
   releases (`package-ecosystem: github-actions`). `@v1` always takes the newest 1.x instead.
4. In the branch rules of the main branch, make the job `ubisast` a required check. Without this, a failed check does
   not stop a merge.

People who can change the workflow file can switch the check off in their own pull request. Give
`.github/workflows/` an owner in `CODEOWNERS`, or use a required workflow of your organization.

## False alarms

UbiSAST can be wrong. When a problem is none, reply below its comment:

```
/ubisast false alarm The table name comes from a fixed list, never from the user.
```

The problem no longer blocks this pull request, and the comment says who called it a false alarm and why. A problem
without a comment on its line is named by its ID in the conversation; the comment of the check shows the whole command.

- Only people with the role **maintain or admin** in the repository can do this, also on their own pull request. A reply
  needs a reason, and an edited one does not count, because people who may write can edit the comments of others.
- It holds for this pull request and this code. When the flagged line changes, or a package gets another known
  vulnerability, the problem is back.
- To take it back, delete the reply and run the job again.
- After the merge, the finding is open in UbiSAST, and its history says that it was called a false alarm. Mark it there
  once, so it stays closed. The key of the check cannot do that.

The check reads the replies when it runs. Copy [examples/ubisast-replies.yml](examples/ubisast-replies.yml) to
`.github/workflows/ubisast-replies.yml` to start it right after a reply; without it, click "Re-run jobs" on the check. An
eye on the reply means it was seen, a confused face that it does not count: the job log says why. No sign at all means
that the pull request is older than this workflow: GitHub takes the workflow from the pull request, so update its branch
once. The reply then counts without another one. **Never give that job
the name of the check**: GitHub counts a skipped job as passed.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `api-key` | required | The UbiSAST key, from a secret |
| `api-url` | required | The address of your UbiSAST. https only |
| `system-id` | required | The ID of this repository in UbiSAST |
| `block-on` | `high` | The lowest severity that blocks: `critical`, `high`, `medium` or `low`. With `never` the check only reports and the job never fails |
| `leave-out` | | Paths to leave out, one pattern per line (`docs/`, `*.min.js`). Nothing in them is checked |
| `timeout-minutes` | `60` | How long to wait for the answer. The job's own `timeout-minutes` must be longer |
| `comment` | `true` | Write the comment. Needs `pull-requests: write`; the result is in the job summary either way |
| `line-comments` | `true` | Explain each new problem in a comment on its line, the 20 most severe. Needs `pull-requests: write`. GitHub takes comments only on lines the diff shows; a problem elsewhere is explained in the comment |
| `github-token` | the job's token | Reads the list of changed files and writes the comments. Keep the job's own: the action only updates comments written by a bot |

## Outputs

`verdict` (`pass` or `block`), `outcome`, `scan-id`, `new`, `blocking`, `fixed` and `false-alarms`. `outcome` is `checked`, or why
the change was not checked. `new`, `blocking` and `fixed` count findings: a package with five vulnerabilities is five.
`false-alarms` counts problems.

| Outcome | Reason |
|---|---|
| `not_a_pull_request` | The workflow did not start from `pull_request`. `pull_request_target` and merge queues are not supported |
| `bad_input` | An input is missing or wrong |
| `no_key`, `no_key_fork` | There is no key. GitHub gives no secrets to pull requests from forks: push the branch to this repository to check it |
| `no_code` | The commit of the pull request is not checked out |
| `too_large` | Over 200 MB packed, 600 MB unpacked or 19,000 files |
| `key_refused`, `unknown_system`, `refused` | UbiSAST refused the key, does not know the repository, or refused the request |
| `unreachable`, `timeout` | No answer |
| `scan_failed`, `cancelled` | The scan did not finish |
| `bad_answer`, `action_error` | An answer the action does not know, or an error of its own |

## What is sent

Every file of the checked-out commit goes to the UbiSAST at `api-url`, **also `.env` files and keys that are in the
commit**, because finding those is part of the check. Files that are not in the commit are never sent. UbiSAST deletes
the code of a check as soon as the check ends. Links, submodules and files over 50 MB are not sent; files over 50 MB are
named in the comment.

## Requirements

A runner with git and Node 24 for actions (GitHub's own runners, or a self-hosted runner from version 2.327.1), on Linux,
Windows or macOS. The runner must reach `api-url`. If your UbiSAST uses a certificate of your own authority, set
`NODE_EXTRA_CA_CERTS` in the job.

The action has no dependencies: what is in `src/` is all that runs.

## Develop

`npm test` runs the real action against a local UbiSAST and GitHub that answer as the real ones do. It needs Node 22.2 or
later and git.
