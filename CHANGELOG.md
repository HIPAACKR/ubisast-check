# Changelog

## 1.0.0 (30 December 2026)

- First version: checks a pull request with UbiSAST, blocks on new weaknesses, one comment, marks on the changed lines.
- Comments on the lines of the change, with fixes to apply, updated on every push; `line-comments: false` turns them off.
- All vulnerabilities of one package are one problem with one fix.
- False alarms: somebody with the role maintain or admin replies `/ubisast false alarm` and why, and the problem no longer
  blocks this pull request. `HIPAACKR/ubisast-check/recheck` starts the check again after such a reply.
