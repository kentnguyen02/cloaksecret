# Contributing

## Repository hooks for maintainers

Use Node.js 22 or 24. Review `.githooks/pre-commit` and `.githooks/pre-push` first.
On systems that enforce executable permissions, run `chmod +x .githooks/pre-commit .githooks/pre-push` before enabling it.
Run `git config --local core.hooksPath .githooks` only if you want to use the repository hooks.

Stage the intended files and run `git commit` without a path list. The hook increments the patch number only for staged production changes.
A beta or RC keeps its channel and starts at `.1` for the new patch. Docs, tests, CI, maintenance and empty commits keep the version.
To choose a version explicitly, replace `VERSION` in `npm run bump -- --to VERSION` and stage both package manifests.

The commit hook checks staged files before updating the version. The push hook is for
maintainers publishing to the canonical repository through `origin`. It checks each
outgoing commit, including intermediate revisions. It rejects unexpected destinations,
unreviewed paths, non-fast-forward updates and unrelated history. Review public file
types and new binary assets explicitly in the policy before adding them.

Before updating main, run `git fetch origin` and `git merge --ff-only origin/main` on a clean
main branch. Stage only the intended paths, review `git diff --cached`, run `npm run verify`
and commit. Review `git log origin/main..HEAD` and `git diff --stat origin/main..HEAD`.
Run `git push origin main` and verify the remote commit. If histories diverge, stop
and reconcile the changes before publishing. Automated checks cover common patterns.
Review the diff for personal or confidential content as well.

## Submit a change

Follow [development setup](README.md#development-setup). Use temporary profiles,
fake credentials and isolated test services. Keep the live Vault, clipboard and consumer
settings untouched. For security reports follow [SECURITY.md](SECURITY.md).

Describe one reproducible problem. Add a failing regression test, reuse the shared
inventory and binding logic and check both connection directions. Include a second
consumer sharing the key when changing a binding. Check failure and rollback.

Run affected tests, then `npm run check`, `npm run check:docs`, `npm test` and
`npm run verify:pack`. Report skipped cases and separate fixture results from real
model responses. Review the diff and remove personal data before submitting.

Keep discussion respectful and focused on reproducible behavior. Respect user privacy.
