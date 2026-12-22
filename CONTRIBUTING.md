# Contributing

## Version hook for maintainers

Use Node.js 22 or 24. To enable automatic version bumps, review `.githooks/pre-commit` first.
On systems that enforce executable permissions, run `chmod +x .githooks/pre-commit` before enabling it.
Run `git config --local core.hooksPath .githooks` only if you want to use the repository hooks.

Stage the intended files and run `git commit` without a path list. The hook increments the patch number for staged changes.
A beta or RC keeps its channel and starts at `.1` for the new patch. Empty commits keep the version.
To choose a version explicitly, replace `VERSION` in `npm run bump -- --to VERSION` and stage both package manifests.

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
