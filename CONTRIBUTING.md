# Contributing

## Version hook for maintainers

Use Node.js 22 or later for development. Enable the repository's local version hook
with the following command.

~~~sh
git config --local core.hooksPath .githooks
~~~

Stage the intended files and run git commit without a path list. The hook increases
the patch number by one when there are staged changes. A beta or RC
keeps its channel and starts at .1 for the new patch. An empty commit leaves the
version unchanged. To choose a release version explicitly, run npm run bump -- --to
with the target version and stage both package manifests.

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
