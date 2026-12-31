# Contributing to CredLoop

I built CredLoop because I kept copying API keys between AI tools and losing track of where they ended up. If your setup looks different from mine, that’s useful. A single example of how your agent stores its settings can help us support it.

## Pick a first contribution

| What you noticed | Where to start |
| --- | --- |
| A setup step was confusing | Suggest an edit to the [quickstart](README.md#connect-your-first-app) or [troubleshooting guide](SUPPORT.md). |
| Your agent is missing | [Choose App support](https://github.com/kentnguyen02/credloop/issues/new/choose) with its version and a link to the public docs. |
| A connection stopped working | [Choose Bug report](https://github.com/kentnguyen02/credloop/issues/new/choose) with steps that use invented data. |
| You want to add an integration | Follow [Adding an AI agent](.github/adding-an-agent.md) from detection through recovery. |
| You want a small, scoped task | Browse [good first issues](https://github.com/kentnguyen02/credloop/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). |

For vulnerabilities, [report privately](SECURITY.md). Keep real keys, references, logs, private endpoints and configuration files out of issues and pull requests.

## Run a first test

Use Git and Node.js 22 or 24. Use Windows for Windows-specific behavior. From a terminal, run the following commands. If you already have a fork, substitute its URL.

```sh
git clone https://github.com/kentnguyen02/credloop.git
cd credloop
git switch -c my-first-contribution
node --test test/unit/consumerPresence.test.js
```

The first test creates a temporary profile. It checks that an empty Codex folder alone does not count as an installation, then adds a mock executable and checks again. No provider account or API credits are needed.

Run `npm run test:quick` for broader coverage. See [development setup](README.md#development-setup) for the mock demo and other test commands. For a documentation change, check your links in the Markdown preview and run `npm run check:docs`.

## Share your work

Push your branch to your fork and open a pull request against `kentnguyen02/credloop` on `main`. Explain what changed, how you checked it and anything you couldn’t test. For changes to behavior, follow the regression checklist below. The release hooks at the end of this guide are for maintainers.

## Using and sharing CredLoop

CredLoop uses [GPL-3.0-only](LICENSE). You can use it commercially, fork it, experiment and keep private modifications private. If you distribute a modified version, follow the GPL terms, including preserving notices, licensing the covered work under GPLv3 and providing corresponding source as required. You don’t have to submit your changes upstream, though I’d love to see what you build.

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
