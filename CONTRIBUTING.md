# Contributing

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
