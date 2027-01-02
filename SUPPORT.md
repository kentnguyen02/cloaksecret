# Troubleshooting and removal

For help with installation, recovery, or a bug, [open a GitHub issue](https://github.com/kentnguyen02/credloop/issues) or email [nguyen.phuc.nguyen.dev@gmail.com](mailto:nguyen.phuc.nguyen.dev@gmail.com).

Record your build, Windows version, app version and the action that failed.
Check History and diagnostics locally. Share only a redacted error and synthetic example.
Use [private reporting](SECURITY.md) for security issues.

## A first request returns 401 or 429

A 401 does not always mean the key is wrong, and a 429 rarely does. Check where the
response came from and what the provider reports before rotating anything.

- **Local invalid reference.** The proxy answers `401 invalid_reference` when a
  `CREDLOOP-*` or `CLOAK_REF_*` reference is not in the vault, because it was never
  cloaked or was deleted. A reference sent to the vendor's real URL also gets a 401,
  because only the local proxy at `http://127.0.0.1:8787/proxy` understands it. Check
  that Vault has the credential and the app's base URL points at the proxy. See
  [provider destinations](REFERENCE.md#provider-destinations).
- **Provider authentication failure.** Through the proxy, a provider 401 means the
  stored key was rejected. Confirm in the provider console that the key is active,
  belongs to the expected project and can call the requested model. OpenAI returns
  `invalid_api_key`, Anthropic returns `authentication_error`, and Google can return
  `API_KEY_INVALID` or a 403 for a disabled API. Rotate only after you confirm the key
  is revoked or disabled.
- **429 rate limit or quota.** A 429 can mean a short-term rate limit, an exhausted
  quota or a billing limit. Read the response headers and the provider usage page
  rather than replacing the key:
  - OpenAI sends `x-ratelimit-*` headers and `retry-after`; see
    [rate limits](https://platform.openai.com/docs/guides/rate-limits).
  - Anthropic sends `anthropic-ratelimit-*` headers and `retry-after`; see
    [rate limits](https://docs.anthropic.com/en/api/rate-limits).
  - Google Gemini reports `RESOURCE_EXHAUSTED` for both rate and quota limits; see
    [rate limits](https://ai.google.dev/gemini-api/docs/rate-limits).

  Wait for the window in `retry-after`, then check usage and billing before retrying.

## Before uninstalling

1. Keep the matching CredLoop service available. Finish model requests. Open consumers
   with service-managed settings. Review Vault after a rescan and check manual integrations separately.
2. Preserve access to original credentials and endpoints. Keep backups private.
   Do not assume an encrypted Vault copy works on a different Windows account.
3. For an imported key, disconnect to return the real key and endpoint to the app.
   This may write plaintext. For a provider installed from CredLoop, disconnect pauses the
   binding. During setup removal, CredLoop instead writes the Vault key and vendor endpoint
   into that provider's existing slot after confirmation.
4. From the source directory run `node bin/cloak.js uninstall-setup`. Review the list
   before approving any restoration. If a step fails, keep Vault and the service available.
   Check each app again. Earlier restores can already have succeeded. Preserve edited MCP
   files and backups, resolve conflicts, then retry.
5. Verify each app uses its intended endpoint and works independently. Setup removal
   keeps Vault. Stopping the service and removing a SYSTEM deployment are separate operations.

If you lose access, preserve the original profile and backups. Avoid overwriting Vault
or sharing it with support. Recovery across Windows profiles is unverified.

## When recovery stops

- **Missing setup record or edited Startup file.** Check that you are using the same
  Windows profile and installation. Keep the original setup record and any edited startup file.
- **Changed MCP registration or skill.** Preserve both versions outside shared folders.
  Compare the Cloak section with your edits before retrying. Never overwrite the only
  working config with an unchecked backup.
- **Interrupted restoration.** Rescan each affected app and check the endpoint. A retry can
  resume with the remaining connections. Confirm an actual model response in every app.
- **Isolation migration refused.** The standalone importer cannot transfer live routes,
  paused slots or app bindings. Keep the source profile and review the connections first.
  Do not remove either Vault if the destination already holds credentials or its count differs.

See [local recovery files](PRIVACY.md#local-recovery-files) for backup types and retention.

## Windows installer preview

Only use this unsigned preview in a disposable Windows x64 test environment.
Install Node.js 22 or later for Windows x64 in the standard Program Files location first. The installer opens the local dashboard from Start. Do not install it
over a developer setup. Use the interactive account for elevation and maintenance.
Verify the installer hash against the independently obtained release checksum.
A matching hash alone does not identify the publisher. Keep Windows protections on.

Finish active requests before update or uninstall. Run the next installer from
the same account. Check the dashboard and verify a model response per app.
For this installation use Windows Settings → Apps → Installed apps → CredLoop →
Uninstall instead of the source command above. Review the plaintext warning.
Leave the service running for restoration. If removal stops, check each app in
Vault and resolve missing settings or service access before retrying. A previous
restore can already have completed. Successful removal cleans up installed runtime files and keeps the encrypted Vault and recovery data. Do not delete them to force a retry.

## npm installation

For a package rename, see the [upgrade steps](https://github.com/kentnguyen02/credloop#install-the-beta-with-npm). The steps below remove an installation. For the old package, use `cloaksecret` in the final npm command.

Finish active requests and stop the running service before replacing the installed package. Restart CredLoop
after updating and check the running version in the dashboard.

Before removing the npm package, keep the service running and run
~~~text
credloop uninstall-setup
~~~
Review the affected connections and confirm restoration. After setup removal
succeeds, stop the CredLoop process you started, then run
~~~text
npm uninstall -g credloop
~~~
The Vault is retained. Do not uninstall the package first if supported apps
still rely on CredLoop references and the local proxy.
## Restore connections without uninstalling

Open **Settings → Restore your original credentials** and confirm only if you
want all connected apps to use their real keys and provider endpoints again.
Apps may store these keys in plaintext. CredLoop retains the Vault and remains
installed. Reload consumer apps that cache configuration. To protect a restored
connection again, open CredLoop and set up that connection through the normal flow.
If a restore reports an unresolved app, review the app and retry after fixing
the issue. Earlier successful restores stay in place.
