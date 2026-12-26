# Cloak

[![Windows tests](https://github.com/kentnguyen02/cloaksecret/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/kentnguyen02/cloaksecret/actions/workflows/test.yml)
[![npm latest](https://img.shields.io/npm/v/cloaksecret/latest?label=npm%20latest&color=cb3837)](https://www.npmjs.com/package/cloaksecret?activeTab=versions)
[![GitHub release](https://img.shields.io/github/v/release/kentnguyen02/cloaksecret?include_prereleases&label=GitHub%20release&color=2563eb)](https://github.com/kentnguyen02/cloaksecret/releases)
[![M8ven Score](https://m8ven.ai/badge/mcp/kentnguyen02-cloaksecret-9ng2ma?v=377e1293dd42e7db5156c693a578b0cb)](https://m8ven.ai/mcp/kentnguyen02-cloaksecret-9ng2ma?s=readme)
[![Usage survey](https://img.shields.io/badge/Usage-Survey-0f766e)](https://github.com/kentnguyen02/cloaksecret/discussions/6)

## Secret management for AI agents on Windows

Cloak replaces API keys in supported app configurations with references. A local proxy
retrieves each key from an encrypted Vault on your PC and adds it to requests for the
configured provider. Your agent can still use the reference without reading the key from that file.

Clipboard Shield helps catch recognized keys when you copy them. The optional
[MCP server](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.kentnguyen02%2Fcloaksecret/versions/latest)
lets agents check references and install connections you approve in the dashboard.

**Found a bug in the beta?** [Open an issue](https://github.com/kentnguyen02/cloaksecret/issues) or [email the maintainer](mailto:santhraki0902+cloaksecret@gmail.com). Report vulnerabilities through [private security reporting][security].

[Website](https://cloakkey.pages.dev/) · [Install](#install-the-beta-with-npm) · [Try the Playground](#see-what-changes) · [Recovery][support] · [Security][security]

![Cloak dashboard in a clean demo profile, with key setup on the left and protection status on the right](https://raw.githubusercontent.com/kentnguyen02/cloaksecret/main/assets/dashboard.png?preview=b895417b)

## Install the beta with npm

[npm package](https://www.npmjs.com/package/cloaksecret) · [Windows releases](https://github.com/kentnguyen02/cloaksecret/releases)

Use Windows 11 x64 with Node.js 22 or 24. To install the published beta, run these commands in PowerShell.

```powershell
node --version
npm install -g cloaksecret@latest
cloak --help
```

**Windows installer:** When available, the unsigned `Cloak-Setup-x64.exe` and its SHA-256 file are listed under Windows releases. Setup requires Node.js x64 in Program Files.

**Before setup:** `cloak setup` changes your user PATH, configures startup, and registers integrations for supported tools it finds.
Use one installation method per Windows profile.

```powershell
cloak setup
cloak
```

Open the [local dashboard](http://127.0.0.1:8787/) while Cloak is running.
If the service is already running, open the dashboard instead of starting a second copy.

## See what changes

Open **Docs > Playground > Demo D: Compare app configurations**. This example uses mock data. You don't need a provider key.

![Playground simulation comparing an exposed key, a protected reference, a mismatched provider URL and the corrected pair](https://raw.githubusercontent.com/kentnguyen02/cloaksecret/main/assets/playground.gif)

| State | What the app stores | Where it sends requests |
| --- | --- | --- |
| Exposed | A readable provider key | Provider URL |
| Protected | A `CLOAK_REF_*` reference | Local Cloak proxy |
| Out of sync | A reference the provider cannot use | Provider URL |

**Keep the reference and proxy URL together.** Changing just the key can leave the app unable to connect.

## Connect your first app

1. Open **Discover Apps** and review the detected configurations. Choose one app to start.
2. On **Cloak Keys**, enter the key and check the provider endpoint against your provider's documentation.
3. Review the reference and base URL in the preview. Select the app under **Send to**.
4. Choose **Install to your AI agent** and review the changes before confirming. **Cloak only** stores the key without connecting an app.
5. Reload the app and check its status in Cloak. Try a request from the app to confirm it can reach the provider.

If the connection fails, check the endpoint before using **Repair**. See [troubleshooting and removal][support].

## What works with Cloak?

| Tool | Coverage |
| --- | --- |
| Connected Windows apps | **Discover Apps** shows which configurations Cloak recognizes. Available actions vary by app. |
| AI command-line tools | `cloak run -- gemini` launches an installed CLI with local routing. This requires the CLI to honor endpoint environment variables. |
| Providers | OpenAI, Anthropic, and Google have built-in routes. Other providers need a compatible endpoint and a destination binding. |
| Clipboard Shield | On Windows, the running Shield can replace recognized keys on copy. It cannot see keys typed by hand. |
| Third-party browser chats | Cloak does not intercept these sites. |

## Security model in one paragraph

Cloak encrypts stored keys with AES-256-GCM and protects the master key with Windows DPAPI.
The service handles plaintext in memory, and the provider receives the key. A local process can still use a working reference through the proxy.
Treat references and recovery files as sensitive. Cloak cannot protect a compromised PC or revoke a provider key.
Read the [limitations](https://github.com/kentnguyen02/cloaksecret/blob/main/REFERENCE.md#known-limitations--open-items), [privacy policy][privacy], and [private reporting instructions][security].

## Update or remove

To update, finish active requests and stop the service. Run `npm install -g cloaksecret@latest` again, restart Cloak, and check the dashboard version.

**Restoration can write real keys back to app configurations in plaintext.** To reconnect apps without removing Cloak, use **Settings > Restore your original credentials**.

To uninstall, keep Cloak running while you run `cloak uninstall-setup`. Review the affected connections.
Only after cleanup succeeds, stop the service and run `npm uninstall -g cloaksecret`. The encrypted Vault remains on disk.
See [npm removal](https://github.com/kentnguyen02/cloaksecret/blob/main/SUPPORT.md#npm-installation).

## Development setup

From a source checkout, use `npm run demo` for the mock provider and model. The npm package does not include those test doubles.

| Command | Scope |
| --- | --- |
| `npm run test:quick` | Fast unit tests for local changes |
| `npm run test:standard` | All unit tests plus selected DNS, proxy, browser, and security tests |
| `npm test` | Complete unit and integration suite, run sequentially |
| `npm run check:privacy` | Review the Git index for files and values that should stay local |
| `npm run check:architecture` | Check module dependencies and release assets |
| `npm run verify` | Run privacy, architecture, syntax, documentation, behavior and package checks |

Only production code changes advance the local version. Documentation, tests, workflow changes and reverts keep the current version. Use a signed commit or a GitHub-signed merge for release pushes. After a beta passes CI on `main` and GitHub verifies the commit signature, the release workflow tags the tested commit, builds a draft Windows release and requests npm approval. In npm account settings, open **Staged Packages**. Wait for validation, refresh, then approve only the newest intended beta. Twice an hour the workflow checks whether the public `beta` archive matches the tagged package. It then moves `latest` to that version and publishes the draft once both tags match. The trusted publisher for `npm-beta.yml` needs **Allow npm dist-tag** alongside staging permission. Keep direct publishing disabled. Run **Release beta** on `main` to check immediately. If staging failed, retry **Stage npm beta** on the matching tag.

Development branch pushes run the standard checks. Pull requests, pushes to `main`, and tags run the full suite in four groups on each of Node.js 22 and 24.
Separate jobs check privacy, architecture, syntax, CSS, documentation, dependencies, and package contents.

[Developer reference][reference] · [Contributing][contributing] · [Changelog][changelog] · [Roadmap][roadmap]

Built by [Nguyen Phuc Nguyen](https://github.com/kentnguyen02). Licensed under [GPL-3.0-only](https://github.com/kentnguyen02/cloaksecret/blob/main/LICENSE). See [third-party notices][third_party_notices].

[support]: https://github.com/kentnguyen02/cloaksecret/blob/main/SUPPORT.md
[security]: https://github.com/kentnguyen02/cloaksecret/blob/main/SECURITY.md
[privacy]: https://github.com/kentnguyen02/cloaksecret/blob/main/PRIVACY.md
[reference]: https://github.com/kentnguyen02/cloaksecret/blob/main/REFERENCE.md
[contributing]: https://github.com/kentnguyen02/cloaksecret/blob/main/CONTRIBUTING.md
[changelog]: https://github.com/kentnguyen02/cloaksecret/blob/main/CHANGELOG.md
[roadmap]: https://github.com/kentnguyen02/cloaksecret/blob/main/ROADMAP.md
[third_party_notices]: https://github.com/kentnguyen02/cloaksecret/blob/main/THIRD_PARTY_NOTICES.md
