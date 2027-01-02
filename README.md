# CredLoop

**Your API keys. Your machine. Your control.**

Store your API keys once in an encrypted Vault on your PC. Give each supported AI agent a reference it can use instead of a copy of the key.

[Download](https://github.com/kentnguyen02/credloop/releases) Â· [Website](https://credloop.pages.dev/) Â· [Try the Playground](https://credloop.pages.dev/#playground) Â· [Watch the 28s intro](https://credloop.pages.dev/#intro) Â· [Supported apps](#supported-apps-and-providers) Â· [Docs][reference]

[![Windows tests](https://github.com/kentnguyen02/credloop/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/kentnguyen02/credloop/actions/workflows/test.yml)
[![npm latest](https://badgen.net/npm/v/credloop/latest?label=npm%20latest&color=cb3837&v=0.2.43-beta.1)](https://www.npmjs.com/package/credloop?activeTab=versions)
[![GitHub release](https://badgen.net/github/release/kentnguyen02/credloop/pre?label=release&color=2563eb&v=0.2.43-beta.1)](https://github.com/kentnguyen02/credloop/releases)
[![License GPL-3.0-only](https://badgen.net/badge/license/GPL-3.0-only/555)](https://github.com/kentnguyen02/credloop/blob/main/LICENSE)

## Try CredLoop

[![Playground simulation comparing an exposed key, a protected reference, a mismatched provider URL and the corrected pair](https://raw.githubusercontent.com/kentnguyen02/credloop/main/assets/credloop/playground.gif?preview=7a5bb2e48cf0)](https://credloop.pages.dev/#playground)

Try it in your browser with sample data. No installation or real API key required.

MCP listings · [![CredLoop MCP quality and maintenance on Glama](https://glama.ai/mcp/servers/kentnguyen02/credloop/badges/score.svg)](https://glama.ai/mcp/servers/kentnguyen02/credloop) [![M8ven Score](https://m8ven.ai/badge/mcp/kentnguyen02/credloop)](https://m8ven.ai/mcp/kentnguyen02/credloop?s=readme) · [MCPRush](#mcp-directory-listings)

## Why CredLoop?

You rotate one API key. Now which agents still have the old one? CredLoop lets you review connected apps, replace the stored key and check that each app can still reach its provider.

## Features

- **Clipboard Shield** can replace recognized keys when you copy them on Windows.
- **Local Vault** stores the original keys under your Windows account.
- **Multi-agent control** lets you connect several apps and disconnect one at a time.
- **Discover Apps** finds supported configurations for you to review.
- **[MCP server](#run-the-mcp-server)** lets agents check references and install connections you approve in the dashboard.

![CredLoop dashboard in a clean demo profile, with key setup on the left and protection status on the right](https://raw.githubusercontent.com/kentnguyen02/credloop/main/assets/credloop/dashboard.png?preview=c80423aa0c86)

## Quick start

### Install the beta with npm

If you installed `cloaksecret` globally, stop the service and run `npm uninstall -g cloaksecret` before installing `credloop`. Both packages provide the `cloak` command. Keep your Vault and existing references.

[npm package](https://www.npmjs.com/package/credloop) Â· [Windows releases](https://github.com/kentnguyen02/credloop/releases)

Use Windows 11 x64 with Node.js 22 or 24. To install the published beta, run these commands in PowerShell.

```powershell
node --version
npm install -g credloop@latest
credloop --help
```

**Windows installer:** Look for the unsigned `CredLoop-Setup-x64.exe` and its matching SHA-256 file in Windows releases. Setup requires Node.js x64 in Program Files.

**Before setup:** `credloop setup` changes your user PATH, configures startup, and registers integrations for supported tools it finds.
Use one installation method per Windows profile.

```powershell
credloop setup
credloop
```

Open the [local dashboard](http://127.0.0.1:8787/) while CredLoop is running.
If the service is already running, open the dashboard instead of starting a second copy.

### Connect your first app

1. Open **Discover Apps** and review the detected configurations. Choose one app to start.
2. On **Cloak Keys**, enter the key and check the provider endpoint against your provider's documentation.
3. Review the reference and base URL in the preview. Select the app under **Send to**.
4. Choose **Install to your AI agent** and review the changes before confirming. **Cloak only** stores the key without connecting an app.
5. Reload the app and check its status in CredLoop. Try a request from the app to confirm it can reach the provider.

If the connection fails, check the endpoint before using **Repair**. See [troubleshooting and removal][support].

## How it works

CredLoop replaces API keys in supported app configurations with references. A local proxy
retrieves each key from an encrypted Vault on your PC and adds it to requests for the
configured provider. Your agent can still use the reference without reading the key from that file.

### See what changes

Open **Docs > Playground > Demo D: Compare app configurations**. This example uses mock data. You don't need a provider key.

**Example with fake values**

| App setting | Before | After |
| --- | --- | --- |
| `api_key` | `DEMO_KEY_ONLY` | `CREDLOOP-OPENAI_DEMO_1` |
| `base_url` | `https://api.example.com/v1` | `http://127.0.0.1:8787/proxy/v1` |

Use the pair generated for your app. Reload it, check that the original key is gone from its config, then send a test request. A working reference can still authorize requests through the local proxy.

| State | What the app stores | Where it sends requests |
| --- | --- | --- |
| Exposed | A readable provider key | Provider URL |
| Protected | A `CREDLOOP-*` or legacy `CLOAK_REF_*` reference | Local CredLoop proxy |
| Out of sync | A reference the provider cannot use | Provider URL |

**Keep the reference and proxy URL together.** Changing just the key can leave the app unable to connect.

[How to protect API keys from AI agents](https://credloop.pages.dev/guides/protect-api-keys-from-ai-agents/)

<details>
<summary>OctaBind Â· The eight steps in the API key lifecycle</summary>

1. **Discover**. Find a key in a supported app or enter one in Cloak Keys.
2. **Classify**. Check whether the value is a secret or an existing reference.
3. **Vault**. Store the key in the encrypted Vault on this PC.
4. **Bind**. Confirm which provider endpoint may receive the key.
5. **Connect**. Give each app its own reference and local proxy URL.
6. **Verify**. Send a test request from the app to confirm the route works.
7. **Rotate**. Replace the stored key when the provider issues a new one.
8. **Disconnect**. Stop access for one app or restore its original settings.

Leave existing references unchanged. Editing the prefix cannot transfer a binding.
Use the provider dashboard to revoke a real API key.

</details>

## Supported apps and providers

Start with **Discover Apps**. The available actions depend on the credentials and configuration CredLoop finds on your machine.

| App | What to expect |
| --- | --- |
| Hermes, OpenCode | CredLoop can update supported provider configurations. Check the selected provider before applying a change. |
| Claude Code, Codex CLI | Look for a compatible API key configuration. Signing in with an account alone gives CredLoop no provider key to replace. |
| Claude Desktop, Antigravity | Account only. CredLoop leaves the sign-in session alone. |

[App catalog](src/cloak-core/agentCatalog.js) Â· [Before and after configuration](#see-what-changes)

| Tool | Coverage |
| --- | --- |
| Connected Windows apps | **Discover Apps** shows which configurations CredLoop recognizes. Available actions vary by app. |
| AI command-line tools | `credloop run -- gemini` launches an installed CLI with local routing. This requires the CLI to honor endpoint environment variables. |
| Providers | OpenAI, Anthropic, and Google have built-in routes. Other providers need a compatible endpoint and a destination binding. |
| Clipboard Shield | On Windows, the running Shield can replace recognized keys on copy. It cannot see keys typed by hand. |
| Third-party browser chats | CredLoop does not intercept these sites. |

## Security and privacy

CredLoop encrypts stored keys with AES-256-GCM and protects the master key with Windows DPAPI.
The service handles plaintext in memory, and the provider receives the key. A local process can still use a working reference through the proxy.
Treat references and recovery files as sensitive. CredLoop cannot protect a compromised PC or revoke a provider key.
Read the [limitations](https://github.com/kentnguyen02/credloop/blob/main/REFERENCE.md#known-limitations--open-items), [privacy policy][privacy], and [private reporting instructions][security].

## Advanced configuration

### Run the MCP server

[MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.kentnguyen02%2Fcredloop/versions/latest)

### MCP directory listings

[![CredLoop MCP server](https://mcprush.com/badge/credloop-mcp/card.svg)](https://mcprush.com/to/credloop-mcp?ref=badge)

<details>
<summary>Configure an MCP client over stdio</summary>

With Node.js 22 or later and CredLoop on your PATH, configure your MCP client with this stdio entry.

```json
{
  "mcpServers": {
    "credloop": { "command": "credloop", "args": ["mcp"] }
  }
}
```

From a checkout, run `node bin/cloak.js mcp` or `npm run --silent mcp`.
The server reads newline-delimited JSON-RPC on stdin and writes responses to stdout.
It implements MCP directly in [JavaScript](https://github.com/kentnguyen02/credloop/blob/main/src/mcp/server.js).
Clients can initialize and list the five tools without a Vault token.

</details>

### Update or remove

To update, finish active requests and stop the service. Run `npm install -g credloop@latest` again, restart CredLoop, and check the dashboard version.

**Restoration can write real keys back to app configurations in plaintext.** To reconnect apps without removing CredLoop, use **Settings > Restore your original credentials**.

To uninstall, keep CredLoop running while you run `credloop uninstall-setup`. Review the affected connections.
Only after cleanup succeeds, stop the service and run `npm uninstall -g credloop`. The encrypted Vault remains on disk.
See [npm removal](https://github.com/kentnguyen02/credloop/blob/main/SUPPORT.md#npm-installation).

## Contributing

Which AI tool did you try to connect? Tell us the app version and the step where you got stuck. A [request under App support](https://github.com/kentnguyen02/credloop/issues/new/choose) with a public documentation link is enough to get started. Keep credentials and private files out of the report.

- **New to the project?** Pick a [good first issue](https://github.com/kentnguyen02/credloop/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or improve a setup guide.
- **Know an agent well?** [Share a synthetic configuration or add an integration][agent-guide].
- **Interested in testing or accessibility?** See [where help is needed](https://github.com/kentnguyen02/credloop/blob/main/ROADMAP.md#where-help-is-needed) and the [contributing guide][contributing].

<details>
<summary>Development setup and test commands</summary>

From a source checkout, use `npm run demo` for the mock provider and model. The npm package does not include those test doubles.

| Command | Scope |
| --- | --- |
| `npm run test:quick` | Fast unit tests for local changes |
| `npm run test:standard` | All unit tests plus selected DNS, proxy, browser, and security tests |
| `npm test` | Complete unit and integration suite, up to two test files at a time |
| `npm run check:privacy` | Review the Git index for files and values that should stay local |
| `npm run check:architecture` | Check module dependencies and release assets |
| `npm run verify` | Run privacy, architecture, syntax, documentation, behavior and package checks |

</details>

<details>
<summary>Release process for maintainers</summary>

Only production code changes advance the local version. Documentation, tests, workflow changes and reverts keep the current version. Use a signed commit or a GitHub-signed merge for release pushes. After a beta passes CI on `main` and GitHub verifies the commit signature, the release workflow tags the tested commit, builds a draft Windows release and requests npm approval. In npm account settings, open **Staged Packages**. Wait for validation, refresh, then approve only the newest intended beta. Twice an hour the workflow checks whether the public `beta` archive matches the tagged package. It then moves `latest` to that version and publishes the draft once both tags match. The trusted publisher for `npm-beta.yml` needs **Allow npm dist-tag** alongside staging permission. Keep direct publishing disabled. Run **Release beta** on `main` to check immediately. If staging failed, retry **Stage npm beta** on the matching tag.

Development branch pushes run the standard checks. Pull requests, pushes to `main`, and tags run the full suite in four groups on each of Node.js 22 and 24.
Separate jobs check privacy, architecture, syntax, CSS, documentation, dependencies, and package contents.

</details>

[Developer reference][reference] Â· [Contributing][contributing] Â· [Changelog][changelog] Â· [Roadmap][roadmap]

## Support CredLoop

If CredLoop saved you a few trips to your clipboard, a star would mean a lot.

**Found a bug in the beta?** [Open an issue](https://github.com/kentnguyen02/credloop/issues) or [contact the maintainer][support]. Report vulnerabilities through [private security reporting][security].

Thanks to everyone who reports a confusing step, tests a new agent version, contributes code or supports maintenance through [GitHub Sponsors](https://github.com/sponsors/kentnguyen02).

[![Usage survey](https://badgen.net/badge/Usage/Survey/0f766e)](https://github.com/kentnguyen02/credloop/discussions/6)

## License and acknowledgements

Built by [Kent Nguyen (Nguyen Phuc Nguyen)](https://github.com/kentnguyen02). [AI assistance credits][credits]

Licensed under [GPL-3.0-only](https://github.com/kentnguyen02/credloop/blob/main/LICENSE). See [third-party notices][third_party_notices].

[credits]: https://github.com/kentnguyen02/credloop/blob/main/credit.md
[agent-guide]: https://github.com/kentnguyen02/credloop/blob/main/.github/adding-an-agent.md
[support]: https://github.com/kentnguyen02/credloop/blob/main/SUPPORT.md
[security]: https://github.com/kentnguyen02/credloop/blob/main/SECURITY.md
[privacy]: https://github.com/kentnguyen02/credloop/blob/main/PRIVACY.md
[reference]: https://github.com/kentnguyen02/credloop/blob/main/REFERENCE.md
[contributing]: https://github.com/kentnguyen02/credloop/blob/main/CONTRIBUTING.md
[changelog]: https://github.com/kentnguyen02/credloop/blob/main/CHANGELOG.md
[roadmap]: https://github.com/kentnguyen02/credloop/blob/main/ROADMAP.md
[third_party_notices]: https://github.com/kentnguyen02/credloop/blob/main/THIRD_PARTY_NOTICES.md
