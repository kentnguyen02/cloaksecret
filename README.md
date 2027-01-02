# CredLoop

**Your agents need API access. Do they need your keys?**

CredLoop keeps API keys out of your agents' config files. It stores them in an encrypted vault on your PC and gives each supported app a reference and a local proxy URL. The proxy adds the key when it forwards a request to your provider.

Free · Open source · Local-first · Windows beta

[Download](https://github.com/kentnguyen02/credloop/releases) · [Try the Playground](https://credloop.pages.dev/#playground) · [Watch the demo](https://credloop.pages.dev/videos/introducing-credloop/) · [Documentation][reference]

[![Windows tests](https://github.com/kentnguyen02/credloop/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/kentnguyen02/credloop/actions/workflows/test.yml)
[![npm latest](https://badgen.net/npm/v/credloop/latest?label=npm%20latest&color=cb3837&v=0.2.43-beta.1)](https://www.npmjs.com/package/credloop?activeTab=versions)
[![GitHub release](https://badgen.net/github/release/kentnguyen02/credloop/pre?label=release&color=2563eb&v=0.2.43-beta.1)](https://github.com/kentnguyen02/credloop/releases)
[![License GPL-3.0-only](https://badgen.net/badge/license/GPL-3.0-only/555)](https://github.com/kentnguyen02/credloop/blob/main/LICENSE)

![CredLoop dashboard in a clean demo profile, with key setup on the left and protection status on the right](https://raw.githubusercontent.com/kentnguyen02/credloop/main/assets/credloop/dashboard.png?preview=c80423aa0c86)

## Why CredLoop?

You rotated one API key shared by five agents. Which ones still have the old key?

With CredLoop, you can see which apps use that key and choose which connections to update.

| Task | Key copied into each app | With CredLoop |
| --- | --- | --- |
| Set up an app | Save the key in its config | Save a reference and proxy URL |
| Rotate a key | Find and replace each copy | Update selected connections in the Vault |
| Disconnect an app | Remove its copy | Disable its connection |

## See it in action

[Open the Playground](https://credloop.pages.dev/#playground) to see what changes in an app's config. It runs in your browser with sample data. You don't need to install anything or supply a key.

[![Playground simulation comparing an exposed key, a protected reference, a mismatched provider URL and the corrected pair](https://raw.githubusercontent.com/kentnguyen02/credloop/main/assets/credloop/playground.gif?preview=7a5bb2e48cf0)](https://credloop.pages.dev/#playground)

## Features

- **Discover Apps** finds supported configurations for you to review before making changes.
- **Clipboard Shield** can replace recognized keys with references when you copy them on Windows.
- **Vault** encrypts keys on your PC and shows which apps use them.
- **[Optional MCP server](#run-the-mcp-server)** lets agents check references and install connections you approve in the dashboard.

## Quick start

Use Windows 11 x64 with Node.js 22 or 24. [Check app support](#supported-apps-and-providers) before you install.

Choose one installation method per Windows profile. If you already have a global installation, check the [upgrade instructions][support] first.

### Windows installer

Download `CredLoop-Setup-x64.exe` and its matching SHA-256 file from [Releases](https://github.com/kentnguyen02/credloop/releases). The installer is unsigned. Verify the checksum before running it. Setup requires Node.js x64 in Program Files.

After installation, open **CredLoop** from the Start menu and skip to [Connect your first app](#connect-your-first-app).

### Install the beta with npm

In PowerShell, check your Node.js version and install the beta.

```powershell
node --version
npm install -g credloop@latest
credloop --help
```

Next, run setup. It updates your user PATH, configures startup and registers integrations for supported tools it finds.

```powershell
credloop setup
```

If the service is not already running, start it with `credloop`. Open the [local dashboard](http://127.0.0.1:8787/).

### Connect your first app

1. Open **Discover Apps** and review the detected configurations. Choose one app to start.
2. On **Cloak Keys**, enter the key and check the provider endpoint against your provider's documentation.
3. Review the reference and base URL in the preview. Select the app under **Send to**.
4. Choose **Install to your AI agent** and review the changes before confirming. **Cloak only** stores the key without connecting an app.
5. Reload the app and check its status in CredLoop. Try a request from the app to confirm it can reach the provider.

If the connection fails, check the endpoint before using **Repair**. See [troubleshooting and removal][support].

## Supported apps and providers

Start with **Discover Apps**. The available actions depend on the credentials and configuration CredLoop finds on your machine.

| App | What to expect |
| --- | --- |
| Hermes, OpenCode | CredLoop can update supported provider configurations. Check the selected provider before applying a change. |
| Claude Code, Codex CLI | Look for a compatible API key configuration. Signing in with an account alone gives CredLoop no provider key to replace. |
| Claude Desktop, Antigravity | Account only. CredLoop leaves the sign-in session alone. |

[App catalog](src/cloak-core/agentCatalog.js) · [Before and after configuration](#see-what-changes)

OpenAI, Anthropic and Google have built-in routes. Other providers need a compatible endpoint and a destination binding. CredLoop does not intercept third-party browser chats.

## How it works

**Keep the reference and proxy URL together.** The app sends the reference to CredLoop on your PC. The proxy looks up the key in the Vault. Sending the reference directly to the provider will fail.

### See what changes

Open **Docs > Playground > Demo D: Compare app configurations**. This example uses mock data. You don't need a provider key.

**Example with fake values**

| App setting | Before | After |
| --- | --- | --- |
| `api_key` | `DEMO_KEY_ONLY` | `CREDLOOP-OPENAI_DEMO_1` |
| `base_url` | `https://api.example.com/v1` | `http://127.0.0.1:8787/proxy/v1` |

Use the pair generated for your app. After reloading, confirm the key is gone from that config file and send a test request.

<details>
<summary>Check for a mismatched reference and provider URL</summary>

| State | What the app stores | Where it sends requests |
| --- | --- | --- |
| Exposed | A readable provider key | Provider URL |
| Protected | A `CREDLOOP-*` or legacy `CLOAK_REF_*` reference | Local CredLoop proxy |
| Out of sync | A reference the provider cannot use | Provider URL |

</details>

[How to protect API keys from AI agents](https://credloop.pages.dev/guides/protect-api-keys-from-ai-agents/)

<details>
<summary>OctaBind · The eight steps in the API key lifecycle</summary>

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

<a name="security-model-in-one-paragraph"></a>

## Security and privacy

- **On disk** · CredLoop encrypts keys with AES-256-GCM and protects the master key with Windows DPAPI.
- **In use** · The service handles plaintext in memory. The configured provider receives your key. A local process can still use a valid reference through the proxy.
- **Limits** · Treat references and recovery files as sensitive. Shield must be running and cannot catch keys typed by hand. CredLoop cannot protect a compromised PC. Revoke exposed keys with your provider.

Read the [limitations](https://github.com/kentnguyen02/credloop/blob/main/REFERENCE.md#known-limitations--open-items), [privacy policy][privacy], and [private reporting instructions][security].

## Run the MCP server

Use this optional integration if you want an agent to check references or request a connection. Review installation requests in the CredLoop dashboard.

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

### MCP directory listings

[MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.kentnguyen02%2Fcredloop/versions/latest)

[![CredLoop MCP quality and maintenance on Glama](https://glama.ai/mcp/servers/kentnguyen02/credloop/badges/score.svg)](https://glama.ai/mcp/servers/kentnguyen02/credloop) [![M8ven Score](https://m8ven.ai/badge/mcp/kentnguyen02/credloop)](https://m8ven.ai/mcp/kentnguyen02/credloop?s=readme)

[![CredLoop MCP server](https://mcprush.com/badge/credloop-mcp/card.svg)](https://mcprush.com/to/credloop-mcp?ref=badge)

## Advanced configuration

<details>
<summary>Run a command-line agent through CredLoop</summary>

`credloop run -- gemini` launches an installed Gemini CLI with local routing. The CLI must honor endpoint environment variables.

</details>

### Update or remove CredLoop

For the **Windows installer**, follow the [Windows setup and removal instructions][support]. The commands below apply to **npm installs**.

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

<a name="development-setup"></a>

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

[Website](https://credloop.pages.dev/) · [Developer reference][reference] · [Contributing][contributing] · [Changelog][changelog] · [Roadmap][roadmap]

## Support CredLoop

If CredLoop saved you a few trips to your clipboard, a star would mean a lot.

**Found a bug in the beta?** [Open an issue](https://github.com/kentnguyen02/credloop/issues) or [contact the maintainer][support]. Report vulnerabilities through [private security reporting][security].

Thanks to everyone who reports a confusing step, tests a new agent version, contributes code or supports maintenance through [GitHub Sponsors](https://github.com/sponsors/kentnguyen02).

[![Usage survey](https://badgen.net/badge/Usage/Survey/0f766e)](https://github.com/kentnguyen02/credloop/discussions/6)

### License and credits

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
