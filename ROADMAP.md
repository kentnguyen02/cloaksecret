# The CredLoop roadmap

CredLoop is in public beta for Windows. It lets you see where compatible AI tools store API keys and move supported connections to an encrypted local vault and proxy.

## Available today

- Install the beta with npm and use **Discover Apps** to see which configurations CredLoop recognizes on your PC.
- Try the dashboard walkthrough and sample Playground before connecting a real app.
- The Windows test suite runs on Node.js 22 and 24, and published npm packages go through reproducible package checks.

## What we’re working toward

### A Windows installer you can try with confidence

The [Windows beta releases](https://github.com/kentnguyen02/credloop/releases) include an unsigned installer and its SHA-256 checksum. We’re working toward validating the full experience on a clean Windows machine, including restarting CredLoop and restoring app connections on uninstall.

### Clearer app compatibility

We plan to publish a compatibility table for the tools Discover Apps recognizes and the actions each setup supports. For now, Discover Apps is the best way to see what CredLoop can do with the apps on your PC.

## Later

- Windows code signing, if a free option becomes available for the project.
- WinGet packaging for easier installation and updates.
- A stable 1.0 release.

### Agent integrations to explore

- Write a guide for each supported app showing how to protect API keys and verify the connection.
- Share practical examples with the Hermes Agent, Claude Code, and Codex communities.
- Check which workflows CredLoop’s existing MCP tools already support before building a plugin.
- Consider a marketplace listing only when the integration helps users complete a specific task inside their agent, such as checking a credential reference without leaving the conversation.

## Optional Exa Search integration

Search would be off by default and run only on request. Queries would exclude API keys, clipboard contents, private endpoints, configuration files, and raw logs. Core features would work without Exa.

### Phase 1 · Planned

- **Smart Endpoint Discovery**. When you add a provider, look up its API endpoint and authentication requirements in official documentation. Review the source and confirm the destination before CredLoop applies any change.
- **Credential Troubleshooting**. If the first model call fails, find relevant provider guidance using a public provider name and a standard error code. For example, a 401 response could prompt a check of the authentication format before you replace a key.

### Phase 2 · Under consideration

- **Provider Discovery**. Find providers that support a particular API protocol and open their official setup guides.
- **Model Discovery**. Compare available models, context limits, and pricing using each provider’s published documentation.
- **Provider Intelligence**. Check release notes for API changes, model retirements, and migration deadlines that could affect a connection.
- **Agent Compatibility**. Find an agent’s official configuration guide and check whether it supports a custom endpoint and the authentication method a provider requires.

## Where help is needed

| Area | A useful contribution |
| --- | --- |
| Agent compatibility | Document one app version and OS. Separate detection, configuration reading, protection, verified requests and recovery. Mark untested steps explicitly. |
| Provider setup | Link an official guide that explains a provider’s base URL, authentication format and protocol. Distinguish a base URL from a full request URL. |
| Testing and recovery | Build a temporary example with two apps sharing one test credential. Check that restoring one leaves the other untouched. |
| Accessibility | Check whether keyboard users can reach a discovery result, inspect it and return to the same control. |
| Documentation | Turn a confusing setup step into a short example with an expected result. |
| Cross-platform research | Document differences in public configuration paths and formats. Include the OS and version so we can distinguish research from tested support. |

See [open tasks](https://github.com/kentnguyen02/credloop/issues) or [start a discussion](https://github.com/kentnguyen02/credloop/discussions) before taking on a larger change.

There are no announced dates for these plans.
