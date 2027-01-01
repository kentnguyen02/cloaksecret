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

The catalog lists `.qwen/settings.json` as writable for Qwen Code. Live model compatibility still needs verification. CredLoop also distinguishes Supabase secret keys from publishable keys locally, without connecting to a database.

## Later

- Windows code signing, if a free option becomes available for the project.
- WinGet packaging for easier installation and updates.
- A stable 1.0 release.

### Agent integrations to explore

- Write a guide for each supported app showing how to protect API keys and verify the connection.
- Share practical examples with the Hermes Agent, Claude Code, and Codex communities.
- Check which workflows CredLoop’s existing MCP tools already support before building a plugin.
- Consider a marketplace listing only when the integration helps users complete a specific task inside their agent, such as checking a credential reference without leaving the conversation.

## Optional search and provider intelligence

We plan to help users check endpoints and troubleshoot credential errors against official documentation. Users would review the source and confirm any destination change. Search would be opt-in, and core features would work without a search service.

See the [Exa Search proposal](ecosystem/exa.md) for both phases and privacy safeguards.

Supabase remains an option for a separate pilot using public provider documentation and compatibility metadata. Credentials, clipboard contents, private configuration and raw logs would stay out of that dataset.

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
