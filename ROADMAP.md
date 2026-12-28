# The Cloak roadmap

Cloak is in public beta for Windows. It lets you see where compatible AI tools store API keys and move supported connections to an encrypted local vault and proxy.

## Available today

- Install the beta with npm and use **Discover Apps** to see which configurations Cloak recognizes on your PC.
- Try the dashboard walkthrough and sample Playground before connecting a real app.
- The Windows test suite runs on Node.js 22 and 24, and published npm packages go through reproducible package checks.

## What we’re working toward

### A Windows installer you can try with confidence

The installer already has paths for installation, upgrades, and removal. We’re working toward validating the full experience on a clean Windows machine, including restarting Cloak and restoring app connections on uninstall. The plan is to publish a tested preview with a SHA-256 checksum and a clear note about its unsigned status.

### Clearer app compatibility

We plan to publish a compatibility table for the tools Discover Apps recognizes and the actions each setup supports. For now, Discover Apps is the best way to see what Cloak can do with the apps on your PC.

## Later

- Windows code signing, if a free option becomes available for the project.
- WinGet packaging for easier installation and updates.
- A stable 1.0 release.

### Agent integrations to explore

- Write a guide for each supported app showing how to protect API keys and verify the connection.
- Share practical examples with the Hermes Agent, Claude Code, and Codex communities.
- Check which workflows CredLoop’s existing MCP tools already support before building a plugin.
- Consider a marketplace listing only when the integration helps users complete a specific task inside their agent, such as checking a credential reference without leaving the conversation.

There are no announced dates for these plans.
