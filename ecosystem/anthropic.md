# CredLoop and Anthropic and Claude Code

## Overview

Ask Claude Code to connect Hermes to a key you already use with Codex. The proposed workflow lets Claude start the request while you choose the credential and approve the change locally.

## Current foundation

Today, you start the [approval process](../src/service/handoffScope.js) in CredLoop. The proxy supports API key authentication for Anthropic Messages. Discovery distinguishes Claude Code sign-in credentials from API keys and excludes MCP server entries from the provider list.

## Integration opportunities

Claude could request access for one app through MCP. Before approving, you could see exactly which app would gain access and which existing connections would stay unchanged.

## Development roadmap

### Phase 1 · Planned

- **Agent-initiated access requests**. Let Claude request a connection for a supported app through MCP without asking you to paste a key into chat.
- **Permission impact preview**. Show which app would gain access and which connections would stay unchanged.
- **Cross-agent credential delegation**. After approval, give Hermes its own local reference. Keep the existing Codex connection and Claude sign-in intact.

### Phase 2 · Under consideration

- **Temporary credential access**. Let you set an expiry for the new connection and have the local proxy enforce it on each request.
- **Selective revocation through MCP**. Let Claude request removal of Hermes’s access. Confirm locally and keep the shared provider key available to other approved apps.
- **Cross-agent connection recovery**. If one agent loses access, identify the affected connection and propose a repair before changing any working configuration.

## Technical preview

[Preview an access request](../examples/claude/access-request.js). The example uses a sample inventory to distinguish unsupported targets, existing connections and requests that need approval. It cannot grant access.
