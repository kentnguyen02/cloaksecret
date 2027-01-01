# CredLoop and OpenAI and Codex

## Overview

If only Codex loses access to a shared key, check its connection before replacing the key.

## Current foundation

CredLoop’s [local proxy](../src/cloak-core/policy.js) supports bearer authentication for OpenAI. Codex can use [CredLoop’s MCP tools](../src/mcp/server.js) to look up a reference and verify an approved installation.

## Integration opportunities

An opt-in recovery workflow could identify which Codex setting changed, show a proposed fix and provide a way to undo it. A request to the Responses API would confirm whether the model actually responds after the repair.

## Development roadmap

### Phase 1 · Planned

- **Connection review**. Let a user ask Codex through MCP whether an approved custom provider still points to the expected local route and has an active reference.
- **Guided recovery**. Show the proposed change to the affected provider, ask for approval and offer an undo option. Leave ChatGPT sign-in, the selected provider and other agents’ settings alone. Report separately whether a model request succeeds.

### Phase 2 · Under consideration

- **Temporary access**. Let a user grant a Codex task access to a specific connection for a limited time. Enforce expiry at the local proxy.
- **Shared key rotation**. Before rotating a key, show which agents depend on it. After rotation, identify any connections that still need attention without exposing the key in chat.

## Technical preview

[Preview a Codex connection review](../examples/codex/connection-review.js). This offline example uses status information only. It leaves account sign-in alone and distinguishes a matching configuration from a successful model call.
