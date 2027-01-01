# CredLoop and xAI and Grok Build

## Overview

If Grok Build and another agent share an xAI key, you should be able to replace it once and check each connection independently.

## Current foundation

The [agent catalog](../src/cloak-core/agentCatalog.js) lists the grok executable and configuration files under `.grok/`. Discovery recognizes the `x.ai` domain. Automatic configuration writes for Grok CLI are disabled.

## Integration opportunities

We would document setup and rotation for compatible clients, including local automation. The first step is to confirm that the installed version supports an API key and a custom endpoint without disturbing an existing login.

## Development roadmap

### Phase 1 · Planned

- **Authentication mode awareness**. Distinguish an xAI inference key from account sign-in and Grok Build keys. Leave those other sign-in methods alone. If the mode is unclear, ask before making changes.
- **Grok Build credential protection**. For compatible versions in API-key mode, pair a local reference with the proxy URL using [Grok Build’s documented settings](https://docs.grok.com/build/settings/reference).
- **Cross-agent xAI access**. Give each approved client a separate reference so you can disconnect one agent without interrupting the others.

### Phase 2 · Under consideration

- **Centralized credential rotation**. Show which apps use the old key, update the Vault once and flag connections that still need attention after the change.
- **Headless credential access**. Explore how a local script could run Grok Build with a task-specific reference and proxy URL while keeping the raw key out of scripts and project files.

## Technical preview

[Preview Grok Build settings](../examples/grok/connection-preview.js). The example shows when to pair a reference with a proxy URL, request a review or leave sign-in alone. It reads no keys and changes no settings.
