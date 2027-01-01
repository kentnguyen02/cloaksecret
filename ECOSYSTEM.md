# CredLoop ecosystem

CredLoop helps you manage API keys on your own machine. The goal is to give each agent the access it needs and let you change one connection without disrupting the others.

## Current coverage

| Tool or service | What CredLoop handles today |
| --- | --- |
| OpenAI and Codex CLI | The local proxy supports bearer authentication for OpenAI. Codex can connect to CredLoop through MCP. |
| Anthropic and Claude Code | The proxy supports API key authentication for Anthropic Messages. CredLoop distinguishes Claude Code sign-in credentials from API keys and excludes MCP server entries from the provider list. |
| xAI and Grok CLI | Discovery looks for the grok executable and configuration files under `.grok/`. The x.ai domain helps identify provider endpoints. Automatic configuration writes for Grok CLI are disabled. |
| Qwen Code | The catalog lists `.qwen/settings.json` as a writable configuration. Live compatibility with individual models still needs verification. |
| Supabase | The detector distinguishes secret keys from publishable keys. This is local key recognition only. |

See the [agent catalog](src/cloak-core/agentCatalog.js), [proxy policy](src/cloak-core/policy.js), [installation checks](src/service/handoffScope.js) and [key detection tests](test/unit/detector.test.js).

## Integration plans

The following proposals describe what we could build with additional support. The linked examples illustrate design decisions. They run independently of CredLoop and cannot grant access.

| Area | Proposed work | Public result |
| --- | --- | --- |
| [OpenAI and Codex](#openai-and-codex) | Help developers diagnose and restore a single Codex connection when several agents share one API key. | An opt-in MCP workflow and a guide to setup and recovery. |
| [Anthropic and Claude Code](#anthropic-and-claude-code) | Let Claude propose access for another local agent and show the user exactly what would change. | An MCP workflow for reviewing and approving individual connections. |
| [xAI and Grok Build](#xai-and-grok-build) | Give Grok Build and other local agents separate access to one xAI inference key. | A setup and rotation guide for compatible clients, including local automation. |
| [Neon](#neon-and-postgresql) | Help developers assign each agent a PostgreSQL role on a specific development branch. | A local access review workflow and a guide to isolating database tasks. |
| [Exa](#optional-search-and-provider-intelligence) | Look up endpoints and troubleshoot errors using official provider documentation. | Optional search with source links and user confirmation before changes. |

Supabase remains an option for a separate pilot using public provider documentation and compatibility metadata. Credentials, clipboard contents, private configuration and raw logs would stay out of that dataset.

## OpenAI and Codex

If only Codex loses access to a shared key, check its connection before replacing the key. Access to the Responses API would help us verify recovery with a real model request.

### Phase 1 · Planned

- **Connection review**. Let a user ask Codex through MCP whether an approved custom provider still points to the expected local route and has an active reference. The [design example](examples/codex/connection-review.js) uses status information only. It is not enabled in the app.
- **Guided recovery**. Show the proposed change to the affected provider, ask for approval and offer an undo option. Leave ChatGPT sign-in, the selected provider and other agents’ settings alone. Report separately whether a model request succeeds.

### Phase 2 · Under consideration

- **Temporary access**. Let a user grant a Codex task access to a specific connection for a limited time. Enforce expiry at the local proxy.
- **Shared key rotation**. Before rotating a key, show which agents depend on it. After rotation, identify any connections that still need attention without exposing the key in chat.

## Anthropic and Claude Code

Today, you start the approval process in CredLoop. We want you to be able to ask Claude Code to connect Hermes to a key you already use with Codex, then choose the credential and approve the change locally.

### Phase 1 · Planned

- **Agent-initiated access requests**. Let Claude request a connection for a supported app through MCP without asking you to paste a key into chat.
- **Permission impact preview**. Show which app would gain access and which connections would stay unchanged. The [design example](examples/claude/access-request.js) illustrates this review step without granting access.
- **Cross-agent credential delegation**. After approval, give Hermes its own local reference. Keep the existing Codex connection and Claude sign-in intact.

### Phase 2 · Under consideration

- **Temporary credential access**. Let you set an expiry for the new connection and have the local proxy enforce it on each request.
- **Selective revocation through MCP**. Let Claude request removal of Hermes’s access. Confirm locally and keep the shared provider key available to other approved apps.
- **Cross-agent connection recovery**. If one agent loses access, identify the affected connection and propose a repair before changing any working configuration.

## xAI and Grok Build

If Grok Build and another agent share an xAI key, you should be able to replace it once and check each connection independently.

### Phase 1 · Planned

- **Authentication mode awareness**. Distinguish an xAI inference key from account sign-in and Grok Build keys. Leave those other sign-in methods alone. If the mode is unclear, ask before making changes.
- **Grok Build credential protection**. For compatible versions in API-key mode, pair a local reference with the proxy URL using [Grok Build’s documented settings](https://docs.grok.com/build/settings/reference). The [design example](examples/grok/connection-preview.js) previews the choice without reading keys or changing settings.
- **Cross-agent xAI access**. Give each approved client a separate reference so you can disconnect one agent without interrupting the others.

### Phase 2 · Under consideration

- **Centralized credential rotation**. Show which apps use the old key, update the Vault once and flag connections that still need attention after the change.
- **Headless credential access**. Explore how a local script could run Grok Build with a task-specific reference and proxy URL while keeping the raw key out of scripts and project files.

## Neon and PostgreSQL

One agent might prepare a migration while another tests a feature. We would use [Neon database branches](https://neon.com/docs/introduction/branching) to give each task its own schema and role, with credentials managed locally.

### Phase 1 · Planned

- **PostgreSQL credential management**. Store a development role’s connection details in the local Vault. Explore how to connect supported clients without copying a database password into chat or project files.
- **Branch-aware credential binding**. Check the Neon project and branch IDs against the intended destination before offering a credential.
- **Per-agent database access**. Let the developer review the agent, branch and role together. The [offline example](examples/neon/branch-access.js) illustrates that decision without connecting to PostgreSQL or granting access.
- **Neon AI Gateway compatibility**. As a separate option, pair an inference credential with its branch’s gateway endpoint.

### Phase 2 · Under consideration

- **Ephemeral database access**. Limit access to the shorter of the approved task window and the branch lifetime.
- **Agent-specific database isolation**. Use separate schema-only branches with synthetic data for parallel tasks that do not need production records.
- **Automated credential lifecycle**. Retire local references when a branch expires or is deleted. Investigate how to close active sessions when access ends.
- **Production access safeguards**. Block production and unverified destinations by default. Require a separate review for any proposed production workflow.

## Optional search and provider intelligence

Exa Search is the first candidate for looking up official documentation. Search would be off by default and run only on request. Queries would exclude API keys, clipboard contents, private endpoints, configuration files, and raw logs. Core features would work without Exa.

### Phase 1 · Planned

- **Smart Endpoint Discovery**. When you add a provider, look up its API endpoint and authentication requirements in official documentation. Review the source and confirm the destination before CredLoop applies any change.
- **Credential Troubleshooting**. If the first model call fails, find relevant provider guidance using a public provider name and a standard error code. For example, a 401 response could prompt a check of the authentication format before you replace a key.

### Phase 2 · Under consideration

- **Provider Discovery**. Find providers that support a particular API protocol and open their official setup guides.
- **Model Discovery**. Compare available models, context limits, and pricing using each provider’s published documentation.
- **Provider Intelligence**. Check release notes for API changes, model retirements, and migration deadlines that could affect a connection.
- **Agent Compatibility**. Find an agent’s official configuration guide and check whether it supports a custom endpoint and the authentication method a provider requires.

See the [roadmap](ROADMAP.md) for product priorities. References to third-party tools describe technical work and do not imply sponsorship, endorsement or partnership.
