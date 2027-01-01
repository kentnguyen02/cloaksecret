# CredLoop and Exa Search and provider intelligence

## Overview

Exa Search is the first candidate for looking up official provider documentation when you set up a connection or troubleshoot a failed request.

## Current foundation

CredLoop already [identifies provider endpoints](../src/cloak-core/endpointProtocol.js) locally. Core features would continue to work without Exa.

## Integration opportunities

Search would be off by default and run only on request. Queries would exclude API keys, clipboard contents, private endpoints, configuration files and raw logs. Results would link to official sources so you could review a change before applying it.

## Development roadmap

### Phase 1 · Planned

- **Smart Endpoint Discovery**. When you add a provider, look up its API endpoint and authentication requirements in official documentation. Review the source and confirm the destination before CredLoop applies any change.
- **Credential Troubleshooting**. If the first model call fails, find relevant provider guidance using a public provider name and a standard error code. For example, a 401 response could prompt a check of the authentication format before you replace a key.

### Phase 2 · Under consideration

- **Provider Discovery**. Find providers that support a particular API protocol and open their official setup guides.
- **Model Discovery**. Compare available models, context limits, and pricing using each provider’s published documentation.
- **Provider Intelligence**. Check release notes for API changes, model retirements, and migration deadlines that could affect a connection.
- **Agent Compatibility**. Find an agent’s official configuration guide and check whether it supports a custom endpoint and the authentication method a provider requires.

## Technical preview

No executable prototype yet. A proposed lookup for a failed request would use only a public provider name and a standard error code, such as `OpenAI 401`. CredLoop would display the official guidance and wait for confirmation before changing the destination.
