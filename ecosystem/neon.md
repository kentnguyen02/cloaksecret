# CredLoop and Neon and PostgreSQL

## Overview

One agent might prepare a migration while another tests a feature. We would use [Neon database branches](https://neon.com/docs/introduction/branching) to give each task its own schema and role, with credentials managed locally.

## Current foundation

CredLoop already supports [per-app references and local approval](../src/service/handoffScope.js) for compatible API clients. PostgreSQL connections require a separate integration.

## Integration opportunities

A local review could show the agent, database branch, role and access window together. We would document how to isolate parallel tasks and how to end access when a task finishes.

## Development roadmap

### Phase 1 · Planned

- **PostgreSQL credential management**. Store a development role’s connection details in the local Vault. Explore how to connect supported clients without copying a database password into chat or project files.
- **Branch-aware credential binding**. Check the Neon project and branch IDs against the intended destination before offering a credential.
- **Per-agent database access**. Let the developer review the agent, branch and role together.
- **Neon AI Gateway compatibility**. As a separate option, pair an inference credential with its branch’s gateway endpoint.

### Phase 2 · Under consideration

- **Ephemeral database access**. Limit access to the shorter of the approved task window and the branch lifetime.
- **Agent-specific database isolation**. Use separate schema-only branches with synthetic data for parallel tasks that do not need production records.
- **Automated credential lifecycle**. Retire local references when a branch expires or is deleted. Investigate how to close active sessions when access ends.
- **Production access safeguards**. Block production and unverified destinations by default. Require a separate review for any proposed production workflow.

## Technical preview

[Preview a branch access request](../examples/neon/branch-access.js). The example checks the requested scope and expiry against sample metadata. It never connects to PostgreSQL or grants access.
