# CredLoop verification map

This directory is the maintained source for verifying the user-facing behavior of CredLoop. Read the index before driving the app, then use the matching feature file as the recipe.

## Baseline preconditions

- Start the isolated test helper in [the verification guide](../SKILL.md). Wait for `READY` and use its assigned port and temporary deploy stamp.
- Use a fresh temp data dir per run. Never drive the live `~\.cloak-mvp`, port 8787, port 8788, or the `CloakShield` and `CloakService` tasks.
- Confirm `GET /healthz` returns `{ ok: true }`, `audit/service.log` contains `service-started`, and the spool directories exist.
- Run the doctor checks in `../SKILL.md` before any recipe.
- Never trigger `-UpdateService` from a verification run. It elevates and rewrites the live SYSTEM copy.

## Driving conventions

- Start every recipe from the baseline state unless its preconditions say otherwise.
- Prefer element ids and ARIA roles over position or coordinates.
- Treat every command as literal. Keep quoted names and flags unchanged.
- Take a fresh browser snapshot after every action.
- Drive the real user path. Do not call internal setters or test-only endpoints.
- Capture the action and the resulting state. Verify side effects in logs and spools alongside what is visible.
- Do not report an entry point as verified through a different path.

## Proof and skip reporting

- UI proof includes an ARIA snapshot and a screenshot with the app identity visible.
- Mutation proof includes a read-only second view of the stored value.
- Route proof includes the response status, body, and named scope.
- Record the feature ID and entry point with every artifact.
- Report an unreachable path with the attempted command and the unmet precondition.
- A privileged step that requires a real UAC is UNVERIFIED until a real install covers it.

## Features

- [Cloak a secret](./cloak-a-secret.md) checks the Vault entry, scoped setup instructions and unchanged consumer files.
- [Update control](./update-control.md) covers the version pill, the staged button, the queued request, and the animate-out. The real install is flagged as privileged.
- [Docs site](./docs-site.md) covers the dashboard link, the docs pages, and the return path.
