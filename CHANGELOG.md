# Cloak beta releases

## 0.2.25-beta.1

- Added a manifest for the official MCP Registry. The local server starts with `cloak mcp` over stdio.
- Linked registration to the approved npm package and its published GitHub release.

## 0.2.23-beta.1

- All five MCP tools now describe read-only, destructive, repeat-call and external interaction behavior so clients can present informed prompts.

## 0.2.21-beta.1

- Custom provider names can change while the provider ID stays fixed. Composer preserves endpoint paths such as `/v1` and offers protocol hints.
- Approved multi-app MCP installs use a separate reference for each app.

## 0.2.14-beta.1

- Split the dashboard Composer into feature modules and added release checks to distinguish product changes from maintenance.

## 0.2.12-beta.1

- Setup removal checks consumer connections before undoing integrations and asks
  before restoring readable keys. Conflicting MCP edits can require manual review.
- Playground distinguishes simulated configuration from clipboard, Vault and vendor actions.
- Release tooling accepts explicit beta and release candidate targets.
- Setup preserves edited skills, unmanaged shims, previous migration backups and legacy accounts.
- The pack check flags common private file names even under included source directories.
- Docs use the dashboard logo and include five guided examples about credential handling.
