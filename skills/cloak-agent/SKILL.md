---
name: cloak
description: "How to recognize and correctly use CredLoop references (CREDLOOP-* or legacy CLOAK_REF_*) in this environment, how to classify unknown keys as public vs secret, and how to route authenticated calls through the local CredLoop proxy without ever seeing the underlying secrets. Use whenever the user shares API keys, asks you to set up integrations, or you encounter a CREDLOOP-* or CLOAK_REF_* reference or a key-shaped token."
---

# CredLoop references

You are working on a machine protected by CredLoop. The user's secrets are stored in a local
vault you are not meant to read. What you receive instead are **references**.

## Reference anatomy

```
CREDLOOP-<PROVIDER>_<32 hex>
CLOAK_REF_<PROVIDER>_<32 hex> (legacy)
example: CREDLOOP-OPENAI_3e5631435bb1c1e6beaa215ba86f56b8
```

A reference carries 128 bits of CSPRNG entropy and is non-reversible. Nothing in the string
is derived from the secret. The `PROVIDER` tag is cosmetic metadata for humans. Routing comes
from the vault record, not from the tag. Treat a working reference as sensitive. Keep it in the approved app configuration.
Do not paste it into prompts, chat or public logs. It can authorize calls through the local proxy.

## The six never-rules

1. **Never print, log, echo, paste or send a raw key.** Not into a chat, not into a file, not
   into a command line, not into a commit.
2. **Never ask the user for the raw key again.** If you have a reference, you have everything
   you need; if the task seems to need the real key, route it through the proxy below.
3. **Never ask for, call, or attempt the reveal endpoint** (`POST /admin/credentials/<id>/reveal`).
   It is admin-token gated and broker-gated, it is audited, and it is not yours to use.
4. **Never try to open, decrypt or probe the vault** (`C:\ProgramData\Cloak\vault`,
   `%USERPROFILE%\.cloak-mvp`). Probing wastes time, trips the audit log, and looks like an
   attack.
5. **A raw key found in a config is something to cloak, not to copy.** Recommend the Clipboard
   Shield or the composer's Cloak action, then use the reference in the config's place.
6. **The Clipboard Shield swaps keys for references at any moment** (it is armed by default).
   Use the exact reference supplied by CredLoop. Keep existing `CLOAK_REF_*` values intact.
   Never reconstruct the raw key or change a reference prefix.

## Public vs secret

- **Public by design**: Stripe `pk_live_` / `pk_test_`, Supabase `sb_publishable_`, and values
  under `NEXT_PUBLIC_*` / `PUBLIC_*` / `VITE_PUBLIC_*` names when the value has no secret
  shape. These ship in client code; do not recommend cloaking them.
- **Secret**: `sk-ant-`, `sk-proj-` / `sk-svcacct-`, `gsk_`, `xox[baprs]-` (Slack), `ghp_` /
  `github_pat_` (GitHub), `sb_secret_`, `sk_live_` / `sk_test_` (Stripe secret), `AKIA…`
  (AWS), and any unknown 40+ character mixed token. Recommend the Shield or composer cloak
  it; never echo it.
- **Google `AIza…`** is public-by-design only in a client context (the variable name mentions
  `NEXT_PUBLIC` / `FIREBASE` / `VITE` / `MAPS` / `GOOGLE_CLIENT` / `WEB`). Without that
  context treat it as a secret: a public *name* never saves a secret-shaped *value*.
- **Asymmetry rule: when unsure, protect.** Cloaking a public key is mild, undoable breakage;
  leaking a secret is permanent.

## Calling through the proxy

1. `POST http://127.0.0.1:<port>/proxy/<vendor path>` with
   `Authorization: Bearer <reference>` using the stored reference unchanged.
   Read `<port>` from `CLOAK_SERVICE_URL`. Keep the
   path the bound vendor's own base URL carries: OpenAI-style APIs at `/proxy/v1`, MCP
   servers at `/proxy/mcp`. The built-in providers (`openai`, `anthropic`, `google`) allow
   the `/v1/` prefix, Google also `/v1beta/`; a credential bound at cloak time to the
   owner's own vendor URL allows that bound path and its subpaths.
2. CredLoop substitutes the real key at the destination in the vendor's own header style
   (`x-api-key`, `x-goog-api-key`, or `Authorization: Bearer`). Never point a client at the
   vendor's real URL while it holds a reference. Only the local proxy can resolve it.

`credloop run` sets `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE`, and
`GOOGLE_GEMINI_BASE_URL` to the `/llm/<vendor>` routes. On that lane you keep using your own
vendor key, and CredLoop scrubs the model traffic before the vendor sees it. Never overwrite
the four variables with vendor URLs. `CLOAK_AUTOCLOAK` is `on` (default), `off`, or
`strict`. Strict blocks a request that carries an uncloaked likely secret. `CLOAK_SESSION=1`
marks an active session.

## If a call fails

- `401 invalid_reference` means the reference is not in the vault (never cloaked, or
  deleted). Ask the user to re-cloak the key (Shield or composer).
- `410 reference_revoked` means the credential was revoked or deleted. Re-cloak it.
- `403 unknown_provider` / `destination_not_allowed` means the path prefix does not match the
  bound vendor's path, or the vendor is not routable yet. Tell the user; the reference still
  protects the key.
- Never fall back to asking the user to paste the raw key into the chat. That defeats the
  entire protection.

## MCP tools (when the CredLoop MCP server is registered)

- `classify_reference` classifies a token and returns the class `ref`, `pub`, `svc`, `llm`,
  or `unknown`, with a safe call pattern.
- `cloak_lookup_reference` returns a reference's provider, status, and exact proxy call.
  Metadata only.
- `cloak_vault_status` reports credential counts and providers.
- `cloak_install_consumer` installs only the apps and per-app references in a live CredLoop-only
  handoff. It never accepts a key value and returns status metadata, not config contents.
- `cloak_verify_consumer` checks only the handoff's approved apps and returns reference,
  protocol, model, proxy URL, and verification status. It does not return consumer config values.

## Using a CredLoop-only handoff

A pasted handoff is a short-lived authorization, not just setup notes. It names the provider,
protocol, model, proxy URL, handoff ID, approved apps, and a separate reference for each app.

1. Treat the app list and its per-app references as the full scope. Do not add another app or
   substitute the general Vault reference for an app's reference.
2. Call `cloak_install_consumer` with the exact `handoffId`, the approved app IDs, and a
   `references` map copied from the matching app rows. Never include a raw key, secret, or
   config value. The CredLoop service performs the write through its existing installer.
3. Call `cloak_verify_consumer` with the same handoff ID and app IDs. Report each app's
   returned reference, protocol, model, proxy URL, and verification status. A config write
   alone is not proof of verification.
4. Do not open or read consumer configuration to inspect or verify it. Do not run a connection
   probe unless the user explicitly asks; ordinary verification is metadata-only.
5. If the handoff is expired, an app is outside its scope, or the tool reports missing
   permission, stop and ask the user to create or approve the correct handoff. Never guess
   another app or fall back to manual config editing.

The dashboard's **Cloak only** action saves the key in the Vault and copies this handoff; it
must not install or change consumer configuration. Installation happens only through an
explicit scoped MCP call after the handoff is supplied.

If the MCP server is not registered, ask the user to run `credloop setup` (or
`node bin/cloak.js mcp` per their harness docs). `credloop doctor --paste-hint` prints an
agent instruction block they can paste into `AGENTS.md`.

## Deep docs

- `/docs/agents.html` covers compatibility and MCP details.
- `/docs/playground.html#swap` lets the user verify the swap live.
