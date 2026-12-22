# Cloak

**Windows x64 · Beta · Local dashboard**

Cloak helps you protect API keys in connected AI apps. It stores keys in a
local Vault and uses a local proxy to connect supported apps to their
providers. Start with [Discover Apps](src/composer/docs/start.html) or explore
**Docs → Playground** with sample data. Browser chats are outside Cloak's
app integration scope.

Built by [Nguyen Phuc Nguyen](https://github.com/kentnguyen02). Cloak is released under [GPL-3.0](LICENSE); see [third-party notices](THIRD_PARTY_NOTICES.md).

## Install the beta with npm

> **INSTALL CLOAK:** Run `npm install -g cloaksecret@beta` after the package is published.

Use Windows 11 x64 and a current version of Node.js 22 or 24. The commands
below apply once the beta is available on the npm registry.

~~~powershell
node --version
npm install -g cloaksecret@beta
cloak setup
cloak
~~~

Open [the local dashboard](http://127.0.0.1:8787/) while Cloak is running.
Use [the getting-started guide](src/composer/docs/start.html) and check which
actions Cloak offers for each detected app. For help, see
[recovery and removal](SUPPORT.md), [privacy](PRIVACY.md) and
[private security reporting](SECURITY.md).

### Update or remove

To update an npm installation, finish active requests, stop the running
Cloak service, run npm install -g cloaksecret@beta again, then start Cloak
and check the version in the dashboard.

For removal, leave the service running and run cloak uninstall-setup first.
Review and confirm any credential restoration. Once setup cleanup succeeds,
stop Cloak and run npm uninstall -g cloaksecret. The encrypted Vault is kept.
See [npm removal](SUPPORT.md#npm-installation).

### Restore your original connections

If a connected app stops working through Cloak, use
**Settings → Restore your original credentials** to restore all managed
connections. Review the warning before you confirm. This can write real keys
back to app configs in plaintext. Cloak and the Vault stay installed.

The Windows installer is planned as a separate GitHub Release download.
It requires Node.js 22 or later for Windows x64 in the standard Program Files
location. Use one installation method per Windows profile.

## Supported platform

| Component | What actually exists today |
|---|---|
| Capture surface | **Cloak Composer** — the bundled local web composer served by the Cloak service. Third-party chat websites are **not** intercepted. |
| Terminal seat | **`cloak run -- <any-CLI>`** — protects any AI CLI that honours the standard endpoint env vars (Gemini CLI, Claude Code, Codex, Aider, OpenCode, …), with model-traffic scrubbing in transit. |
| Clipboard Shield | **`cloak shield`** — a Win32 clipboard listener that swaps a copied key for a reference before any app can paste it, and pairs the credential's proxy destination when the vendor URL is in the clipboard. Windows-only. |
| Model backend | The composer chat gate forwards to `CLOAK_MODEL_BACKEND_URL` and fails closed when it is unset; real vendors are reachable through the `/llm/*` pass-through. |
| Providers | `openai`, `anthropic`, `google` are built in; any other vendor routes through its per-credential destination binding. `mock-provider` exists **only** in demo mode. |
| Runtime | Node.js **≥ 22** (`engines` in `package.json`), Windows (DPAPI-backed storage), **zero runtime dependencies and zero devDependencies** — `openai`, `anthropic` and `google` are built-in vendor routes, not installed SDKs. |
| Browser (composer UI) | Any modern browser. `npm test` includes a browser E2E check that drives the composer page in headless Edge over CDP when Edge and the global `WebSocket` are available. |
| Validation status | **A lean test suite ships** (`npm test`: unit + integration, zero deps) plus `npm run check` (every source file parses on the current Node, ≥22). Protection core (pipe + broker) landed 2026-11-14; the Shield runs on PowerShell 7 when available (5.1 fallback) since 2026-11-15; the one-click Shield restart landed 2026-11-16. |

## Development setup

Use Node.js 22 or later for development. Enable the repository's local version hook
with the following command.

~~~sh
git config --local core.hooksPath .githooks
~~~

Stage the intended files and run git commit without a path list. The hook increases
the patch number by one when there are staged changes. A beta or RC
keeps its channel and starts at .1 for the new patch. An empty commit leaves the
version unchanged. To choose a release version explicitly, run npm run bump -- --to
with the target version and stage both package manifests.
## Security model in one paragraph

Depending on the workflow, a real key can appear in the composer page's memory, the encrypted
store (AES-256-GCM, master key wrapped with Windows DPAPI), and the service process's memory at
injection time. It can also remain in an app configuration before protection or after restoration,
and recovery files can contain sensitive data; see [data handling](PRIVACY.md). Where an agent can see — the chat message, the model reply, the `.env`
file, the reference registry — stored secrets appear as their `CLOAK_REF_*` references, because
the service replaces stored values in a proxied reply before it reaches the caller. The log files
are masked rather than reference-only: a registered value or a key-shaped string is redacted
before the line is written, and a stack trace or a path in an internal-error line is not. A
process running as you is inside the boundary and can read the vault directory in inline mode;
isolation mode moves the vault and the log beside it behind SYSTEM. The proxy has no
plaintext-returning endpoint **except the mode-gated
Reveal** (`POST /admin/credentials/<id>/reveal`, which returns the value; see *Reveal* below
for the protection modes). The proxy derives the destination in a fixed
order — the built-in provider table, then the owner-curated vendor table (`providers.json`,
written via elevated `cloak add-provider`), then the destination bound to the credential itself
at cloak time — strips client credentials, injects the real key into the authorization header
at forward time, and never follows redirects. Submission is fail-closed: no verified send path,
no send.

## Quick start from a source checkout

The commands in this section run from the repository directory. For an npm installation, use the **Install the beta with npm** instructions above and the `cloak` command.

```bash
# 0. Check the machine first (read-only; exit code 1 if anything is broken)
node bin/cloak.js doctor          # add --json for machine output, --no-live to skip the self-test

# 1. Start the service (production mode: no demo vendor, no mock model)
npm start
# demo experience instead: npm run demo      (equivalently: npm start -- --demo)

# 2. Open the Composer at http://127.0.0.1:8787/ (the page fetches its own short-lived token)
#    There is no web-link desktop shortcut: the single "Cloak Shield" icon below opens it.

# 2b. Restart the Shield on the latest code - one double-click on the desktop
#     shortcut "Cloak Shield": it restarts the Shield and opens the dashboard.
#     Same thing from a terminal:
#     powershell -NoProfile -ExecutionPolicy Bypass -File scripts/restart-shield.ps1 -OpenDashboard

# 3. Paste a task containing an API key -> "Cloak" -> the message is rewritten to CLOAK_REF_*
#    and the key is stored encrypted in %USERPROFILE%\.cloak-mvp (inline mode)
#    or in C:\ProgramData\Cloak\vault (isolated mode, see below)

# 4. Give the reference to any app together with the local proxy base URL:
#    PROVIDER_API_KEY=CLOAK_REF_OPENAI_...
#    PROVIDER_BASE_URL=http://127.0.0.1:8787/proxy/v1
```

Never point an app at the vendor URL while it uses a `CLOAK_REF_*` — the vendor rejects a
reference as a key (401). The app authenticates to the provider through Cloak's local runtime;
it never sees the real key.

## Two deployment modes

| | Inline | Isolated |
|---|---|---|
| Service identity | runs as the logged-in user | scheduled task `CloakService` running as **NT AUTHORITY\SYSTEM** |
| Vault location | `%USERPROFILE%\.cloak-mvp` | `C:\ProgramData\Cloak\vault`, ACL'd to SYSTEM + Administrators |
| Page handoff | the service prints the launch URL | same URL, no capability — the page token is minted fresh every boot (CAP is deleted) |
| Migration | — | `scripts/setup-isolation.ps1` migrates the existing vault once, then deletes the migration key |

Activation from a source checkout (run once, elevated — one UAC prompt):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup-isolation.ps1
```

The isolated service runs as SYSTEM. Setup leaves any legacy `cloak-svc` account,
its Vault and previous recovery copies intact. Review these separately before removal.
The migration tool handles standalone credentials only. Review any existing routes,
paused connections or app bindings before switching modes. If migration fails,
keep both profiles and verify them before retrying.

**Four token identities, each minimal** (see `src/composer/docs/security.html`):

| Token | Held by | Powers | Cannot |
|---|---|---|---|
| **admin** | memory-only, via `cloak admin-link` | everything, incl. the honeypot map | — |
| **page** | the dashboard, minted at each boot and handed over loopback to any caller with no Origin or the service's own (no token needed) — **no capability file exists**, and the page keeps the token in `sessionStorage` so a reload does not re-handshake | metadata, UI controls, cloak-all/fix, swap, scrub, fake-token reveals, the running version and commit (`/admin/version`), app-config writes | control the Shield, mutate decoys, ack confirms, reveal REAL keys over TCP (the broker is the channel) |
| **shield** | the Shield process only (DPAPI file) | its poll/alert channel, ack a genuinely pending confirm, swap/scrub on its clipboard path, whole-key reveals over the pipe (the broker, post-dialog) | reveal over plain TCP, the inventory, every control route |
| **mcp** | `cloak mcp` only (DPAPI file; **never written into harness configs** — they carry the command only) | classify/lookup/status metadata | list/reveal/control anything |

In inline mode the Shield opens the shared vault directly under the same cross-process file lock
the service uses.

## Reveal — how plaintext ever comes back

`POST /admin/credentials/<id>/reveal` returns the stored value. Protection core step 4 decides who can receive a REAL key:

- **A fake-token reveal stays free** — a decoy credential hands back a FAKE value in
  every mode, no prompts, and the same fake each time that credential is opened (the decoy
  layer is a tripwire, not a gate: a thief pulls fakes and fires silent alarms).
- **A real key crosses only via the Shield broker** — the page's request is refused with
  `reveal_needs_broker`. In isolation mode the Shield broker (127.0.0.1:8788) asks the service
  to show a confirm card that runs as SYSTEM in your session. Only a physical Enter, seen by
  the helper's low-level hook, produces an approval, and that approval travels over a pipe
  whose access list grants only SYSTEM. The broker fetches the whole key from SYSTEM over the
  secret pipe and hands it to the page. The Shield must be running for real-key reveals, and it
  must be the process the service pinned as the broker (read from the listening table at boot,
  or started by the dashboard toggle). A `shield-token.json` exists on every boot whether or not
  a Shield ever starts, so the token file on its own proves nothing. In
  inline development mode the older owner-run tray card is used instead, so the SYSTEM
  boundary applies only to isolation mode.
- **Admin** (via `cloak admin-link`) keeps the full-authority hand over TCP.

A shield-scope reveal over plain TCP is also refused. In isolation mode a stolen
`shield-token.json` cannot approve a card or mint a grant, even though it can request one.
The passphrase factor and Windows Hello are **removed**; the
SYSTEM confirm card is the human factor there. This boundary is live in the deployed SYSTEM build.

The call is rate-limited (5 attempts per 5 minutes), audited (`reveal-granted` /
`reveal-denied` / `reveal-needs-broker`), and every vault read is attributed to its caller
lane. In the composer, the reveal hotspots show the value **on screen only, for 15
seconds** — click again to mask immediately; the composer never writes a revealed value to
the Windows clipboard (the Web Clipboard API cannot set the history/cloud exclusion formats
the Shield sets — audit 2026-11-10 H3).

### Decoys — fake keys that catch thieves

Provider-shaped FAKE keys plant themselves in the vault on first run (rotatable from the tray
menu). To an agent they look and behave exactly like real credentials: proxy use, a swap, or a
reveal returns completely normal responses while a silent `decoy-hit` alarm fires (History
event + tray warning balloon + dashboard toast). Each trip appends its own History line as it
happens, with no folding of repeats, so a probing loop fills the default History view (the last
200 entries, read from a 2 MB file with one rotated generation) and pushes older entries out of
it. Rotated-out decoy values stay tripwires for the boot. Direct-to-vendor use of a stolen fake
is invisible to Cloak (zero telemetry), but the fake authenticates nowhere — nothing is stolen.

## Protect any AI CLI in one command

```bash
node bin/cloak.js run -- gemini          # or: claude, codex, aider, any command
```

`cloak run` starts a Cloak session, sets the standard base-URL env vars
(`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `OPENAI_API_BASE`, `GOOGLE_GEMINI_BASE_URL`) to the
format-level pass-through (`/llm/{anthropic,openai,google}`), and launches the CLI. Every model
request is scrubbed before the vendor sees it: stored secrets are replaced with their
references; uncloaked likely secrets are auto-cloaked (default) or blocked
(`CLOAK_AUTOCLOAK=strict`). The CLI's own vendor key transits untouched and is never stored. If
the service cannot start, the CLI is **not launched** (fail closed). A session summary prints
request/scrub counts — never content.

`/llm/*` is a **feature**, not a leak: it is how your own setup points AI CLIs at Cloak, so the
model traffic of an agent is scrubbed instead of carrying raw keys. It stays open to local
callers by design. The narrow hardening items still open on that route are listed under
*Known limitations / open items*.

## How vendors work now (destination binding, shipped 2026-11-05)

Before this, a vendor had to be registered before its reference could route, and pointing an
app straight at the vendor URL while it used a `CLOAK_REF_*` produced a recurring 401. Cloaking
a key is now the wiring:

- **Destination binding at cloak time.** The credential's proxy destination is bound to the
  credential itself when it is cloaked, learned from the **owner's clipboard — never from an
  agent**. Three shapes work: the vendor base URL in the same copy as the key; the URL copied
  shortly *before* the key (auto-binds when unambiguous); and the URL copied *after* the key
  (the Shield keeps the just-swapped value in a 10-minute in-memory pairing buffer — never
  logged, never persisted, cleared on quit).
- **Strict validation at bind time.** https-only for public domains, no IP-literal hosts, no
  userinfo, no private/local hostnames (loopback http only under `CLOAK_ALLOW_LOCAL_UPSTREAMS=1`).
  A bad URL never fails the cloak itself — the credential is stored protect-only with an honest
  note (fail-open on the binding, never on the storage).
- **Bindings are immutable.** Through the metadata-scoped page token a rebind attempt never
  repoints an existing credential, so an agent cannot redirect anyone's key. Built-ins always
  win over bindings; the owner-curated `providers.json` table remains for pre-registering
  vendors.
- **The app rule.** Every app points at the same local proxy root —
  `http://127.0.0.1:8787/proxy` — and the **path prefix must mirror the bound vendor's own
  path**: a vendor whose base URL is `https://api.example.com/v1` is called as
  `http://127.0.0.1:8787/proxy/v1`, MCP servers as `http://127.0.0.1:8787/proxy/mcp`. The
  allowed path prefixes are per credential, not one universal prefix for every vendor: the
  built-in table providers allow `/v1/` (Google also `/v1beta/`), and a bound destination
  allows its own bound path (plus its subpaths). Sending a reference to a vendor's real URL
  still fails with 401.

## The Clipboard Shield (Windows)

```bash
node bin/cloak.js shield          # starts the tray icon + clipboard listener
```

Copy a key anywhere — editor, chat, terminal — and the Shield replaces it on the clipboard
with `CLOAK_REF_*` within milliseconds, then shows a toast.

- **Undo** restores the original text for 10 minutes (single use, excluded from history), then clears it.
- **Reveal protection + Rotate decoys** live in the tray menu — the settings home.
- **Vendors (paired key → URL)** in the tray shows every key and the host its destination is
  bound to (or not-paired guidance); each swap reports its routing status
  (`proxy` | `protect-only`) honestly.
- The tray master switch **"Cloak my copies"** defaults to ARMED and persists in
  `shield-arm.json`; disarmed, plain copies pass through untouched and the tray says so.
- Only **high-confidence** patterns are swapped. Medium findings (e.g. a JWT) produce a warning
  and no vault write; low-confidence entropy is ignored so normal copying stays quiet.
- Non-text clipboard content (images, file drops) is left untouched; oversized copies are
  reported, not silently skipped.
- If the vault cannot store a detected key, the clipboard is **blocked** rather than left raw.
  If the helper process dies, the Shield exits loudly instead of pretending to protect.
- Cloak's own writes carry `CanIncludeInClipboardHistory=0` and
  `ExcludeClipboardContentFromMonitorProcessing` so they stay out of Win+V and cloud sync.

The clipboard path is exercised in the suite through an in-memory fake helper
(`test/helpers/fakeHelper.js`); the live OS-level clipboard check is a manual verification step
listed in the private release checklist.

## The composer UI (2026-11-10, App Connect flow 2026-12-01)

- Tabs: **Home | Vault | Unassigned | History** (plus the same-tab **Docs** link).
- The Home pane is the App Connect flow: one plain-text key well (`#ac-key`, hover reveals),
  an optional provider endpoint (`#ac-endpoint`), a live receipt of what the agent will see
  (`#ac-receipt`), the consumer-app conveyor, and two actions: **Cloak only** (vault it, the
  key waits in Unassigned) and **Install to your AI agent** (write the reference plus the
  local proxy URL into the apps you pick). Destructive actions confirm through `#ac-dialog`.
- **Vault table:** App | API key | Current provider | Base Url | Usage | Status, in `#dash-table`.
- **Unassigned table:** vault keys no scanned app claims yet; per-key actions live in the row menu.
- Scanned apps: the App Connect matrix (states like `raw` / `cloaked` / `stale ref` /
  `mismatch-ref-url`), **Cloak all** and **Repair N** run with the page token; destructive ops
  stay admin-only: `node bin/cloak.js admin-link` → UAC Yes → copy the printed Admin link.
- **History** shows one chat bubble per cloak run and records every vault read with its caller
  lane (`proxy` / `llm-pass` / `admin/*` / `boot-sync`).
- The DOM handle contract is machine-checked: `npm run check:docs` fails the build if any
  doc names an id the page no longer serves.

## CLI reference

Bare `cloak` (i.e. `node bin/cloak.js`) starts the service. Every subcommand is listed by
the CLI itself, and the drift lint (`npm run check:docs`) fails the build if prose and the
dispatch table disagree:

```bash
node bin/cloak.js --help
```

## Configuration

| Env / flag | Meaning |
|---|---|
| `--port` (default 8787) | Service port. The service always binds `127.0.0.1` only. |
| `--data-dir` / `CLOAK_DATA_DIR` | Store location. Default `%USERPROFILE%\.cloak-mvp`; isolated mode uses `C:\ProgramData\Cloak\vault`. The protection boundary is the vault isolation plus its ACLs — **not** directory placement. |
| `CLOAK_VAULT_MODE` | `inline` or `isolated` — which vault the process talks to. |
| `CLOAK_AUTOCLOAK` | `on` (default), `off` or `strict` — what happens to an uncloaked likely secret in model traffic. |
| `CLOAK_MODEL_BACKEND_URL` | Model backend for the composer's chat gate: `POST {message}` → `200 {reply}`. Unset ⇒ the gate fails closed with a clear message. |
| `CLOAK_SERVICE_URL` | Service base URL used by the MCP server / vault client when it cannot infer it from the mode marker. |
| `CLOAK_MIGRATE_KEY` | One-shot vault-migration key. In the isolated flow it is read from the SYSTEM-only vault dir and the file is deleted after the migration. |
| `CLOAK_ALLOW_LOCAL_UPSTREAMS=1` | Allows loopback http upstreams (test vendors / local runtimes). |
| `CLOAK_UPSTREAM_<PROVIDER>_URL` | Operator override of a built-in vendor's upstream base URL. |

## Checks

```bash
npm test             # the lean suite: unit + integration (zero deps)
npm run check        # parse every source file on the current Node (≥22)
npm run check:docs   # prose↔code drift lint: README, AGENTS.md, CLAUDE.md, skills, live docs
```

CI (.github/workflows/test.yml) runs all three, then `npm audit --omit=dev` and `npm run verify:pack`.

## Demo mode

`npm start` runs **production mode**: no demo vendor, no mock model — the composer chat gate
forwards to `CLOAK_MODEL_BACKEND_URL` and fails closed with a clear message when it is unset,
and the demo provider cannot be created or proxied (`mock_provider_disabled` /
`demo_provider_disabled`).

The offline demo experience is `npm run demo` (equivalently `npm start -- --demo`). Note that
`npm start --demo` does **not** work on npm 12 — npm consumes the flag. The demo vendor and
model live in `test-doubles/`, which is **not** part of the npm tarball, so an *installed*
package cannot use `--demo` at all — it now refuses cleanly (`Refused: demo doubles
missing (...)` with exit code 2) instead of crashing on `MODULE_NOT_FOUND`; only a git
checkout carries the doubles.

## Agent onboarding (MCP + skill)

```bash
# Register with an MCP harness (Claude Code example), then restart the harness:
claude mcp add cloak -- node bin/cloak.js mcp
# Or emit the one-line AGENTS.md stub for harnesses without MCP:
node bin/cloak.js agents-stub
```

Tools exposed (read-only, metadata-scoped — **no tool ever returns plaintext**):

- `classify_reference` — classify any key-shaped token: Cloak reference / public-by-design /
  secret / unknown.
- `cloak_lookup_reference` — is a reference real, what provider it routes to, and the exact
  proxy call pattern.
- `cloak_vault_status` — credential count and providers.

An installable agent skill lives at `skills/cloak-agent/SKILL.md`. The three-tier
public/secret classifier lives at `src/cloak-core/classify.js` with the approved asymmetry rule:
**when uncertain, protect** (a PUBLIC assignment name never saves a secret-shaped value).

## Project layout

`src/cloak-core/` holds the detector, classify, reference, store (AES-256-GCM + DPAPI master
key), registry, policy, sendGuard, scrubber, redactor, vault, vaultClient, upstreamTable,
appInventory (app scan + config rewrite), history, decryptAudit, filelock. `src/service/` is
the trusted boundary: server, llmPass, scan, doctor, pipeLane, rateLimit, sessionEnv, datadir,
shieldLauncher, coreBundle. `src/composer/` is the supported capture surface (page + docs
site), `src/shield/` the Clipboard Shield, `src/mcp/` the MCP stdio server, `bin/` the CLI,
`scripts/` the install/restart/isolation PowerShell plus the node checks, `skills/` the
shipped agent skills, `test/` the zero-dependency suite, `test-doubles/` the demo mock
provider and model (not in the npm tarball). The drift lint verifies every path this README
names actually exists.

## Known limitations / open items

Each line is an honest gap in the current code, not a plan already implemented.

1. **`/llm/*` is open to local callers by design** — it is the route your own setup points AI
   CLIs at, so model traffic is cloaked. Its hardening batch (content-type-independent body
   scrubbing, ref-valued `Authorization` drop, query-string scrub, unauthenticated rate cap)
   is built; one stated residual: auto-cloak of *new* secrets stays text-only (unknown
   secrets inside binary bodies pass in `on` mode, block in `strict`).
2. **"Never vault a public key" cannot be fully automatic** — only whoever created a key can
   say it is publishable. This is an **open item (further notice)**, not a closed rule. Today the
   composer **does** vault a publishable key if you paste it; only the clipboard-swap path
   skips pub-class keys.
3. **Per-reference request caps exist in the API but no shipped surface sets them** — the
   create endpoint accepts `maxRequests` / `rateLimit`, but no UI or CLI path sends them, so
   references are effectively unlimited.
4. **Upstream destinations are checked by name and by the address the resolver returns** —
   scheme, host shape, no userinfo, no IP literals, no `.local`/`.internal`/single-label
   hosts, and a lookup at bind time (and again at forward time) must answer a public address.
   The resolver itself is trusted: nothing pins a DNS server, so a resolver that lies can
   attach the real key to a name the check accepted.
5. **The service keeps every raw secret resident in memory** for the lifetime of the process.
6. **Third-party chat sites are not intercepted** — the supported surface is the bundled
   composer. The detector/store/registry/policy/proxy components are designed to be reused there
   unchanged.
7. **Detection is heuristic** — unknown formats can be missed (manual "Cloak selection" is the
   fallback); dismissed secrets are sent only after an explicit confirmation and are labelled
   "sent UNPROTECTED".
8. **Delete ≠ revoke** — removing a credential locally does not revoke it at the provider (the
    UI and API state this explicitly).
9. **Destination bindings are learned from the owner's clipboard at the cloak moment** — that is
    the trust boundary: an attacker who socially engineers the *owner* into copying
    attacker-authored text binds that destination. Bindings are immutable through the
    metadata-scoped page token, so an agent can never repoint an existing credential.
10. **The Shield cannot see a key typed by hand** (it reacts to clipboard writes only), and a
    paste that lands inside the reaction window can still beat the swap. The Win+V history check
    is only probed by the opt-in E2E; clipboard history is disabled on the development machine,
    so pre-swap retention could not be observed there.
11. **Host-level compromise** (privileged malware, memory inspection, a compromised browser)
    defeats the design; the provider itself is trusted with the key by definition.
12. **Auto-cloaked keys are protect-only until a destination is paired.** A key vaulted together
    with its vendor URL routes through that binding — no registration needed. Keys detected in
    model traffic have no clipboard moment, so they are stored under their detected provider
    when the proxy can reach that vendor, and protect-only otherwise.
13. **Secrets longer than 16384 characters cannot be vaulted** — a very large PEM key is detected but
    the store refuses it, so auto-cloak fails closed for it. (§3)
14. **The vendor's own answer is relayed, not filtered.** On the way back only `set-cookie`,
    `content-length`, `cache-control`, `content-encoding` (when decompressed), `access-control-*`
    and the hop-by-hop headers are dropped, and `cache-control: no-store` is forced; every other
    header and the body itself come through as the vendor sent them, with stored secrets replaced
    by their references. A key the vendor echoes from its own URL is therefore not masked, and a
    streamed answer carries no `content-length` (no download progress).
15. **Two assumptions are enforced nowhere.** Nothing checks that the destination resolver tells
    the truth (item 4). And in inline mode the store applies a private ACL to the data dir only
    when it creates that directory itself: a data dir that already existed keeps whatever
    permissions the profile hands down, so a second local account on a shared PC can read what
    sits in it (the ciphertext, the decoy map). The master key file itself carries an owner +
    SYSTEM ACL but is still DPAPI-wrapped, so that account cannot unwrap it.

The current honest residual list lives in the private architecture notes (owner machine only).
