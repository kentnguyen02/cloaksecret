---
name: verify-cloak
description: "Drive the real CredLoop app to prove user-facing behavior. Use when a change to the CredLoop dashboard, vault, Shield tray, reference classification, or update control needs proof beyond unit tests, before claiming it works. Cloak is a Windows secret-protection tool with a local HTTP dashboard, an interactive Shield tray, and a SYSTEM service; this skill launches an isolated instance and captures evidence without touching the owner's live session."
---

# Verify CredLoop

Prove a change works by driving the real app the way a user does. Unit tests cover logic in temp directories. This skill covers the surfaces a user actually touches.

Read `features/README.md` before any run. Use the matching feature file as the recipe. Never weaken a journey to make it pass.

## Safety first

CredLoop has shared global state. A verification run must not disturb the owner's live app.

- Never run `restart-shield.ps1` with **no flags** or `-OpenDashboard`. It force-kills every `helper.ps1` process and restarts the live Shield and service.
- Never run `-UpdateService`. It elevates, rewrites `C:\ProgramData\CloakRuntime\app2`, and restarts the live `CloakService`.
- Never register, stop, or delete the `CloakShield` or `CloakService` tasks. Those names are global constants.
- Never touch ports **8787** or **8788**, the pipe `cloak-secret-8787`, `C:\ProgramData\CloakRuntime\`, `C:\ProgramData\Cloak\`, or the live `~\.cloak-mvp`.
- Never kill by process name. Kill only the PID you started.
- If a run needs the real tray or a real UAC, stop and report it as UNVERIFIED. Do not simulate it by touching live state.

## Launch

Use the shipped helper. It launches through `startTestService` so BOTH the data dir and the deploy stamp are temporary.

```powershell
# Run from the CredLoop repository root.
node skills/verify-cloak/launch.js 0
# prints READY <baseUrl> DATA_DIR=<dir> STAMP=<dir>/deploy-stamp.json
```

Do not launch with `node bin/cloak.js --demo --data-dir <dir>`. The CLI does not override `deployStampPath`, so the service reads the **live** stamp at `C:\ProgramData\CloakRuntime\deploy-stamp.json` (`version.js:43`). That would make the version proof read the owner's real build. The helper avoids this by calling `startTestService`, which passes a temp `deployStampPath` (`test/helpers/servers.js:28-45`). Port `0` picks a free port. Pass a fixed port above 1024 if the recipe needs one.

`await startTestService()` resolving is the readiness signal, not just an open port (`server.js:679`). The helper prints `READY` only after that.

Ready means usable. Confirm all three. The `DATA_DIR` and `STAMP` paths come from the `READY` line.

```powershell
Invoke-RestMethod "<baseUrl>/healthz"                        # { ok: true }
Get-Content (Join-Path $DATA_DIR 'audit/service.log') | Select-String 'service-started'
Get-ChildItem (Join-Path $DATA_DIR 'model-spool')             # created on boot
Test-Path $STAMP                                             # temp stamp exists
```

## Doctor

Run this before driving anything. It answers "is this instance mine and usable?"

```powershell
# 1. The service answers healthz on OUR port, not 8787.
$r = Invoke-RestMethod "<baseUrl>/healthz"; if (-not $r.ok) { throw 'not healthy' }

# 2. The stamp we read is OUR temp stamp, never the live one.
Get-Content $STAMP

# 3. Port 8787 and the live tasks are untouched by us.
Get-NetTCPConnection -LocalPort 8787,8788 -State Listen -ErrorAction SilentlyContinue
schtasks /Query /TN CloakShield /FO LIST /V
schtasks /Query /TN CloakService /FO LIST /V
```

If `Get-Content $STAMP` fails, the launch used the wrong path. Stop. Do not fall back to the live stamp.

If a health check passes but the spool or log is missing, the instance is not ready. Do not drive it.

## Drive

This harness has an in-app browser. Open the composer at the isolated URL.

```js
const tab = await tools.browser.tabs.open({ url: "<baseUrl>/" });  // the READY URL
await tools.browser.wait({ tabID: tab.id, condition: "load" });
const page = await tools.browser.snapshot({ tabID: tab.id });
```

Use stable handles from `src/composer/index.html`. Every handle below is real and machine-checked by `npm run check:docs`: a dead id fails the build.

| State | Handle |
|---|---|
| Plain-text key well | `#ac-key` (password input; hover reveals while focused) |
| Provider endpoint | `#ac-endpoint` (optional vendor URL) |
| Agent-visible receipt | `#ac-receipt` (the `dl` listing references, never values) |
| Cloak-only action | `#btn-ac-cloak-only` (text `Cloak only`) |
| Install-to-agent action | `#btn-ac-write` (text `Install to your AI agent`) |
| Destructive confirm | `#ac-dialog`, `#btn-ac-confirm`, `#btn-ac-cancel` |
| Status | `#status[data-state]` (`role=status`, states `idle`/`cloaked`/`warn`/`error`) |
| Tabs | `#tab-btn-home`, `#tab-btn-vault`, `#tab-btn-unassigned`, `#tab-btn-history` |
| Docs link | `#tab-btn-docs` (`href="/docs/"`) |
| Version pill (IS the update control) | `#version-pill`, text in `#version-pill-text`, staged class `update-staged` |
| Shield switch | `#btn-shield[data-state]`, `aria-pressed` |
| Theme toggle | `#btn-theme[aria-label]` |
| Toast | `#toast` (`role=status`) |
| Vault table | `#dash-table` |

Take a fresh snapshot after every action. Refs expire on navigation and on the next snapshot.

For API-level proof use the repo helpers. `startTestService()` exposes `adminToken`, `pageToken`, `shieldToken`, and `mcpToken`. `scopeFetch(svc, 'page', 'POST', path, {body})` sends the right bearer token (`servers.js:55-64`). The page token is also available unauthenticated at `GET /session/page-token`, with an Origin of `http://127.0.0.1:<port>` (`router.js:118-123`).

## Evidence

Capture the user action and the resulting state, not only the final screen.

- UI proof. An ARIA snapshot plus a screenshot with the app identity visible. Use `tools.browser.snapshot` and `tools.browser.screenshot`. Focus the tab first.
- Mutation proof. A second read-only view of the stored value. For a cloaked secret, check the Vault row through `#tab-vault`. Verify consumer file hashes separately.
- Side effects. Use `audit/service.log` and `audit/history.jsonl` under the temporary data directory. Only inspect provider or model spools for a separate request through the corresponding mock route.
- Route proof. The response status and body from `scopeFetch`, with the scope named.
- Update control proof. Capture `#version-pill-text` before and after, the button's `hidden` state, the `.is-leaving` class during animation, and the queued command in `<dataDir>/shield-cmd.json`. A real install is a separate, privileged path. Without a real UAC, report the install step as UNVERIFIED.
- Record the feature ID and entry point with every artifact. Put artifacts under a run directory such as `artifacts/<feature>/`.

Never treat a test-only endpoint or an internal setter as the user path. Never report a skipped entry point as verified through a different one.

## Cleanup

Tear down only what this run started.

```powershell
# Close every browser tab this run opened with tools.browser.tabs.close.
Stop-Process -Id $helperPid -Force
Start-Sleep -Seconds 2
# On Windows Stop-Process does not reliably fire Node's SIGTERM handler, so the helper
# may not remove its own dir. Remove ONLY the dir this run printed in READY.
Remove-Item -Recurse -Force $DATA_DIR -ErrorAction SilentlyContinue
Test-Path $DATA_DIR   # expect False
```

Never delete a `C:\ProgramData` path. The only thing removed here is the `DATA_DIR` from this run's `READY` line. Confirm no listener remains on the helper's port before removing the dir.

Keep the evidence. Proof artifacts survive cleanup and stay at the artifacts path named above. Run cleanup after failed iterations too, so a broken attempt does not strand a process or port.

## Helpers

`skills/verify-cloak/launch.js` ships with this skill. It is executable through `node` and its invocation is shown under Launch. It calls `startTestService` and holds the instance open. Close it with SIGTERM using the PID you started. No other helper scripts ship. Every command uses a literal port, path, or selector from this repo.

## Proving this skill

Before handing it over, follow its own instructions once. Launch an isolated instance, run doctor, drive one mapped feature, capture evidence, clean up, then confirm the evidence still exists. A skill that was never executed is a draft.
