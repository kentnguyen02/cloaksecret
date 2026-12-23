# Update control

The dashboard header shows the running version in a pill. The pill is the update control: it shows the version when current and morphs into a loud `Update available` state only while a build is staged. One click asks the Shield to run the one-UAC installer. After a successful install the pill shows the new version. The tray shows the same information as a disabled status line and refreshes on its own. No page code spawns or elevates anything; a click only queues a request, and the Shield owns the launcher.

## Sub-features

- `update-pill` always shows the deployed version (`v<deployedVersion>`, plus the commit-count build number when the running copy has a `.git`), and changes after an install.
- `update-staged` morphs the pill only when a newer build is staged (text `Update available`, class `update-staged`).
- `update-request` queues a Shield command and never elevates from the page.
- `update-tray` shows a greyed status line with the version inline, without a toggle.

## How to get to it (user POV)

- Open the dashboard from the desktop icon. The pill sits next to the Cloak name in the header.
- When a newer build exists, the pill turns into `Update available`. Click it. Windows asks for permission once.
- Watch the pill read `Requesting…` then `Installing…` and return to the new version.
- Right-click the tray shield to read the status line. It is status only and cannot be clicked.

## Driving it with the browser harness

Preconditions:

- An isolated instance is healthy at its own port. Doctor passed.
- Launch through `../launch.js`, not the CLI. Only `startTestService` gives the instance its own temp `deploy-stamp.json` (`servers.js:37`; `server.js:553`). Never read or write the live stamp under `C:\ProgramData\CloakRuntime`.
- To prove the staged state, write a different commit into that temp stamp and wait for the 60 s poll, or call `GET /admin/version?fresh=1` to bypass the cache (`server.js:3254`).
- The `update` command queues to `<temp dataDir>/shield-cmd.json` only in inline mode. Under isolated mode that file is in the SYSTEM-only vault and a same-user verifier cannot read it (`server.js:328,982`). The helper boots inline demo, so the file is readable. If that changes, use the HTTP `{id}` and the `shield-update-requested` service log line as the observable side.
- A real install requires a UAC and touches the live `app2` copy. This run must not trigger it.

- **Up to date.** Snapshot the header. `#version-pill-text` reads `v<deployedVersion>` and `#version-pill` does not carry `update-staged`. Save `artifacts/update-control/current.aria.txt`.
- **Make a build staged.** Write a different commit value into the temp stamp. Confirm `GET /admin/version?fresh=1` returns `updateAvailable: true` and `deployedVersion` unchanged. This is an isolated stamp, not the live one.
- **Pill morphs.** Wait for the poll (up to 60 s) or reload. Snapshot confirms `#version-pill` carries `update-staged` and `#version-pill-text` reads `Update available`. Save `artifacts/update-control/staged.aria.txt` and a screenshot.
- **Request, do not install.** Click `#version-pill`. The pill sets `data-state="requesting"` and the text reads `Requesting…`, then `data-state="installing"` and `Installing…`. The POST to `/admin/shield/update` carries the page bearer token. Read `<temp dataDir>/shield-cmd.json`; it contains the queued `update` action. Assert no new elevated process was started by this run.
- **Prove the delegate boundary.** Inspect the network log for the update request. It is a JSON POST to `/admin/shield/update` with no body. There is no spawn from the page or service. The Shield owns the launcher (`src/shield/shield.js:36-57`).
- **Animate-back path.** Without a UAC the install cannot complete. Verify the code path by reading `src/composer/features/settings/updates.js:18-56` and `:123-130`: the pill drops `update-staged`, resets `data-state`, restores the version label, then re-reads `/admin/version?fresh=1`. Mark the live install and the version change as UNVERIFIED until a real install covers them.
- **Tray line.** Query the live tray read-only with `schtasks /Query /TN CloakShield /FO LIST /V` and `Get-Content ~\.cloak-mvp\shield.log`. Do not click the tray. Confirm from `helper.ps1:987-996` that the line is always disabled with the version inline. Live auto-refresh is code-verified, not driven here.
- **Proof.** Save the ARIA snapshots, the screenshot, the update response, and the queued command file under `artifacts/update-control/`.

## Gotchas

- The live `deploy-stamp.json` under `C:\ProgramData\CloakRuntime` is shared. Never write to it in a verification run.
- `/admin/version` caches for 60 s. Use `?fresh=1` when you need an immediate answer, but let the pill poll prove the automatic behavior.
- A page token may only queue an update. It must never install. If a run sees a new elevated process, stop.
- The tray item is always disabled. Do not expect it to become enabled during install.
- A real install changes the live version. Report it as privileged and UNVERIFIED unless the owner approved that step outside this run.
