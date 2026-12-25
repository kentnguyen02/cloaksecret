# Windows installer preview

Build with Inno Setup 6. Install Node.js 22 or later for Windows x64 in Program Files on the target machine before running Setup. Cloak copies the verified system Node into its protected service location so later removal can still restore credentials if the original Node is unavailable.

```powershell
./installer/windows/build.ps1 -Compiler <ISCC.exe> -Output ./dist/windows-preview
```

The build writes `Cloak-Setup-x64.exe` and a SHA-256 sidecar. It does not start
Cloak. The Start menu shortcut opens the local dashboard in the default browser.
Setup adds a Cloak shortcut with the gold icon to the installing user's Desktop.
It restarts Clipboard Shield and opens the dashboard. Uninstall removes it.

The preview uses the isolation setup for fresh installation and the existing
deployment copier for an upgrade. It requires elevation under the same account
as the interactive desktop and refuses to adopt an existing development setup.
Uninstall runs the shared restoration flow while the service is still available.
It preserves the Vault and recovery files.

## Acceptance on a disposable Windows x64 machine

- [ ] Verify Setup refuses installation without compatible Node. Install Node 22+ in Program Files and retry. Open the dashboard from the gold Cloak Desktop shortcut, verify localhost
  binding and confirm the Shield runs under the interactive account.
- [ ] Repeat with a port conflict, a Unicode profile, UAC cancellation and
  elevation with a different account. Confirm a refusal preserves existing state.
- [ ] Seed two local consumer fixtures. Import and cloak one key. Create another
  in Vault and install it into a new provider slot. Use distinct vendor endpoints.
- [ ] Upgrade with both bindings present. Verify both references, real upstream
  routing, Vault data and dashboard version. Inject a deployment failure and
  confirm the previous service starts and both calls work.
- [ ] Refuse uninstall at confirmation and while a fixture cannot be restored.
  Confirm Windows retains the program, service and Vault. Retry after resolving
  the issue and check that the already restored app keeps its direct connection.
- [ ] Uninstall successfully. Verify the Cloak Desktop shortcut is gone and each original slot has its real key and
  endpoint, both apps make a direct request, startup tasks are gone and Vault
  remains. Inspect retained migration and recovery files before reinstalling.

The unsigned installer is a local test artifact until this checklist passes. Fixture
tests of the restoration implementation do not exercise the Windows wizard.

## Local evidence and guest procedure

Run `powershell.exe -NoProfile -File installer/windows/test-update.ps1` from a checkout.
It runs the updater function with temporary files and substitutes for Windows tasks,
health, Shield and registry calls. It exercises upgrade with Shield on and off and
rollback following deployment, health or Shield failure. It never starts a service.

Build two distinct payloads in separate directories. Keep the executable, its
checksum and payload.sha256 together. Use a fresh disposable VM without shared
clipboard or user files, disconnect networking and take a snapshot. Copy the two
directories and acceptance.ps1 plus fixture.cjs into the guest. Run from an
elevated interactive PowerShell as the same guest user.

```powershell
./acceptance.ps1 -DisposableGuest -First C:\first\Cloak-Setup-x64.exe -Next C:\next\Cloak-Setup-x64.exe
```

The guest harness installs, seeds fake credentials through the local API, checks
the two installed payloads and consumer files, then waits for interactive
uninstall confirmation. It checks restored slots and Vault directory retention.
It does not prove decryption after reinstall, live upstream access, rollback
of Windows tasks or a successful version migration between official releases.
Repeat the manual failure cases above from a fresh snapshot. Do not publish
the guest filesystem or console logs.

Run `node installer/windows/review-source.cjs` after building for a local candidate
under dist/windows-preview. Review each flagged path privately. This directory
contains no Git metadata. A match is a review prompt, not proof of a leak.
