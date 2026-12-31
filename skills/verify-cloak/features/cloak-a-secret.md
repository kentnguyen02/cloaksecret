# Cloak a secret

CredLoop saves a synthetic key in Vault and copies setup instructions for selected apps. A new reference starts with `CREDLOOP-`. Existing `CLOAK_REF_*` references remain valid.

## Sub-features

- `cloak-input` pastes a plain-text key into the composer well.
- `cloak-result` shows the reference in the agent-visible receipt.
- `cloak-vault` shows the stored credential in the vault table.
- `cloak-spool` applies only to a separate mock request. Saving the key alone does not exercise either upstream.

## How to get to it (user POV)

- On Home, enter the synthetic key and provider endpoint. Select a disposable app fixture.
- Click `Cloak only` to save the key and copy setup instructions. Do not paste the handoff into a report.
- Leave `Install to your AI agent` untouched. That action belongs to a separate installation check.
- Review the stored reference on the Vault tab.

## Driving it with the browser harness

Preconditions:

- Use a disposable Windows guest with clipboard sharing off. The isolated helper is healthy on its own port. Doctor passed.
- `#ac-key` is empty and `#status[data-state]` is `idle`.
- `test/fixtures/secrets.js` provides a synthetic secret. Never use a real credential.

- **Paste a key.** Fill `#ac-key` with the synthetic OpenAI key and `#ac-endpoint` with a vendor URL. The receipt `#ac-receipt` tracks the fields as they change.
- **Cloak it.** Choose a fixture app and record its configuration hash. Click `#btn-ac-cloak-only`. Take a fresh snapshot with sensitive values masked.
- **Confirm composer state.** `#status[data-state]` becomes `cloaked` and names the apps for which instructions were copied. If copying fails, check Vault before retrying. Never include raw keys or handoffs in evidence.
- **Confirm vault row.** Click `#tab-btn-vault`. `#dash-table` contains a row carrying that reference. This is the second, read-only view.
- **Confirm side effect.** Confirm the app configuration hash is unchanged. Check History for the handoff receipt. Record a missing receipt separately from a failed copy.
- **Proof.** Save an ARIA snapshot and screenshot of the cloaked composer, then a second snapshot of the vault row. Put them under `artifacts/cloak-a-secret/`.

## Gotchas

- The raw secret is never the proof. If it appears in a spool, the cloak failed.
- `#status` is `aria-live="polite"`. Snapshot after the state settles, not immediately after the click.
- Destructive App Connect actions confirm through `#ac-dialog`; a verification run should cancel with `#btn-ac-cancel` unless the recipe is testing that action.
- An empty spool cannot establish successful routing or authentication.
- Do not reuse a synthetic secret across runs without clearing it, or the composer reports it as already vaulted instead of creating a new row.
