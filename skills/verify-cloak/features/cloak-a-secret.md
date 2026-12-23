# Cloak a secret

Cloak detects a secret pasted into the composer, stores it in the local vault, and replaces it with a safe `CLOAK_REF_*` reference before any app or model can see it. The user can confirm the result in the composer receipt and in the vault table.

## Sub-features

- `cloak-input` pastes a plain-text key into the composer well.
- `cloak-result` shows the reference in the agent-visible receipt.
- `cloak-vault` shows the stored credential in the vault table.
- `cloak-spool` proves the vendor and model received references, not the raw secret.

## How to get to it (user POV)

- On the Home (App Connect) pane, paste the key into the plain-text key well; optionally add the provider endpoint next to it.
- Click `Cloak only` to vault it without writing anything to an app. The key waits in Unassigned.
- Pick apps on the conveyor and click `Install to your AI agent` to write the reference plus the local proxy URL into their configs.
- Review the stored reference on the Vault tab.

## Driving it with the browser harness

Preconditions:

- An isolated instance is healthy at its own port. Doctor passed.
- `#ac-key` is empty and `#status[data-state]` is `idle`.
- `test/fixtures/secrets.js` provides a synthetic secret. Never use a real credential.

- **Paste a key.** Fill `#ac-key` with the synthetic OpenAI key and `#ac-endpoint` with a vendor URL. The receipt `#ac-receipt` tracks the fields as they change.
- **Cloak it.** Click `#btn-ac-cloak-only`. Take a fresh snapshot.
- **Confirm composer state.** `#status[data-state]` becomes `cloaked` and its text says the key was vaulted only and waits in Unassigned until an app claims it. `#ac-key` is cleared. `#ac-receipt` lists the `CLOAK_REF_*` reference, not the raw value.
- **Confirm vault row.** Click `#tab-btn-vault`. `#dash-table` contains a row carrying that reference. This is the second, read-only view.
- **Confirm side effect.** Read `provider-spool/provider-requests.jsonl` and `model-spool/model-requests.jsonl` under the temp data dir. The forwarded body contains the reference, not the raw secret. Read `history.jsonl` for the store event.
- **Proof.** Save an ARIA snapshot and screenshot of the cloaked composer, then a second snapshot of the vault row. Put them under `artifacts/cloak-a-secret/`.

## Gotchas

- The raw secret is never the proof. If it appears in a spool, the cloak failed.
- `#status` is `aria-live="polite"`. Snapshot after the state settles, not immediately after the click.
- Destructive App Connect actions confirm through `#ac-dialog`; a verification run should cancel with `#btn-ac-cancel` unless the recipe is testing that action.
- In demo mode the mock vendor and model are local. A spool without the raw secret is meaningful only because these are the real boundaries the app uses in demo.
- Do not reuse a synthetic secret across runs without clearing it, or the composer reports it as already vaulted instead of creating a new row.
