# Where data goes

- Scans inspect supported local app settings. Deep Scan can also query a local app service.
  Vault holds credentials. Consumers can retain readable keys until protected or after restoration.
- The dashboard communicates with a local service. Proxy requests carry request content and
  the appropriate credential to the configured destination. Vendor retention policies apply.
  Model discovery and connection tests can contact vendors and consume quota.
- Windows Shield can inspect and replace clipboard text. Playground Demo A overwrites the
  clipboard with a sample. Demo B can contact a vendor. Demo C reads History. Demo D simulates configuration.
- Treat local History, diagnostics, backups and screenshots as sensitive. They can identify
  apps, providers and paths. Inspect and redact them before sharing.
- Setup removal retains Vault. Check [recovery](SUPPORT.md) before removing any files.
  Removing an app connection does not revoke a vendor credential.

This overview covers common flows. A complete retention and outbound traffic inventory is pending.

## Local recovery files

| Location | Contents and lifetime |
|---|---|
| Vault directory | Credentials, registry and local key material. Setup removal retains these files. Preserve access to the original Windows identity. |
| Vault History | `history.jsonl` rolls over after 2 MiB. One previous generation is retained. Rotation depends on writes, with no fixed expiry date. |
| Service audit directory | `service.log` can roll into `service.log.old` after 256 KiB. Metadata may identify local tools. |
| Beside a consumer config | `.cloakbak-*` files hold encrypted recovery data. Inventory pruning normally keeps the oldest baseline and four recent copies. A separate CLI scan can leave additional copies. |
| Beside MCP settings and skills | `.cloak-backup-*` files can contain readable originals. Setup checks new copies before recovery. Unmerged backups can remain after removal. |
| Integration journal | A pending encrypted transaction can remain after an interrupted write. Allow recovery to finish before removing files. |
| Windows profile | A successful migration can leave a private `.pre-isolation` folder or a suffixed copy. Treat it like the original Vault. |

Temporary files used during replacement or rollback can briefly contain readable settings.
After a crash, keep recovery files private. Do not attach them to a support request.
