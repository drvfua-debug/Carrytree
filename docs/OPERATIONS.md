# Operations

## Data placement

Application source, registered workspaces, data directory, restic vault, staging, internal verification targets, and user restore targets must remain separate. The default data directory is `%LOCALAPPDATA%\AgentGuard` on Windows, `~/Library/Application Support/AgentGuard` on macOS, and `$XDG_STATE_HOME/agent-guard` (or `~/.local/state/agent-guard`) on Linux.

The default vault lives at `data-dir/vaults/default`; the catalog is only a search index and can be rebuilt from verified restic payloads. The password value is never written into config/catalog/logs. On POSIX headless setups, the configured password file must remain outside data and workspaces and have mode `0600`.

## Startup

1. Run `agent-guard doctor --json`.
2. Initialize a new, empty data directory once.
3. Register one explicit workspace. Review `workspace inspect` exclusions and limits.
4. Run `agent-guard watch` in a separate management terminal.
5. Open the UI with `agent-guard ui` if useful. Both are foreground commands; close them with Ctrl+C.
6. Confirm a checkpoint says `VERIFIED` and has a receipt before relying on it.

The watcher does not install itself as a service or autostart task. On Windows, `scripts/start-agent-guard.ps1` and `scripts/stop-agent-guard.ps1` manage the watcher through its private stop signal. `scripts/enable-autostart.ps1` registers a current-user logon task only when explicitly run; `scripts/disable-autostart.ps1` removes that task and leaves a running watcher alone. Native PowerShell behavior has not been verified in the Linux build environment.

## Checkpoint and restore

Manual checkpoints and watcher jobs are serialized by workspace and vault locks. Watcher filesystem events are hints; periodic reconcile scans detect missed notifications. Each accepted checkpoint is restored to a private, separate temporary directory and all selected file names, sizes, and SHA-256 hashes are checked before it becomes `VERIFIED`.

Restore always uses an exact full snapshot ID and a new, non-existing directory. The app rechecks the path just before writing, verifies the snapshot again, writes into a sibling temporary directory, verifies copied bytes, and atomically renames it into place. The registered source is never modified.

## Bundles

Bundle export creates a new plaintext ZIP. It does not upload or publish the ZIP. Record its printed SHA-256 over the approved transport, download the actual file on the receiving side, then run `bundle import` with that hash. Import rejects traversal, duplicate/case-colliding names, symlinks, non-regular entries, default-secret/cache/database paths, size excesses, unknown schemas, and hash mismatches. Imported recovery Markdown is preserved as untrusted data; it is never parsed as a command.

## Failure handling

- `SOURCE_MISSING`, `SOURCE_UNSTABLE`, `SOURCE_READ_FAILED`, `HARDLINK_UNSUPPORTED`, `LIMIT_EXCEEDED`: fix or inspect the source and retry. The latest verified checkpoint remains listed.
- `REPOSITORY_BUSY`: wait for the current operation to finish. Do not run `restic unlock` automatically.
- `VAULT_KEY_INVALID`: stop and locate the original key/password file. Agent Guard will not create a replacement key for an existing vault.
- `INSUFFICIENT_SPACE`: free or add storage and retry. The app does not prune old snapshots.
- `CHECKPOINT_NOT_VERIFIED`: review the recorded failure; failed or partial snapshots are never automatically selected for restore.
- If the SQLite catalog is lost, run `vault check`, then `vault rebuild-index --confirm`. The rebuild keeps an SQLite-backup copy before swapping the index and recovers metadata from restic snapshots only.

## Retention and fault domains

This version has no automatic retention or prune. The vault may grow over time. The UI reports whether the local vault is on the same device as the source where the platform exposes that information. Same-disk storage does not provide offsite disaster recovery or WORM guarantees.
