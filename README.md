# Carrytree

**Take your working folder to the next environment.**

Carrytree is a local Python CLI and watcher for checkpointing a project and
restoring selected files into a new directory. It can capture uncommitted edits
and untracked files without modifying your source Git repository.

## Restore without the original computer

Have a Carrytree workspace ZIP and its SHA-256 from a trusted source? Install
from this checkout with Python 3.12+ and uv, then run:

```sh
uv sync --frozen --no-dev
uv run carrytree bundle restore --file /absolute/path/checkpoint.zip \
  --expected-sha256 SHA256_FROM_TRUSTED_RECORD \
  --to /absolute/path/new-recovery --confirm
```

No original vault, keyring, or restic executable is required for this command.
The [portable recovery guide](docs/PORTABLE_RECOVERY.md) explains coverage and
how to tell a verified restore from an interrupted one. The original
`agent-guard` command remains available as a compatible alias.

The optional watcher uses [restic](https://github.com/restic/restic) as a
separately installed executable for local snapshots. Carrytree does not bundle
restic or automatically upload workspace data.

## Scope and limits

- Checkpoints contain selected regular files (including tracked, untracked and uncommitted bytes); `.git`, secrets by filename, caches and database files are excluded by default.
- V1 limits are 256 MiB and 20,000 files per workspace, with a 32 MiB per-file maximum. Exclusions are reported. An unreadable, unstable, unsupported or over-limit capture fails instead of claiming full coverage.
- Capture is a best-effort file-set copy, not an application-transaction snapshot. Unsaved editor buffers, RAM, ACLs, owners, alternate data streams, Git index/history, and files created and deleted between checkpoints are outside the guarantee.
- The local vault is append-by-default, not WORM. This version never runs `forget`, `prune`, `unlock`, or `repair` automatically.
- A vault on the same disk does not protect against disk failure, theft, or a same-user process that can delete it.
- Workspace ZIPs are plaintext. Store them privately and verify a readback before relying on them as an off-device copy.
- Never register a whole home directory or a workspace that contains the Agent Guard data directory or password file.

## Set up the optional local vault

- Python 3.12 or newer.
- `uv` for the locked Python environment.
- Official `restic` **0.19.1**. This is the exact release exercised by the included real-restic probe; other versions are not certified by this build.
- On Windows, a secure OS credential store. On a headless POSIX machine without one, provide a password file with mode `0600`, stored outside both the data directory and every registered workspace. Do not put its contents in this repository, a bundle, a report, or chat.

Install and run from this application directory:

```sh
uv sync --frozen --all-groups
uv run agent-guard doctor --restic /absolute/path/to/restic --json
```

On Windows, use the verified official `restic.exe` path in place of the POSIX example. Verify official release checksums before installing a binary. For the verified Linux build used during development, the official release asset's published `SHA256SUMS` entry was checked before execution.

Initialize a local data directory. With a secure OS keyring, omit `--password-file`:

```powershell
uv run agent-guard init --data-dir "$env:LOCALAPPDATA\AgentGuard" --restic "C:\Tools\restic.exe"
```

On a headless POSIX system without a secure keyring, create a strong, separate password file with restrictive permissions, keep a recovery copy in a password manager, then initialize with its path (the value is never printed or stored in config):

```sh
umask 077
python3 -c 'import secrets; print(secrets.token_urlsafe(48))' > "$HOME/.agent-guard-restic-password"
chmod 600 "$HOME/.agent-guard-restic-password"
uv run agent-guard init --data-dir "$HOME/.local/state/agent-guard" --password-file "$HOME/.agent-guard-restic-password" --restic /absolute/path/to/restic
```

Register a project only after reviewing the preview. `workspace add` creates and verifies an initial checkpoint:

```powershell
uv run agent-guard workspace add --path "C:\Users\you\project" --name "Project"
uv run agent-guard workspace inspect --id <WORKSPACE_ID>
```

Run the watcher in a management terminal that stays open, separately from Codex. UI and MCP requests queue work only while this watcher is running:

```sh
uv run agent-guard watch
```

In a second terminal, start the localhost-only dashboard:

```sh
uv run agent-guard ui
```

Open `http://127.0.0.1:8768`. The UI binds only to loopback, has no remote-bind option or CDN, checks Host/Origin/CSRF, and renders user data as text.

On Windows, the reviewed scripts in `scripts/` start and stop only the Agent Guard watcher through a data-directory stop signal. After initialization, use `start-agent-guard.ps1` and `stop-agent-guard.ps1`. Autostart remains off unless `enable-autostart.ps1` is explicitly run for the current user; `disable-autostart.ps1` removes only that scheduled task. These PowerShell scripts were not executed in the Linux build environment.

## Commands

```text
agent-guard doctor [--json]
agent-guard init --data-dir PATH [--password-file PATH]
agent-guard workspace add --path PATH --name NAME [--kind local|shared-local]
agent-guard workspace list [--json]
agent-guard workspace inspect --id ID
agent-guard watch
agent-guard status [--workspace ID] [--json]
agent-guard checkpoint --workspace ID [--reason TEXT] [--wait-seconds 0..600]
agent-guard task-state set --workspace ID --file STATE.json --expected-revision N
agent-guard checkpoints list --workspace ID [--limit 1..500]
agent-guard restore plan --checkpoint ID --to NEW_ABSOLUTE_PATH
agent-guard restore run --checkpoint ID --to NEW_ABSOLUTE_PATH --confirm
agent-guard recovery --checkpoint ID --out NEW_DIRECTORY
agent-guard bundle export --workspace ID --out NEW_ZIP
agent-guard bundle import --file ZIP --expected-sha256 HEX --source-label LABEL
agent-guard bundle restore --file ZIP --expected-sha256 HEX --to NEW_ABSOLUTE_PATH --confirm
agent-guard vault check [--read-data]
agent-guard vault rebuild-index --confirm
agent-guard ui
agent-guard mcp
agent-guard self-test --real-restic --json
```

The restore result contains `workspace/`, `RECOVERY.md`, and `RESTORE_RECEIPT.json`. The source path is never an allowed restore target. Verify the path printed by `restore plan` before `restore run`.

The MCP server uses local stdio only and exposes status, checkpoint listing/queueing, explicit TaskState CAS, recovery text and receipts. It does not expose shell, arbitrary path reads, keys, restore execution, deletion, remote transport or workspace registration. Registering MCP in local Codex does not connect a cloud workspace.

To make a plaintext standalone bundle from an explicitly named workspace without initializing Agent Guard or storing a vault key:

```sh
python3 standalone/agent_guard_export.py --workspace /absolute/path/to/project --out /absolute/path/outside/project/checkpoint.zip --name "Project copy"
```

The exporter prints a SHA-256 for the resulting ZIP. It does not send the file anywhere or encrypt it; use the app's `bundle import` command to register a received generation, or [restore directly to a new directory](docs/PORTABLE_RECOVERY.md) without a vault or restic.

## Development and validation

```sh
uv run pytest
uv run ruff check src tests standalone
uv run agent-guard self-test --real-restic --json
```

The self-test creates a disposable app-owned source, catalog, password file and local restic vault under a temporary directory. It does not register or write into the user's repository. It is an integration check, not Windows-native QA or a Dots connection test.

See [operations](docs/OPERATIONS.md) and [verification status](docs/VALIDATION.md) for runbook and platform-specific limits.

The local Codex stdio example is in `examples/codex-config.snippet.toml`; replace its placeholder paths manually. It does not configure a cloud or Dots connection.

## License

Carrytree source is licensed under the [Apache License 2.0](LICENSE).
Third-party dependencies retain their own licenses.
