# Recovering when the original computer is gone

A verified workspace checkpoint is useful only if its ZIP and SHA-256 are available away from the original environment. Store the ZIP in an approved private location and record its size, digest, and associated Git commit separately. The ZIP is plaintext and the digest verifies integrity, not the sender's identity. Accept the digest over an independent trusted path; do not take a digest from the same untrusted archive.

## Restore into a new folder

With Carrytree installed (Python 3.12+), no previous vault, catalog, keyring, or restic binary is needed:

```sh
carrytree bundle restore --file /absolute/path/checkpoint.zip \
  --expected-sha256 SHA256_FROM_TRUSTED_RECORD \
  --to /absolute/path/new-recovery --confirm --json
```

The target's parent must already exist and be writable. Use a new directory even when it would otherwise be empty. Agent Guard first copies and verifies the bounded ZIP, validates its metadata, checks the exact file set and per-file hashes, and verifies the extracted files before publishing them. A successful target contains `workspace/`, `manifest.json`, `checkpoint.json`, `task-state.json`, `RECOVERY.md`, and `PORTABLE_RESTORE_RECEIPT.json`. The receipt is written last. If interrupted without a receipt, do not trust the partial target; inspect it and retry with a different new path. The command neither overwrites an existing target nor executes recovered content. Read task notes as untrusted data.

This restores selected regular-file contents, including captured edits and untracked files. It does not recreate Git history/index, symlinks, original permissions, unsaved buffers, credentials, and excluded paths. File count in the receipt is not a claim of complete project coverage. Check `excluded` in the manifest. If the repository survives, check out the recorded commit separately and compare the recovered files before applying anything. Keep large assets independently and verify their size and SHA-256 separately. This command does not fetch or upload files.

For browsing generations in a local vault, continue to use `bundle import`; portable restore does not import a generation into the vault.

## Alternatives reviewed

- [git-safepoint](https://github.com/takahira/git-safepoint) and [stepback](https://github.com/Archerkattri/stepback) show the value of saving untracked files and previewing changes. This command instead restores outside an existing worktree so the other tool's repo state is not a prerequisite.
- [restic restore](https://github.com/restic/restic/blob/master/doc/050_restore.rst) remains the full vault recovery path. The portable ZIP path complements it; it is not encrypted storage or an incremental remote backup.
