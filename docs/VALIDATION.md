# Validation status

Carrytree restores selected regular files, not Git history, secrets excluded by
policy, unsaved buffers, or an entire runtime environment.

The portable restore path was exercised on Linux in the source project using
a fresh installation and a downloaded workspace ZIP. The restored files were
verified byte for byte with no original vault or restic executable. The
automated tests also cover incorrect digests, modified ZIP contents, existing
destinations, and filenames that cannot safely coexist on common filesystems.

Windows and macOS native behavior, interrupted recovery, and cloud-vault
operation are not certified. See [portable recovery](PORTABLE_RECOVERY.md)
for the ZIP safety model and [operations](OPERATIONS.md) for local vault setup.

The optional vault self-test needs a separately installed restic executable.
The old development run report and its local identifiers are not included in
this repository.
