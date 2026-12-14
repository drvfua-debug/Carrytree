from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from agent_guard import bundle
from agent_guard.cli import main
from agent_guard.errors import ConflictError, InputError

EXPORTER = Path(__file__).resolve().parents[1] / "standalone" / "agent_guard_export.py"


@pytest.fixture
def portable_zip(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / ".git").mkdir()
    (source / ".git" / "HEAD").write_text("not part of the checkpoint", encoding="utf-8")
    (source / ".env").write_text("synthetic=excluded", encoding="utf-8")
    (source / "編集メモ.md").write_text("未コミットの作業", encoding="utf-8")
    (source / "nested").mkdir()
    (source / "nested" / "binary.dat").write_bytes(bytes(range(256)))
    zipped = tmp_path / "checkpoint.zip"
    process = subprocess.run(
        [sys.executable, str(EXPORTER), "--workspace", str(source), "--out", str(zipped)],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return zipped, json.loads(process.stdout)["bundle_sha256"]


def test_cold_restore_cli_without_vault_or_restic(tmp_path, portable_zip, capsys):
    zipped, digest = portable_zip
    destination = tmp_path / "fresh-destination"
    nonexisting_data = tmp_path / "not-initialized"
    assert (
        main(
            [
                "--data-dir",
                str(nonexisting_data),
                "--restic",
                str(tmp_path / "no-restic"),
                "bundle",
                "restore",
                "--file",
                str(zipped),
                "--expected-sha256",
                digest,
                "--to",
                str(destination),
                "--confirm",
                "--json",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    receipt = json.loads((destination / "PORTABLE_RESTORE_RECEIPT.json").read_text("utf-8"))
    assert result == {**receipt, "target": str(destination)}
    assert receipt["status"] == "VERIFIED"
    assert receipt["bundle_sha256"] == digest
    assert receipt["vault_import"] == "NOT_EXECUTED"
    assert receipt["restored_files"] == 2
    assert receipt["excluded_entries"] >= 2
    assert (destination / "workspace" / "編集メモ.md").read_text("utf-8") == "未コミットの作業"
    assert (destination / "workspace" / "nested" / "binary.dat").read_bytes() == bytes(range(256))
    assert not (destination / "workspace" / ".env").exists()
    assert not (destination / "workspace" / ".git").exists()
    assert not nonexisting_data.exists()


def test_wrong_digest_leaves_target_absent(tmp_path, portable_zip):
    zipped, _ = portable_zip
    target = tmp_path / "not-created"
    with pytest.raises(InputError, match="expected-sha256"):
        bundle.restore_portable_bundle(zipped, expected_sha256="0" * 64, output=target)
    assert not target.exists()


def test_payload_change_rejected_even_with_current_zip_digest(tmp_path, portable_zip):
    zipped, _ = portable_zip
    modified = tmp_path / "edited.zip"
    with zipfile.ZipFile(zipped) as original, zipfile.ZipFile(modified, "w") as rewritten:
        for info in original.infolist():
            data = original.read(info)
            if info.filename == "workspace/nested/binary.dat":
                data = data[::-1]
            rewritten.writestr(info.filename, data)
    digest = hashlib.sha256(modified.read_bytes()).hexdigest()
    target = tmp_path / "not-created"
    with pytest.raises(InputError, match="file SHA-256"):
        bundle.restore_portable_bundle(modified, expected_sha256=digest, output=target)
    assert not target.exists()


@pytest.mark.parametrize("preexisting", [True, False])
def test_restore_does_not_replace_a_destination(tmp_path, portable_zip, monkeypatch, preexisting):
    zipped, digest = portable_zip
    target = tmp_path / "taken"

    def reserve():
        target.mkdir()
        (target / "owner.txt").write_text("owner data", "utf-8")

    if preexisting:
        reserve()
    else:
        original = bundle.verify_payload

        def reserve_during_verification(*args, **kwargs):
            result = original(*args, **kwargs)
            reserve()
            return result

        monkeypatch.setattr(bundle, "verify_payload", reserve_during_verification)

    with pytest.raises(ConflictError, match="already exists"):
        bundle.restore_portable_bundle(zipped, expected_sha256=digest, output=target)
    assert [item.name for item in target.iterdir()] == ["owner.txt"]
    assert (target / "owner.txt").read_text("utf-8") == "owner data"


def test_portable_aliases_are_rejected_before_publication():
    bundle._validate_portable_paths(["Files/a.txt", "Files/b.txt"])
    with pytest.raises(InputError, match="portable path collision"):
        bundle._validate_portable_paths(["Files/a.txt", "files/b.txt"])
