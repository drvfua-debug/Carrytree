"""Argparse command line surface for Agent Guard."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .bundle import BundleManager, restore_portable_bundle
from .errors import GuardError, InputError, PrerequisiteError
from .paths import default_data_dir, load_json_no_duplicates
from .service import AgentGuard, doctor, initialize_data_dir


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--data-dir", default=argparse.SUPPRESS, help="Agent Guard data directory")
    parser.add_argument("--restic", default=argparse.SUPPRESS, help="restic executable path")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-guard",
        description="Local workspace checkpoints with verified, separate-directory restore",
    )
    parser.add_argument(
        "--data-dir", default=str(default_data_dir()), help="Agent Guard data directory"
    )
    parser.add_argument("--restic", default=None, help="restic executable path")
    commands = parser.add_subparsers(dest="command", required=True)

    p = commands.add_parser("doctor", help="check runtime prerequisites")
    _common(p)
    p.add_argument("--json", action="store_true")

    p = commands.add_parser("init", help="create a new local vault and catalog")
    _common(p)
    p.add_argument(
        "--password-file", help="existing 0600 password file; use only where ACL is verified"
    )
    p.add_argument("--json", action="store_true")

    p = commands.add_parser("workspace", help="manage explicitly registered local workspaces")
    _common(p)
    sub = p.add_subparsers(dest="workspace_command", required=True)
    p2 = sub.add_parser("add", help="register and immediately verify an initial checkpoint")
    _common(p2)
    p2.add_argument("--path", required=True)
    p2.add_argument("--name", required=True)
    p2.add_argument("--kind", choices=("local", "shared-local"), default="local")
    p2.add_argument("--json", action="store_true")
    p2 = sub.add_parser("list", help="list registered workspace metadata")
    _common(p2)
    p2.add_argument("--json", action="store_true")
    p2 = sub.add_parser("inspect", help="preview selected files, exclusions and limits")
    _common(p2)
    p2.add_argument("--id", required=True)
    p2.add_argument("--json", action="store_true")

    p = commands.add_parser(
        "watch", help="run the independent filesystem watcher in the foreground"
    )
    _common(p)

    p = commands.add_parser("status", help="read watcher, workspace and checkpoint status")
    _common(p)
    p.add_argument("--workspace")
    p.add_argument("--json", action="store_true")

    p = commands.add_parser("checkpoint", help="save one registered workspace")
    _common(p)
    p.add_argument("--workspace", required=True)
    p.add_argument("--reason", default="manual", help="non-secret operator note")
    p.add_argument("--wait-seconds", type=int, default=0, choices=range(0, 601))
    p.add_argument("--json", action="store_true")

    p = commands.add_parser("task-state", help="record explicit task intent")
    _common(p)
    sub = p.add_subparsers(dest="task_command", required=True)
    p2 = sub.add_parser("set")
    _common(p2)
    p2.add_argument("--workspace", required=True)
    p2.add_argument("--file", required=True)
    p2.add_argument("--expected-revision", type=int, required=True)
    p2.add_argument("--json", action="store_true")

    p = commands.add_parser("checkpoints", help="list workspace generations")
    _common(p)
    sub = p.add_subparsers(dest="checkpoints_command", required=True)
    p2 = sub.add_parser("list")
    _common(p2)
    p2.add_argument("--workspace", required=True)
    p2.add_argument("--limit", type=int, default=100)
    p2.add_argument("--json", action="store_true")

    p = commands.add_parser("restore", help="plan or run a separate-directory restore")
    _common(p)
    sub = p.add_subparsers(dest="restore_command", required=True)
    p2 = sub.add_parser("plan")
    _common(p2)
    p2.add_argument("--checkpoint", required=True)
    p2.add_argument("--to", required=True)
    p2.add_argument("--json", action="store_true")
    p2 = sub.add_parser("run")
    _common(p2)
    p2.add_argument("--checkpoint", required=True)
    p2.add_argument("--to", required=True)
    p2.add_argument("--confirm", action="store_true", required=True)
    p2.add_argument("--json", action="store_true")

    p = commands.add_parser("recovery", help="write verified handoff metadata into a new directory")
    _common(p)
    p.add_argument("--checkpoint", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--json", action="store_true")

    p = commands.add_parser("bundle", help="export, import, or restore a standalone checkpoint ZIP")
    _common(p)
    sub = p.add_subparsers(dest="bundle_command", required=True)
    p2 = sub.add_parser("export")
    _common(p2)
    p2.add_argument("--workspace", required=True)
    p2.add_argument("--out", required=True)
    p2.add_argument("--json", action="store_true")
    p2 = sub.add_parser("import")
    _common(p2)
    p2.add_argument("--file", required=True)
    p2.add_argument("--expected-sha256", required=True)
    p2.add_argument("--source-label", required=True)
    p2.add_argument("--json", action="store_true")

    p2 = sub.add_parser("restore", help="restore a verified ZIP without a vault or restic")
    p2.add_argument("--file", required=True)
    p2.add_argument("--expected-sha256", required=True)
    p2.add_argument("--to", required=True)
    p2.add_argument("--confirm", action="store_true", required=True)
    p2.add_argument("--json", action="store_true")

    p = commands.add_parser("vault", help="explicit local vault maintenance")
    _common(p)
    sub = p.add_subparsers(dest="vault_command", required=True)
    p2 = sub.add_parser("check")
    _common(p2)
    p2.add_argument("--read-data", action="store_true")
    p2.add_argument("--json", action="store_true")
    p2 = sub.add_parser("rebuild-index")
    _common(p2)
    p2.add_argument("--confirm", action="store_true", required=True)
    p2.add_argument("--json", action="store_true")

    p = commands.add_parser("ui", help="run the dashboard on 127.0.0.1 only")
    _common(p)

    p = commands.add_parser("mcp", help="run the stdio MCP server")
    _common(p)

    p = commands.add_parser(
        "self-test", help="exercise a disposable local vault with the real restic executable"
    )
    _common(p)
    p.add_argument("--real-restic", action="store_true", required=True)
    p.add_argument("--json", action="store_true")
    return parser


def _json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2))


def _open(args: argparse.Namespace) -> AgentGuard:
    guard = AgentGuard.open(args.data_dir)
    if getattr(args, "restic", None):
        guard.config = guard.config.model_copy(update={"restic_executable": args.restic})
        from .restic_adapter import ResticAdapter

        guard.restic = ResticAdapter(guard.config)
    return guard


def _task_state_file(path: str) -> dict[str, Any]:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute() or candidate.is_symlink() or not candidate.is_file():
        raise InputError("TaskState file must be an existing absolute regular file")
    try:
        value = load_json_no_duplicates(candidate.read_bytes())
    except Exception as exc:
        raise InputError("TaskState file is not valid UTF-8 JSON without duplicate keys") from exc
    if not isinstance(value, dict):
        raise InputError("TaskState JSON must be an object")
    return value


def _wait_for_job(guard: AgentGuard, job_id: str, timeout: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = guard.job(job_id)
        if job["status"] in {"SUCCEEDED", "FAILED", "DEGRADED"}:
            return job
        time.sleep(0.25)
    return guard.job(job_id)


def _checkpoint_command(guard: AgentGuard, args: argparse.Namespace) -> dict[str, Any]:
    if guard.watcher_running()["running"]:
        job_id = guard.request_checkpoint(args.workspace, reason=args.reason)
        result: dict[str, Any] = {"status": "QUEUED", "job_id": job_id}
        if args.wait_seconds:
            job = _wait_for_job(guard, job_id, args.wait_seconds)
            result["job"] = job
            if job["status"] == "SUCCEEDED":
                result["checkpoint"] = job["result"]
            elif job["status"] in {"FAILED", "DEGRADED"}:
                result["error_code"] = job["error_code"]
        return result
    return guard.checkpoint(args.workspace, reason=args.reason)


def _run(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).expanduser()
    if args.command == "doctor":
        result = doctor(data_dir, restic_executable=args.restic)
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["status"] != "BLOCKED" else 3
    if args.command == "init":
        result = initialize_data_dir(
            data_dir, password_file=args.password_file, restic_executable=args.restic
        )
        _json(result) if args.json else print(
            f"Initialized Agent Guard at {result['data_dir']} (restic {result['restic_version']})"
        )
        return 0
    if args.command == "self-test":
        from .selftest import run_self_test

        result = run_self_test(restic_executable=args.restic)
        _json(result)
        return 0 if result.get("status") == "COMPLETE" else 5
    if args.command == "watch":
        from .watcher import run_watcher

        run_watcher(_open(args))
        return 0
    if args.command == "ui":
        import uvicorn

        from .web import create_app

        guard = _open(args)
        try:
            uvicorn.run(
                create_app(guard),
                host="127.0.0.1",
                port=guard.config.ui.port,
                access_log=False,
                log_config=None,
                proxy_headers=False,
            )
        except OSError as exc:
            raise PrerequisiteError(
                "localhost UI port is in use; change ui.port instead of stopping another process",
                code="UI_PORT_IN_USE",
            ) from exc
        return 0
    if args.command == "mcp":
        from .mcp_server import serve

        serve(str(data_dir.resolve(strict=True)), getattr(args, "restic", None))
        return 0

    if args.command == "bundle" and args.bundle_command == "restore":
        result = restore_portable_bundle(
            args.file, expected_sha256=args.expected_sha256, output=args.to
        )
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    guard = _open(args)
    if args.command == "workspace":
        if args.workspace_command == "add":
            result = guard.register_workspace(args.path, args.name, kind=args.kind)
        elif args.workspace_command == "list":
            result = guard.catalog.workspaces()
        else:
            result = guard.inspect_workspace(args.id)
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "status":
        result = guard.status(args.workspace)
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "checkpoint":
        result = _checkpoint_command(guard, args)
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "task-state":
        result = guard.record_task_state(
            args.workspace, _task_state_file(args.file), args.expected_revision
        )
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "checkpoints":
        result = guard.catalog.checkpoints(args.workspace, limit=args.limit)
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "restore":
        result = (
            guard.restore_plan(args.checkpoint, args.to)
            if args.restore_command == "plan"
            else guard.restore_run(args.checkpoint, args.to)
        )
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "recovery":
        result = guard.write_recovery(args.checkpoint, args.out)
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "bundle":
        manager = BundleManager(guard)
        if args.bundle_command == "export":
            result = manager.export_workspace(args.workspace, args.out)
        else:
            result = manager.import_bundle(
                args.file, expected_sha256=args.expected_sha256, source_label=args.source_label
            )
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.command == "vault":
        if args.vault_command == "check":
            result = guard.vault_check(read_data=args.read_data)
        else:
            result = guard.rebuild_index()
        _json(result) if args.json else print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        raise InputError("command is not implemented")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return _run(args)
    except GuardError as exc:
        if "args" in locals() and getattr(args, "json", False):
            _json({"status": "FAILED", "error_code": exc.code, "message": str(exc)})
        else:
            print(f"Agent Guard error [{exc.code}]: {exc}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print(
            "Agent Guard interrupted; no unfinished operation was marked verified", file=sys.stderr
        )
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
