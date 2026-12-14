"""Local-only FastAPI dashboard with same-origin, session-token protection."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import Field

from .errors import GuardError, InputError
from .models import StrictModel
from .service import AgentGuard

STATIC_DIR = Path(__file__).parent / "static"


class WorkspaceAdd(StrictModel):
    path: str = Field(min_length=1, max_length=4096)
    name: str = Field(min_length=1, max_length=200)
    kind: str = "local"


class CheckpointRequest(StrictModel):
    workspace_id: str
    reason: str = Field(default="UI request", max_length=500)


class TaskStateRequest(StrictModel):
    workspace_id: str
    expected_revision: int = Field(ge=0)
    state: dict[str, Any]


class RestorePlanRequest(StrictModel):
    checkpoint_id: str
    to: str = Field(min_length=1, max_length=4096)


class RestoreRunRequest(RestorePlanRequest):
    confirm: bool


def create_app(guard: AgentGuard) -> FastAPI:
    app = FastAPI(
        title="Agent Guard",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    session_token = secrets.token_urlsafe(32)
    port = guard.config.ui.port
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    @app.middleware("http")
    async def security_headers_and_boundary(request: Request, call_next: Any) -> Response:
        host = request.headers.get("host", "").lower()
        if host not in allowed_hosts:
            return JSONResponse(
                {"error": {"code": "HOST_REJECTED", "message": "Host header is not local"}},
                status_code=421,
            )
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin", "")
            cookie = request.cookies.get("ag_session", "")
            csrf = request.headers.get("x-ag-csrf", "")
            if (
                origin not in allowed_origins
                or origin != f"http://{host}"
                or not secrets.compare_digest(cookie, session_token)
                or not secrets.compare_digest(csrf, session_token)
            ):
                return JSONResponse(
                    {
                        "error": {
                            "code": "CSRF_REJECTED",
                            "message": "same-origin session token required",
                        }
                    },
                    status_code=403,
                )
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(GuardError)
    async def guard_error_handler(_request: Request, exc: GuardError) -> JSONResponse:
        return JSONResponse(
            {"error": {"code": exc.code, "message": str(exc)}},
            status_code=409 if exc.exit_code == 4 else 400,
        )

    @app.exception_handler(Exception)
    async def internal_error_handler(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(
            {
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "operation failed; see local diagnostic status",
                }
            },
            status_code=500,
        )

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        page = (
            (STATIC_DIR / "index.html")
            .read_text(encoding="utf-8")
            .replace("__CSRF_TOKEN__", session_token)
        )
        response = HTMLResponse(page)
        response.set_cookie(
            "ag_session",
            session_token,
            httponly=True,
            secure=False,
            samesite="strict",
            max_age=8 * 60 * 60,
            path="/",
        )
        return response

    @app.get("/assets/app.js")
    async def app_js() -> FileResponse:
        return FileResponse(STATIC_DIR / "app.js", media_type="text/javascript; charset=utf-8")

    @app.get("/assets/styles.css")
    async def styles() -> FileResponse:
        return FileResponse(STATIC_DIR / "styles.css", media_type="text/css; charset=utf-8")

    @app.get("/api/status")
    async def status(workspace_id: str | None = None) -> dict[str, Any]:
        return guard.status(workspace_id)

    @app.get("/api/jobs/{job_id}")
    async def job(job_id: str) -> dict[str, Any]:
        return guard.job(job_id)

    @app.post("/api/workspaces")
    async def add_workspace(request: WorkspaceAdd) -> dict[str, Any]:
        return guard.register_workspace(request.path, request.name, kind=request.kind)

    @app.post("/api/checkpoints")
    async def checkpoint(request: CheckpointRequest) -> dict[str, Any]:
        job_id = guard.request_checkpoint(request.workspace_id, reason=request.reason)
        return {"job_id": job_id, "status": "QUEUED"}

    @app.post("/api/task-state")
    async def task_state(request: TaskStateRequest) -> dict[str, Any]:
        return guard.record_task_state(
            request.workspace_id,
            request.state,
            request.expected_revision,
            require_watcher=True,
        )

    @app.get("/api/recovery/{checkpoint_id}")
    async def recovery(checkpoint_id: str) -> PlainTextResponse:
        return PlainTextResponse(
            guard.recovery_artifacts(checkpoint_id)["recovery"],
            media_type="text/plain; charset=utf-8",
        )

    @app.post("/api/restore/plan")
    async def restore_plan(request: RestorePlanRequest) -> dict[str, Any]:
        return guard.restore_plan(request.checkpoint_id, request.to)

    @app.post("/api/restore/run")
    async def restore_run(request: RestoreRunRequest) -> dict[str, Any]:
        if request.confirm is not True:
            raise InputError("restore requires explicit confirm=true")
        return guard.restore_run(request.checkpoint_id, request.to)

    return app
