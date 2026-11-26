"""The FastAPI application: context, security middleware, errors and authentication.

The API is a thin, authenticated layer over the same functions the CLI uses. It
serves the local workspace only: it has no outbound HTTP client and never sends,
generates or replays a request to any target. There is no CORS, no cookie
authentication and no browser UI; every route except ``/api/v1/health`` needs a
bearer token with the right scope.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from abyssinject.api.tokens import Principal, authenticate
from abyssinject.api.tokens import Scope as TokenScope
from abyssinject.core.config import Settings, Workspace
from abyssinject.core.errors import (
    AbyssError,
    ArchiveSafetyError,
    AuthenticationError,
    EvidenceIntegrityError,
    ImmutableRecordError,
    InputError,
    JobBusy,
    JobCancelled,
    KillSwitchEngaged,
    NotFoundError,
    PolicyViolation,
    RateLimited,
    ResourceLimitError,
)
from abyssinject.core.policy import KillSwitch
from abyssinject.core.redaction import Redactor
from abyssinject.db import audit
from abyssinject.db.session import make_engine, make_session_factory, transaction
from abyssinject.evidence.store import EvidenceStore
from abyssinject.orchestrator.jobs import Runtime

log = logging.getLogger("abyssinject.api")
PREFIX = "/api/v1"
UPLOAD_PATHS = frozenset({f"{PREFIX}/passive/import", f"{PREFIX}/source/import"})
SECURITY_HEADERS = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
)
# Most specific first: the first matching class decides the HTTP status.
STATUS_BY_ERROR: tuple[tuple[type[AbyssError], int], ...] = (
    (AuthenticationError, 401),
    (RateLimited, 429),
    (KillSwitchEngaged, 503),
    (PolicyViolation, 403),
    (NotFoundError, 404),
    (JobBusy, 409),
    (JobCancelled, 409),
    (EvidenceIntegrityError, 409),
    (ImmutableRecordError, 409),
    (ResourceLimitError, 413),
    (ArchiveSafetyError, 400),
    (InputError, 400),
)


class RateLimiter:
    """Fixed one-minute window per token, kept in this process."""

    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._windows: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> None:
        window = int(time.time() // 60)
        with self._lock:
            start, count = self._windows.get(key, (window, 0))
            if start != window:
                start, count = window, 0
            if count >= self.per_minute:
                raise RateLimited(
                    "too many requests for this token; retry in the next minute",
                    details={"limit_per_minute": self.per_minute},
                )
            self._windows[key] = (start, count + 1)


@dataclass
class ApiContext:
    workspace: Workspace
    settings: Settings
    factory: sessionmaker[Session]
    store: EvidenceStore
    kill_switch: KillSwitch
    redactor: Redactor
    limiter: RateLimiter = field(init=False)

    def __post_init__(self) -> None:
        self.limiter = RateLimiter(self.settings.api.requests_per_minute)

    @classmethod
    def open(cls, root: Path | str) -> ApiContext:
        workspace = Workspace.resolve(root)
        workspace.require()
        settings = workspace.load_settings()
        return cls(
            workspace=workspace,
            settings=settings,
            factory=make_session_factory(make_engine(settings.effective_database_url)),
            store=EvidenceStore(workspace.evidence_dir),
            kill_switch=KillSwitch(workspace.kill_switch_path),
            redactor=Redactor(workspace.redaction_key(), settings.redaction),
        )

    def runtime(self) -> Runtime:
        return Runtime(
            factory=self.factory,
            store=self.store,
            settings=self.settings,
            kill_switch=self.kill_switch,
            redaction_key=self.workspace.redaction_key(),
            workspace_root=self.workspace.root,
        )


def error_response(error: AbyssError) -> JSONResponse:
    status = next((s for cls, s in STATUS_BY_ERROR if isinstance(error, cls)), 500)
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
    return JSONResponse({"error": error.to_dict()}, status_code=status, headers=headers)


def _host_of(header: str) -> str:
    header = header.strip().lower()
    if header.startswith("["):
        return header[: header.find("]") + 1] if "]" in header else header
    return header.split(":", 1)[0]


class GuardMiddleware:
    """Host check, body size limits, security headers and an audit event per change.

    * Requests whose ``Host`` is not in ``api.allowed_hosts`` are refused (DNS
      rebinding protection).
    * Bodies are counted as they arrive; uploads may use ``max_upload_bytes``,
      every other route ``max_json_bytes``.
    * Every request that is not ``GET``/``HEAD`` and was authenticated is audited
      (``api.request``: method, path, status, token), whatever its outcome.
    """

    def __init__(self, app: ASGIApp, context: ApiContext) -> None:
        self.app = app
        self.context = context

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        cfg = self.context.settings.api
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        allowed = {h.lower() for h in cfg.allowed_hosts}
        if _host_of(headers.get("host", "")) not in allowed:
            response = error_response(
                InputError("this Host header is not accepted", details={"see": "api.allowed_hosts"})
            )
            await self._send_with_headers(response, scope, receive, send)
            return
        path = scope["path"]
        limit = cfg.max_upload_bytes if path in UPLOAD_PATHS else cfg.max_json_bytes
        declared = headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            too_big = ResourceLimitError("request body too large", details={"limit_bytes": limit})
            await self._send_with_headers(error_response(too_big), scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise ResourceLimitError(
                        "request body too large", details={"limit_bytes": limit}
                    )
            return message

        status = {"code": 500}

        async def guarded_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
                message = {**message, "headers": [*message.get("headers", []), *SECURITY_HEADERS]}
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        finally:
            self._audit(scope, status["code"])

    async def _send_with_headers(
        self, response: JSONResponse, scope: Scope, receive: Receive, send: Send
    ) -> None:
        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {**message, "headers": [*message.get("headers", []), *SECURITY_HEADERS]}
            await send(message)

        await response(scope, receive, with_headers)

    def _audit(self, scope: Scope, status: int) -> None:
        if scope["method"] in ("GET", "HEAD"):
            return
        principal = scope.get("state", {}).get("principal")
        if not isinstance(principal, Principal):
            return
        try:
            with transaction(self.context.factory) as session:
                audit.record(
                    session,
                    principal.actor,
                    "api.request",
                    target_type="api_token",
                    target_id=principal.token_id,
                    details={"method": scope["method"], "path": scope["path"], "status": status},
                )
        except Exception:
            log.exception("could not audit API request %s %s", scope["method"], scope["path"])


def context_of(request: Request) -> ApiContext:
    context = request.app.state.abyss
    assert isinstance(context, ApiContext)
    return context


def require(scope: TokenScope) -> Callable[[Request], Principal]:
    """Dependency: authenticate the bearer token, rate-limit it and check ``scope``."""

    def dependency(request: Request) -> Principal:
        context = context_of(request)
        with transaction(context.factory) as session:
            principal = authenticate(session, request.headers.get("authorization"))
        context.limiter.hit(principal.token_id)
        request.state.principal = principal
        if scope not in principal.scopes:
            raise PolicyViolation(
                f"this token lacks the {scope.value!r} scope",
                details={"token": principal.token_id, "scopes": sorted(principal.scopes)},
            )
        return principal

    dependency.__name__ = f"require_{scope.value}"
    return dependency


def read_session(request: Request) -> Iterator[Session]:
    with context_of(request).factory() as session:
        yield session


def create_app(context: ApiContext | None = None) -> FastAPI:
    """Build the app. Without a context it can only describe itself (OpenAPI export)."""
    from abyssinject.api.routes import router

    app = FastAPI(
        title="AbyssInject API",
        version="1.0.0",
        summary="Offline, passive SQL injection research: imports, analysis jobs, results, "
        "evidence and human review. Never contacts any target.",
        docs_url=None,  # the bundled UIs load scripts from a CDN
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(router, prefix=PREFIX)
    if context is not None:
        app.state.abyss = context
        app.add_middleware(GuardMiddleware, context=context)

    @app.exception_handler(AbyssError)
    async def _abyss_error(_request: Request, exc: AbyssError) -> JSONResponse:
        return error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Echoing the offending input could leak secrets, so only location and message.
        errors = [
            {"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        body = InputError("request validation failed", details={"errors": errors[:50]})
        return JSONResponse({"error": body.to_dict()}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "abyss.not_found", 405: "abyss.method_not_allowed"}.get(
            exc.status_code, "abyss.http_error"
        )
        body = {"error": {"code": code, "message": str(exc.detail), "details": {}}}
        return JSONResponse(body, status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def _internal_error(_request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled API error", exc_info=exc)
        body = {"error": {"code": "abyss.internal", "message": "internal error", "details": {}}}
        return JSONResponse(body, status_code=500)

    return app


def openapi_document() -> dict[str, Any]:
    app = create_app()
    return app.openapi()


__all__ = [
    "PREFIX",
    "ApiContext",
    "context_of",
    "create_app",
    "openapi_document",
    "read_session",
    "require",
]
