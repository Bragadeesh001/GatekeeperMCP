"""App composition only. Routers for the enabled doors are added here by later steps."""

import asyncio
import re
import traceback
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
import structlog
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.background import BackgroundTask
from starlette.middleware.sessions import SessionMiddleware
from starlette.staticfiles import StaticFiles

from gatekeeper import approvals, auth, db, door_mcp, ui
from gatekeeper.config import configure_logging, settings
from gatekeeper.models import ApiError, error_response

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{8,64}$")
STATIC_DIR = Path(__file__).parent / "static"
ERROR_REPORT_TIMEOUT_SECONDS = 5

log = structlog.get_logger()


async def send_error_report(report: dict[str, str]) -> None:
    try:
        async with httpx2.AsyncClient(timeout=ERROR_REPORT_TIMEOUT_SECONDS) as client:
            response = await client.post(settings.error_report_webhook_url, json=report)
            response.raise_for_status()
    except (httpx2.HTTPError, httpx2.InvalidURL) as exc:
        log.error("error report failed", error_type=type(exc).__name__)


def create_app(role: str) -> FastAPI:
    configure_logging()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        sweeper = None
        if role in ("all", "control"):
            sweeper = asyncio.create_task(approvals.run_expiry_sweeper())
        yield
        if sweeper is not None:
            sweeper.cancel()
            # Wait for the cancel to finish so the task never outlives the app.
            await asyncio.gather(sweeper, return_exceptions=True)

    app = FastAPI(title="GatekeeperMCP", lifespan=lifespan)
    app.state.role = role

    @app.middleware("http")
    async def add_request_id(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        incoming = request.headers.get("X-Request-Id", "")
        request_id = incoming if REQUEST_ID_PATTERN.match(incoming) else uuid.uuid4().hex
        request.state.request_id = request_id
        structlog.contextvars.bind_contextvars(request_id=request_id)
        try:
            response = await call_next(request)
        finally:
            structlog.contextvars.clear_contextvars()
        response.headers["X-Request-Id"] = request_id
        return response

    if role in ("all", "control"):
        app.add_middleware(
            SessionMiddleware,
            secret_key=settings.gatekeeper_secret_key,
            session_cookie="gatekeeper_session",
            max_age=settings.session_max_age_seconds,
            same_site="lax",
            https_only=settings.session_cookie_secure,
        )
        app.include_router(auth.router)
        app.include_router(approvals.router)
        app.include_router(ui.router)
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    if role in ("all", "data"):
        app.include_router(door_mcp.router)

    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.code, exc.message, exc.status, request.state.request_id)

    @app.exception_handler(RequestValidationError)
    async def handle_invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        return error_response(
            "invalid_request",
            "The request was not valid. Check the fields in the request body or query string.",
            422,
            request.state.request_id,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        request_id = request.state.request_id
        error_type = type(exc).__name__
        # Where it broke, not the exception's text: that text can quote the data being handled.
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        location = f"{Path(frame.filename).name}:{frame.lineno} in {frame.name}"
        log.error(
            "unhandled error",
            path=request.url.path,
            error_type=error_type,
            location=location,
            request_id=request_id,
        )
        response = error_response(
            "internal_error",
            "Something went wrong on our side. Quote the request id when you report it.",
            500,
            request_id,
        )
        if settings.error_report_webhook_url:
            report = {
                "request_id": request_id,
                "path": request.url.path,
                "method": request.method,
                "error_type": error_type,
                "message": location,
                "build_sha": settings.build_sha,
            }
            response.background = BackgroundTask(send_error_report, report)
        return response

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "build_sha": settings.build_sha}

    @app.get("/ready")
    async def ready() -> JSONResponse:
        # Unlike /health, this proves the app can reach its stores.
        database = "ok"
        redis_state = "ok"
        try:
            async with db.system_session() as session:
                await session.execute(text("select 1"))
        except Exception as exc:
            database = "error"
            log.error("readiness check failed", part="database", error=str(exc))
        try:
            await db.redis_client.ping()
        except Exception as exc:
            redis_state = "error"
            log.error("readiness check failed", part="redis", error=str(exc))

        if database == "ok" and redis_state == "ok":
            return JSONResponse({"status": "ready", "database": database, "redis": redis_state})
        return JSONResponse(
            {"status": "not_ready", "database": database, "redis": redis_state}, status_code=503
        )

    return app


app = create_app(settings.gatekeeper_role)
