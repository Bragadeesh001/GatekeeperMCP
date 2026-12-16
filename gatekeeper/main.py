"""App composition only. Routers for the enabled doors are added here by later steps."""

import re
import uuid
from collections.abc import Awaitable, Callable

import structlog
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from gatekeeper.config import configure_logging, settings
from gatekeeper.models import error_response

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{8,64}$")

log = structlog.get_logger()


def create_app(role: str) -> FastAPI:
    configure_logging()
    app = FastAPI(title="GatekeeperMCP")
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
        log.error("unhandled error", path=request.url.path, error_type=type(exc).__name__)
        return error_response(
            "internal_error",
            "Something went wrong on our side. Quote the request id when you report it.",
            500,
            request.state.request_id,
        )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "build_sha": settings.build_sha}

    return app


app = create_app(settings.gatekeeper_role)
