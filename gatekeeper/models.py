"""Core data shapes in one place. Database tables and request shapes are added here later."""

from typing import Literal

from fastapi.responses import JSONResponse
from pydantic import BaseModel

Door = Literal["mcp", "llm", "rest", "wire"]
Risk = Literal["read", "write", "destructive"]
Action = Literal["allow", "hold", "deny"]
Role = Literal["admin", "reviewer", "read_only"]


class ErrorBody(BaseModel):
    code: str
    message: str
    request_id: str


def error_response(code: str, message: str, status: int, request_id: str) -> JSONResponse:
    """Every error from Gatekeeper's own JSON routes has exactly this shape."""
    body = ErrorBody(code=code, message=message, request_id=request_id)
    return JSONResponse(status_code=status, content={"error": body.model_dump()})
