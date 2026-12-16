"""Core data shapes in one place: error body, type names and the database tables."""

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Literal

from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import ARRAY, Boolean, ForeignKey, Integer, Numeric, Text, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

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


class Base(DeclarativeBase):
    pass


# The tables below mirror the migration in migrations/versions. The migration is the schema's
# source of truth; these classes only describe it to the code.


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    slug: Mapped[str] = mapped_column(Text, unique=True)
    name: Mapped[str] = mapped_column(Text)
    ticket_ttl_hours: Mapped[int] = mapped_column(Integer, server_default=text("24"))
    max_calls_per_run: Mapped[int] = mapped_column(Integer, server_default=text("50"))
    loop_threshold: Mapped[int] = mapped_column(Integer, server_default=text("3"))
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, server_default=text("60"))
    daily_usd_cap: Mapped[Decimal] = mapped_column(Numeric(12, 2), server_default=text("5.00"))
    audit_retention_days: Mapped[int] = mapped_column(Integer, server_default=text("365"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    email: Mapped[str] = mapped_column(Text)
    password_hash: Mapped[str | None] = mapped_column(Text)
    oidc_subject: Mapped[str | None] = mapped_column(Text)
    role: Mapped[str] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    prefix: Mapped[str] = mapped_column(Text, unique=True)
    key_hash: Mapped[str] = mapped_column(Text)
    label: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(Text)
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id")
    )
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column()
    revoked_at: Mapped[datetime | None] = mapped_column()
