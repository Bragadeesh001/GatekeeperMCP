"""Core data shapes in one place: error body, type names and the database tables."""

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal

from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ARRAY, BigInteger, Boolean, ForeignKey, Integer, Numeric, Text, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

Door = Literal["mcp", "llm", "rest", "wire"]
Risk = Literal["read", "write", "destructive"]
Action = Literal["allow", "hold", "deny"]
Role = Literal["admin", "reviewer", "read_only"]
ActorType = Literal["agent", "user", "system", "data_plane"]
KeyKind = Literal["agent", "wire", "data_plane"]
TicketStatus = Literal["pending", "approved", "rejected", "expired", "executed"]
SqlVerdictKind = Literal["read", "write", "control", "unsupported"]
SqlVerdict = tuple[SqlVerdictKind, str]  # the verdict and a short reason
DecisionReason = Literal[
    "allowed",
    "approved",
    "approval_required",
    "invalid_api_key",
    "wrong_key_kind",
    "tool_denied",
    "rate_limited",
    "step_limit",
    "loop_detected",
    "spend_cap",
    "scrub_failed",
    "control_plane_unavailable",
]


class ErrorBody(BaseModel):
    code: str
    message: str
    request_id: str


class ApiError(Exception):
    """Raised by routes and dependencies; main.py turns it into error_response."""

    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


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


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    seq: Mapped[int] = mapped_column(BigInteger)
    occurred_at: Mapped[datetime] = mapped_column()
    actor_type: Mapped[str] = mapped_column(Text)
    actor_id: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)
    door: Mapped[str | None] = mapped_column(Text)
    target: Mapped[str] = mapped_column(Text)
    decision: Mapped[str | None] = mapped_column(Text)
    request_id: Mapped[str] = mapped_column(Text)
    # The column is called "metadata", but that name is reserved on SQLAlchemy models.
    event_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB)
    prev_hash: Mapped[str] = mapped_column(Text)
    hash: Mapped[str] = mapped_column(Text)


class AuditEventIn(BaseModel):
    """What a caller supplies. The sequence number, time and hashes are set by audit.append."""

    organization_id: uuid.UUID
    actor_type: ActorType
    actor_id: str
    action: str
    door: Door | None = None
    target: str
    decision: str | None = None
    request_id: str
    metadata: dict[str, Any] = {}


class ChainResult(BaseModel):
    ok: bool
    checked: int
    broken_seq: int | None = None


class ApiKeyCreate(BaseModel):
    label: str = Field(min_length=1, max_length=100)
    kind: KeyKind
    scopes: list[str] = []


class ApiKeyCreated(BaseModel):
    """Returned once, at creation. `key` is the only time the plaintext key is ever shown."""

    id: uuid.UUID
    prefix: str
    key: str


class ApiKeyOut(BaseModel):
    """Key metadata for listings. Never contains the key or its hash."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    prefix: str
    label: str
    kind: KeyKind
    scopes: list[str]
    created_by_user_id: uuid.UUID | None
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class AuthenticatedKey(BaseModel):
    key_id: uuid.UUID
    organization_id: uuid.UUID
    kind: KeyKind
    scopes: list[str]


class LoginIn(BaseModel):
    org_slug: str
    email: str
    password: str


class SessionUser(BaseModel):
    user_id: uuid.UUID
    organization_id: uuid.UUID
    role: Role


class Upstream(Base):
    __tablename__ = "upstreams"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    name: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(Text)
    endpoint: Mapped[str] = mapped_column(Text)
    credential_env: Mapped[str | None] = mapped_column(Text)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ToolInventory(Base):
    __tablename__ = "tool_inventory"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    upstream_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("upstreams.id"))
    tool_name: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text, server_default=text("''"))
    annotations: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    definition_hash: Mapped[str] = mapped_column(Text)
    reviewed_hash: Mapped[str | None] = mapped_column(Text)
    missing: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ToolPolicy(Base):
    __tablename__ = "tool_policies"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    upstream_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("upstreams.id"))
    tool_pattern: Mapped[str] = mapped_column(Text)
    risk: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)
    argument_rules: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ApprovalTicket(Base):
    __tablename__ = "approval_tickets"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    door: Mapped[str] = mapped_column(Text)
    upstream: Mapped[str] = mapped_column(Text)
    tool: Mapped[str] = mapped_column(Text)
    scrubbed_arguments: Mapped[dict[str, Any]] = mapped_column(JSONB)
    args_hash: Mapped[str] = mapped_column(Text)
    summary: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, server_default=text("'pending'"))
    requested_by_key_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_keys.id")
    )
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id")
    )
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id")
    )
    decided_at: Mapped[datetime | None] = mapped_column()
    executed_at: Mapped[datetime | None] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class UsageEvent(Base):
    __tablename__ = "usage_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id")
    )
    api_key_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("api_keys.id"))
    model: Mapped[str] = mapped_column(Text)
    input_tokens: Mapped[int] = mapped_column(Integer)
    output_tokens: Mapped[int] = mapped_column(Integer)
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6))
    estimated: Mapped[bool] = mapped_column(Boolean)
    request_id: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class TicketOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    door: Door
    upstream: str
    tool: str
    scrubbed_arguments: dict[str, Any]
    args_hash: str
    summary: str
    status: TicketStatus
    requested_by_key_id: uuid.UUID
    requested_by_user_id: uuid.UUID | None
    decided_by_user_id: uuid.UUID | None
    decided_at: datetime | None
    executed_at: datetime | None
    expires_at: datetime
    created_at: datetime


class TicketPage(BaseModel):
    items: list[TicketOut]
    next_cursor: str | None


class PolicyResult(BaseModel):
    risk: Risk
    action: Action
    argument_rules: dict[str, Any] = {}
    matched_pattern: str | None = None


class Decision(BaseModel):
    """The answer every door gets from pipeline.decide."""

    action: Action
    reason: DecisionReason
    risk: Risk
    http_status: int
    organization_id: uuid.UUID | None = None
    api_key_id: uuid.UUID | None = None
    ticket_id: uuid.UUID | None = None
    args_hash: str
    scrubbed_arguments: dict[str, Any] = {}
