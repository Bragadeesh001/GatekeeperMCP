"""API keys, local login, sessions, CSRF protection and role checks.

Agents authenticate with an API key. Reviewers sign in with a password and get a signed session
cookie plus a CSRF token that every state-changing request must send back.
"""

import hashlib
import hmac
import re
import secrets
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Annotated

import structlog
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeper import audit, db
from gatekeeper.models import (
    ApiError,
    ApiKey,
    ApiKeyCreate,
    ApiKeyCreated,
    ApiKeyOut,
    AuditEventIn,
    AuthenticatedKey,
    KeyKind,
    LoginIn,
    SessionUser,
    User,
)

KEY_PREFIX_BY_KIND = {"agent": "gka", "wire": "gkw", "data_plane": "gkd"}
KEY_PATTERN = re.compile(r"^(gk[awd])_([0-9a-f]{8})\.[A-Za-z0-9_-]{20,128}$")
KEY_PREFIX_HEX_BYTES = 4
KEY_SECRET_BYTES = 32
LAST_USED_UPDATE_SECONDS = 60
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
FORM_CONTENT_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data")
LOGIN_FAILED_MESSAGE = "The email, password or organization is wrong."

log = structlog.get_logger()
password_hasher = PasswordHasher()
# Checked when an account does not exist, so a missing account costs about the same time as a
# wrong password.
DUMMY_PASSWORD_HASH = password_hasher.hash("not-a-real-password")

router = APIRouter(prefix="/api/v1")


def current_request_id() -> str:
    return str(structlog.contextvars.get_contextvars().get("request_id", "no-request"))


def password_matches(stored_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(stored_hash, password)
    except VerificationError, InvalidHashError:
        return False


async def create_api_key(
    session: AsyncSession,
    organization_id: uuid.UUID,
    label: str,
    kind: KeyKind,
    scopes: Sequence[str],
    created_by: uuid.UUID | None,
) -> ApiKeyCreated:
    """Make a key and store only its hash. The plaintext key is returned here and nowhere else."""
    prefix = f"{KEY_PREFIX_BY_KIND[kind]}_{secrets.token_hex(KEY_PREFIX_HEX_BYTES)}"
    raw_key = f"{prefix}.{secrets.token_urlsafe(KEY_SECRET_BYTES)}"
    row = ApiKey(
        organization_id=organization_id,
        prefix=prefix,
        key_hash=hashlib.sha256(raw_key.encode("utf-8")).hexdigest(),
        label=label,
        kind=kind,
        scopes=list(scopes),
        created_by_user_id=created_by,
    )
    session.add(row)
    await session.flush()
    return ApiKeyCreated(id=row.id, prefix=prefix, key=raw_key)


async def authenticate_api_key(raw_key: str) -> AuthenticatedKey | None:
    """The key's organization and kind, or None for an unknown, malformed or revoked key."""
    match = KEY_PATTERN.match(raw_key)
    if match is None:
        return None
    prefix = f"{match.group(1)}_{match.group(2)}"

    async with db.system_session() as session:
        result = await session.execute(
            text("select * from gatekeeper_lookup_api_key(:prefix)"), {"prefix": prefix}
        )
        found = result.first()
    if found is None:
        return None

    sent_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(sent_hash, found.key_hash):
        return None

    if found.revoked_at is not None:
        # Only a caller who really holds the revoked key reaches this point, so the event is
        # trustworthy and cannot be filled with guesses.
        async with db.tenant_session(found.organization_id) as session:
            await audit.append(
                session,
                AuditEventIn(
                    organization_id=found.organization_id,
                    actor_type="agent",
                    actor_id=str(found.id),
                    action="auth.key_rejected",
                    target=prefix,
                    decision="deny",
                    request_id=current_request_id(),
                    metadata={"reason": "revoked"},
                ),
            )
        log.warning("revoked api key used", prefix=prefix)
        return None

    # Record use at most once a minute, so a busy agent does not write on every call.
    async with db.tenant_session(found.organization_id) as session:
        await session.execute(
            text(
                "update api_keys set last_used_at = now() where id = :id and "
                "(last_used_at is null or last_used_at < now() - :seconds * interval '1 second')"
            ),
            {"id": found.id, "seconds": LAST_USED_UPDATE_SECONDS},
        )
    return AuthenticatedKey(
        key_id=found.id,
        organization_id=found.organization_id,
        kind=found.kind,
        scopes=list(found.scopes),
    )


async def create_user(
    session: AsyncSession, organization_id: uuid.UUID, email: str, password: str, role: str
) -> uuid.UUID:
    user = User(
        organization_id=organization_id,
        email=email.lower(),
        password_hash=password_hasher.hash(password),
        role=role,
    )
    session.add(user)
    await session.flush()
    return user.id


async def login_local(login: LoginIn) -> SessionUser | None:
    """Check an organization slug, email and password. None means the sign-in failed."""
    async with db.system_session() as session:
        result = await session.execute(
            text("select gatekeeper_org_id_by_slug(:slug)"), {"slug": login.org_slug}
        )
        organization_id: uuid.UUID | None = result.scalar_one_or_none()
    if organization_id is None:
        password_matches(DUMMY_PASSWORD_HASH, login.password)
        return None

    async with db.tenant_session(organization_id) as session:
        user = (
            await session.scalars(select(User).where(User.email == login.email.lower()))
        ).first()
        if user is None or not user.active or user.password_hash is None:
            password_matches(DUMMY_PASSWORD_HASH, login.password)
            return None
        if not password_matches(user.password_hash, login.password):
            return None
        await audit.append(
            session,
            AuditEventIn(
                organization_id=organization_id,
                actor_type="user",
                actor_id=str(user.id),
                action="auth.login",
                target="session",
                decision="allow",
                request_id=current_request_id(),
            ),
        )
        log.info("user signed in", role=user.role)
        return SessionUser(user_id=user.id, organization_id=organization_id, role=user.role)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(KEY_SECRET_BYTES)


async def check_csrf(request: Request) -> None:
    """A state-changing request must send back the token the session was given at sign-in.

    The token comes in the X-CSRF-Token header, or in the csrf_token field of an HTML form.
    """
    sent = request.headers.get("X-CSRF-Token", "")
    content_type = request.headers.get("Content-Type", "")
    if not sent and content_type.startswith(FORM_CONTENT_TYPES):
        form = await request.form()
        sent = str(form.get("csrf_token", ""))
    expected = request.session.get("csrf_token", "")
    if not expected or not hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8")):
        raise ApiError(
            "csrf_failed",
            "Send the csrf_token from POST /api/v1/session in the X-CSRF-Token header.",
            403,
        )


async def require_user(request: Request) -> SessionUser:
    """The signed-in user, re-read from the database on every request so removals apply at once."""
    session_data = request.session
    if "user_id" not in session_data:
        raise ApiError("unauthenticated", "Sign in first with POST /api/v1/session.", 401)
    # The CSRF check comes before any role check, so `forbidden` always means a valid token.
    if request.method not in SAFE_METHODS:
        await check_csrf(request)

    organization_id = uuid.UUID(session_data["organization_id"])
    async with db.tenant_session(organization_id) as session:
        user = await session.get(User, uuid.UUID(session_data["user_id"]))
    if user is None or not user.active:
        request.session.clear()
        raise ApiError("unauthenticated", "Sign in first with POST /api/v1/session.", 401)
    return SessionUser(user_id=user.id, organization_id=organization_id, role=user.role)


def require_role(*roles: str) -> Callable[..., Awaitable[SessionUser]]:
    async def check_role(user: Annotated[SessionUser, Depends(require_user)]) -> SessionUser:
        if user.role not in roles:
            raise ApiError("forbidden", f"This needs one of these roles: {', '.join(roles)}.", 403)
        return user

    return check_role


@router.post("/session")
async def sign_in(login: LoginIn, request: Request) -> dict[str, str]:
    user = await login_local(login)
    if user is None:
        raise ApiError("unauthenticated", LOGIN_FAILED_MESSAGE, 401)
    csrf_token = new_csrf_token()
    # A fresh session on every sign-in, so nothing from an earlier session carries over.
    request.session.clear()
    request.session.update(
        {
            "user_id": str(user.user_id),
            "organization_id": str(user.organization_id),
            "role": user.role,
            "csrf_token": csrf_token,
        }
    )
    return {"user_id": str(user.user_id), "role": user.role, "csrf_token": csrf_token}


@router.delete("/session", status_code=204)
async def sign_out(
    request: Request, user: Annotated[SessionUser, Depends(require_user)]
) -> Response:
    request.session.clear()
    return Response(status_code=204)


@router.post("/api-keys", status_code=201)
async def create_key(
    body: ApiKeyCreate, user: Annotated[SessionUser, Depends(require_role("admin"))]
) -> ApiKeyCreated:
    async with db.tenant_session(user.organization_id) as session:
        created = await create_api_key(
            session, user.organization_id, body.label, body.kind, body.scopes, user.user_id
        )
        await audit.append(
            session,
            AuditEventIn(
                organization_id=user.organization_id,
                actor_type="user",
                actor_id=str(user.user_id),
                action="key.created",
                target=created.prefix,
                decision="allow",
                request_id=current_request_id(),
                metadata={"kind": body.kind, "label": body.label},
            ),
        )
    return created


@router.get("/api-keys")
async def list_keys(user: Annotated[SessionUser, Depends(require_user)]) -> list[ApiKeyOut]:
    async with db.tenant_session(user.organization_id) as session:
        rows = (await session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc()))).all()
    return [ApiKeyOut.model_validate(row) for row in rows]


@router.get("/api-keys/{key_id}")
async def get_key(
    key_id: uuid.UUID, user: Annotated[SessionUser, Depends(require_user)]
) -> ApiKeyOut:
    async with db.tenant_session(user.organization_id) as session:
        row = await session.get(ApiKey, key_id)
    if row is None:
        raise ApiError("not_found", "There is no API key with that id.", 404)
    return ApiKeyOut.model_validate(row)


@router.post("/api-keys/{key_id}/revoke")
async def revoke_key(
    key_id: uuid.UUID, user: Annotated[SessionUser, Depends(require_role("admin"))]
) -> ApiKeyOut:
    async with db.tenant_session(user.organization_id) as session:
        row = await session.get(ApiKey, key_id)
        if row is None:
            raise ApiError("not_found", "There is no API key with that id.", 404)
        if row.revoked_at is None:
            await session.execute(
                text("update api_keys set revoked_at = now() where id = :id"), {"id": key_id}
            )
            await session.refresh(row)
            await audit.append(
                session,
                AuditEventIn(
                    organization_id=user.organization_id,
                    actor_type="user",
                    actor_id=str(user.user_id),
                    action="key.revoked",
                    target=row.prefix,
                    decision="allow",
                    request_id=current_request_id(),
                ),
            )
    return ApiKeyOut.model_validate(row)
