"""The review UI: server-rendered pages where reviewers decide held calls and admins manage keys.

Every route calls logic that already exists (approvals, auth, audit, limits). This file only
reads data for a screen, or passes a form post on to that logic, and then renders ui.html.
"""

import re
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

import structlog
from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.routing import APIRoute
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError

from gatekeeper import approvals, audit, auth, db, limits
from gatekeeper.config import settings
from gatekeeper.models import (
    ApiError,
    ApiKey,
    ApiKeyCreate,
    ApprovalTicket,
    AuditEvent,
    LoginIn,
    Organization,
    SessionUser,
    ToolPolicy,
    Upstream,
    UsageEvent,
    User,
)

TEMPLATE_DIR = Path(__file__).parent / "templates"
QUEUE_LIMIT = 100
AUDIT_LIMIT = 100
USAGE_LIMIT = 100
MAX_LABEL_LENGTH = 100
MIN_PASSWORD_LENGTH = 12
SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 3600
SECONDS_PER_DAY = 86400
QUEUE_FILTERS = ("pending", "approved", "rejected", "expired", "executed", "all")
KEY_KINDS = ("agent", "wire", "data_plane")
RISKS = ("read", "write", "destructive")
ACTIONS = ("allow", "hold", "deny")
ROLES = ("admin", "reviewer", "read_only")
SCOPE_PATTERN = re.compile(r"^[a-z_]+:[a-z_]+$")
VERDICT_BY_ACTION: dict[str, Literal["approved", "rejected"]] = {
    "approve": "approved",
    "reject": "rejected",
}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}

log = structlog.get_logger()
templates = Jinja2Templates(directory=TEMPLATE_DIR)


def age_text(moment: datetime) -> str:
    """How long ago, in one short unit: 40s, 5m, 3h or 2d."""
    seconds = int((datetime.now(UTC) - moment).total_seconds())
    if seconds < SECONDS_PER_MINUTE:
        return f"{max(seconds, 0)}s"
    if seconds < SECONDS_PER_HOUR:
        return f"{seconds // SECONDS_PER_MINUTE}m"
    if seconds < SECONDS_PER_DAY:
        return f"{seconds // SECONDS_PER_HOUR}h"
    return f"{seconds // SECONDS_PER_DAY}d"


templates.env.filters["age"] = age_text


async def render(
    request: Request,
    screen: str,
    user: SessionUser | None,
    status_code: int = 200,
    **context: object,
) -> Response:
    """Draw one screen of ui.html. `partial` in the context draws only a fragment for HTMX."""
    organization_name = ""
    if user is not None:
        async with db.tenant_session(user.organization_id) as session:
            organization = await session.get(Organization, user.organization_id)
        if organization is not None:
            organization_name = organization.name
    page = {
        "screen": screen,
        "user": user,
        "organization_name": organization_name,
        "csrf_token": request.session.get("csrf_token", ""),
        "oidc_enabled": settings.oidc_enabled,
        "partial": "",
        **context,
    }
    return templates.TemplateResponse(request, "ui.html", page, status_code=status_code)


async def error_response_for(request: Request, error: ApiError) -> Response:
    if error.code == "unauthenticated":
        return RedirectResponse("/ui/login", status_code=303)
    if request.headers.get("HX-Request"):
        # HTMX shows this text in the #status line and leaves the row where it is.
        headers = {"HX-Retarget": "#status", "HX-Reswap": "innerHTML"}
        message = f"Decision failed: {error.message}"
        return HTMLResponse(message, status_code=error.status, headers=headers)
    return await render(request, "error", None, status_code=error.status, message=error.message)


class UiRoute(APIRoute):
    """Adds the security headers to every UI response and shows API errors as pages."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original_handler = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                response = await original_handler(request)
            except ApiError as error:
                response = await error_response_for(request, error)
            for name, value in SECURITY_HEADERS.items():
                response.headers[name] = value
            return response

        return handler


router = APIRouter(prefix="/ui", route_class=UiRoute)

require_viewer = Depends(auth.require_user)
require_reviewer = Depends(auth.require_role("admin", "reviewer"))
require_admin = Depends(auth.require_role("admin"))
Viewer = Annotated[SessionUser, require_viewer]
Reviewer = Annotated[SessionUser, require_reviewer]
Admin = Annotated[SessionUser, require_admin]


@router.get("")
async def ui_home(user: Viewer) -> Response:
    return RedirectResponse("/ui/queue", status_code=303)


@router.get("/login")
async def login_page(request: Request) -> Response:
    return await render(request, "login", None)


@router.post("/login")
async def login(
    request: Request,
    org_slug: Annotated[str, Form()],
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
) -> Response:
    # No session or token exists before sign-in, so this is the one post without a CSRF check.
    try:
        await auth.sign_in(LoginIn(org_slug=org_slug, email=email, password=password), request)
    except ApiError as error:
        return await render(
            request, "login", None, status_code=error.status, error=error.message, org_slug=org_slug
        )
    return RedirectResponse("/ui/queue", status_code=303)


@router.post("/logout")
async def logout(request: Request, user: Viewer) -> Response:
    request.session.clear()
    return RedirectResponse("/ui/login", status_code=303)


@router.get("/queue")
async def queue(
    request: Request, user: Viewer, q: str = "", status: str = "pending", selected: int = -1
) -> Response:
    if status not in QUEUE_FILTERS:
        status = "pending"
    query = select(ApprovalTicket)
    if status != "all":
        query = query.where(ApprovalTicket.status == status)
    if q:
        query = query.where(
            ApprovalTicket.tool.icontains(q, autoescape=True)
            | ApprovalTicket.upstream.icontains(q, autoescape=True)
            | ApprovalTicket.summary.icontains(q, autoescape=True)
        )
    # Pending tickets first, then the newest.
    query = query.order_by(
        (ApprovalTicket.status != "pending").asc(), ApprovalTicket.created_at.desc()
    ).limit(QUEUE_LIMIT)
    async with db.tenant_session(user.organization_id) as session:
        tickets = list((await session.scalars(query)).all())

    queue_url = "/ui/queue?" + urlencode({"q": q, "status": status})
    # Only the 10 second poll sends this header, and it wants just the table back.
    partial = "table" if request.headers.get("HX-Request") else ""
    return await render(
        request,
        "queue",
        user,
        partial=partial,
        tickets=tickets,
        q=q,
        view=status,
        filters=QUEUE_FILTERS,
        selected=selected,
        queue_url=queue_url,
        can_decide=user.role in ("admin", "reviewer"),
    )


@router.get("/tickets/{ticket_id}")
async def ticket_detail(request: Request, ticket_id: uuid.UUID, user: Viewer) -> Response:
    async with db.tenant_session(user.organization_id) as session:
        ticket = await session.get(ApprovalTicket, ticket_id)
        if ticket is None:
            raise ApiError("not_found", "Ticket not found.", 404)
        requester = await session.get(ApiKey, ticket.requested_by_key_id)
        history = (
            await session.scalars(
                select(AuditEvent)
                .where(
                    text("audit_events.metadata ->> 'ticket_id' = :ticket_id").bindparams(
                        ticket_id=str(ticket_id)
                    )
                )
                .order_by(AuditEvent.seq)
            )
        ).all()
    return await render(
        request,
        "ticket",
        user,
        ticket=ticket,
        requester=requester,
        history=history,
        can_decide=user.role in ("admin", "reviewer"),
    )


@router.post("/tickets/{ticket_id}/{action}")
async def decide_ticket(
    request: Request,
    ticket_id: uuid.UUID,
    action: Literal["approve", "reject"],
    user: Reviewer,
    view: Annotated[str, Form()] = "pending",
) -> Response:
    verdict = VERDICT_BY_ACTION[action]
    async with db.tenant_session(user.organization_id) as session:
        ticket = await approvals.decide_ticket(
            session, ticket_id, user, verdict, request.state.request_id
        )
    if not request.headers.get("HX-Request"):
        return RedirectResponse("/ui/queue", status_code=303)
    # The row stays only if the filter the reviewer is looking at still includes it.
    return await render(
        request,
        "queue",
        user,
        partial="row",
        ticket=ticket,
        view=view,
        show_row=view in ("all", ticket.status),
        message=f"Ticket {ticket.status}.",
        can_decide=True,
        selected=-1,
    )


@router.get("/audit")
async def audit_page(request: Request, user: Viewer) -> Response:
    async with db.tenant_session(user.organization_id) as session:
        events = (
            await session.scalars(
                select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(AUDIT_LIMIT)
            )
        ).all()
        chain = await audit.verify_chain(session, user.organization_id)
    return await render(request, "audit", user, events=events, chain=chain)


async def render_keys(
    request: Request,
    user: SessionUser,
    status_code: int = 200,
    error: str = "",
    new_key: str = "",
) -> Response:
    async with db.tenant_session(user.organization_id) as session:
        keys = (await session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc()))).all()
    return await render(
        request,
        "keys",
        user,
        status_code=status_code,
        keys=keys,
        kinds=KEY_KINDS,
        error=error,
        new_key=new_key,
    )


@router.get("/keys")
async def keys_page(request: Request, user: Viewer) -> Response:
    return await render_keys(request, user)


@router.post("/keys")
async def create_key(
    request: Request,
    user: Admin,
    label: Annotated[str, Form()],
    kind: Annotated[str, Form()],
    scopes: Annotated[str, Form()] = "",
) -> Response:
    label = label.strip()
    scope_list = [scope.strip() for scope in scopes.split(",") if scope.strip()]
    if not label or len(label) > MAX_LABEL_LENGTH:
        return await render_keys(
            request, user, 422, f"The label must be 1 to {MAX_LABEL_LENGTH} characters."
        )
    if kind not in KEY_KINDS:
        return await render_keys(request, user, 422, "Choose a kind of key.")
    if not all(SCOPE_PATTERN.match(scope) for scope in scope_list):
        return await render_keys(request, user, 422, "Scopes look like wire:read, comma separated.")
    created = await auth.create_key(
        ApiKeyCreate.model_validate({"label": label, "kind": kind, "scopes": scope_list}), user
    )
    # The key is shown on this page and nowhere else, so this is a page and not a redirect.
    return await render_keys(request, user, 201, new_key=created.key)


@router.post("/keys/{key_id}/revoke")
async def revoke_key(key_id: uuid.UUID, user: Admin) -> Response:
    await auth.revoke_key(key_id, user)
    return RedirectResponse("/ui/keys", status_code=303)


async def render_policies(
    request: Request, user: SessionUser, status_code: int = 200, error: str = ""
) -> Response:
    async with db.tenant_session(user.organization_id) as session:
        upstreams = (await session.scalars(select(Upstream).order_by(Upstream.name))).all()
        policies = (
            await session.scalars(select(ToolPolicy).order_by(ToolPolicy.tool_pattern))
        ).all()
    policies_by_upstream: dict[uuid.UUID, list[ToolPolicy]] = {}
    for policy in policies:
        policies_by_upstream.setdefault(policy.upstream_id, []).append(policy)
    return await render(
        request,
        "policies",
        user,
        status_code=status_code,
        upstreams=upstreams,
        policies_by_upstream=policies_by_upstream,
        risks=RISKS,
        actions=ACTIONS,
        error=error,
    )


@router.get("/policies")
async def policies_page(request: Request, user: Viewer) -> Response:
    return await render_policies(request, user)


@router.post("/policies")
async def add_policy(
    request: Request,
    user: Admin,
    upstream_id: Annotated[uuid.UUID, Form()],
    tool_pattern: Annotated[str, Form()],
    risk: Annotated[str, Form()],
    action: Annotated[str, Form()],
) -> Response:
    tool_pattern = tool_pattern.strip()
    if not tool_pattern or risk not in RISKS or action not in ACTIONS:
        return await render_policies(
            request, user, 422, "Give a tool pattern, a risk and an action."
        )
    try:
        async with db.tenant_session(user.organization_id) as session:
            upstream = await session.get(Upstream, upstream_id)
            if upstream is None:
                return await render_policies(request, user, 404, "That upstream was not found.")
            session.add(
                ToolPolicy(
                    organization_id=user.organization_id,
                    upstream_id=upstream_id,
                    tool_pattern=tool_pattern,
                    risk=risk,
                    action=action,
                )
            )
    except IntegrityError as exc:
        log.error("policy was not added", error=str(exc.orig))
        return await render_policies(
            request, user, 409, "A policy with that pattern already exists for this upstream."
        )
    return RedirectResponse("/ui/policies", status_code=303)


@router.post("/policies/{policy_id}/delete")
async def delete_policy(policy_id: uuid.UUID, user: Admin) -> Response:
    async with db.tenant_session(user.organization_id) as session:
        result = await session.execute(delete(ToolPolicy).where(ToolPolicy.id == policy_id))
    if result.rowcount == 0:  # type: ignore[attr-defined]
        raise ApiError("not_found", "Policy not found.", 404)
    return RedirectResponse("/ui/policies", status_code=303)


@router.get("/usage")
async def usage_page(request: Request, user: Viewer) -> Response:
    today = datetime.now(UTC).date()
    spent_micro = await limits.read_spend(user.organization_id, today)
    async with db.tenant_session(user.organization_id) as session:
        organization = await session.get(Organization, user.organization_id)
        events = (
            await session.scalars(
                select(UsageEvent).order_by(UsageEvent.created_at.desc()).limit(USAGE_LIMIT)
            )
        ).all()
    cap = organization.daily_usd_cap if organization is not None else Decimal(0)
    spent = Decimal(spent_micro) / limits.MICRO_USD_PER_USD
    return await render(
        request,
        "usage",
        user,
        events=events,
        spent=f"{spent:.4f}",
        cap=f"{cap:.2f}",
        day=today.isoformat(),
    )


async def render_users(
    request: Request, user: SessionUser, status_code: int = 200, error: str = ""
) -> Response:
    async with db.tenant_session(user.organization_id) as session:
        users = (await session.scalars(select(User).order_by(User.email))).all()
    return await render(
        request, "users", user, status_code=status_code, users=users, roles=ROLES, error=error
    )


@router.get("/users")
async def users_page(request: Request, user: Admin) -> Response:
    return await render_users(request, user)


@router.post("/users")
async def add_user(
    request: Request,
    user: Admin,
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
    role: Annotated[str, Form()],
) -> Response:
    email = email.strip().lower()
    if "@" not in email or role not in ROLES:
        return await render_users(request, user, 422, "Give an email address and a role.")
    if len(password) < MIN_PASSWORD_LENGTH:
        return await render_users(
            request, user, 422, f"The password needs at least {MIN_PASSWORD_LENGTH} characters."
        )
    try:
        async with db.tenant_session(user.organization_id) as session:
            await auth.create_user(session, user.organization_id, email, password, role)
    except IntegrityError as exc:
        log.error("user was not added", error=str(exc.orig))
        return await render_users(request, user, 409, "A user with that email already exists.")
    return RedirectResponse("/ui/users", status_code=303)


@router.post("/users/{user_id}/update")
async def update_user(
    request: Request,
    user_id: uuid.UUID,
    user: Admin,
    role: Annotated[str, Form()],
    active: Annotated[str, Form()] = "",
    new_password: Annotated[str, Form()] = "",
) -> Response:
    is_active = active == "on"
    if role not in ROLES:
        return await render_users(request, user, 422, "Choose a role.")
    if user_id == user.user_id and (role != "admin" or not is_active):
        return await render_users(
            request, user, 409, "You cannot remove your own admin access or deactivate yourself."
        )
    if new_password and len(new_password) < MIN_PASSWORD_LENGTH:
        return await render_users(
            request, user, 422, f"The password needs at least {MIN_PASSWORD_LENGTH} characters."
        )
    async with db.tenant_session(user.organization_id) as session:
        target = await session.get(User, user_id)
        if target is None:
            raise ApiError("not_found", "User not found.", 404)
        target.role = role
        target.active = is_active
        if new_password:
            target.password_hash = auth.password_hasher.hash(new_password)
    return RedirectResponse("/ui/users", status_code=303)
