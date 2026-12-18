"""The review UI: server-rendered pages where reviewers decide held calls and admins manage keys.

Every route calls logic that already exists (approvals, auth, audit, limits). This file only
reads data for a screen, or passes a form post on to that logic, and then renders ui.html.
"""

import asyncio
import glob
import hashlib
import ipaddress
import json
import re
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlencode, urlparse

import structlog
from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.routing import APIRoute
from fastapi.templating import Jinja2Templates
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeper import approvals, audit, auth, db, door_mcp, limits, policy
from gatekeeper.config import settings
from gatekeeper.models import (
    ApiError,
    ApiKey,
    ApiKeyCreate,
    ApprovalTicket,
    AuditEvent,
    AuditEventIn,
    LoginIn,
    Organization,
    SessionUser,
    ToolInventory,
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
UPSTREAM_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
CREDENTIAL_ENV_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*$")
ENDPOINT_SCHEMES = ("http", "https")
MAX_IMPORT_SERVERS = 50
MAX_IMPORT_CHARACTERS = 50000
# Tools that need a person to look come first on the policies page.
TOOL_STATE_ORDER = {"unreviewed": 0, "changed": 1, "covered": 2, "missing": 3}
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
    # Formatted here, not with Jinja's tojson, which would show <EMAIL_1> as \u003cEMAIL_1\u003e.
    arguments_json = json.dumps(ticket.scrubbed_arguments, indent=2, ensure_ascii=False)
    return await render(
        request,
        "ticket",
        user,
        ticket=ticket,
        arguments_json=arguments_json,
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


def definition_hash(tool: dict[str, Any]) -> str:
    """One hash over what a tool says about itself, so a silent change can be noticed."""
    parts = {
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    text_form = json.dumps(parts, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text_form.encode("utf-8")).hexdigest()


def suggest_policy(annotations: dict[str, Any]) -> tuple[str, str]:
    """A suggestion from the tool server's own hints. It is only pre-filled, never applied."""
    if annotations.get("readOnlyHint") is True:
        return "read", "allow"
    if annotations.get("destructiveHint") is True:
        return "destructive", "hold"
    return "write", "hold"


async def record(
    session: AsyncSession, user: SessionUser, action: str, target: str, metadata: dict[str, Any]
) -> None:
    """Add an audit event for an admin change, in the same transaction as the change."""
    await audit.append(
        session,
        AuditEventIn(
            organization_id=user.organization_id,
            actor_type="user",
            actor_id=str(user.user_id),
            action=action,
            target=target,
            decision="allow",
            request_id=auth.current_request_id(),
            metadata=metadata,
        ),
    )


async def check_endpoint(url: str) -> str:
    """An empty string if the URL is fine to call from the gateway, else the reason it is not."""
    parsed = urlparse(url)
    if parsed.scheme not in ENDPOINT_SCHEMES or not parsed.hostname:
        return "The endpoint must be an http or https URL."
    if parsed.username or parsed.password:
        return "Do not put a password in the URL. Name an environment variable for the credential."
    if settings.upstream_allow_private_hosts:
        return ""
    try:
        found = await asyncio.get_running_loop().getaddrinfo(parsed.hostname, parsed.port or 443)
    except OSError as exc:
        log.error("upstream host did not resolve", error=str(exc))
        return "That host name could not be resolved."
    for entry in found:
        address = ipaddress.ip_address(entry[4][0])
        if (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_multicast
            or address.is_unspecified
        ):
            return "That address is on a private or local network, which is not allowed."
    return ""


async def discover_tools(user: SessionUser, upstream_id: uuid.UUID) -> str:
    """Ask the upstream for its tools and store them. Returns a sentence about what happened."""
    async with db.tenant_session(user.organization_id) as session:
        upstream = await session.get(Upstream, upstream_id)
    if upstream is None:
        raise ApiError("not_found", "Upstream not found.", 404)
    try:
        tools = await door_mcp.tools_of(upstream, use_cache=False)
    except door_mcp.UPSTREAM_ERRORS as exc:
        log.error("tool discovery failed", upstream=upstream.name, error_type=type(exc).__name__)
        return f"{upstream.name} could not be reached. The last known tools are shown."

    added = 0
    changed = 0
    removed = 0
    async with db.tenant_session(user.organization_id) as session:
        rows = (
            await session.scalars(
                select(ToolInventory).where(ToolInventory.upstream_id == upstream_id)
            )
        ).all()
        known = {row.tool_name: row for row in rows}
        seen: set[str] = set()
        now = datetime.now(UTC)
        for tool in tools:
            name = tool["name"]
            seen.add(name)
            new_hash = definition_hash(tool)
            row = known.get(name)
            if row is None:
                session.add(
                    ToolInventory(
                        organization_id=user.organization_id,
                        upstream_id=upstream_id,
                        tool_name=name,
                        description=tool.get("description", ""),
                        annotations=tool.get("annotations", {}),
                        definition_hash=new_hash,
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                )
                added += 1
                continue
            if row.definition_hash != new_hash:
                changed += 1
            row.description = tool.get("description", "")
            row.annotations = tool.get("annotations", {})
            row.definition_hash = new_hash
            row.missing = False
            row.last_seen_at = now
        for name, row in known.items():
            if name not in seen and not row.missing:
                row.missing = True
                removed += 1
        counts = {"tools": len(tools), "added": added, "changed": changed, "missing": removed}
        await record(session, user, "upstream.refreshed", upstream.name, counts)
    log.info("tools discovered", upstream=upstream.name, tools=len(tools))
    return (
        f"{upstream.name}: {len(tools)} tools found, {added} new, {changed} changed, "
        f"{removed} no longer offered."
    )


async def render_policies(
    request: Request,
    user: SessionUser,
    status_code: int = 200,
    error: str = "",
    notice: str = "",
    import_text: str = "",
    import_entries: list[dict[str, str]] | None = None,
) -> Response:
    async with db.tenant_session(user.organization_id) as session:
        upstreams = (await session.scalars(select(Upstream).order_by(Upstream.name))).all()
        policies = (
            await session.scalars(select(ToolPolicy).order_by(ToolPolicy.tool_pattern))
        ).all()
        inventory = (
            await session.scalars(select(ToolInventory).order_by(ToolInventory.tool_name))
        ).all()
    policies_by_upstream: dict[uuid.UUID, list[ToolPolicy]] = {}
    for policy_row in policies:
        policies_by_upstream.setdefault(policy_row.upstream_id, []).append(policy_row)

    tools_by_upstream: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for tool in inventory:
        result = policy.evaluate(
            policies_by_upstream.get(tool.upstream_id, []), tool.tool_name, None
        )
        if tool.missing:
            state = "missing"
        elif tool.reviewed_hash is not None and tool.reviewed_hash != tool.definition_hash:
            state = "changed"
        elif result.matched_pattern is None:
            state = "unreviewed"
        else:
            state = "covered"
        if result.matched_pattern is None:
            risk, action = suggest_policy(tool.annotations)
        else:
            risk, action = result.risk, result.action
        tools_by_upstream.setdefault(tool.upstream_id, []).append(
            {
                "row": tool,
                "state": state,
                "matched": result.matched_pattern or "",
                "risk": risk,
                "action": action,
            }
        )
    for tool_rows in tools_by_upstream.values():
        tool_rows.sort(key=lambda item: (TOOL_STATE_ORDER[item["state"]], item["row"].tool_name))

    return await render(
        request,
        "policies",
        user,
        status_code=status_code,
        upstreams=upstreams,
        policies_by_upstream=policies_by_upstream,
        tools_by_upstream=tools_by_upstream,
        risks=RISKS,
        actions=ACTIONS,
        error=error,
        notice=notice,
        import_text=import_text,
        import_entries=import_entries or [],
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
            await record(
                session,
                user,
                "policy.created",
                f"{upstream.name}.{tool_pattern}",
                {"risk": risk, "action": action},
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
        found = await session.get(ToolPolicy, policy_id)
        if found is None:
            raise ApiError("not_found", "Policy not found.", 404)
        upstream = await session.get(Upstream, found.upstream_id)
        target = f"{upstream.name if upstream else 'unknown'}.{found.tool_pattern}"
        await session.delete(found)
        await record(session, user, "policy.deleted", target, {})
    return RedirectResponse("/ui/policies", status_code=303)


@router.post("/policies/tools/{tool_id}")
async def set_tool_policy(
    request: Request,
    tool_id: uuid.UUID,
    user: Admin,
    risk: Annotated[str, Form()],
    action: Annotated[str, Form()],
) -> Response:
    """Confirm a policy for one discovered tool, by its exact name."""
    if risk not in RISKS or action not in ACTIONS:
        return await render_policies(request, user, 422, "Choose a risk and an action.")
    async with db.tenant_session(user.organization_id) as session:
        tool = await session.get(ToolInventory, tool_id)
        if tool is None:
            raise ApiError("not_found", "Tool not found.", 404)
        upstream = await session.get(Upstream, tool.upstream_id)
        if upstream is None:
            raise ApiError("not_found", "Upstream not found.", 404)
        pattern = glob.escape(tool.tool_name)
        existing = await session.scalar(
            select(ToolPolicy).where(
                ToolPolicy.upstream_id == tool.upstream_id, ToolPolicy.tool_pattern == pattern
            )
        )
        if existing is None:
            session.add(
                ToolPolicy(
                    organization_id=user.organization_id,
                    upstream_id=tool.upstream_id,
                    tool_pattern=pattern,
                    risk=risk,
                    action=action,
                )
            )
            event = "policy.created"
        else:
            existing.risk = risk
            existing.action = action
            event = "policy.updated"
        tool.reviewed_hash = tool.definition_hash
        await record(
            session,
            user,
            event,
            f"{upstream.name}.{tool.tool_name}",
            {"risk": risk, "action": action},
        )
    return RedirectResponse("/ui/policies", status_code=303)


@router.post("/policies/upstreams")
async def add_upstream(
    request: Request,
    user: Admin,
    name: Annotated[str, Form()],
    endpoint: Annotated[str, Form()],
    credential_env: Annotated[str, Form()] = "",
) -> Response:
    name = name.strip()
    endpoint = endpoint.strip()
    credential_env = credential_env.strip()
    if not UPSTREAM_NAME_PATTERN.match(name):
        return await render_policies(
            request,
            user,
            422,
            "The name uses lowercase letters, digits, - and _, and starts with a letter.",
        )
    if credential_env and not CREDENTIAL_ENV_PATTERN.match(credential_env):
        return await render_policies(
            request,
            user,
            422,
            "The credential variable is a name like GITHUB_TOKEN, not the secret.",
        )
    problem = await check_endpoint(endpoint)
    if problem:
        return await render_policies(request, user, 422, problem)
    try:
        async with db.tenant_session(user.organization_id) as session:
            upstream = Upstream(
                organization_id=user.organization_id,
                name=name,
                kind="mcp",
                endpoint=endpoint,
                credential_env=credential_env or None,
                config={"transport": "http"},
            )
            session.add(upstream)
            await session.flush()
            upstream_id = upstream.id
            await record(
                session, user, "upstream.added", name, {"host": urlparse(endpoint).hostname}
            )
    except IntegrityError as exc:
        log.error("upstream was not added", error=str(exc.orig))
        return await render_policies(request, user, 409, "An upstream with that name exists.")
    notice = await discover_tools(user, upstream_id)
    return await render_policies(request, user, 201, notice=notice)


@router.post("/policies/upstreams/{upstream_id}/refresh")
async def refresh_upstream(request: Request, upstream_id: uuid.UUID, user: Admin) -> Response:
    notice = await discover_tools(user, upstream_id)
    return await render_policies(request, user, notice=notice)


async def read_import(config_text: str, existing_names: set[str]) -> list[dict[str, str]]:
    """Turn a pasted mcpServers block into one entry per server: ok, or refused with a reason."""
    try:
        data = json.loads(config_text)
    except ValueError:
        raise ApiError("invalid_request", "That is not valid JSON.", 422) from None
    servers = data.get("mcpServers", data) if isinstance(data, dict) else None
    if not isinstance(servers, dict) or not servers:
        raise ApiError("invalid_request", "Paste an object with an mcpServers section.", 422)

    entries: list[dict[str, str]] = []
    used: set[str] = set(existing_names)
    for raw_name, spec in list(servers.items())[:MAX_IMPORT_SERVERS]:
        name = re.sub(r"[^a-z0-9_-]", "_", str(raw_name).lower())
        entry = {"name": name, "url": "", "status": "refused", "reason": "", "note": ""}
        entries.append(entry)
        if not isinstance(spec, dict):
            entry["reason"] = "The entry is not an object."
        elif "command" in spec:
            entry["reason"] = "It launches a local command. Only URL servers are supported."
        elif not (spec.get("url") or spec.get("serverUrl")):
            entry["reason"] = "It has no url."
        elif not UPSTREAM_NAME_PATTERN.match(name):
            entry["reason"] = "The name is not allowed."
        elif name in used:
            entry["reason"] = "That name is already registered."
        else:
            entry["url"] = str(spec.get("url") or spec.get("serverUrl"))
            entry["reason"] = await check_endpoint(entry["url"])
            if not entry["reason"]:
                entry["status"] = "ok"
                used.add(name)
        headers = spec.get("headers") if isinstance(spec, dict) else None
        if isinstance(headers, dict) and headers:
            entry["note"] = (
                "Headers were not stored: " + ", ".join(sorted(str(key) for key in headers)) + ". "
                "Put the secret in .env and name its variable below."
            )
    return entries


@router.post("/policies/import")
async def import_config(
    request: Request,
    user: Admin,
    config_text: Annotated[str, Form()],
    confirm: Annotated[str, Form()] = "",
) -> Response:
    if len(config_text) > MAX_IMPORT_CHARACTERS:
        return await render_policies(request, user, 422, "That config is too large.")
    async with db.tenant_session(user.organization_id) as session:
        existing = set((await session.scalars(select(Upstream.name))).all())
    try:
        entries = await read_import(config_text, existing)
    except ApiError as error:
        return await render_policies(request, user, error.status, error.message)
    if confirm != "yes":
        return await render_policies(request, user, import_text=config_text, import_entries=entries)

    form = await request.form()
    notices: list[str] = []
    for entry in entries:
        if entry["status"] != "ok":
            notices.append(f"{entry['name']}: skipped. {entry['reason']}")
            continue
        credential_env = str(form.get(f"credential_env__{entry['name']}", "")).strip()
        if credential_env and not CREDENTIAL_ENV_PATTERN.match(credential_env):
            notices.append(
                f"{entry['name']}: skipped. The credential variable is not a valid name."
            )
            continue
        async with db.tenant_session(user.organization_id) as session:
            upstream = Upstream(
                organization_id=user.organization_id,
                name=entry["name"],
                kind="mcp",
                endpoint=entry["url"],
                credential_env=credential_env or None,
                config={"transport": "http"},
            )
            session.add(upstream)
            await session.flush()
            upstream_id = upstream.id
            await record(
                session,
                user,
                "upstream.added",
                entry["name"],
                {"host": urlparse(entry["url"]).hostname, "source": "config import"},
            )
        notices.append(await discover_tools(user, upstream_id))
    return await render_policies(request, user, notice=" ".join(notices))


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
            await record(session, user, "user.created", email, {"role": role})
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
        await record(
            session,
            user,
            "user.updated",
            target.email,
            {"role": role, "active": is_active, "password_reset": bool(new_password)},
        )
    return RedirectResponse("/ui/users", status_code=303)
