"""Approval tickets: a held call waits here until a reviewer decides, then runs exactly once.

This file is the only place that changes approval_tickets.status. Every change is a conditional
UPDATE ... WHERE status = <the status we expect>, so two racing callers cannot both win.
"""

import asyncio
import base64
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

import structlog
from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select, text, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeper import audit, auth, db
from gatekeeper.models import (
    ApiError,
    ApprovalTicket,
    AuditEventIn,
    Door,
    SessionUser,
    TicketOut,
    TicketPage,
    TicketStatus,
)

APPROVAL_POLL_SECONDS = 0.5
SWEEP_INTERVAL_SECONDS = 60
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
SWEEPER_REQUEST_ID = "expiry-sweeper"

log = structlog.get_logger()
router = APIRouter(prefix="/api/v1/tickets")


async def create_or_reuse(
    session: AsyncSession,
    organization_id: uuid.UUID,
    door: Door,
    upstream: str,
    tool: str,
    scrubbed_arguments: dict[str, object],
    args_hash: str,
    summary: str,
    requested_by_key_id: uuid.UUID,
    request_id: str,
    ttl_hours: int,
    requested_by_user_id: uuid.UUID | None = None,
) -> uuid.UUID:
    """The pending ticket for this exact call, made if it does not exist yet."""
    existing = await session.scalar(
        select(ApprovalTicket.id).where(
            ApprovalTicket.status == "pending",
            ApprovalTicket.upstream == upstream,
            ApprovalTicket.tool == tool,
            ApprovalTicket.args_hash == args_hash,
            ApprovalTicket.expires_at > datetime.now(UTC),
        )
    )
    if existing is not None:
        return existing

    ticket = ApprovalTicket(
        organization_id=organization_id,
        door=door,
        upstream=upstream,
        tool=tool,
        scrubbed_arguments=scrubbed_arguments,
        args_hash=args_hash,
        summary=summary,
        requested_by_key_id=requested_by_key_id,
        requested_by_user_id=requested_by_user_id,
        expires_at=datetime.now(UTC) + timedelta(hours=ttl_hours),
    )
    session.add(ticket)
    await session.flush()
    await audit.append(
        session,
        AuditEventIn(
            organization_id=organization_id,
            actor_type="agent",
            actor_id=str(requested_by_key_id),
            action="ticket.created",
            door=door,
            target=f"{upstream}.{tool}",
            decision="hold",
            request_id=request_id,
            metadata={"ticket_id": str(ticket.id), "args_hash": args_hash},
        ),
    )
    log.info("ticket created", door=door, upstream=upstream, tool=tool)
    return ticket.id


async def has_open_ticket(session: AsyncSession, upstream: str, tool: str, args_hash: str) -> bool:
    """True if this exact call already has a pending or approved ticket that has not expired."""
    found = await session.scalar(
        select(ApprovalTicket.id)
        .where(
            ApprovalTicket.status.in_(("pending", "approved")),
            ApprovalTicket.upstream == upstream,
            ApprovalTicket.tool == tool,
            ApprovalTicket.args_hash == args_hash,
            ApprovalTicket.expires_at > datetime.now(UTC),
        )
        .limit(1)
    )
    return found is not None


async def claim_approved(
    session: AsyncSession,
    organization_id: uuid.UUID,
    upstream: str,
    tool: str,
    args_hash: str,
    actor_key_id: uuid.UUID,
    request_id: str,
) -> uuid.UUID | None:
    """Use up one approved ticket for this exact call. This is the run-exactly-once guarantee.

    Only the caller whose UPDATE flips approved to executed gets the ticket id back. A second
    identical call finds nothing approved and is held again.
    """
    result = await session.execute(
        text(
            "update approval_tickets set status = 'executed', executed_at = now() "
            "where id = (select id from approval_tickets "
            "  where status = 'approved' and upstream = :upstream and tool = :tool "
            "  and args_hash = :args_hash and expires_at > now() "
            "  order by created_at limit 1 for update skip locked) "
            "and status = 'approved' returning id, door"
        ),
        {"upstream": upstream, "tool": tool, "args_hash": args_hash},
    )
    row = result.first()
    if row is None:
        return None
    await audit.append(
        session,
        AuditEventIn(
            organization_id=organization_id,
            actor_type="agent",
            actor_id=str(actor_key_id),
            action="ticket.executed",
            door=row.door,
            target=f"{upstream}.{tool}",
            decision="allow",
            request_id=request_id,
            metadata={"ticket_id": str(row.id), "args_hash": args_hash},
        ),
    )
    log.info("ticket executed", upstream=upstream, tool=tool)
    ticket_id: uuid.UUID = row.id
    return ticket_id


async def decide_ticket(
    session: AsyncSession,
    ticket_id: uuid.UUID,
    user: SessionUser,
    verdict: Literal["approved", "rejected"],
    request_id: str,
) -> ApprovalTicket:
    """Approve or reject a pending ticket. The caller has already checked the user's role."""
    ticket = await session.get(ApprovalTicket, ticket_id)
    if ticket is None:
        raise ApiError("not_found", "There is no ticket with that id.", 404)
    if ticket.requested_by_user_id == user.user_id:
        raise ApiError("forbidden", "You cannot decide a request that you made yourself.", 403)
    if ticket.status == verdict:
        return ticket

    result = await session.execute(
        text(
            "update approval_tickets set status = :verdict, decided_by_user_id = :user_id, "
            "decided_at = now() where id = :id and status = 'pending' "
            "and expires_at > now() returning id"
        ),
        {"verdict": verdict, "user_id": user.user_id, "id": ticket_id},
    )
    if result.first() is None:
        await session.refresh(ticket)
        raise ApiError(
            "invalid_request",
            f"This ticket is already {ticket.status}, so it can no longer be {verdict}.",
            409,
        )
    await audit.append(
        session,
        AuditEventIn(
            organization_id=user.organization_id,
            actor_type="user",
            actor_id=str(user.user_id),
            action=f"ticket.{verdict}",
            door=ticket.door,
            target=f"{ticket.upstream}.{ticket.tool}",
            decision=verdict,
            request_id=request_id,
            metadata={"ticket_id": str(ticket_id), "args_hash": ticket.args_hash},
        ),
    )
    await session.refresh(ticket)
    log.info("ticket decided", verdict=verdict)
    return ticket


async def wait_for_decision(
    organization_id: uuid.UUID, ticket_id: uuid.UUID, timeout_seconds: float
) -> str:
    """Poll until the ticket is no longer pending or the time runs out. Returns its status."""
    deadline = time.monotonic() + timeout_seconds
    while True:
        async with db.tenant_session(organization_id) as session:
            status = await session.scalar(
                select(ApprovalTicket.status).where(ApprovalTicket.id == ticket_id)
            )
        if status is None:
            raise ApiError("not_found", "There is no ticket with that id.", 404)
        if status != "pending" or time.monotonic() >= deadline:
            return str(status)
        await asyncio.sleep(APPROVAL_POLL_SECONDS)


async def expire_due(now: datetime) -> int:
    """Expire every pending or approved ticket past its expiry. Returns how many were expired."""
    async with db.system_session() as session:
        result = await session.execute(
            text("select * from gatekeeper_due_ticket_orgs(:now)"), {"now": now}
        )
        organization_ids = list(result.scalars())

    expired_count = 0
    for organization_id in organization_ids:
        async with db.tenant_session(organization_id) as session:
            result = await session.execute(
                text(
                    "update approval_tickets set status = 'expired' "
                    "where status in ('pending', 'approved') and expires_at <= :now "
                    "returning id, door, upstream, tool, args_hash"
                ),
                {"now": now},
            )
            for row in result.all():
                await audit.append(
                    session,
                    AuditEventIn(
                        organization_id=organization_id,
                        actor_type="system",
                        actor_id="system",
                        action="ticket.expired",
                        door=row.door,
                        target=f"{row.upstream}.{row.tool}",
                        request_id=SWEEPER_REQUEST_ID,
                        metadata={"ticket_id": str(row.id), "args_hash": row.args_hash},
                    ),
                )
                expired_count += 1
    return expired_count


async def run_expiry_sweeper() -> None:
    """Expire overdue tickets forever. A database error is logged and the next sweep tries again."""
    while True:
        try:
            expired_count = await expire_due(datetime.now(UTC))
            if expired_count > 0:
                log.info("tickets expired", count=expired_count)
        except SQLAlchemyError as exc:
            log.error("ticket expiry sweep failed", error=str(exc))
        await asyncio.sleep(SWEEP_INTERVAL_SECONDS)


def encode_cursor(created_at: datetime, ticket_id: uuid.UUID) -> str:
    raw = f"{created_at.isoformat()},{ticket_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        created_text, id_text = raw.split(",")
        return datetime.fromisoformat(created_text), uuid.UUID(id_text)
    except ValueError as exc:
        raise ApiError("invalid_request", "The cursor is not one this API gave you.", 400) from exc


@router.get("")
async def list_tickets(
    user: Annotated[SessionUser, Depends(auth.require_user)],
    status: TicketStatus | Literal["all"] = "pending",
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
) -> TicketPage:
    query = select(ApprovalTicket).order_by(
        ApprovalTicket.created_at.desc(), ApprovalTicket.id.desc()
    )
    if status != "all":
        query = query.where(ApprovalTicket.status == status)
    if cursor is not None:
        cursor_time, cursor_id = decode_cursor(cursor)
        query = query.where(
            tuple_(ApprovalTicket.created_at, ApprovalTicket.id) < (cursor_time, cursor_id)
        )
    async with db.tenant_session(user.organization_id) as session:
        # One extra row tells us whether another page exists.
        rows = list((await session.scalars(query.limit(limit + 1))).all())

    next_cursor = None
    if len(rows) > limit:
        rows = rows[:limit]
        next_cursor = encode_cursor(rows[-1].created_at, rows[-1].id)
    return TicketPage(
        items=[TicketOut.model_validate(row) for row in rows], next_cursor=next_cursor
    )


@router.get("/{ticket_id}")
async def get_ticket(
    ticket_id: uuid.UUID, user: Annotated[SessionUser, Depends(auth.require_user)]
) -> TicketOut:
    async with db.tenant_session(user.organization_id) as session:
        ticket = await session.get(ApprovalTicket, ticket_id)
    if ticket is None:
        raise ApiError("not_found", "There is no ticket with that id.", 404)
    return TicketOut.model_validate(ticket)


@router.post("/{ticket_id}/approve")
async def approve_ticket(
    ticket_id: uuid.UUID,
    request: Request,
    user: Annotated[SessionUser, Depends(auth.require_role("admin", "reviewer"))],
) -> TicketOut:
    async with db.tenant_session(user.organization_id) as session:
        ticket = await decide_ticket(session, ticket_id, user, "approved", request.state.request_id)
    return TicketOut.model_validate(ticket)


@router.post("/{ticket_id}/reject")
async def reject_ticket(
    ticket_id: uuid.UUID,
    request: Request,
    user: Annotated[SessionUser, Depends(auth.require_role("admin", "reviewer"))],
) -> TicketOut:
    async with db.tenant_session(user.organization_id) as session:
        ticket = await decide_ticket(session, ticket_id, user, "rejected", request.state.request_id)
    return TicketOut.model_validate(ticket)
