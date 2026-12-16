"""The audit log: append events and verify the hash chain.

Each event stores the hash of the event before it, so editing or deleting an old event breaks
the chain from that point on. This file is the only place that inserts into audit_events.
"""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from gatekeeper.models import AuditEvent, AuditEventIn, ChainResult

GENESIS_HASH = "0" * 64

log = structlog.get_logger()


def canonical_json(value: Any) -> str:
    """The one JSON form that is hashed: sorted keys, no spaces, real unicode."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hash_fields(
    prev_hash: str,
    organization_id: uuid.UUID,
    seq: int,
    occurred_at: datetime,
    actor_type: str,
    actor_id: str,
    action: str,
    door: str | None,
    target: str,
    decision: str | None,
    request_id: str,
    metadata: dict[str, Any],
) -> str:
    """The hash of one event: the previous hash joined to the canonical JSON of its fields."""
    fields = {
        "organization_id": str(organization_id),
        "seq": seq,
        "occurred_at": occurred_at.astimezone(UTC).isoformat(timespec="microseconds"),
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "door": door,
        "target": target,
        "decision": decision,
        "request_id": request_id,
        "metadata": metadata,
    }
    return hashlib.sha256((prev_hash + canonical_json(fields)).encode("utf-8")).hexdigest()


async def append(session: AsyncSession, event: AuditEventIn) -> int:
    """Add one event to the organization's chain and return its sequence number.

    The session must be a tenant_session for event.organization_id. It runs inside the caller's
    transaction, so the event and the action it records succeed or fail together.
    """
    # Writers for the same organization take turns, so two events can never claim the same seq.
    await session.execute(
        text("select pg_advisory_xact_lock(hashtextextended(:org, 0))"),
        {"org": str(event.organization_id)},
    )
    last = (
        await session.execute(
            select(AuditEvent.seq, AuditEvent.hash)
            .where(AuditEvent.organization_id == event.organization_id)
            .order_by(AuditEvent.seq.desc())
            .limit(1)
        )
    ).first()
    if last is None:
        seq = 1
        prev_hash = GENESIS_HASH
    else:
        seq = last.seq + 1
        prev_hash = last.hash

    occurred_at = datetime.now(UTC)
    row_hash = hash_fields(
        prev_hash,
        event.organization_id,
        seq,
        occurred_at,
        event.actor_type,
        event.actor_id,
        event.action,
        event.door,
        event.target,
        event.decision,
        event.request_id,
        event.metadata,
    )
    session.add(
        AuditEvent(
            organization_id=event.organization_id,
            seq=seq,
            occurred_at=occurred_at,
            actor_type=event.actor_type,
            actor_id=event.actor_id,
            action=event.action,
            door=event.door,
            target=event.target,
            decision=event.decision,
            request_id=event.request_id,
            event_metadata=event.metadata,
            prev_hash=prev_hash,
            hash=row_hash,
        )
    )
    await session.flush()
    log.info("audit event recorded", seq=seq, action=event.action)
    return seq


async def verify_chain(session: AsyncSession, organization_id: uuid.UUID) -> ChainResult:
    """Recompute every hash and link for one organization and report the first broken seq."""
    rows = (
        await session.scalars(
            select(AuditEvent)
            .where(AuditEvent.organization_id == organization_id)
            .order_by(AuditEvent.seq)
        )
    ).all()

    expected_prev_hash = GENESIS_HASH
    checked = 0
    for position, row in enumerate(rows, start=1):
        recomputed = hash_fields(
            row.prev_hash,
            row.organization_id,
            row.seq,
            row.occurred_at,
            row.actor_type,
            row.actor_id,
            row.action,
            row.door,
            row.target,
            row.decision,
            row.request_id,
            row.event_metadata,
        )
        seq_ok = row.seq == position
        link_ok = row.prev_hash == expected_prev_hash
        hash_ok = row.hash == recomputed
        if not (seq_ok and link_ok and hash_ok):
            log.error("audit chain broken", seq=row.seq)
            return ChainResult(ok=False, checked=checked, broken_seq=row.seq)
        expected_prev_hash = row.hash
        checked += 1
    return ChainResult(ok=True, checked=checked)
