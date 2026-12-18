"""The one function every door calls to learn what to do with an agent's call.

Stage order, as built so far: authenticate, scrub, key kind, claim an approved ticket, limits
(rate, steps, loop), policy, spend, ticket for a hold, decision, audit.
"""

import asyncio
import hashlib
import time
from datetime import UTC, datetime
from typing import Any

import structlog

from gatekeeper import approvals, audit, auth, db, limits, policy, scrub, sql_classify
from gatekeeper.models import (
    Action,
    AuditEventIn,
    Decision,
    DecisionReason,
    Door,
    Organization,
    Risk,
)

STATUS_ALLOWED = 200
STATUS_HELD = 202
STATUS_UNAUTHENTICATED = 401
STATUS_PAYMENT_REQUIRED = 402
STATUS_FORBIDDEN = 403
STATUS_LOOP_DETECTED = 409
STATUS_TOO_MANY_REQUESTS = 429
STATUS_UNAVAILABLE = 503
SUMMARY_MAX_CHARS = 2000
MILLISECONDS_PER_SECOND = 1000

log = structlog.get_logger()


def hash_arguments(arguments: dict[str, Any]) -> str:
    """The same arguments always give the same hash, whatever order their keys arrive in."""
    return hashlib.sha256(audit.canonical_json(arguments).encode("utf-8")).hexdigest()


async def decide(
    door: Door,
    api_key: str,
    upstream: str,
    tool: str,
    arguments: dict[str, Any],
    *,
    request_id: str,
    run_id: str | None = None,
    risk_hint: Risk | None = None,
    estimated_cost_micro_usd: int = 0,
) -> Decision:
    """Allow, hold or deny one call. Every decision for a known key is written to the audit log."""
    started = time.perf_counter()
    args_hash = hash_arguments(arguments)

    key = await auth.authenticate_api_key(api_key)
    if key is None:
        # There is no organization to attribute this to, so nothing goes in the audit log.
        log.warning(
            "decision made", door=door, upstream=upstream, tool=tool, reason="invalid_api_key"
        )
        return Decision(
            action="deny",
            reason="invalid_api_key",
            risk="write",
            http_status=STATUS_UNAUTHENTICATED,
            args_hash=args_hash,
        )

    # Wire keys work only on the wire door, and agent keys only on the other three doors.
    expected_kind = "wire" if door == "wire" else "agent"
    run = run_id or str(key.key_id)
    call_hash = f"{upstream}.{tool}.{args_hash}"

    # Only this copy is ever stored. It is made first, so a scrubbing failure refuses the call
    # before an approved ticket is used up. Name detection is CPU work, hence the thread.
    scrubbed_arguments: dict[str, Any] = {}
    scrub_failed = False
    try:
        scrubbed_arguments = await asyncio.to_thread(scrub.scrub_value, arguments)
    except scrub.ScrubError as exc:
        log.error("scrubbing failed", door=door, upstream=upstream, tool=tool, error=str(exc))
        scrub_failed = True

    async with db.tenant_session(key.organization_id) as session:
        organization = await session.get(Organization, key.organization_id)
        if organization is None:
            raise RuntimeError("organization of an authenticated key is missing")

        # A reviewer-approved call is let through once, before any limit. It was counted when it
        # was first held. While a ticket for the call is open, retries do not count as steps or
        # loops, or an agent waiting on a reviewer would trip its own limits.
        claimed_ticket_id = None
        open_ticket = False
        if key.kind == expected_kind and not scrub_failed:
            claimed_ticket_id = await approvals.claim_approved(
                session, key.organization_id, upstream, tool, args_hash, key.key_id, request_id
            )
            if claimed_ticket_id is None:
                open_ticket = await approvals.has_open_ticket(session, upstream, tool, args_hash)

        ticket_id = claimed_ticket_id
        risk: Risk = "write"
        reason: DecisionReason
        action: Action
        if key.kind != expected_kind:
            action, reason, http_status = "deny", "wrong_key_kind", STATUS_FORBIDDEN
        elif scrub_failed:
            action, reason, http_status = "deny", "scrub_failed", STATUS_UNAVAILABLE
        elif claimed_ticket_id is not None:
            action, reason, http_status = "allow", "approved", STATUS_ALLOWED
        elif not await limits.check_rate(key.key_id, organization.rate_limit_per_minute):
            action, reason, http_status = "deny", "rate_limited", STATUS_TOO_MANY_REQUESTS
        elif not open_ticket and not await limits.count_step(
            key.organization_id, run, organization.max_calls_per_run
        ):
            action, reason, http_status = "deny", "step_limit", STATUS_TOO_MANY_REQUESTS
        elif not open_ticket and await limits.check_loop(
            key.organization_id, run, call_hash, organization.loop_threshold
        ):
            action, reason, http_status = "deny", "loop_detected", STATUS_LOOP_DETECTED
        else:
            loaded = await policy.load_policies(session, upstream)
            rules = loaded[1] if loaded is not None else []
            result = policy.evaluate(rules, tool, risk_hint)

            # A rule can say "this tool carries SQL in argument X". The rule trusts the tool name,
            # but the SQL decides: anything that is not provably a read is held. A missing or
            # non-text argument cannot be checked, so it counts as a write too.
            sql_argument = result.argument_rules.get("sql_argument")
            if sql_argument is not None and risk_hint != "write":
                sql = arguments.get(sql_argument)
                if not isinstance(sql, str) or sql_classify.classify(sql)[0] in (
                    "write",
                    "unsupported",
                ):
                    result = policy.evaluate(rules, tool, "write")
            risk = result.risk
            action = result.action
            if action == "allow":
                reason, http_status = "allowed", STATUS_ALLOWED
            elif action == "deny":
                reason, http_status = "tool_denied", STATUS_FORBIDDEN
            else:
                reason, http_status = "approval_required", STATUS_HELD

            # Money is booked last, so a call the policy already refused never costs anything.
            if action != "deny" and estimated_cost_micro_usd > 0:
                cap_micro_usd = int(organization.daily_usd_cap * limits.MICRO_USD_PER_USD)
                today = datetime.now(UTC).date()
                if not await limits.reserve_spend(
                    key.organization_id, estimated_cost_micro_usd, cap_micro_usd, today
                ):
                    action, reason, http_status = "deny", "spend_cap", STATUS_PAYMENT_REQUIRED

            if action == "hold":
                summary = f"{door} {upstream}.{tool} {audit.canonical_json(scrubbed_arguments)}"
                ticket_id = await approvals.create_or_reuse(
                    session,
                    key.organization_id,
                    door,
                    upstream,
                    tool,
                    scrubbed_arguments,
                    args_hash,
                    summary[:SUMMARY_MAX_CHARS],
                    key.key_id,
                    request_id,
                    organization.ticket_ttl_hours,
                )

        decision = Decision(
            action=action,
            reason=reason,
            risk=risk,
            http_status=http_status,
            organization_id=key.organization_id,
            api_key_id=key.key_id,
            ticket_id=ticket_id,
            args_hash=args_hash,
            scrubbed_arguments=scrubbed_arguments,
        )
        await audit.append(
            session,
            AuditEventIn(
                organization_id=key.organization_id,
                actor_type="agent",
                actor_id=str(key.key_id),
                action="pipeline.decided",
                door=door,
                target=f"{upstream}.{tool}",
                decision=action,
                request_id=request_id,
                metadata={
                    "reason": reason,
                    "risk": risk,
                    "args_hash": args_hash,
                    "ticket_id": str(ticket_id) if ticket_id is not None else None,
                    "scrubbed_arguments": scrubbed_arguments,
                },
            ),
        )

    log.info(
        "decision made",
        door=door,
        upstream=upstream,
        tool=tool,
        action=action,
        reason=reason,
        duration_ms=round((time.perf_counter() - started) * MILLISECONDS_PER_SECOND),
    )
    return decision
