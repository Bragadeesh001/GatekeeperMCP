"""The one function every door calls to learn what to do with an agent's call.

Stage order, as built so far: authenticate, key kind, limits (rate, steps, loop), policy, spend,
decision, audit. Later steps add the open-ticket check and scrubbing.
"""

import hashlib
import time
from datetime import UTC, datetime
from typing import Any

import structlog

from gatekeeper import audit, auth, db, limits, policy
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
MICRO_USD_PER_USD = 1_000_000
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

    async with db.tenant_session(key.organization_id) as session:
        organization = await session.get(Organization, key.organization_id)
        if organization is None:
            raise RuntimeError("organization of an authenticated key is missing")

        risk: Risk = "write"
        reason: DecisionReason
        action: Action
        if key.kind != expected_kind:
            action, reason, http_status = "deny", "wrong_key_kind", STATUS_FORBIDDEN
        elif not await limits.check_rate(key.key_id, organization.rate_limit_per_minute):
            action, reason, http_status = "deny", "rate_limited", STATUS_TOO_MANY_REQUESTS
        elif not await limits.count_step(key.organization_id, run, organization.max_calls_per_run):
            action, reason, http_status = "deny", "step_limit", STATUS_TOO_MANY_REQUESTS
        elif await limits.check_loop(
            key.organization_id, run, call_hash, organization.loop_threshold
        ):
            action, reason, http_status = "deny", "loop_detected", STATUS_LOOP_DETECTED
        else:
            loaded = await policy.load_policies(session, upstream)
            rules = loaded[1] if loaded is not None else []
            result = policy.evaluate(rules, tool, risk_hint)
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
                cap_micro_usd = int(organization.daily_usd_cap * MICRO_USD_PER_USD)
                today = datetime.now(UTC).date()
                if not await limits.reserve_spend(
                    key.organization_id, estimated_cost_micro_usd, cap_micro_usd, today
                ):
                    action, reason, http_status = "deny", "spend_cap", STATUS_PAYMENT_REQUIRED

        decision = Decision(
            action=action,
            reason=reason,
            risk=risk,
            http_status=http_status,
            organization_id=key.organization_id,
            api_key_id=key.key_id,
            args_hash=args_hash,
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
                    "ticket_id": None,
                    # Filled in by the scrubbing step. Until then nothing from the call is stored.
                    "scrubbed_arguments": {},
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
