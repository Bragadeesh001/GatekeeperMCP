import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from gatekeeper import approvals, auth, db, pipeline
from gatekeeper.models import ApprovalTicket, AuditEvent, Decision, User
from tests.conftest import OrgFactory
from tests.test_pipeline import UPSTREAM_NAME, seed_upstream

AgentKeyFactory = Callable[..., Awaitable[str]]
ClientFactory = Callable[[uuid.UUID, str], Awaitable[httpx.AsyncClient]]

TTL_TOLERANCE_SECONDS = 10
HELD_TOOL = "create_issue"


async def call(api_key: str, arguments: dict[str, Any]) -> Decision:
    return await pipeline.decide(
        "mcp", api_key, UPSTREAM_NAME, HELD_TOOL, arguments, request_id="request-00000001"
    )


async def tickets_of(organization_id: uuid.UUID) -> list[ApprovalTicket]:
    async with db.tenant_session(organization_id) as session:
        rows = await session.scalars(select(ApprovalTicket).order_by(ApprovalTicket.created_at))
        return list(rows.all())


async def make_org_with_held_tool(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> tuple[uuid.UUID, str]:
    """An organization where `create_issue` has no rule, so every call to it is held."""
    organization_id = await org_factory()
    await seed_upstream(organization_id, [("list_*", "read", "allow")])
    return organization_id, await agent_key_factory(organization_id)


@pytest.mark.usefixtures("migrated_db")
async def test_a_hold_creates_one_pending_ticket(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)

    decision = await call(key, {"title": "x"})

    assert decision.action == "hold"
    tickets = await tickets_of(org)
    assert len(tickets) == 1
    ticket = tickets[0]
    assert decision.ticket_id == ticket.id
    assert ticket.status == "pending"
    assert ticket.args_hash == decision.args_hash
    assert ticket.scrubbed_arguments == {"title": "x"}
    lifetime = ticket.expires_at - ticket.created_at
    assert abs(lifetime - timedelta(hours=24)) < timedelta(seconds=TTL_TOLERANCE_SECONDS)


@pytest.mark.usefixtures("migrated_db")
async def test_an_identical_retry_reuses_the_pending_ticket(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)

    first = await call(key, {"title": "x"})
    second = await call(key, {"title": "x"})

    assert first.ticket_id == second.ticket_id
    assert len(await tickets_of(org)) == 1


@pytest.mark.usefixtures("migrated_db")
async def test_an_approved_call_runs_once_then_is_held_again(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)
    reviewer = await logged_in_client(org, "reviewer")
    held = await call(key, {"title": "x"})

    response = await reviewer.post(f"/api/v1/tickets/{held.ticket_id}/approve")
    assert response.status_code == 200
    assert response.json()["status"] == "approved"

    results = [await call(key, {"title": "x"}) for _ in range(3)]

    assert [result.action for result in results] == ["allow", "hold", "hold"]
    assert results[0].reason == "approved"
    assert results[0].ticket_id == held.ticket_id
    tickets = await tickets_of(org)
    executed = [ticket for ticket in tickets if ticket.status == "executed"]
    pending = [ticket for ticket in tickets if ticket.status == "pending"]
    assert [ticket.id for ticket in executed] == [held.ticket_id]
    assert len(pending) == 1
    assert pending[0].id != held.ticket_id
    assert results[2].ticket_id == pending[0].id


@pytest.mark.usefixtures("migrated_db")
async def test_different_arguments_are_held_and_the_approval_is_kept(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)
    reviewer = await logged_in_client(org, "reviewer")
    held = await call(key, {"title": "x"})
    await reviewer.post(f"/api/v1/tickets/{held.ticket_id}/approve")

    changed = await call(key, {"title": "something else"})

    assert changed.action == "hold"
    assert changed.ticket_id != held.ticket_id
    approved = [ticket for ticket in await tickets_of(org) if ticket.id == held.ticket_id]
    assert approved[0].status == "approved"


@pytest.mark.usefixtures("migrated_db")
async def test_the_requester_cannot_approve_their_own_ticket(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)
    reviewer = await logged_in_client(org, "reviewer")
    authenticated = await auth.authenticate_api_key(key)
    assert authenticated is not None
    async with db.tenant_session(org) as session:
        reviewer_id = await session.scalar(select(User.id).where(User.role == "reviewer"))
        assert reviewer_id is not None
        ticket_id = await approvals.create_or_reuse(
            session,
            org,
            "mcp",
            UPSTREAM_NAME,
            HELD_TOOL,
            {},
            "a" * 64,
            "mcp github.create_issue {}",
            authenticated.key_id,
            "request-00000001",
            24,
            requested_by_user_id=reviewer_id,
        )

    own_request = await reviewer.post(f"/api/v1/tickets/{ticket_id}/approve")
    no_token = await reviewer.post(
        f"/api/v1/tickets/{ticket_id}/approve", headers={"X-CSRF-Token": ""}
    )

    assert own_request.status_code == 403
    assert own_request.json()["error"]["code"] == "forbidden"
    assert no_token.status_code == 403
    assert no_token.json()["error"]["code"] == "csrf_failed"
    assert (await tickets_of(org))[0].status == "pending"


@pytest.mark.usefixtures("migrated_db")
async def test_a_read_only_user_cannot_approve(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)
    viewer = await logged_in_client(org, "read_only")
    held = await call(key, {"title": "x"})

    response = await viewer.post(f"/api/v1/tickets/{held.ticket_id}/approve")

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


@pytest.mark.usefixtures("migrated_db")
async def test_reject_is_final_and_repeating_a_verdict_is_harmless(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)
    reviewer = await logged_in_client(org, "reviewer")
    held = await call(key, {"title": "x"})

    first = await reviewer.post(f"/api/v1/tickets/{held.ticket_id}/reject")
    again = await reviewer.post(f"/api/v1/tickets/{held.ticket_id}/reject")
    late_approval = await reviewer.post(f"/api/v1/tickets/{held.ticket_id}/approve")

    assert first.status_code == 200
    assert again.status_code == 200
    assert again.json()["status"] == "rejected"
    assert late_approval.status_code == 409


@pytest.mark.usefixtures("migrated_db")
async def test_expire_due_expires_an_overdue_ticket_and_audits_it(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)
    held = await call(key, {"title": "x"})

    expired_count = await approvals.expire_due(datetime.now(UTC) + timedelta(hours=25))

    assert expired_count >= 1
    assert (await tickets_of(org))[0].status == "expired"
    async with db.tenant_session(org) as session:
        events = list(
            await session.scalars(select(AuditEvent).where(AuditEvent.action == "ticket.expired"))
        )
    assert [event.event_metadata["ticket_id"] for event in events] == [str(held.ticket_id)]


@pytest.mark.usefixtures("migrated_db")
async def test_another_organizations_ticket_is_not_found(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    org_a, _ = await make_org_with_held_tool(org_factory, agent_key_factory)
    org_b, key_b = await make_org_with_held_tool(org_factory, agent_key_factory)
    reviewer_a = await logged_in_client(org_a, "reviewer")
    held_in_b = await call(key_b, {"title": "x"})

    response = await reviewer_a.get(f"/api/v1/tickets/{held_in_b.ticket_id}")
    approve = await reviewer_a.post(f"/api/v1/tickets/{held_in_b.ticket_id}/approve")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert approve.status_code == 404


@pytest.mark.usefixtures("migrated_db")
async def test_the_list_is_paged_with_a_cursor(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    org, key = await make_org_with_held_tool(org_factory, agent_key_factory)
    reviewer = await logged_in_client(org, "reviewer")
    await call(key, {"title": "one"})
    await call(key, {"title": "two"})

    first_page = (await reviewer.get("/api/v1/tickets", params={"limit": 1})).json()
    second_page = (
        await reviewer.get(
            "/api/v1/tickets", params={"limit": 1, "cursor": first_page["next_cursor"]}
        )
    ).json()

    assert len(first_page["items"]) == 1
    assert first_page["next_cursor"] is not None
    assert len(second_page["items"]) == 1
    assert second_page["next_cursor"] is None
    assert first_page["items"][0]["id"] != second_page["items"][0]["id"]
