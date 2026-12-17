import uuid
from collections.abc import Awaitable, Callable

import pytest
from sqlalchemy import select, text

from gatekeeper import auth, db, pipeline
from gatekeeper.models import AuditEvent, Decision, ToolPolicy, Upstream
from tests.conftest import OrgFactory

AgentKeyFactory = Callable[..., Awaitable[str]]

UPSTREAM_NAME = "github"


async def seed_upstream(
    organization_id: uuid.UUID,
    rules: list[tuple[str, str, str]],
    argument_rules: dict[str, str] | None = None,
) -> None:
    """Add an upstream with (pattern, risk, action) rules for one test's organization."""
    async with db.tenant_session(organization_id) as session:
        upstream = Upstream(
            organization_id=organization_id,
            name=UPSTREAM_NAME,
            kind="mcp",
            endpoint="http://127.0.0.1:1/mcp",
        )
        session.add(upstream)
        await session.flush()
        for pattern, risk, action in rules:
            session.add(
                ToolPolicy(
                    organization_id=organization_id,
                    upstream_id=upstream.id,
                    tool_pattern=pattern,
                    risk=risk,
                    action=action,
                    argument_rules=argument_rules or {},
                )
            )


async def decided_events(organization_id: uuid.UUID) -> list[AuditEvent]:
    async with db.tenant_session(organization_id) as session:
        rows = await session.scalars(
            select(AuditEvent).where(
                AuditEvent.organization_id == organization_id,
                AuditEvent.action == "pipeline.decided",
            )
        )
        return list(rows.all())


async def call(api_key: str, tool: str, **kwargs: object) -> Decision:
    return await pipeline.decide(
        "mcp",
        api_key,
        UPSTREAM_NAME,
        tool,
        {"a": 1},
        request_id="request-00000001",
        **kwargs,  # type: ignore[arg-type]
    )


@pytest.mark.usefixtures("migrated_db")
async def test_allow_rule_allows_and_writes_one_audit_event(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()
    await seed_upstream(org, [("list_*", "read", "allow")])
    key = await agent_key_factory(org)

    decision = await call(key, "list_issues")

    assert decision.action == "allow"
    assert decision.reason == "allowed"
    assert decision.risk == "read"
    events = await decided_events(org)
    assert len(events) == 1
    assert events[0].decision == "allow"
    assert events[0].event_metadata["args_hash"] == decision.args_hash


@pytest.mark.usefixtures("migrated_db")
async def test_tool_with_no_rule_is_a_write_and_is_held(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()
    await seed_upstream(org, [("list_*", "read", "allow")])
    key = await agent_key_factory(org)

    decision = await call(key, "create_issue")

    assert decision.action == "hold"
    assert decision.risk == "write"
    assert decision.reason == "approval_required"
    assert decision.ticket_id is not None


@pytest.mark.usefixtures("migrated_db")
async def test_deny_rule_denies_even_when_a_broader_rule_allows(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()
    await seed_upstream(org, [("*", "read", "allow"), ("drop_*", "destructive", "deny")])
    key = await agent_key_factory(org)

    decision = await call(key, "drop_table")

    assert decision.action == "deny"
    assert decision.reason == "tool_denied"
    assert decision.http_status == 403


@pytest.mark.usefixtures("migrated_db")
async def test_unknown_and_revoked_keys_are_denied_with_401(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()
    await seed_upstream(org, [("*", "read", "allow")])
    key = await agent_key_factory(org)

    unknown = await call("gka_00000000." + "a" * 43, "list_issues")
    assert unknown.action == "deny"
    assert unknown.reason == "invalid_api_key"
    assert unknown.http_status == 401

    authenticated = await auth.authenticate_api_key(key)
    assert authenticated is not None
    async with db.tenant_session(org) as session:
        await session.execute(
            text("update api_keys set revoked_at = now() where id = :id"),
            {"id": authenticated.key_id},
        )
    revoked = await call(key, "list_issues")
    assert revoked.action == "deny"
    assert revoked.reason == "invalid_api_key"
    assert revoked.http_status == 401
    assert await decided_events(org) == []


@pytest.mark.usefixtures("migrated_db")
async def test_write_hint_on_a_read_rule_is_held(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()
    await seed_upstream(org, [("run_query", "read", "allow")])
    key = await agent_key_factory(org)

    plain = await call(key, "run_query")
    flagged = await call(key, "run_query", risk_hint="write")

    assert plain.action == "allow"
    assert flagged.action == "hold"


@pytest.mark.usefixtures("migrated_db")
async def test_argument_key_order_does_not_change_the_hash() -> None:
    first = pipeline.hash_arguments(
        {"title": "x", "labels": ["a", "b"], "owner": {"id": 1, "n": 2}}
    )
    second = pipeline.hash_arguments(
        {"owner": {"n": 2, "id": 1}, "labels": ["a", "b"], "title": "x"}
    )
    different = pipeline.hash_arguments(
        {"title": "y", "labels": ["a", "b"], "owner": {"id": 1, "n": 2}}
    )

    assert first == second
    assert first != different


@pytest.mark.usefixtures("migrated_db")
async def test_wire_key_is_refused_on_the_mcp_door(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await org_factory()
    await seed_upstream(org, [("*", "read", "allow")])
    wire_key = await agent_key_factory(org, kind="wire")

    decision = await call(wire_key, "list_issues")

    assert decision.action == "deny"
    assert decision.reason == "wrong_key_kind"
