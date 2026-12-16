import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import pytest
from sqlalchemy import update

from gatekeeper import db, limits, pipeline
from gatekeeper.models import Decision, Organization, ToolPolicy, Upstream
from tests.conftest import OrgFactory

AgentKeyFactory = Callable[..., Awaitable[str]]

UPSTREAM_NAME = "github"
DEFAULT_ARGUMENTS = {"a": 1}


@pytest.fixture(autouse=True)
async def empty_redis() -> None:
    await db.redis_client.flushdb()


async def make_org_with_allow_rule(
    org_factory: OrgFactory, setting_name: str | None = None, setting_value: object = None
) -> uuid.UUID:
    """A new organization whose upstream allows every tool, with one limit optionally lowered."""
    organization_id = await org_factory()
    async with db.tenant_session(organization_id) as session:
        upstream = Upstream(
            organization_id=organization_id,
            name=UPSTREAM_NAME,
            kind="mcp",
            endpoint="http://127.0.0.1:1/mcp",
        )
        session.add(upstream)
        await session.flush()
        session.add(
            ToolPolicy(
                organization_id=organization_id,
                upstream_id=upstream.id,
                tool_pattern="*",
                risk="read",
                action="allow",
            )
        )
        if setting_name is not None:
            await session.execute(
                update(Organization)
                .where(Organization.id == organization_id)
                .values({setting_name: setting_value})
            )
    return organization_id


async def call(
    api_key: str,
    tool: str = "list_issues",
    arguments: dict[str, object] | None = None,
    **kwargs: object,
) -> Decision:
    return await pipeline.decide(
        "mcp",
        api_key,
        UPSTREAM_NAME,
        tool,
        arguments if arguments is not None else DEFAULT_ARGUMENTS,
        request_id="request-00000001",
        **kwargs,  # type: ignore[arg-type]
    )


@pytest.mark.usefixtures("migrated_db")
async def test_calls_over_the_rate_limit_are_denied_with_429(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await make_org_with_allow_rule(org_factory, "rate_limit_per_minute", 3)
    key = await agent_key_factory(org)

    # Different arguments each time, so the loop guard stays out of the way.
    decisions = [await call(key, arguments={"n": number}) for number in range(5)]

    assert [decision.action for decision in decisions] == ["allow"] * 3 + ["deny"] * 2
    assert decisions[3].reason == "rate_limited"
    assert decisions[3].http_status == 429


@pytest.mark.usefixtures("migrated_db")
async def test_calls_over_the_run_budget_are_denied(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await make_org_with_allow_rule(org_factory, "max_calls_per_run", 2)
    key = await agent_key_factory(org)

    first = await call(key, arguments={"n": 1}, run_id="run-a")
    second = await call(key, arguments={"n": 2}, run_id="run-a")
    third = await call(key, arguments={"n": 3}, run_id="run-a")
    other_run = await call(key, arguments={"n": 4}, run_id="run-b")

    assert first.action == "allow"
    assert second.action == "allow"
    assert third.action == "deny"
    assert third.reason == "step_limit"
    assert third.http_status == 429
    assert other_run.action == "allow"


@pytest.mark.usefixtures("migrated_db")
async def test_the_same_call_in_a_row_is_stopped_as_a_loop(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await make_org_with_allow_rule(org_factory)
    key = await agent_key_factory(org)

    first = await call(key)
    second = await call(key)
    third = await call(key)

    assert first.action == "allow"
    assert second.action == "allow"
    assert third.action == "deny"
    assert third.reason == "loop_detected"
    assert third.http_status == 409


@pytest.mark.usefixtures("migrated_db")
async def test_a_different_call_in_between_breaks_the_streak(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await make_org_with_allow_rule(org_factory)
    key = await agent_key_factory(org)

    await call(key)
    await call(key)
    await call(key, arguments={"a": 2})
    after_break = await call(key)

    assert after_break.action == "allow"


@pytest.mark.usefixtures("migrated_db")
async def test_a_call_that_would_pass_the_daily_cap_is_denied_with_402(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory
) -> None:
    org = await make_org_with_allow_rule(org_factory, "daily_usd_cap", "0.01")
    key = await agent_key_factory(org)

    fits = await call(key, arguments={"n": 1}, estimated_cost_micro_usd=6000)
    too_much = await call(key, arguments={"n": 2}, estimated_cost_micro_usd=6000)

    assert fits.action == "allow"
    assert too_much.action == "deny"
    assert too_much.reason == "spend_cap"
    assert too_much.http_status == 402


@pytest.mark.usefixtures("migrated_db")
async def test_reserve_spend_refuses_over_the_cap_and_leaves_the_counter_alone() -> None:
    organization_id = uuid.uuid4()
    today = datetime.now(UTC).date()
    counter_key = f"spend:{organization_id}:{today.isoformat()}"

    assert await limits.reserve_spend(organization_id, 6000, 10000, today) is True
    assert await limits.reserve_spend(organization_id, 6000, 10000, today) is False

    assert await db.redis_client.get(counter_key) == "6000"


@pytest.mark.usefixtures("migrated_db")
async def test_settle_spend_lowers_the_counter_by_the_difference() -> None:
    organization_id = uuid.uuid4()
    today = datetime.now(UTC).date()
    counter_key = f"spend:{organization_id}:{today.isoformat()}"

    await limits.reserve_spend(organization_id, 6000, 10000, today)
    await limits.settle_spend(organization_id, 6000, 2500, today)

    assert await db.redis_client.get(counter_key) == "2500"
