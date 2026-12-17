import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest
import structlog
from starlette.types import ASGIApp

from gatekeeper import approvals, db, door_mcp
from gatekeeper.config import settings
from gatekeeper.models import SessionUser, ToolPolicy, Upstream
from tests import fake_mcp_upstream
from tests.conftest import CreatedUser, OrgFactory

AgentKeyFactory = Callable[..., Awaitable[str]]
UserFactory = Callable[[uuid.UUID, str], Awaitable[CreatedUser]]
ServeApp = Callable[[ASGIApp], str]

HOLD_SECONDS_FOR_TESTS = 1
DEAD_ENDPOINT = "http://127.0.0.1:1/mcp"
MODERN_HEADERS = {"MCP-Protocol-Version": door_mcp.MODERN_VERSION}


async def make_upstream(
    organization_id: uuid.UUID, name: str, endpoint: str, rules: list[tuple[str, str, str]]
) -> None:
    async with db.tenant_session(organization_id) as session:
        upstream = Upstream(
            organization_id=organization_id,
            name=name,
            kind="mcp",
            endpoint=endpoint,
            config={"transport": "http"},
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
                )
            )


async def post(
    client: httpx.AsyncClient,
    key: str,
    method: str,
    params: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> httpx.Response:
    headers = {"Authorization": f"Bearer {key}", **(extra_headers or {})}
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return await client.post("/mcp", json=body, headers=headers)


async def make_setup(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, serve_app: ServeApp
) -> tuple[uuid.UUID, str]:
    """An organization whose agent can reach the fake tool server through the gateway."""
    fake_mcp_upstream.EXECUTIONS.clear()
    url = serve_app(fake_mcp_upstream.build_app())
    organization_id = await org_factory()
    await make_upstream(
        organization_id,
        "fake",
        f"{url}/mcp",
        [("echo", "read", "allow"), ("create_issue", "write", "hold")],
    )
    return organization_id, await agent_key_factory(organization_id)


@pytest.mark.usefixtures("migrated_db")
async def test_tools_list_names_tools_and_skips_a_dead_upstream(
    app_client: httpx.AsyncClient,
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
    serve_app: ServeApp,
) -> None:
    organization_id, key = await make_setup(org_factory, agent_key_factory, serve_app)
    await make_upstream(organization_id, "dead", DEAD_ENDPOINT, [])

    with structlog.testing.capture_logs() as logs:
        response = await post(app_client, key, "tools/list")

    assert response.status_code == 200
    names = sorted(tool["name"] for tool in response.json()["result"]["tools"])
    assert names == ["fake.create_issue", "fake.echo", "fake.lookup_issue"]
    failures = [entry for entry in logs if entry["event"] == "mcp.upstream_list_failed"]
    assert [entry["upstream"] for entry in failures] == ["dead"]


@pytest.mark.usefixtures("migrated_db")
async def test_legacy_initialize_and_modern_discover(
    app_client: httpx.AsyncClient,
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
) -> None:
    key = await agent_key_factory(await org_factory())

    legacy = await post(app_client, key, "initialize", {"protocolVersion": "2025-06-18"})
    assert legacy.status_code == 200
    assert legacy.json()["result"]["protocolVersion"] == "2025-06-18"
    assert legacy.headers["Mcp-Session-Id"]

    modern = await post(
        app_client,
        key,
        "server/discover",
        extra_headers={**MODERN_HEADERS, "Mcp-Method": "server/discover"},
    )
    assert modern.status_code == 200
    assert door_mcp.MODERN_VERSION in modern.json()["result"]["supportedVersions"]


@pytest.mark.usefixtures("migrated_db")
async def test_modern_header_that_disagrees_with_the_body_is_refused(
    app_client: httpx.AsyncClient,
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
) -> None:
    key = await agent_key_factory(await org_factory())

    response = await post(
        app_client, key, "tools/list", extra_headers={**MODERN_HEADERS, "Mcp-Method": "ping"}
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == door_mcp.HEADER_MISMATCH


@pytest.mark.usefixtures("migrated_db")
async def test_an_unlisted_origin_is_refused(
    app_client: httpx.AsyncClient,
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
) -> None:
    key = await agent_key_factory(await org_factory())

    response = await post(app_client, key, "ping", extra_headers={"Origin": "http://evil.example"})

    assert response.status_code == 403


@pytest.mark.usefixtures("migrated_db")
async def test_an_allowed_call_is_forwarded(
    app_client: httpx.AsyncClient,
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
    serve_app: ServeApp,
) -> None:
    _, key = await make_setup(org_factory, agent_key_factory, serve_app)

    response = await post(
        app_client, key, "tools/call", {"name": "fake.echo", "arguments": {"text": "hi"}}
    )

    result = response.json()["result"]
    assert result["isError"] is False
    assert result["content"][0]["text"] == "hi"


@pytest.mark.usefixtures("migrated_db")
async def test_a_denied_call_is_not_forwarded(
    app_client: httpx.AsyncClient,
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
    serve_app: ServeApp,
) -> None:
    organization_id, key = await make_setup(org_factory, agent_key_factory, serve_app)
    await make_upstream(organization_id, "locked", DEAD_ENDPOINT, [("*", "write", "deny")])

    response = await post(
        app_client, key, "tools/call", {"name": "locked.anything", "arguments": {}}
    )

    result = response.json()["result"]
    assert result["isError"] is True
    assert result["structuredContent"] == {"status": "denied", "reason": "tool_denied"}


@pytest.mark.usefixtures("migrated_db")
async def test_a_held_call_returns_pending_then_runs_once_after_approval(
    app_client: httpx.AsyncClient,
    org_factory: OrgFactory,
    agent_key_factory: AgentKeyFactory,
    user_factory: UserFactory,
    serve_app: ServeApp,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "mcp_hold_seconds", HOLD_SECONDS_FOR_TESTS)
    organization_id, key = await make_setup(org_factory, agent_key_factory, serve_app)
    reviewer = await user_factory(organization_id, "reviewer")
    call = {"name": "fake.create_issue", "arguments": {"title": "bug"}}

    first = (await post(app_client, key, "tools/call", call)).json()["result"]

    assert first["isError"] is True
    assert first["structuredContent"]["status"] == "pending_approval"
    ticket_id = uuid.UUID(first["structuredContent"]["ticket_id"])
    assert fake_mcp_upstream.EXECUTIONS == []

    async with db.tenant_session(organization_id) as session:
        reviewer_session = SessionUser(
            user_id=reviewer.id, organization_id=organization_id, role="reviewer"
        )
        await approvals.decide_ticket(
            session, ticket_id, reviewer_session, "approved", "request-00000001"
        )

    results = [(await post(app_client, key, "tools/call", call)).json()["result"] for _ in range(2)]

    assert results[0]["isError"] is False
    assert results[1]["structuredContent"]["status"] == "pending_approval"
    assert fake_mcp_upstream.EXECUTIONS == ["bug"]
