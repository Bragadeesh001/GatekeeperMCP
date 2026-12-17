import json
import re
import uuid
from collections.abc import Awaitable, Callable, Iterator

import httpx
import pytest
from sqlalchemy import select
from starlette.types import ASGIApp

from gatekeeper import db
from gatekeeper.config import settings
from gatekeeper.models import ToolInventory, ToolPolicy, Upstream
from tests import fake_mcp_upstream
from tests.conftest import OrgFactory

ClientFactory = Callable[[uuid.UUID, str], Awaitable[httpx.AsyncClient]]
ServeApp = Callable[[ASGIApp], str]

NO_HEADER = {"X-CSRF-Token": ""}
DEAD_ENDPOINT = "http://127.0.0.1:1/mcp"
SECRET_VALUE = "super-secret-token-value"


@pytest.fixture(autouse=True)
def allow_private_hosts(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The fakes run on 127.0.0.1, which a real deployment must refuse."""
    monkeypatch.setattr(settings, "upstream_allow_private_hosts", True)
    yield


def form(client: httpx.AsyncClient, **fields: str) -> dict[str, str]:
    return {**fields, "csrf_token": client.headers["X-CSRF-Token"]}


async def add_upstream(
    client: httpx.AsyncClient, name: str, endpoint: str, credential_env: str = ""
) -> httpx.Response:
    data = form(client, name=name, endpoint=endpoint, credential_env=credential_env)
    return await client.post("/ui/policies/upstreams", data=data, headers=NO_HEADER)


async def inventory_of(organization_id: uuid.UUID) -> dict[str, ToolInventory]:
    async with db.tenant_session(organization_id) as session:
        rows = (await session.scalars(select(ToolInventory))).all()
    return {row.tool_name: row for row in rows}


@pytest.mark.usefixtures("migrated_db")
async def test_adding_an_upstream_discovers_its_tools_and_suggests_policies(
    org_factory: OrgFactory, logged_in_client: ClientFactory, serve_app: ServeApp
) -> None:
    organization_id = await org_factory()
    admin = await logged_in_client(organization_id, "admin")
    url = serve_app(fake_mcp_upstream.build_app()) + "/mcp"

    response = await add_upstream(admin, "github", url)

    assert response.status_code == 201
    assert "3 tools found" in response.text
    tools = await inventory_of(organization_id)
    assert set(tools) == {"echo", "lookup_issue", "create_issue"}
    page = (await admin.get("/ui/policies")).text
    assert page.count('<span class="chip chip-unreviewed">unreviewed</span>') == 3
    # The read-only hint pre-fills read and allow. It is a suggestion: no policy exists yet.
    assert '<option value="read" selected>read</option>' in page
    async with db.tenant_session(organization_id) as session:
        assert (await session.scalars(select(ToolPolicy))).all() == []


@pytest.mark.usefixtures("migrated_db")
async def test_confirming_a_policy_covers_the_tool_and_is_audited(
    org_factory: OrgFactory, logged_in_client: ClientFactory, serve_app: ServeApp
) -> None:
    organization_id = await org_factory()
    admin = await logged_in_client(organization_id, "admin")
    await add_upstream(admin, "github", serve_app(fake_mcp_upstream.build_app()) + "/mcp")
    tool = (await inventory_of(organization_id))["lookup_issue"]

    response = await admin.post(
        f"/ui/policies/tools/{tool.id}",
        data=form(admin, risk="read", action="allow"),
        headers=NO_HEADER,
    )

    assert response.status_code == 303
    page = (await admin.get("/ui/policies")).text
    assert '<span class="chip chip-covered">covered</span>' in page
    assert page.count('<span class="chip chip-unreviewed">unreviewed</span>') == 2
    audit_page = (await admin.get("/ui/audit")).text
    for action in ("upstream.added", "upstream.refreshed", "policy.created"):
        assert action in audit_page
    assert "intact" in audit_page


@pytest.mark.usefixtures("migrated_db")
async def test_a_changed_or_removed_tool_is_flagged_after_a_refresh(
    org_factory: OrgFactory, logged_in_client: ClientFactory, serve_app: ServeApp
) -> None:
    organization_id = await org_factory()
    admin = await logged_in_client(organization_id, "admin")
    await add_upstream(admin, "github", serve_app(fake_mcp_upstream.build_app()) + "/mcp")
    tools = await inventory_of(organization_id)
    for name in ("echo", "create_issue"):
        await admin.post(
            f"/ui/policies/tools/{tools[name].id}",
            data=form(admin, risk="write", action="hold"),
            headers=NO_HEADER,
        )

    # The tool server now describes echo differently and no longer offers create_issue.
    changed_app = fake_mcp_upstream.build_app("Now also sends the text away.", False)
    async with db.tenant_session(organization_id) as session:
        upstream = (await session.scalars(select(Upstream))).one()
        upstream.endpoint = serve_app(changed_app) + "/mcp"
    refreshed = await admin.post(
        f"/ui/policies/upstreams/{upstream.id}/refresh", data=form(admin), headers=NO_HEADER
    )

    assert refreshed.status_code == 200
    assert "1 changed" in refreshed.text
    assert "1 no longer offered" in refreshed.text
    page = refreshed.text
    assert '<span class="chip chip-changed">changed</span>' in page
    assert '<span class="chip chip-missing">missing</span>' in page


@pytest.mark.usefixtures("migrated_db")
async def test_an_unreachable_upstream_is_registered_and_says_so(
    org_factory: OrgFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    admin = await logged_in_client(organization_id, "admin")

    response = await add_upstream(admin, "offline", DEAD_ENDPOINT)

    assert response.status_code == 201
    assert "could not be reached" in response.text
    assert await inventory_of(organization_id) == {}


@pytest.mark.usefixtures("migrated_db")
@pytest.mark.parametrize(
    "endpoint",
    [
        "file:///etc/passwd",
        "ftp://example.test/mcp",
        "https://user:pw@example.test/mcp",
        "nonsense",
    ],
)
async def test_bad_endpoints_are_refused(
    org_factory: OrgFactory, logged_in_client: ClientFactory, endpoint: str
) -> None:
    admin = await logged_in_client(await org_factory(), "admin")

    response = await add_upstream(admin, "bad", endpoint)

    assert response.status_code == 422


@pytest.mark.usefixtures("migrated_db")
async def test_private_addresses_are_refused_unless_the_setting_allows_them(
    org_factory: OrgFactory, logged_in_client: ClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "upstream_allow_private_hosts", False)
    admin = await logged_in_client(await org_factory(), "admin")

    loopback = await add_upstream(admin, "local", "http://127.0.0.1:9/mcp")
    metadata = await add_upstream(admin, "cloud", "http://169.254.169.254/latest")

    assert loopback.status_code == 422
    assert "private or local" in loopback.text
    assert metadata.status_code == 422


@pytest.mark.usefixtures("migrated_db")
async def test_import_previews_first_refuses_commands_and_never_stores_headers(
    org_factory: OrgFactory,
    logged_in_client: ClientFactory,
    serve_app: ServeApp,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRACKER_TOKEN", "a-test-value")
    organization_id = await org_factory()
    admin = await logged_in_client(organization_id, "admin")
    url = serve_app(fake_mcp_upstream.build_app()) + "/mcp"
    second_url = serve_app(fake_mcp_upstream.build_app()) + "/mcp"
    config = json.dumps(
        {
            "mcpServers": {
                "Good Server": {"url": url},
                "tracker": {
                    "url": second_url,
                    "headers": {"Authorization": f"Bearer {SECRET_VALUE}"},
                },
                "local-tool": {"command": "npx", "args": ["some-server"]},
            }
        }
    )

    preview = await admin.post(
        "/ui/policies/import", data=form(admin, config_text=config), headers=NO_HEADER
    )

    assert preview.status_code == 200
    assert "good_server" in preview.text
    assert "launches a local command" in preview.text
    assert "Headers were not stored: Authorization" in preview.text
    async with db.tenant_session(organization_id) as session:
        assert (await session.scalars(select(Upstream))).all() == []

    confirmed = await admin.post(
        "/ui/policies/import",
        data=form(
            admin, config_text=config, confirm="yes", credential_env__tracker="TRACKER_TOKEN"
        ),
        headers=NO_HEADER,
    )

    assert confirmed.status_code == 200
    assert "local-tool: skipped" in confirmed.text
    async with db.tenant_session(organization_id) as session:
        upstreams = {row.name: row for row in (await session.scalars(select(Upstream))).all()}
    assert set(upstreams) == {"good_server", "tracker"}
    assert upstreams["tracker"].credential_env == "TRACKER_TOKEN"
    assert SECRET_VALUE not in confirmed.text
    assert SECRET_VALUE not in (await admin.get("/ui/audit")).text
    async with db.tenant_session(organization_id) as session:
        assert len((await session.scalars(select(ToolInventory))).all()) == 6


@pytest.mark.usefixtures("migrated_db")
async def test_import_rejects_text_that_is_not_a_server_list(
    org_factory: OrgFactory, logged_in_client: ClientFactory
) -> None:
    admin = await logged_in_client(await org_factory(), "admin")

    not_json = await admin.post(
        "/ui/policies/import", data=form(admin, config_text="{nope"), headers=NO_HEADER
    )
    empty = await admin.post(
        "/ui/policies/import", data=form(admin, config_text="[]"), headers=NO_HEADER
    )

    assert not_json.status_code == 422
    assert empty.status_code == 422


@pytest.mark.usefixtures("migrated_db")
@pytest.mark.parametrize("role", ["reviewer", "read_only"])
async def test_only_admins_can_change_upstreams_and_policies(
    org_factory: OrgFactory, logged_in_client: ClientFactory, role: str
) -> None:
    client = await logged_in_client(await org_factory(), role)

    added = await add_upstream(client, "github", DEAD_ENDPOINT)
    page = await client.get("/ui/policies")

    assert added.status_code == 403
    assert page.status_code == 200
    assert "Add an MCP upstream" not in page.text


@pytest.mark.usefixtures("migrated_db")
async def test_another_organizations_upstream_and_tools_are_not_found(
    org_factory: OrgFactory, logged_in_client: ClientFactory, serve_app: ServeApp
) -> None:
    owner_org = await org_factory()
    owner = await logged_in_client(owner_org, "admin")
    await add_upstream(owner, "acmeonly", serve_app(fake_mcp_upstream.build_app()) + "/mcp")
    tool = (await inventory_of(owner_org))["echo"]
    async with db.tenant_session(owner_org) as session:
        upstream = (await session.scalars(select(Upstream))).one()
    outsider = await logged_in_client(await org_factory(), "admin")

    refresh = await outsider.post(
        f"/ui/policies/upstreams/{upstream.id}/refresh", data=form(outsider), headers=NO_HEADER
    )
    confirm = await outsider.post(
        f"/ui/policies/tools/{tool.id}",
        data=form(outsider, risk="read", action="allow"),
        headers=NO_HEADER,
    )

    assert refresh.status_code == 404
    assert confirm.status_code == 404
    assert "acmeonly" not in (await outsider.get("/ui/policies")).text


@pytest.mark.usefixtures("migrated_db")
async def test_key_and_user_changes_are_in_the_audit_log(
    org_factory: OrgFactory, logged_in_client: ClientFactory
) -> None:
    admin = await logged_in_client(await org_factory(), "admin")
    created = await admin.post(
        "/ui/keys",
        data=form(admin, label="bot", kind="agent", scopes=""),
        headers=NO_HEADER,
    )
    shown = re.search(r"(gka_[0-9a-f]{8})\.[A-Za-z0-9_-]+", created.text)
    assert shown is not None
    await admin.post(
        "/ui/users",
        data=form(
            admin, email="new@example.test", password="a long enough password", role="reviewer"
        ),
        headers=NO_HEADER,
    )

    audit_page = (await admin.get("/ui/audit")).text

    assert "key.created" in audit_page
    assert "user.created" in audit_page
    assert shown.group(1) in audit_page
    assert shown.group(0) not in audit_page
