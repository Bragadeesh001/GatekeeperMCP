import re
import uuid
from collections.abc import Awaitable, Callable
from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from gatekeeper import db, pipeline
from gatekeeper.models import ApiKey, ApprovalTicket, ToolPolicy, Upstream, User
from tests.conftest import CreatedUser, OrgFactory
from tests.test_pipeline import UPSTREAM_NAME, seed_upstream

AgentKeyFactory = Callable[..., Awaitable[str]]
ClientFactory = Callable[[uuid.UUID, str], Awaitable[httpx.AsyncClient]]
UserFactory = Callable[[uuid.UUID, str], Awaitable[CreatedUser]]

TEMPLATE_PATH = Path(__file__).parent.parent / "gatekeeper" / "templates" / "ui.html"
TEXT_CONTRAST = 4.5
CONTROL_CONTRAST = 3.0
# A plain browser form post has no header, so the token has to come from the form field.
NO_HEADER = {"X-CSRF-Token": ""}
ADMIN_SCREENS = ["queue", "audit", "keys", "policies", "usage", "users"]


async def make_held_ticket(
    organization_id: uuid.UUID, agent_key_factory: AgentKeyFactory
) -> uuid.UUID:
    """A pending ticket: `create_issue` has no rule, so the call is held."""
    await seed_upstream(organization_id, [("list_*", "read", "allow")])
    key = await agent_key_factory(organization_id)
    decision = await pipeline.decide(
        "mcp",
        key,
        UPSTREAM_NAME,
        "create_issue",
        {"title": "<b> from jane@acme.com"},
        request_id="request-00000001",
    )
    assert decision.ticket_id is not None
    return decision.ticket_id


async def ticket_status(organization_id: uuid.UUID, ticket_id: uuid.UUID) -> str:
    async with db.tenant_session(organization_id) as session:
        ticket = await session.get(ApprovalTicket, ticket_id)
    assert ticket is not None
    return ticket.status


def form_token(client: httpx.AsyncClient) -> str:
    return client.headers["X-CSRF-Token"]


class ControlCollector(HTMLParser):
    """Collects every visible form control and every label target on a page."""

    def __init__(self) -> None:
        super().__init__()
        self.control_ids: list[str | None] = []
        self.label_targets: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "label" and values.get("for"):
            self.label_targets.add(str(values["for"]))
        is_visible_input = tag == "input" and values.get("type") != "hidden"
        if is_visible_input or tag in ("select", "textarea"):
            self.control_ids.append(values.get("id"))


def check_labels(html: str) -> None:
    collector = ControlCollector()
    collector.feed(html)
    for control_id in collector.control_ids:
        assert control_id is not None
        assert control_id in collector.label_targets


def luminance(hex_color: str) -> float:
    channels = []
    for start in (1, 3, 5):
        value = int(hex_color[start : start + 2], 16) / 255
        if value <= 0.03928:
            channels.append(value / 12.92)
        else:
            channels.append(((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast(first: str, second: str) -> float:
    lighter, darker = sorted((luminance(first), luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


@pytest.mark.usefixtures("migrated_db")
@pytest.mark.parametrize(
    "path",
    ["/ui", "/ui/queue", "/ui/audit", "/ui/keys", "/ui/policies", "/ui/usage", "/ui/users"]
    + [f"/ui/tickets/{uuid.uuid4()}"],
)
async def test_signed_out_requests_go_to_the_login_page(
    app_client: httpx.AsyncClient, path: str
) -> None:
    response = await app_client.get(path)

    assert response.status_code == 303
    assert response.headers["Location"] == "/ui/login"


@pytest.mark.usefixtures("migrated_db")
async def test_login_form_signs_in_and_a_wrong_password_does_not(
    app_client: httpx.AsyncClient, org_factory: OrgFactory, user_factory: UserFactory
) -> None:
    from gatekeeper.models import Organization

    organization_id = await org_factory()
    user = await user_factory(organization_id, "reviewer")
    async with db.tenant_session(organization_id) as session:
        organization = await session.get(Organization, organization_id)
    assert organization is not None
    form = {"org_slug": organization.slug, "email": user.email, "password": "wrong password"}

    failed = await app_client.post("/ui/login", data=form)
    assert failed.status_code == 401
    assert "wrong" in failed.text

    form["password"] = user.password
    signed_in = await app_client.post("/ui/login", data=form)
    assert signed_in.status_code == 303
    assert signed_in.headers["Location"] == "/ui/queue"
    assert (await app_client.get("/ui/queue")).status_code == 200

    signed_out = await app_client.post("/ui/logout", data={"csrf_token": "not the token"})
    assert signed_out.status_code == 403


@pytest.mark.usefixtures("migrated_db")
async def test_reviewer_approves_with_the_form_token_and_the_ticket_leaves_the_queue(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    ticket_id = await make_held_ticket(organization_id, agent_key_factory)
    reviewer = await logged_in_client(organization_id, "reviewer")
    assert str(ticket_id) in (await reviewer.get("/ui/queue")).text

    response = await reviewer.post(
        f"/ui/tickets/{ticket_id}/approve",
        data={"csrf_token": form_token(reviewer)},
        headers=NO_HEADER,
    )

    assert response.status_code == 303
    assert response.headers["Location"] == "/ui/queue"
    assert await ticket_status(organization_id, ticket_id) == "approved"
    assert str((await reviewer.get("/ui/queue")).text).count(str(ticket_id)) == 0


@pytest.mark.usefixtures("migrated_db")
async def test_a_post_without_the_token_is_refused_and_the_ticket_stays_pending(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    ticket_id = await make_held_ticket(organization_id, agent_key_factory)
    reviewer = await logged_in_client(organization_id, "reviewer")

    response = await reviewer.post(
        f"/ui/tickets/{ticket_id}/approve", data={"csrf_token": "wrong"}, headers=NO_HEADER
    )

    assert response.status_code == 403
    assert await ticket_status(organization_id, ticket_id) == "pending"


@pytest.mark.usefixtures("migrated_db")
async def test_htmx_approve_returns_an_empty_row_and_a_status_message(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    ticket_id = await make_held_ticket(organization_id, agent_key_factory)
    reviewer = await logged_in_client(organization_id, "reviewer")

    response = await reviewer.post(
        f"/ui/tickets/{ticket_id}/approve", data={"view": "pending"}, headers={"HX-Request": "true"}
    )

    assert response.status_code == 200
    assert str(ticket_id) not in response.text
    assert "Ticket approved." in response.text

    again = await reviewer.post(
        f"/ui/tickets/{ticket_id}/reject", data={"view": "pending"}, headers={"HX-Request": "true"}
    )
    assert again.status_code == 409
    assert again.headers["HX-Retarget"] == "#status"
    assert "Decision failed" in again.text


@pytest.mark.usefixtures("migrated_db")
async def test_a_read_only_user_can_look_but_not_decide(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    ticket_id = await make_held_ticket(organization_id, agent_key_factory)
    viewer = await logged_in_client(organization_id, "read_only")

    page = await viewer.get("/ui/queue")
    refused = await viewer.post(
        f"/ui/tickets/{ticket_id}/approve",
        data={"csrf_token": form_token(viewer)},
        headers=NO_HEADER,
    )

    assert page.status_code == 200
    assert "Approve" not in page.text
    assert refused.status_code == 403
    assert await ticket_status(organization_id, ticket_id) == "pending"


@pytest.mark.usefixtures("migrated_db")
async def test_queue_has_labels_chips_assets_and_security_headers(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    await make_held_ticket(organization_id, agent_key_factory)
    admin = await logged_in_client(organization_id, "admin")

    response = await admin.get("/ui/queue")

    check_labels(response.text)
    chips = re.findall(r'<span class="chip chip-(\w+)">(\w+)</span>', response.text)
    assert chips
    assert all(status == word for status, word in chips)
    assert "/static/htmx.min.js" in response.text
    assert "/static/app.js" in response.text
    assert (await admin.get("/static/htmx.min.js")).status_code == 200
    assert (await admin.get("/static/app.js")).status_code == 200
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "same-origin"
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.usefixtures("migrated_db")
async def test_every_admin_screen_renders_with_labelled_controls(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    await make_held_ticket(organization_id, agent_key_factory)
    admin = await logged_in_client(organization_id, "admin")

    for screen in ADMIN_SCREENS:
        response = await admin.get(f"/ui/{screen}")
        assert response.status_code == 200
        check_labels(response.text)
    audit_page = await admin.get("/ui/audit")
    assert "intact" in audit_page.text


def test_colour_tokens_meet_contrast_requirements() -> None:
    root_block = re.search(r":root\s*\{([^}]*)\}", TEMPLATE_PATH.read_text(encoding="utf-8"))
    assert root_block is not None
    tokens = dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6});", root_block.group(1)))

    assert contrast(tokens["text"], tokens["bg"]) >= TEXT_CONTRAST
    assert contrast(tokens["muted"], tokens["panel"]) >= TEXT_CONTRAST
    assert contrast(tokens["muted"], tokens["raised"]) >= TEXT_CONTRAST
    assert contrast(tokens["accent"], tokens["bg"]) >= TEXT_CONTRAST
    assert contrast(tokens["control-border"], tokens["panel"]) >= CONTROL_CONTRAST


@pytest.mark.usefixtures("migrated_db")
async def test_ticket_page_shows_the_arguments_and_history(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    ticket_id = await make_held_ticket(organization_id, agent_key_factory)
    reviewer = await logged_in_client(organization_id, "reviewer")

    found = await reviewer.get(f"/ui/tickets/{ticket_id}")
    missing = await reviewer.get(f"/ui/tickets/{uuid.uuid4()}")

    assert found.status_code == 200
    assert "pipeline.decided" in found.text
    # The placeholder is readable, and markup from the agent stays inert text.
    assert "&lt;b&gt; from &lt;EMAIL_1&gt;" in found.text
    assert "jane@acme.com" not in found.text
    assert missing.status_code == 404
    assert "Ticket not found." in missing.text


@pytest.mark.usefixtures("migrated_db")
async def test_admin_creates_and_revokes_a_key_and_the_key_is_shown_once(
    org_factory: OrgFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    admin = await logged_in_client(organization_id, "admin")
    reviewer = await logged_in_client(organization_id, "reviewer")
    form = {"label": "support bot", "kind": "agent", "scopes": ""}

    refused = await reviewer.post(
        "/ui/keys", data={**form, "csrf_token": form_token(reviewer)}, headers=NO_HEADER
    )
    created = await admin.post(
        "/ui/keys", data={**form, "csrf_token": form_token(admin)}, headers=NO_HEADER
    )

    assert refused.status_code == 403
    assert created.status_code == 201
    shown = re.search(r"gka_[0-9a-f]{8}\.[A-Za-z0-9_-]+", created.text)
    assert shown is not None
    assert shown.group(0) not in (await admin.get("/ui/keys")).text

    async with db.tenant_session(organization_id) as session:
        key = (await session.scalars(select(ApiKey).where(ApiKey.label == "support bot"))).one()
    revoked = await admin.post(
        f"/ui/keys/{key.id}/revoke", data={"csrf_token": form_token(admin)}, headers=NO_HEADER
    )
    assert revoked.status_code == 303
    async with db.tenant_session(organization_id) as session:
        assert (await session.get(ApiKey, key.id)).revoked_at is not None  # type: ignore[union-attr]


@pytest.mark.usefixtures("migrated_db")
async def test_admin_adds_and_deletes_a_policy(
    org_factory: OrgFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    await seed_upstream(organization_id, [])
    admin = await logged_in_client(organization_id, "admin")
    async with db.tenant_session(organization_id) as session:
        upstream = (await session.scalars(select(Upstream))).one()
    form = {
        "upstream_id": str(upstream.id),
        "tool_pattern": "fetch_*",
        "risk": "read",
        "action": "allow",
        "csrf_token": form_token(admin),
    }

    added = await admin.post("/ui/policies", data=form, headers=NO_HEADER)
    duplicate = await admin.post("/ui/policies", data=form, headers=NO_HEADER)

    assert added.status_code == 303
    assert duplicate.status_code == 409
    assert "fetch_*" in (await admin.get("/ui/policies")).text
    async with db.tenant_session(organization_id) as session:
        policy = (await session.scalars(select(ToolPolicy))).one()
    deleted = await admin.post(
        f"/ui/policies/{policy.id}/delete",
        data={"csrf_token": form_token(admin)},
        headers=NO_HEADER,
    )
    assert deleted.status_code == 303
    assert "fetch_*" not in (await admin.get("/ui/policies")).text


@pytest.mark.usefixtures("migrated_db")
async def test_admin_manages_users_but_cannot_lock_themselves_out(
    org_factory: OrgFactory, logged_in_client: ClientFactory
) -> None:
    organization_id = await org_factory()
    admin = await logged_in_client(organization_id, "admin")
    token = form_token(admin)
    new_user = {
        "email": "New.Person@example.test",
        "password": "a long enough password",
        "role": "reviewer",
        "csrf_token": token,
    }

    added = await admin.post("/ui/users", data=new_user, headers=NO_HEADER)
    short = await admin.post(
        "/ui/users",
        data={**new_user, "email": "x@example.test", "password": "short"},
        headers=NO_HEADER,
    )

    assert added.status_code == 303
    assert short.status_code == 422
    async with db.tenant_session(organization_id) as session:
        people = {person.email: person for person in (await session.scalars(select(User))).all()}
    assert "new.person@example.test" in people
    admin_user = next(person for person in people.values() if person.role == "admin")

    self_lockout = await admin.post(
        f"/ui/users/{admin_user.id}/update",
        data={"role": "reviewer", "active": "on", "csrf_token": token},
        headers=NO_HEADER,
    )
    assert self_lockout.status_code == 409

    other = people["new.person@example.test"]
    updated = await admin.post(
        f"/ui/users/{other.id}/update",
        data={"role": "read_only", "csrf_token": token},
        headers=NO_HEADER,
    )
    assert updated.status_code == 303
    async with db.tenant_session(organization_id) as session:
        changed = await session.get(User, other.id)
    assert changed is not None
    assert changed.role == "read_only"
    assert changed.active is False
