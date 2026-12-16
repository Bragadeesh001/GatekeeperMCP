import hashlib
import uuid
from collections.abc import Awaitable, Callable

import httpx
import pytest
from sqlalchemy import select

from gatekeeper import auth, db
from gatekeeper.models import ApiKey, AuditEvent, Organization
from tests.conftest import CreatedUser, OrgFactory

UserFactory = Callable[[uuid.UUID, str], Awaitable[CreatedUser]]
AgentKeyFactory = Callable[..., Awaitable[str]]
LoggedInClient = Callable[[uuid.UUID, str], Awaitable[httpx.AsyncClient]]

NEW_KEY_BODY = {"label": "ci agent", "kind": "agent", "scopes": []}


async def count_events(organization_id: uuid.UUID, action: str) -> int:
    async with db.tenant_session(organization_id) as session:
        rows = (
            await session.scalars(
                select(AuditEvent).where(
                    AuditEvent.organization_id == organization_id, AuditEvent.action == action
                )
            )
        ).all()
    return len(rows)


async def slug_of(organization_id: uuid.UUID) -> str:
    async with db.tenant_session(organization_id) as session:
        organization = await session.get(Organization, organization_id)
    assert organization is not None
    return organization.slug


@pytest.mark.usefixtures("migrated_db")
async def test_admin_creates_a_key_that_is_shown_once_and_stored_hashed(
    org_factory: OrgFactory, logged_in_client: LoggedInClient
) -> None:
    org = await org_factory()
    admin = await logged_in_client(org, "admin")

    response = await admin.post("/api/v1/api-keys", json=NEW_KEY_BODY)
    assert response.status_code == 201
    created = response.json()
    assert created["key"].startswith("gka_")

    async with db.tenant_session(org) as session:
        row = await session.get(ApiKey, uuid.UUID(created["id"]))
    assert row is not None
    assert row.prefix == created["prefix"]
    assert row.key_hash == hashlib.sha256(created["key"].encode("utf-8")).hexdigest()
    assert created["key"] not in (row.key_hash, row.prefix, row.label)

    later = await admin.get(f"/api/v1/api-keys/{created['id']}")
    assert later.status_code == 200
    assert "key" not in later.json()
    assert "key_hash" not in later.json()


@pytest.mark.usefixtures("migrated_db")
async def test_revoked_unknown_and_malformed_keys_are_rejected(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: LoggedInClient
) -> None:
    org = await org_factory()
    key = await agent_key_factory(org)

    authenticated = await auth.authenticate_api_key(key)
    assert authenticated is not None
    assert authenticated.organization_id == org
    assert authenticated.kind == "agent"

    admin = await logged_in_client(org, "admin")
    revoked = await admin.post(f"/api/v1/api-keys/{authenticated.key_id}/revoke")
    assert revoked.status_code == 200
    assert revoked.json()["revoked_at"] is not None

    assert await auth.authenticate_api_key(key) is None
    assert await count_events(org, "auth.key_rejected") == 1

    unknown = "gka_00000000." + "a" * 43
    assert await auth.authenticate_api_key(unknown) is None
    assert await auth.authenticate_api_key("not-a-key") is None
    assert await auth.authenticate_api_key("") is None
    # Only the revoked key left an event: guesses and garbage do not write to the audit log.
    assert await count_events(org, "auth.key_rejected") == 1


@pytest.mark.usefixtures("migrated_db")
async def test_correct_sign_in_returns_role_csrf_token_and_cookie(
    app_client: httpx.AsyncClient, org_factory: OrgFactory, user_factory: UserFactory
) -> None:
    org = await org_factory()
    user = await user_factory(org, "reviewer")

    response = await app_client.post(
        "/api/v1/session",
        json={"org_slug": await slug_of(org), "email": user.email, "password": user.password},
    )

    assert response.status_code == 200
    assert response.json()["role"] == "reviewer"
    assert response.json()["csrf_token"] != ""
    assert "gatekeeper_session" in response.headers.get("set-cookie", "")


@pytest.mark.usefixtures("migrated_db")
async def test_wrong_password_returns_401_and_sets_no_cookie(
    app_client: httpx.AsyncClient, org_factory: OrgFactory, user_factory: UserFactory
) -> None:
    org = await org_factory()
    user = await user_factory(org, "reviewer")

    response = await app_client.post(
        "/api/v1/session",
        json={"org_slug": await slug_of(org), "email": user.email, "password": "wrong-password"},
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "set-cookie" not in response.headers


@pytest.mark.usefixtures("migrated_db")
async def test_missing_csrf_token_and_wrong_role_fail_differently(
    org_factory: OrgFactory, logged_in_client: LoggedInClient
) -> None:
    org = await org_factory()
    admin = await logged_in_client(org, "admin")
    viewer = await logged_in_client(org, "read_only")

    without_token = await admin.post(
        "/api/v1/api-keys", json=NEW_KEY_BODY, headers={"X-CSRF-Token": ""}
    )
    assert without_token.status_code == 403
    assert without_token.json()["error"]["code"] == "csrf_failed"

    wrong_role = await viewer.post("/api/v1/api-keys", json=NEW_KEY_BODY)
    assert wrong_role.status_code == 403
    assert wrong_role.json()["error"]["code"] == "forbidden"


@pytest.mark.usefixtures("migrated_db")
async def test_another_organizations_key_is_not_found(
    org_factory: OrgFactory, agent_key_factory: AgentKeyFactory, logged_in_client: LoggedInClient
) -> None:
    org_a = await org_factory()
    org_b = await org_factory()
    key_b = await agent_key_factory(org_b)
    authenticated_b = await auth.authenticate_api_key(key_b)
    assert authenticated_b is not None

    admin_a = await logged_in_client(org_a, "admin")
    response = await admin_a.get(f"/api/v1/api-keys/{authenticated_b.key_id}")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


@pytest.mark.usefixtures("migrated_db")
async def test_listing_keys_without_signing_in_returns_401(app_client: httpx.AsyncClient) -> None:
    response = await app_client.get("/api/v1/api-keys")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
