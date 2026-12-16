import uuid

import httpx
import pytest
import redis.asyncio
from sqlalchemy import text

from gatekeeper import db
from gatekeeper.models import User

CLOSED_PORT_REDIS_URL = "redis://127.0.0.1:1/0"


async def make_organization(label: str) -> uuid.UUID:
    """Each test creates its own organization with a unique slug, so tests never share rows."""
    slug = f"{label}-{uuid.uuid4().hex[:8]}"
    async with db.system_session() as session:
        result = await session.execute(
            text("select gatekeeper_create_organization(:slug, :name)"),
            {"slug": slug, "name": f"Org {label}"},
        )
        organization_id: uuid.UUID = result.scalar_one()
    return organization_id


async def make_user(organization_id: uuid.UUID, email: str) -> uuid.UUID:
    user_id = uuid.uuid4()
    async with db.tenant_session(organization_id) as session:
        session.add(User(id=user_id, organization_id=organization_id, email=email, role="admin"))
    return user_id


@pytest.mark.usefixtures("migrated_db")
async def test_tenant_cannot_read_another_tenants_user() -> None:
    org_a = await make_organization("tenant-a")
    org_b = await make_organization("tenant-b")
    await make_user(org_a, "a@example.test")
    user_b = await make_user(org_b, "b@example.test")

    async with db.tenant_session(org_a) as session:
        other_tenants_user = await session.get(User, user_b)
    assert other_tenants_user is None


@pytest.mark.usefixtures("migrated_db")
async def test_session_without_a_tenant_sees_no_users() -> None:
    org = await make_organization("no-tenant")
    await make_user(org, "someone@example.test")

    async with db.system_session() as session:
        result = await session.execute(text("select count(*) from users"))
    assert result.scalar_one() == 0


@pytest.mark.usefixtures("migrated_db")
async def test_app_role_is_not_a_superuser_and_cannot_bypass_row_security() -> None:
    async with db.system_session() as session:
        result = await session.execute(
            text("select rolsuper, rolbypassrls from pg_roles where rolname = current_user")
        )
        rolsuper, rolbypassrls = result.one()
    assert rolsuper is False
    assert rolbypassrls is False


@pytest.mark.usefixtures("migrated_db")
async def test_ready_is_ok_then_503_when_redis_is_unreachable(
    app_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    healthy = await app_client.get("/ready")
    assert healthy.status_code == 200
    assert healthy.json() == {"status": "ready", "database": "ok", "redis": "ok"}

    monkeypatch.setattr(db, "redis_client", redis.asyncio.from_url(CLOSED_PORT_REDIS_URL))
    broken = await app_client.get("/ready")
    assert broken.status_code == 503
    assert broken.json()["redis"] == "error"
    assert broken.json()["database"] == "ok"
