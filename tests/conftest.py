"""Shared test fixtures.

The environment is re-pointed at the test stores BEFORE any gatekeeper module is imported,
because gatekeeper.config builds its Settings at import time. Gatekeeper modules are therefore
imported inside fixtures, never at the top of this file.
"""

import asyncio
import os
import secrets
import socket
import sys
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import Literal

import httpx
import pytest
import redis
import uvicorn
from alembic import command
from alembic.config import Config
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import Engine, create_engine, text
from starlette.types import ASGIApp

SERVER_START_TIMEOUT_SECONDS = 10

OrgFactory = Callable[[], Awaitable[uuid.UUID]]


class StoreSettings(BaseSettings):
    """The TEST_* variables from .env (blueprint section 10)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    test_database_url: str
    test_migration_database_url: str
    test_superuser_database_url: str
    test_redis_url: str
    test_target_ro_dsn: str
    test_target_rw_dsn: str


STORES = StoreSettings()
os.environ["DATABASE_URL"] = STORES.test_database_url
os.environ["MIGRATION_DATABASE_URL"] = STORES.test_migration_database_url
os.environ["REDIS_URL"] = STORES.test_redis_url
# Upstream credentials are read from the process environment by name, so export these too.
os.environ["TEST_TARGET_RO_DSN"] = STORES.test_target_ro_dsn
os.environ["TEST_TARGET_RW_DSN"] = STORES.test_target_rw_dsn
os.environ["GATEKEEPER_ROLE"] = "all"
# Port 0: the lifespan's wire listener takes an ephemeral port, so tests never collide with 6432.
os.environ["WIRE_PORT"] = "0"


@pytest.fixture(scope="session")
def event_loop_policy() -> asyncio.AbstractEventLoopPolicy:
    # Convenience only: async psycopg cannot run on the Windows Proactor loop. Steps 2+ are
    # supported on Linux, macOS or WSL2 (blueprint section 10), not on native Windows.
    if sys.platform == "win32":
        return asyncio.WindowsSelectorEventLoopPolicy()
    return asyncio.DefaultEventLoopPolicy()


@pytest.fixture(scope="session")
def migrated_db() -> None:
    """Migrate gatekeeper_test to head and empty the test Redis database, once per session."""
    command.upgrade(Config("alembic.ini"), "head")
    redis.Redis.from_url(STORES.test_redis_url).flushdb()


@pytest.fixture(scope="session")
def superuser_engine() -> Iterator[Engine]:
    """Superuser connection to gatekeeper_test, used only by the audit tamper test."""
    engine = create_engine(STORES.test_superuser_database_url)
    yield engine
    engine.dispose()


@pytest.fixture
async def app_client() -> AsyncIterator[httpx.AsyncClient]:
    """The app in-process, with its lifespan running, behind an httpx client."""
    from gatekeeper.main import app

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client


@pytest.fixture
def serve_app() -> Iterator[Callable[[ASGIApp], str]]:
    """Serve an ASGI app (a local fake) with uvicorn on 127.0.0.1 in a thread; returns its URL."""
    running: list[tuple[uvicorn.Server, threading.Thread]] = []

    def start(asgi_app: ASGIApp) -> str:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        config = uvicorn.Config(asgi_app, host="127.0.0.1", port=port, log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + SERVER_START_TIMEOUT_SECONDS
        while not server.started:
            if time.monotonic() > deadline:
                raise RuntimeError(f"local fake did not start on port {port}")
            time.sleep(0.05)
        running.append((server, thread))
        return f"http://127.0.0.1:{port}"

    yield start
    for server, thread in running:
        server.should_exit = True
        thread.join(timeout=SERVER_START_TIMEOUT_SECONDS)


@dataclass
class CreatedUser:
    id: uuid.UUID
    email: str
    password: str


@pytest.fixture
def org_factory() -> OrgFactory:
    """Make a new organization with a unique slug and return its id. Tests never share rows."""

    async def make_org() -> uuid.UUID:
        from gatekeeper import db

        slug = f"org-{uuid.uuid4().hex[:12]}"
        async with db.system_session() as session:
            result = await session.execute(
                text("select gatekeeper_create_organization(:slug, :name)"),
                {"slug": slug, "name": f"Test {slug}"},
            )
            organization_id: uuid.UUID = result.scalar_one()
        return organization_id

    return make_org


@pytest.fixture
def user_factory() -> Callable[[uuid.UUID, str], Awaitable[CreatedUser]]:
    """Make a user with a given role in an organization. Returns the id, email and password."""

    async def make_user(organization_id: uuid.UUID, role: str = "admin") -> CreatedUser:
        from gatekeeper import auth, db

        email = f"user-{uuid.uuid4().hex[:10]}@example.test"
        password = secrets.token_urlsafe(16)
        async with db.tenant_session(organization_id) as session:
            user_id = await auth.create_user(session, organization_id, email, password, role)
        return CreatedUser(id=user_id, email=email, password=password)

    return make_user


@pytest.fixture
def agent_key_factory() -> Callable[..., Awaitable[str]]:
    """Make an API key in an organization and return the plaintext key."""

    async def make_key(
        organization_id: uuid.UUID,
        kind: Literal["agent", "wire", "data_plane"] = "agent",
        scopes: Sequence[str] = (),
    ) -> str:
        from gatekeeper import auth, db

        async with db.tenant_session(organization_id) as session:
            created = await auth.create_api_key(
                session,
                organization_id,
                f"test {kind} key",
                kind,
                scopes,
                None,
            )
        return created.key

    return make_key


@pytest.fixture
async def logged_in_client(
    app_client: httpx.AsyncClient, user_factory: Callable[[uuid.UUID, str], Awaitable[CreatedUser]]
) -> AsyncIterator[Callable[[uuid.UUID, str], Awaitable[httpx.AsyncClient]]]:
    """Make a client already signed in with a user of the given role.

    The csrf_token from sign-in is set as the client's default X-CSRF-Token header, so every
    mutation carries it. A test that needs a missing token sends headers={"X-CSRF-Token": ""}.
    """
    from gatekeeper.main import app
    from gatekeeper.models import Organization

    clients: list[httpx.AsyncClient] = []

    async def make_client(organization_id: uuid.UUID, role: str = "admin") -> httpx.AsyncClient:
        from gatekeeper import db

        user = await user_factory(organization_id, role)
        async with db.tenant_session(organization_id) as session:
            organization = await session.get(Organization, organization_id)
        assert organization is not None

        transport = httpx.ASGITransport(app=app)
        client = httpx.AsyncClient(transport=transport, base_url="http://testserver")
        clients.append(client)
        response = await client.post(
            "/api/v1/session",
            json={"org_slug": organization.slug, "email": user.email, "password": user.password},
        )
        assert response.status_code == 200
        client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
        return client

    yield make_client
    for client in clients:
        await client.aclose()
