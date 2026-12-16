"""Shared test fixtures.

The environment is re-pointed at the test stores BEFORE any gatekeeper module is imported,
because gatekeeper.config builds its Settings at import time. Gatekeeper modules are therefore
imported inside fixtures, never at the top of this file.
"""

import asyncio
import os
import socket
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator

import httpx
import pytest
import redis
import uvicorn
from alembic import command
from alembic.config import Config
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import Engine, create_engine
from starlette.types import ASGIApp

SERVER_START_TIMEOUT_SECONDS = 10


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
