"""Database engine, the tenant session and the Redis client.

The engine is built on first use, so importing this module never needs DATABASE_URL. That is
what lets the data-plane role (step 17) run with Redis only.
"""

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import redis.asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from gatekeeper.config import settings

POOL_SIZE = 10
POOL_MAX_OVERFLOW = 10

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None

redis_client: redis.asyncio.Redis = redis.asyncio.from_url(
    settings.redis_url, decode_responses=True
)


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        if not settings.database_url:
            raise RuntimeError("DATABASE_URL is not set")
        _engine = create_async_engine(
            settings.database_url,
            pool_size=POOL_SIZE,
            max_overflow=POOL_MAX_OVERFLOW,
            pool_pre_ping=True,
        )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False)
    return _session_factory


@asynccontextmanager
async def tenant_session(organization_id: uuid.UUID) -> AsyncIterator[AsyncSession]:
    """A transaction in which Postgres only shows this organization's rows.

    This is the only place in the code base that sets the tenant.
    """
    async with get_session_factory()() as session, session.begin():
        await session.execute(
            text("select set_config('app.org_id', :org, true)"), {"org": str(organization_id)}
        )
        yield session


@asynccontextmanager
async def system_session() -> AsyncIterator[AsyncSession]:
    """A transaction with no tenant set: only for the lookup functions and `select 1`."""
    async with get_session_factory()() as session, session.begin():
        yield session
