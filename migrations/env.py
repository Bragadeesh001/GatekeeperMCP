"""Alembic environment: hand-written SQL migrations, run as the table-owner role.

The URL comes from MIGRATION_DATABASE_URL through gatekeeper.config.Settings, which loads .env.
"""

from alembic import context
from sqlalchemy import create_engine, pool

from gatekeeper.config import Settings


def run_migrations_online() -> None:
    url = Settings().migration_database_url
    if not url:
        raise RuntimeError("MIGRATION_DATABASE_URL is not set")
    engine = create_engine(url, poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    raise RuntimeError("offline migrations are not supported; run: uv run alembic upgrade head")
run_migrations_online()
