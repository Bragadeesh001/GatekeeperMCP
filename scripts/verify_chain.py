"""Check the audit hash chain. Exit 0 if every chain is intact, 3 if one is broken, 2 on bad usage.

Connects as the table owner (MIGRATION_DATABASE_URL), so it can read every organization.
"""

import argparse
import asyncio
import sys
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from gatekeeper import audit
from gatekeeper.config import settings
from gatekeeper.models import Organization

EXIT_INTACT = 0
EXIT_BROKEN = 3  # exit code 2 is argparse's own, for bad usage


async def main(only_org: uuid.UUID | None) -> int:
    if not settings.migration_database_url:
        print("MIGRATION_DATABASE_URL is not set")
        return 1

    engine = create_async_engine(settings.migration_database_url)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    exit_code = EXIT_INTACT
    async with session_factory() as session:
        if only_org is not None:
            org_ids = [only_org]
        else:
            org_ids = list(await session.scalars(select(Organization.id).order_by(Organization.id)))
        for org_id in org_ids:
            result = await audit.verify_chain(session, org_id)
            if result.ok:
                print(f"org {org_id}: intact, {result.checked} events")
            else:
                print(f"org {org_id}: BROKEN at seq {result.broken_seq}")
                exit_code = EXIT_BROKEN
    await engine.dispose()
    return exit_code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify the audit hash chain.")
    parser.add_argument("--org", type=uuid.UUID, help="check one organization (default: all)")
    args = parser.parse_args()
    sys.exit(asyncio.run(main(args.org)))
