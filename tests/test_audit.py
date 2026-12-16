import subprocess
import sys
import uuid

import pytest
from sqlalchemy import Engine, create_engine, select, text
from sqlalchemy.exc import DBAPIError

from gatekeeper import audit, db
from gatekeeper.config import settings
from gatekeeper.models import AuditEvent, AuditEventIn

INSUFFICIENT_PRIVILEGE = "42501"
EXIT_INTACT = 0
EXIT_BROKEN = 3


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


async def append_events(organization_id: uuid.UUID, count: int) -> None:
    async with db.tenant_session(organization_id) as session:
        for number in range(1, count + 1):
            event = AuditEventIn(
                organization_id=organization_id,
                actor_type="agent",
                actor_id="key-test",
                action=f"test.action.{number}",
                door="mcp",
                target="github.create_issue",
                decision="allow",
                request_id=f"request-{number:04d}-{uuid.uuid4().hex[:8]}",
                metadata={"number": number, "note": "unicode: é"},
            )
            await audit.append(session, event)


async def count_events(organization_id: uuid.UUID) -> int:
    async with db.tenant_session(organization_id) as session:
        rows = (
            await session.scalars(
                select(AuditEvent).where(AuditEvent.organization_id == organization_id)
            )
        ).all()
    return len(rows)


def run_verify_cli(organization_id: uuid.UUID) -> int:
    finished = subprocess.run(
        [sys.executable, "-m", "scripts.verify_chain", "--org", str(organization_id)],
        capture_output=True,
        text=True,
        check=False,
    )
    return finished.returncode


@pytest.mark.usefixtures("migrated_db")
async def test_three_events_get_sequence_numbers_and_linked_hashes() -> None:
    org = await make_organization("chain")
    await append_events(org, 3)

    async with db.tenant_session(org) as session:
        rows = (
            await session.scalars(
                select(AuditEvent).where(AuditEvent.organization_id == org).order_by(AuditEvent.seq)
            )
        ).all()
        result = await audit.verify_chain(session, org)

    assert [row.seq for row in rows] == [1, 2, 3]
    assert rows[0].prev_hash == audit.GENESIS_HASH
    assert rows[1].prev_hash == rows[0].hash
    assert rows[2].prev_hash == rows[1].hash
    assert result.ok is True
    assert result.checked == 3


@pytest.mark.usefixtures("migrated_db")
@pytest.mark.parametrize(
    "statement",
    [
        "update audit_events set action = 'changed' where organization_id = :org",
        "delete from audit_events where organization_id = :org",
        "truncate audit_events",
    ],
)
async def test_app_role_cannot_change_delete_or_truncate(statement: str) -> None:
    org = await make_organization("append-only")
    await append_events(org, 2)

    with pytest.raises(DBAPIError) as caught:
        async with db.tenant_session(org) as session:
            await session.execute(text(statement), {"org": str(org)} if ":org" in statement else {})

    assert caught.value.orig.sqlstate == INSUFFICIENT_PRIVILEGE  # type: ignore[union-attr]
    assert await count_events(org) == 2


@pytest.mark.usefixtures("migrated_db")
async def test_trigger_blocks_even_the_table_owner() -> None:
    org = await make_organization("trigger")
    await append_events(org, 1)

    # The owner role is allowed to update the table, so only the trigger stands in the way.
    assert settings.migration_database_url is not None
    owner_engine = create_engine(settings.migration_database_url)
    with pytest.raises(DBAPIError) as caught, owner_engine.begin() as connection:
        connection.execute(
            text("update audit_events set action = 'changed' where organization_id = :org"),
            {"org": str(org)},
        )
    owner_engine.dispose()

    assert caught.value.orig.sqlstate == INSUFFICIENT_PRIVILEGE  # type: ignore[union-attr]
    assert await count_events(org) == 1


@pytest.mark.usefixtures("migrated_db")
async def test_tampering_is_detected_and_reported(superuser_engine: Engine) -> None:
    tampered_org = await make_organization("tampered")
    intact_org = await make_organization("intact")
    await append_events(tampered_org, 3)
    await append_events(intact_org, 3)

    # What an insider with full database access could do:
    # switch the trigger off, edit one row, switch the trigger back on.
    with superuser_engine.begin() as connection:
        connection.execute(
            text("alter table audit_events disable trigger audit_events_immutable_rows")
        )
        connection.execute(
            text(
                "update audit_events set action = 'tampered' "
                "where organization_id = :org and seq = 2"
            ),
            {"org": str(tampered_org)},
        )
        connection.execute(
            text("alter table audit_events enable trigger audit_events_immutable_rows")
        )

    async with db.tenant_session(tampered_org) as session:
        result = await audit.verify_chain(session, tampered_org)
    assert result.ok is False
    assert result.broken_seq == 2

    assert run_verify_cli(tampered_org) == EXIT_BROKEN
    assert run_verify_cli(intact_org) == EXIT_INTACT
