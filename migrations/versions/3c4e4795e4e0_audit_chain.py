"""audit chain

Revision ID: 3c4e4795e4e0
Revises: bd9df438e065
Create Date: 2026-12-16

The append-only audit_events table. The app role may only SELECT and INSERT, and triggers reject
UPDATE, DELETE and TRUNCATE for everyone. Each row also carries a hash that links it to the
previous row, so any later edit shows up when the chain is verified.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "3c4e4795e4e0"
down_revision: str | None = "bd9df438e065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# One statement per entry: the driver rejects several commands in one prepared statement.
UPGRADE_STATEMENTS = [
    """
    CREATE TABLE audit_events (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      seq bigint NOT NULL,
      occurred_at timestamptz NOT NULL,
      actor_type text NOT NULL CHECK (actor_type IN ('agent', 'user', 'system', 'data_plane')),
      actor_id text NOT NULL,
      action text NOT NULL,
      door text,
      target text NOT NULL,
      decision text,
      request_id text NOT NULL,
      metadata jsonb NOT NULL DEFAULT '{}',
      prev_hash char(64) NOT NULL,
      hash char(64) NOT NULL,
      UNIQUE (organization_id, seq)
    )
    """,
    "CREATE INDEX audit_events_org_time ON audit_events (organization_id, occurred_at DESC)",
    "ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY",
    """
    CREATE POLICY tenant_isolation ON audit_events
      USING (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
      WITH CHECK (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
    """,
    "GRANT SELECT, INSERT ON audit_events TO gatekeeper_app",
    """
    CREATE FUNCTION audit_events_reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = '42501';
    END $$
    """,
    """
    CREATE TRIGGER audit_events_immutable_rows BEFORE UPDATE OR DELETE ON audit_events
      FOR EACH ROW EXECUTE FUNCTION audit_events_reject_change()
    """,
    """
    CREATE TRIGGER audit_events_immutable_truncate BEFORE TRUNCATE ON audit_events
      FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_change()
    """,
]

DOWNGRADE_STATEMENTS = [
    "DROP TABLE audit_events",
    "DROP FUNCTION audit_events_reject_change()",
]


def upgrade() -> None:
    for statement in UPGRADE_STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE_STATEMENTS:
        op.execute(statement)
