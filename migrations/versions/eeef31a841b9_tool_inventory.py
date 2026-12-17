"""tool inventory

Revision ID: eeef31a841b9
Revises: 681c84a38a26
Create Date: 2026-12-17

The tools each upstream exposes, as last seen by Gatekeeper. definition_hash covers the
description, input schema and hints, so a changed tool can be told apart from an unchanged one.
reviewed_hash is the definition_hash an admin last confirmed a policy for.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "eeef31a841b9"
down_revision: str | None = "681c84a38a26"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CREATE_STATEMENTS = [
    """
    CREATE TABLE tool_inventory (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      upstream_id uuid NOT NULL REFERENCES upstreams(id) ON DELETE CASCADE,
      tool_name text NOT NULL,
      description text NOT NULL DEFAULT '',
      annotations jsonb NOT NULL DEFAULT '{}',
      definition_hash char(64) NOT NULL,
      reviewed_hash char(64),
      missing boolean NOT NULL DEFAULT false,
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (organization_id, upstream_id, tool_name)
    )
    """,
    "ALTER TABLE tool_inventory ENABLE ROW LEVEL SECURITY",
    """
    CREATE POLICY tenant_isolation ON tool_inventory
      USING (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
      WITH CHECK (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
    """,
    "GRANT SELECT, INSERT, UPDATE ON tool_inventory TO gatekeeper_app",
]


def upgrade() -> None:
    for statement in CREATE_STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP TABLE tool_inventory")
