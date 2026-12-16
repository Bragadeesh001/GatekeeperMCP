"""baseline tenancy

Revision ID: bd9df438e065
Revises:
Create Date: 2026-12-16

Tenant tables, row-level security, grants for the app role and the cross-tenant lookup functions.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "bd9df438e065"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# One statement per entry: the driver rejects several commands in one prepared statement.
UPGRADE_STATEMENTS = [
    """
    CREATE TABLE organizations (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
      name text NOT NULL,
      ticket_ttl_hours integer NOT NULL DEFAULT 24 CHECK (ticket_ttl_hours BETWEEN 1 AND 720),
      max_calls_per_run integer NOT NULL DEFAULT 50 CHECK (max_calls_per_run > 0),
      loop_threshold integer NOT NULL DEFAULT 3 CHECK (loop_threshold >= 2),
      rate_limit_per_minute integer NOT NULL DEFAULT 60 CHECK (rate_limit_per_minute > 0),
      daily_usd_cap numeric(12,2) NOT NULL DEFAULT 5.00 CHECK (daily_usd_cap >= 0),
      audit_retention_days integer NOT NULL DEFAULT 365 CHECK (audit_retention_days >= 30),
      created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE users (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      email text NOT NULL,
      password_hash text,
      oidc_subject text,
      role text NOT NULL CHECK (role IN ('admin', 'reviewer', 'read_only')),
      active boolean NOT NULL DEFAULT true,
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (organization_id, email),
      UNIQUE (organization_id, oidc_subject)
    )
    """,
    """
    CREATE TABLE api_keys (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      prefix text NOT NULL UNIQUE,
      key_hash char(64) NOT NULL,
      label text NOT NULL,
      kind text NOT NULL CHECK (kind IN ('agent', 'wire', 'data_plane')),
      scopes text[] NOT NULL DEFAULT '{}',
      created_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
      created_at timestamptz NOT NULL DEFAULT now(),
      last_used_at timestamptz,
      revoked_at timestamptz
    )
    """,
    "ALTER TABLE organizations ENABLE ROW LEVEL SECURITY",
    """
    CREATE POLICY tenant_isolation ON organizations
      USING (id = nullif(current_setting('app.org_id', true), '')::uuid)
    """,
    "ALTER TABLE users ENABLE ROW LEVEL SECURITY",
    """
    CREATE POLICY tenant_isolation ON users
      USING (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
      WITH CHECK (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
    """,
    "ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY",
    """
    CREATE POLICY tenant_isolation ON api_keys
      USING (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
      WITH CHECK (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
    """,
    "GRANT SELECT, UPDATE ON organizations TO gatekeeper_app",
    "GRANT SELECT, INSERT, UPDATE ON users, api_keys TO gatekeeper_app",
    # Definer functions run as gatekeeper_owner (the migration role), which owns the tables and is
    # therefore not subject to row-level security (it is enabled, not forced).
    """
    CREATE FUNCTION gatekeeper_create_organization(p_slug text, p_name text) RETURNS uuid
      LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp
      AS $$ INSERT INTO organizations (slug, name) VALUES (p_slug, p_name) RETURNING id $$
    """,
    """
    CREATE FUNCTION gatekeeper_org_id_by_slug(p_slug text) RETURNS uuid
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
      AS $$ SELECT id FROM organizations WHERE slug = p_slug $$
    """,
    """
    CREATE FUNCTION gatekeeper_lookup_api_key(p_prefix text)
      RETURNS TABLE (id uuid, organization_id uuid, key_hash char(64), kind text, scopes text[],
                     revoked_at timestamptz)
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
      AS $$ SELECT id, organization_id, key_hash, kind, scopes, revoked_at
            FROM api_keys WHERE prefix = p_prefix $$
    """,
    """
    REVOKE ALL ON FUNCTION gatekeeper_create_organization(text, text),
      gatekeeper_org_id_by_slug(text), gatekeeper_lookup_api_key(text) FROM PUBLIC
    """,
    """
    GRANT EXECUTE ON FUNCTION gatekeeper_create_organization(text, text),
      gatekeeper_org_id_by_slug(text), gatekeeper_lookup_api_key(text) TO gatekeeper_app
    """,
]

DOWNGRADE_STATEMENTS = [
    "DROP FUNCTION gatekeeper_lookup_api_key(text)",
    "DROP FUNCTION gatekeeper_org_id_by_slug(text)",
    "DROP FUNCTION gatekeeper_create_organization(text, text)",
    "DROP TABLE api_keys",
    "DROP TABLE users",
    "DROP TABLE organizations",
]


def upgrade() -> None:
    for statement in UPGRADE_STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE_STATEMENTS:
        op.execute(statement)
