"""policy tickets usage

Revision ID: 681c84a38a26
Revises: 3c4e4795e4e0
Create Date: 2026-12-16

Upstreams, tool policies, approval tickets and LLM usage records. The tickets and usage tables
land now so that later steps only add code, not schema.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "681c84a38a26"
down_revision: str | None = "3c4e4795e4e0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_TABLES = ["upstreams", "tool_policies", "approval_tickets", "usage_events"]

# One statement per entry: the driver rejects several commands in one prepared statement.
CREATE_STATEMENTS = [
    """
    CREATE TABLE upstreams (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_-]{0,39}$'),
      kind text NOT NULL CHECK (kind IN ('mcp', 'rest', 'postgres', 'llm')),
      endpoint text NOT NULL,
      credential_env text CHECK (credential_env ~ '^[A-Z][A-Z0-9_]*$'),
      config jsonb NOT NULL DEFAULT '{}',
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (organization_id, name)
    )
    """,
    """
    CREATE TABLE tool_policies (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      upstream_id uuid NOT NULL REFERENCES upstreams(id) ON DELETE CASCADE,
      tool_pattern text NOT NULL,
      risk text NOT NULL CHECK (risk IN ('read', 'write', 'destructive')),
      action text NOT NULL CHECK (action IN ('allow', 'hold', 'deny')),
      argument_rules jsonb NOT NULL DEFAULT '{}',
      created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (organization_id, upstream_id, tool_pattern)
    )
    """,
    """
    CREATE TABLE approval_tickets (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      door text NOT NULL CHECK (door IN ('mcp', 'llm', 'rest', 'wire')),
      upstream text NOT NULL,
      tool text NOT NULL,
      scrubbed_arguments jsonb NOT NULL,
      args_hash char(64) NOT NULL,
      summary text NOT NULL CHECK (char_length(summary) <= 2000),
      status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'executed')),
      requested_by_key_id uuid NOT NULL REFERENCES api_keys(id) ON DELETE RESTRICT,
      requested_by_user_id uuid REFERENCES users(id) ON DELETE RESTRICT,
      decided_by_user_id uuid REFERENCES users(id) ON DELETE RESTRICT,
      decided_at timestamptz,
      executed_at timestamptz,
      expires_at timestamptz NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(),
      CHECK (decided_by_user_id IS NULL OR requested_by_user_id IS NULL
             OR decided_by_user_id <> requested_by_user_id)
    )
    """,
    "CREATE INDEX approval_tickets_queue ON approval_tickets (organization_id, status, created_at DESC)",
    """
    CREATE INDEX approval_tickets_open_hash ON approval_tickets (organization_id, args_hash)
      WHERE status IN ('pending', 'approved')
    """,
    """
    CREATE INDEX approval_tickets_due ON approval_tickets (expires_at)
      WHERE status IN ('pending', 'approved')
    """,
    """
    CREATE TABLE usage_events (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
      api_key_id uuid NOT NULL REFERENCES api_keys(id) ON DELETE RESTRICT,
      model text NOT NULL,
      input_tokens integer NOT NULL CHECK (input_tokens >= 0),
      output_tokens integer NOT NULL CHECK (output_tokens >= 0),
      cost_usd numeric(14,6) NOT NULL,
      estimated boolean NOT NULL,
      request_id text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    "CREATE INDEX usage_events_org_time ON usage_events (organization_id, created_at DESC)",
]

GRANT_STATEMENTS = [
    "GRANT SELECT, INSERT, UPDATE, DELETE ON upstreams, tool_policies TO gatekeeper_app",
    "GRANT SELECT, INSERT, UPDATE ON approval_tickets TO gatekeeper_app",
    "GRANT SELECT, INSERT ON usage_events TO gatekeeper_app",
    """
    CREATE FUNCTION gatekeeper_due_ticket_orgs(p_now timestamptz) RETURNS SETOF uuid
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
      AS $$ SELECT DISTINCT organization_id FROM approval_tickets
            WHERE status IN ('pending', 'approved') AND expires_at <= p_now $$
    """,
    "REVOKE ALL ON FUNCTION gatekeeper_due_ticket_orgs(timestamptz) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION gatekeeper_due_ticket_orgs(timestamptz) TO gatekeeper_app",
]


def upgrade() -> None:
    for statement in CREATE_STATEMENTS:
        op.execute(statement)
    # The same tenant_isolation rule on every new table.
    for table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation ON {table}
              USING (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
              WITH CHECK (organization_id = nullif(current_setting('app.org_id', true), '')::uuid)
            """
        )
    for statement in GRANT_STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP FUNCTION gatekeeper_due_ticket_orgs(timestamptz)")
    for table in ["usage_events", "approval_tickets", "tool_policies", "upstreams"]:
        op.execute(f"DROP TABLE {table}")
