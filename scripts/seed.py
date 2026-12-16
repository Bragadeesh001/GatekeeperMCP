"""Create the demo organization and its sample data. Safe to run again: adds only what is missing.

With --new-key agent|wire|data_plane it also issues one API key and prints it. The key is shown
once and cannot be read back later.
"""

import argparse
import asyncio
import sys
import uuid
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert

from gatekeeper import auth, db
from gatekeeper.config import settings
from gatekeeper.models import KeyKind, ToolPolicy, Upstream, User

DEMO_SLUG = "demo"
DEMO_NAME = "Demo Organization"
DEMO_USERS = [("admin@demo.local", "admin"), ("reviewer@demo.local", "reviewer")]
DEMO_TARGET_ENDPOINT = "postgres://localhost:5432/demo_target"
WIRE_KEY_SCOPES = ["wire:read", "wire:write"]

# name, kind, endpoint, credential_env, config
UPSTREAMS: list[tuple[str, str, str, str | None, dict[str, Any]]] = [
    (
        "github",
        "rest",
        "https://api.github.com",
        "GITHUB_PERSONAL_ACCESS_TOKEN",
        {"auth_header": "Authorization", "auth_scheme": "Bearer"},
    ),
    (
        "github_mcp",
        "mcp",
        "https://api.githubcopilot.com/mcp/",
        "GITHUB_PERSONAL_ACCESS_TOKEN",
        {"transport": "http"},
    ),
    (
        "pg",
        "mcp",
        "stdio",
        None,
        {
            "transport": "stdio",
            "command": "uvx",
            "args": ["postgres-mcp@0.3.0", "--access-mode=restricted"],
            "env_from": {"DATABASE_URI": "DEMO_TARGET_RO_DSN"},
        },
    ),
    (
        "target",
        "postgres",
        DEMO_TARGET_ENDPOINT,
        None,
        {"read_dsn_env": "DEMO_TARGET_RO_DSN", "write_dsn_env": "DEMO_TARGET_RW_DSN"},
    ),
    (
        "gemini",
        "llm",
        settings.gemini_base_url,
        "GEMINI_API_KEY",
        {"default_model": settings.gemini_default_model},
    ),
]

# upstream name -> (tool pattern, risk, action, argument rules)
POLICIES: dict[str, list[tuple[str, str, str, dict[str, Any]]]] = {
    "github": [
        ("GET *", "read", "allow", {}),
        ("HEAD *", "read", "allow", {}),
        ("POST /repos/*/issues", "write", "hold", {}),
        ("DELETE *", "destructive", "deny", {}),
    ],
    "github_mcp": [
        ("get_*", "read", "allow", {}),
        ("list_*", "read", "allow", {}),
        ("create_*", "write", "hold", {}),
    ],
    "pg": [("execute_sql", "read", "allow", {"sql_argument": "sql"})],
    # The wire door has one tool. sql_classify still turns a write statement into a write.
    "target": [("query", "read", "allow", {})],
    "gemini": [("chat.completions", "read", "allow", {})],
}


async def find_or_create_organization() -> uuid.UUID:
    async with db.system_session() as session:
        result = await session.execute(
            text("select gatekeeper_org_id_by_slug(:slug)"), {"slug": DEMO_SLUG}
        )
        organization_id: uuid.UUID | None = result.scalar_one_or_none()
        if organization_id is not None:
            return organization_id
        result = await session.execute(
            text("select gatekeeper_create_organization(:slug, :name)"),
            {"slug": DEMO_SLUG, "name": DEMO_NAME},
        )
        created: uuid.UUID = result.scalar_one()
        print("created organization demo")
        return created


async def add_missing_data(organization_id: uuid.UUID) -> None:
    async with db.tenant_session(organization_id) as session:
        for email, role in DEMO_USERS:
            found = await session.scalar(select(User.id).where(User.email == email))
            if found is None:
                await auth.create_user(
                    session, organization_id, email, settings.seed_admin_password, role
                )
                print(f"created user {email}")

        for name, kind, endpoint, credential_env, config in UPSTREAMS:
            await session.execute(
                insert(Upstream)
                .values(
                    organization_id=organization_id,
                    name=name,
                    kind=kind,
                    endpoint=endpoint,
                    credential_env=credential_env,
                    config=config,
                )
                .on_conflict_do_nothing(index_elements=["organization_id", "name"])
            )

        upstream_rows = await session.execute(select(Upstream.name, Upstream.id))
        upstream_ids = {name: upstream_id for name, upstream_id in upstream_rows}
        for upstream_name, rules in POLICIES.items():
            for pattern, risk, action, argument_rules in rules:
                await session.execute(
                    insert(ToolPolicy)
                    .values(
                        organization_id=organization_id,
                        upstream_id=upstream_ids[upstream_name],
                        tool_pattern=pattern,
                        risk=risk,
                        action=action,
                        argument_rules=argument_rules,
                    )
                    .on_conflict_do_nothing(
                        index_elements=["organization_id", "upstream_id", "tool_pattern"]
                    )
                )


async def issue_key(organization_id: uuid.UUID, kind: KeyKind) -> str:
    scopes = WIRE_KEY_SCOPES if kind == "wire" else []
    async with db.tenant_session(organization_id) as session:
        created = await auth.create_api_key(
            session, organization_id, f"seed {kind} key", kind, scopes, None
        )
    return created.key


async def main(new_key_kind: KeyKind | None) -> int:
    if not settings.database_url:
        print("DATABASE_URL is not set")
        return 1

    organization_id = await find_or_create_organization()
    await add_missing_data(organization_id)
    print(f"demo organization is ready: {organization_id}")
    if new_key_kind is not None:
        print(
            f"new {new_key_kind} key (shown once): {await issue_key(organization_id, new_key_kind)}"
        )
    await db.get_engine().dispose()
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed the demo organization.")
    parser.add_argument("--new-key", choices=["agent", "wire", "data_plane"], dest="new_key")
    args = parser.parse_args()
    sys.exit(asyncio.run(main(args.new_key)))
