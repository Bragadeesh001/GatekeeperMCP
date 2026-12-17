"""All settings, named constants and logging setup. Nothing else reads the environment."""

from __future__ import annotations

import logging
import os
from datetime import date
from decimal import Decimal
from typing import Literal

import structlog
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

SERVE_CHECK_PORT = 8765
CHARS_PER_TOKEN_ESTIMATE = 4
DEFAULT_MAX_TOKENS = 1024
EXAMPLE_SECRET_KEY = "local-dev-secret-change-me-0123456789abcdef"

# USD per 1M tokens, as (effective_from, input, output). The newest row that has started wins.
# Source: https://aistudio.google.com/docs/pricing, read on 2026-12-15 (re-check every 30 days).
PRICES_PER_MILLION_TOKENS: dict[str, list[tuple[date, Decimal, Decimal]]] = {
    "gemini-4-carbon": [(date(2026, 12, 15), Decimal("4.00"), Decimal("20.00"))],
    "gemini-4-neon": [(date(2026, 12, 15), Decimal("3.00"), Decimal("15.00"))],
    "gemini-4-hydrogen": [(date(2026, 12, 15), Decimal("1.50"), Decimal("7.50"))],
    "gemini-3.8-flash": [
        (date(2026, 12, 15), Decimal("0.75"), Decimal("3.75")),
        (date(2027, 1, 1), Decimal("1.50"), Decimal("7.50")),
    ],
    "gemini-3.6-flash": [
        (date(2026, 12, 15), Decimal("0.75"), Decimal("3.75")),
        (date(2027, 1, 1), Decimal("1.50"), Decimal("7.50")),
    ],
    "gemini-3.5-flash-lite": [(date(2026, 12, 15), Decimal("0.30"), Decimal("2.50"))],
    "gemini-3.1-flash-lite": [(date(2026, 12, 15), Decimal("0.25"), Decimal("1.50"))],
    "gemini-2.5-flash-lite": [(date(2026, 12, 15), Decimal("0.10"), Decimal("0.40"))],
}


class Settings(BaseSettings):
    # A blank line in .env counts as unset, so blank optional values fall back to their default
    # and blank required ones fail.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    gatekeeper_secret_key: str = Field(min_length=32)
    gatekeeper_role: Literal["all", "control", "data"] = "all"
    build_sha: str = "dev"
    log_level: str = "info"
    log_json: bool = False
    database_url: str | None = None
    migration_database_url: str | None = None
    redis_url: str
    postgres_password: str = "postgres_local_pw"
    test_database_url: str = (
        "postgresql+psycopg://gatekeeper_app:app_local_pw@localhost:5432/gatekeeper_test"
    )
    test_migration_database_url: str = (
        "postgresql+psycopg://gatekeeper_owner:owner_local_pw@localhost:5432/gatekeeper_test"
    )
    test_redis_url: str = "redis://localhost:6379/1"
    test_superuser_database_url: str = (
        "postgresql+psycopg://postgres:postgres_local_pw@localhost:5432/gatekeeper_test"
    )
    session_cookie_secure: bool = False
    session_max_age_seconds: int = 28800
    seed_admin_password: str = "admin-local-pw-change-me"
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/"
    gemini_default_model: str = "gemini-3.1-flash-lite"
    gemini_api_key: str = ""
    github_personal_access_token: str = ""
    # Off by default: an admin-supplied upstream URL must not reach loopback or private networks.
    upstream_allow_private_hosts: bool = False
    mcp_hold_seconds: int = 30
    mcp_allowed_origins: str = "http://localhost:8000,http://127.0.0.1:8000"
    wire_port: int = 6432
    wire_host: str = "127.0.0.1"
    test_target_ro_dsn: str = (
        "postgresql://target_ro:target_ro_local_pw@localhost:5432/demo_target_test"
    )
    test_target_rw_dsn: str = (
        "postgresql://target_rw:target_rw_local_pw@localhost:5432/demo_target_test"
    )
    demo_target_ro_dsn: str = "postgresql://target_ro:target_ro_local_pw@localhost:5432/demo_target"
    demo_target_rw_dsn: str = "postgresql://target_rw:target_rw_local_pw@localhost:5432/demo_target"
    wire_hold_timeout_seconds: int = 300
    wire_tls_cert_file: str = ""
    wire_tls_key_file: str = ""
    wire_require_tls: bool = False
    rest_hold_timeout_seconds: int = 120
    scrub_fail_closed: bool = False
    scrub_mapping_ttl_seconds: int = 900
    prices_checked_on: str = "2026-12-15"
    oidc_enabled: bool = False
    oidc_issuer_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_url: str = "http://localhost:8000/auth/oidc/callback"
    oidc_role_claim: str = "gatekeeper_role"
    oidc_default_org_slug: str = "demo"
    control_plane_url: str = ""
    data_plane_token: str = ""
    policy_cache_ttl_seconds: int = 60
    audit_flush_interval_seconds: int = 5
    error_report_webhook_url: str = ""
    gatekeeper_domain: str = "localhost"
    demo_agent_key: str = ""
    demo_wire_key: str = ""

    @model_validator(mode="after")
    def check_values_needed_by_role(self) -> Settings:
        needs_database = self.gatekeeper_role in ("all", "control")
        missing_database = not self.database_url or not self.migration_database_url
        if needs_database and missing_database:
            raise ValueError("database_url and migration_database_url are required for this role")

        missing_plane = not self.control_plane_url or not self.data_plane_token
        if self.gatekeeper_role == "data" and missing_plane:
            raise ValueError("control_plane_url and data_plane_token are required for role data")

        has_oidc = self.oidc_issuer_url and self.oidc_client_id and self.oidc_client_secret
        if self.oidc_enabled and not has_oidc:
            raise ValueError("oidc issuer url, client id and client secret are required")

        # A production deployment must never boot on the example key.
        if self.session_cookie_secure and self.gatekeeper_secret_key == EXAMPLE_SECRET_KEY:
            raise ValueError("the example secret key cannot be used with secure cookies")
        return self


settings = Settings()


def price_for(model: str, on: date) -> tuple[Decimal, Decimal]:
    """Input and output USD per 1M tokens for a model on a date. Unknown models raise KeyError."""
    rows = PRICES_PER_MILLION_TOKENS[model]
    chosen = rows[0]
    for row in rows:
        if row[0] <= on:
            chosen = row
    return chosen[1], chosen[2]


def read_upstream_secret(name: str) -> str:
    """Upstream credentials are referenced by env-var name and read from the process environment."""
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"upstream credential {name} is not set")
    return value


def configure_logging() -> None:
    if settings.log_json:
        renderer: structlog.typing.Processor = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer()
    # cache_logger_on_first_use stays at its default (False) so tests can swap processors
    # and structlog.testing.capture_logs() still sees events.
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.getLevelNamesMapping()[settings.log_level.upper()]
        ),
    )
