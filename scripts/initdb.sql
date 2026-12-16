-- Runs once, as the postgres superuser, when the compose pgdata volume is first created.
-- Local-only passwords; production uses its own roles and secrets (RUNBOOK.md).

CREATE ROLE gatekeeper_owner LOGIN PASSWORD 'owner_local_pw';
CREATE ROLE gatekeeper_app LOGIN PASSWORD 'app_local_pw' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE target_ro LOGIN PASSWORD 'target_ro_local_pw' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE target_rw LOGIN PASSWORD 'target_rw_local_pw' NOSUPERUSER NOBYPASSRLS;

CREATE DATABASE gatekeeper OWNER gatekeeper_owner;
CREATE DATABASE gatekeeper_test OWNER gatekeeper_owner;
CREATE DATABASE demo_target OWNER target_rw;
CREATE DATABASE demo_target_test OWNER target_rw;

-- Postgres 15+ no longer grants CREATE on public to everyone; the owner owns the schema it migrates.
\connect gatekeeper
ALTER SCHEMA public OWNER TO gatekeeper_owner;
GRANT USAGE ON SCHEMA public TO gatekeeper_app;

\connect gatekeeper_test
ALTER SCHEMA public OWNER TO gatekeeper_owner;
GRANT USAGE ON SCHEMA public TO gatekeeper_app;

\connect demo_target
ALTER SCHEMA public OWNER TO target_rw;
GRANT USAGE ON SCHEMA public TO target_ro;

\connect demo_target_test
ALTER SCHEMA public OWNER TO target_rw;
GRANT USAGE ON SCHEMA public TO target_ro;
