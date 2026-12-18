# GatekeeperMCP runbook

One Linux VM with Docker Engine and Compose v2. Run every command from the repository folder.

What this deployment includes: the MCP door, the review UI, the audit log, all in one process
(`GATEKEEPER_ROLE=all`). The compose profile `split` is not supported yet: do not start it.

## First deployment

1. Point a DNS name at the VM and open ports 80 and 443. Nothing else needs to be public.
2. Create `.env`:

        cp .env.example .env

3. Change these in `.env` before the first start:

   | Variable | Value |
   |---|---|
   | `GATEKEEPER_SECRET_KEY` | output of `openssl rand -base64 48` |
   | `POSTGRES_PASSWORD`, `APP_DB_PASSWORD`, `OWNER_DB_PASSWORD` | three different random values, letters and digits only |
   | `SEED_ADMIN_PASSWORD` | a strong password for the first admin |
   | `SESSION_COOKIE_SECURE` | `true` |
   | `GATEKEEPER_DOMAIN` | your DNS name |
   | `MCP_ALLOWED_ORIGINS` | `https://<your DNS name>` |
   | `LOG_JSON` | `true` |

   Add one line per upstream credential, for example `GITHUB_PERSONAL_ACCESS_TOKEN=...`.

4. Start the database and replace the two local-only role passwords with the ones from `.env`:

        docker compose up -d --wait postgres redis
        docker compose exec postgres psql -U postgres -c "ALTER ROLE gatekeeper_app PASSWORD '<APP_DB_PASSWORD>'"
        docker compose exec postgres psql -U postgres -c "ALTER ROLE gatekeeper_owner PASSWORD '<OWNER_DB_PASSWORD>'"

   The demo roles `target_ro` and `target_rw` keep local passwords. Disable them in production:

        docker compose exec postgres psql -U postgres -c "ALTER ROLE target_ro NOLOGIN; ALTER ROLE target_rw NOLOGIN"

5. Build, migrate, create the first organization, start:

        export TAG=$(git rev-parse --short HEAD)
        docker build --build-arg BUILD_SHA=$TAG -t gatekeeper:$TAG .
        echo "GATEKEEPER_IMAGE_TAG=$TAG" >> .env
        docker compose --profile all run --rm gatekeeper alembic upgrade head
        docker compose --profile all run --rm gatekeeper python -m scripts.seed
        docker compose --profile all up -d --wait

6. Sign in at `https://<your DNS name>/ui/login`, organization `demo`, user `admin@demo.local`.
   The seed script is the only way to create an organization. Its sample upstreams can be ignored.

## Connect an agent

1. Policies page: add the MCP upstream and set a policy for each tool.
2. Keys page: create an `agent` key.
3. In the agent's MCP configuration, replace the direct server entry with
   `https://<your DNS name>/mcp` and the header `Authorization: Bearer <agent key>`.
4. Remove the direct entry and revoke the old upstream token the agent held.

To try it without an agent (set `DEMO_AGENT_KEY` in `.env` to the key):

    docker compose --profile all run --rm gatekeeper python -m scripts.demo_agent --base-url http://gatekeeper:8000

## Release

1. Note the current `GATEKEEPER_IMAGE_TAG` in `.env`.
2. Build the new image:

        git pull
        export TAG=$(git rev-parse --short HEAD)
        docker build --build-arg BUILD_SHA=$TAG -t gatekeeper:$TAG .

3. Set `GATEKEEPER_IMAGE_TAG` in `.env` to the new tag.
4. Migrate, then restart:

        docker compose --profile all run --rm gatekeeper alembic upgrade head
        docker compose --profile all up -d --wait

5. Check: `curl -s https://<your DNS name>/health` shows the new `build_sha`.

## Rollback

Set `GATEKEEPER_IMAGE_TAG` back to the previous value, then:

    docker compose --profile all up -d --wait

Migrations only add things, so the previous image runs on the new schema. Never run a downgrade
migration in production.

## Nightly jobs

Add to the VM's crontab, with the repository path filled in, and alert on a non-zero exit:

    0 2 * * * cd /srv/gatekeeper && docker compose exec -T postgres pg_dump -U postgres gatekeeper | gzip > /srv/backups/gatekeeper-$(date +\%F).sql.gz
    30 2 * * * cd /srv/gatekeeper && docker compose --profile all run --rm gatekeeper python -m scripts.verify_chain

Copy the backups off the VM.

## Settings worth knowing

| Variable | Effect |
|---|---|
| `AGENT_PUBLISH_HOST` | Not needed for MCP, which is served through Caddy on 443. |
| `UPSTREAM_ALLOW_PRIVATE_HOSTS` | `true` allows upstreams on private addresses. Leave `false` unless needed. |
| `MCP_HOLD_SECONDS` | How long a held call waits for a reviewer before answering "pending". |
| `SCRUB_FAIL_CLOSED` | `true` refuses calls when name detection fails. |
| `ERROR_REPORT_WEBHOOK_URL` | Receives request id, path, method, error type and code location of crashes. |

## Success metric queries

Run with `docker compose exec postgres psql -U postgres -d gatekeeper`.

Executed calls whose arguments differ from the approved ticket. Must always return 0:

    SELECT count(*) FROM audit_events e
    JOIN approval_tickets t ON t.id = (e.metadata ->> 'ticket_id')::uuid
    WHERE e.action = 'ticket.executed' AND e.metadata ->> 'args_hash' <> t.args_hash;

Pipeline time per allowed call (target p95 under 50 ms): the `decision made` log lines carry
`duration_ms`.

    docker compose --profile all logs --no-log-prefix gatekeeper \
      | jq -R 'fromjson? | select(.event == "decision made" and .action == "allow") | .duration_ms' \
      | sort -n | awk '{a[NR]=$1} END {if (NR) print a[int((NR - 1) * 0.95) + 1]}'
