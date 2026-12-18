# GatekeeperMCP

A gateway that sits between an AI agent and the MCP servers it uses. It decides which tool calls
run, holds risky ones until a person approves them, and records every decision.

The agent needs no code changes: point its MCP configuration at Gatekeeper and move the upstream
credentials into the gateway.

```mermaid
flowchart LR
    agent[AI agent] -->|agent key| gate[GatekeeperMCP]
    gate -->|allow| tools[MCP servers]
    gate -->|hold| reviewer[Reviewer]
    reviewer -->|approve or reject| gate
    gate --> audit[(Audit log)]
```

## What it does

- **Tool policies.** Each tool is set to allow, hold or deny. A tool without a policy is held.
- **Tool discovery.** Add an MCP server and its tools are listed for you. New and changed tools are
  flagged.
- **Human approval.** A held call sends nothing upstream. An approval works once, and only for the
  exact arguments that were reviewed.
- **Scrubbing.** Stored copies have emails, phone numbers, card numbers, common key formats and
  names replaced with placeholders. The upstream still receives the original values.
- **Limits.** Per organization: calls per minute, calls per run and repeated-call detection.
- **Audit log.** Append-only and hash-chained, with a command that verifies the chain.
- **Separate tenants.** Each organization has its own upstreams, policies, keys and users, enforced
  by PostgreSQL row-level security.

Gatekeeper only controls calls that go through it. If the agent keeps its own upstream token and a
direct connection, it can bypass every rule here.

## Quick start

You need Docker with Compose v2, [uv](https://docs.astral.sh/uv/) and git, on Linux, macOS or WSL2.
Native Windows is not supported.

```bash
git clone https://github.com/Bragadeesh001/GatekeeperMCP.git
cd GatekeeperMCP
cp .env.example .env
uv sync
docker compose up -d --wait postgres redis
uv run alembic upgrade head
uv run python -m scripts.seed
uv run --env-file .env fastapi dev gatekeeper/main.py
```

Open http://localhost:8000/ui/login and sign in:

| Field | Value |
|---|---|
| Organization | `demo` |
| Email | `admin@demo.local` |
| Password | the `SEED_ADMIN_PASSWORD` value in `.env` |

The seed script also adds sample upstreams. Some need credentials or parts that are not built yet,
so add your own upstream instead.

The values in `.env.example` are for local use only. For a server, follow [RUNBOOK.md](RUNBOOK.md).

## Connect an agent

1. **Credential.** If the MCP server needs a token, add it to `.env` under a name of your choice,
   for example `GITHUB_PERSONAL_ACCESS_TOKEN=...`, and restart Gatekeeper.
2. **Upstream.** On the Policies page, add the server with a name, its URL and the name of that
   variable. The token itself is never entered in the UI or stored in the database. You can also
   paste an existing `mcpServers` configuration; entries that start a local command are refused.
3. **Policies.** Set each discovered tool to allow, hold or deny.
4. **Key.** On the Keys page, create an `agent` key. It is shown once.
5. **Agent configuration.** Replace the direct server entry:

```json
{
  "mcpServers": {
    "gatekeeper": {
      "url": "http://localhost:8000/mcp",
      "headers": { "Authorization": "Bearer <agent key>" }
    }
  }
}
```

6. **Close the bypass.** Remove the old entry and revoke the token the agent used to hold.

Tools appear to the agent as `<upstream>.<tool>`, for example `github.create_issue`.

A server on localhost or a private network is refused unless `UPSTREAM_ALLOW_PRIVATE_HOSTS=true`.

To check the connection without an agent, set `DEMO_AGENT_KEY` in `.env` and run:

```bash
uv run --env-file .env python -m scripts.demo_agent
```

## How approval works

1. A held call creates a ticket, and Gatekeeper keeps the request open for `MCP_HOLD_SECONDS`
   (30 by default).
2. If a reviewer approves in that time, the call runs and the agent gets the result.
3. If not, the agent gets `pending_approval` with the ticket number. After approval it must send the
   identical call again, which then runs once.

Tickets expire after 24 hours by default.

| Role | Can |
|---|---|
| `admin` | everything, including upstreams, policies, keys and users |
| `reviewer` | approve and reject tickets |
| `read_only` | look only |

## Configuration

All settings come from `.env`. The ones you are likely to change:

| Variable | Meaning |
|---|---|
| `GATEKEEPER_SECRET_KEY` | signs sessions; at least 32 characters |
| `MCP_HOLD_SECONDS` | how long a held call waits for a reviewer |
| `MCP_ALLOWED_ORIGINS` | browser origins allowed to call `/mcp` |
| `UPSTREAM_ALLOW_PRIVATE_HOSTS` | allow upstreams on private addresses |
| `SCRUB_FAIL_CLOSED` | refuse calls when name detection fails |
| `ERROR_REPORT_WEBHOOK_URL` | where to send crash reports |
| `LOG_JSON` | write application logs as JSON |

## Current limitations

- **Only the MCP door exists.** REST and LLM proxies are deferred, and the database wire proxy was
  dropped. Spending caps have no effect on MCP tool calls.
- **The call limit is per agent key.** All calls from one key count as one run, 50 by default. The
  count resets only after 24 hours with no calls, so a busy agent gets blocked.
- **Repeated calls are refused.** By default the third identical call in a row is treated as a loop.
- **Limits have no UI.** They are columns on the `organizations` table.
- **No reviewer notifications.** Reviewers have to watch the queue.
- **No single sign-on** and no separate control and data deployment.
- **Scrubbing is not a guarantee.** Name detection can miss names or flag ordinary words, and a
  plain password has no shape to match.
- **Every key in an organization has the same policies.**
- **No login rate limit.**
- **Organizations** can only be created by the seed script.

## Development

```bash
docker compose up -d --wait postgres redis
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
uv run python -m scripts.verify_chain
```

Built with Python 3.14, FastAPI, PostgreSQL, Redis, SQLAlchemy, Presidio with spaCy, and HTMX.

| Path | Contents |
|---|---|
| `gatekeeper/door_mcp.py` | the MCP endpoint agents call |
| `gatekeeper/pipeline.py` | the one place that decides allow, hold or deny |
| `gatekeeper/ui.py` | the review UI |
| `migrations/` | database schema |
| `tests/` | tests, with local fake servers |
