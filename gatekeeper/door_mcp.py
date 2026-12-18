"""The MCP door: where an agent that speaks MCP reaches the gateway.

The door only speaks the protocol. Every allow, hold or deny comes from pipeline.decide. It is
written by hand (JSON-RPC 2.0 with JSON responses) so every tool call can be stopped before it is
forwarded. The MCP SDK is used only to talk to the real tool servers behind the gateway.
"""

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
import structlog
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from mcp import Client, MCPError, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from sqlalchemy import select

from gatekeeper import approvals, auth, db, pipeline
from gatekeeper.config import read_upstream_secret, settings
from gatekeeper.models import Decision, Upstream, error_response

TOOLS_CACHE_SECONDS = 60
LIST_TIMEOUT_SECONDS = 10
CALL_TIMEOUT_SECONDS = 60
MODERN_VERSION = "2026-07-28"
LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
HEADER_MISMATCH = -32020

CAPABILITIES = {"tools": {"listChanged": False}}

# What can go wrong when talking to a real tool server. ExceptionGroup is what the SDK's task
# groups raise when a connection fails.
UPSTREAM_ERRORS = (MCPError, httpx2.HTTPError, OSError, TimeoutError, RuntimeError, ExceptionGroup)

DENY_MESSAGES = {
    "tool_denied": "This tool is not allowed for your key.",
    "wrong_key_kind": "This key cannot be used on this door.",
    "rate_limited": "Too many calls in a minute. Slow down and try again.",
    "step_limit": "This run has used all of its allowed calls.",
    "loop_detected": "The same call was repeated too many times in a row.",
    "spend_cap": "The daily spend cap would be exceeded.",
    "scrub_failed": "The call could not be checked safely. Try again later.",
}

log = structlog.get_logger()
router = APIRouter()

# Per-upstream tool lists: upstream id -> (time stored, tools). Only successful lists are kept.
tools_cache: dict[uuid.UUID, tuple[float, list[dict[str, Any]]]] = {}


def rpc_result(rpc_id: Any, result: dict[str, Any]) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "result": result})


def rpc_error(rpc_id: Any, code: int, message: str, status: int = 200) -> JSONResponse:
    body = {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}
    return JSONResponse(body, status_code=status)


def tool_error(text: str, details: dict[str, Any]) -> dict[str, Any]:
    """A tool result that tells the agent the call did not run, in words it can show a person."""
    return {
        "content": [{"type": "text", "text": text}],
        "isError": True,
        "structuredContent": details,
    }


@asynccontextmanager
async def open_upstream(upstream: Upstream) -> AsyncIterator[Client]:
    """A connected SDK client for one real tool server, holding the gateway's own credentials."""
    config = upstream.config
    if config.get("transport") == "stdio":
        env = {
            variable: read_upstream_secret(env_name)
            for variable, env_name in config.get("env_from", {}).items()
        }
        command = StdioServerParameters(
            command=config["command"], args=config.get("args", []), env=env or None
        )
        async with Client(command) as client:
            yield client
        return

    headers = {}
    if upstream.credential_env:
        headers["Authorization"] = f"Bearer {read_upstream_secret(upstream.credential_env)}"
    async with (
        create_mcp_http_client(headers=headers or None) as http_client,
        Client(streamable_http_client(upstream.endpoint, http_client=http_client)) as client,
    ):
        yield client


async def tools_of(upstream: Upstream, use_cache: bool = True) -> list[dict[str, Any]]:
    cached = tools_cache.get(upstream.id)
    if use_cache and cached is not None and time.monotonic() - cached[0] < TOOLS_CACHE_SECONDS:
        return cached[1]
    async with asyncio.timeout(LIST_TIMEOUT_SECONDS), open_upstream(upstream) as client:
        listed = await client.list_tools()
    tools = [
        tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in listed.tools
    ]
    tools_cache[upstream.id] = (time.monotonic(), tools)
    return tools


async def list_tools(organization_id: uuid.UUID) -> dict[str, Any]:
    """Every tool of every MCP upstream of the organization, named <upstream>.<tool>."""
    async with db.tenant_session(organization_id) as session:
        upstreams = (
            await session.scalars(
                select(Upstream).where(Upstream.kind == "mcp").order_by(Upstream.name)
            )
        ).all()

    tools: list[dict[str, Any]] = []
    for upstream in upstreams:
        try:
            upstream_tools = await tools_of(upstream)
        except UPSTREAM_ERRORS as exc:
            # One broken tool server must not hide the healthy ones.
            log.error(
                "mcp.upstream_list_failed", upstream=upstream.name, error_type=type(exc).__name__
            )
            continue
        for tool in upstream_tools:
            tools.append({**tool, "name": f"{upstream.name}.{tool['name']}"})
    return {"tools": tools}


async def forward(upstream: Upstream, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Send the ORIGINAL arguments to the real tool server and return its answer unchanged."""
    try:
        async with asyncio.timeout(CALL_TIMEOUT_SECONDS), open_upstream(upstream) as client:
            result = await client.call_tool(tool, arguments)
    except UPSTREAM_ERRORS as exc:
        log.error("upstream call failed", upstream=upstream.name, error_type=type(exc).__name__)
        return tool_error(
            "upstream_error: the tool server could not be reached or failed.",
            {"status": "upstream_error"},
        )
    return result.model_dump(mode="json", by_alias=True, exclude_none=True)


def refusal(decision: Decision) -> dict[str, Any]:
    message = DENY_MESSAGES.get(decision.reason, "The call was refused.")
    return tool_error(
        f"{decision.reason}: {message}", {"status": "denied", "reason": decision.reason}
    )


def not_approved(status: str, ticket_id: uuid.UUID | None) -> dict[str, Any]:
    """The answer for a held call that no reviewer approved while the agent was waiting."""
    if status == "rejected":
        text = f"rejected: ticket {ticket_id} was rejected by a reviewer."
    elif status == "expired":
        text = f"expired: ticket {ticket_id} expired before a reviewer decided."
    else:
        status = "pending_approval"
        text = (
            f"pending_approval: ticket {ticket_id}. "
            "Retry this exact call after a reviewer approves it."
        )
    return tool_error(text, {"status": status, "ticket_id": str(ticket_id)})


async def call_tool(
    raw_key: str, organization_id: uuid.UUID, params: dict[str, Any], request_id: str
) -> dict[str, Any]:
    name = params.get("name")
    arguments = params.get("arguments") or {}
    if not isinstance(name, str) or "." not in name or not isinstance(arguments, dict):
        return tool_error(
            "invalid_request: send a tool name like <upstream>.<tool> and an arguments object.",
            {"status": "invalid_request"},
        )
    upstream_name, tool = name.split(".", 1)

    async with db.tenant_session(organization_id) as session:
        upstream = await session.scalar(
            select(Upstream).where(Upstream.name == upstream_name, Upstream.kind == "mcp")
        )
    if upstream is None:
        return tool_error(
            f"not_found: there is no tool server called {upstream_name}.", {"status": "not_found"}
        )

    decision = await pipeline.decide(
        "mcp", raw_key, upstream_name, tool, arguments, request_id=request_id
    )
    if decision.action == "deny":
        return refusal(decision)

    if decision.action == "hold":
        if decision.ticket_id is None:
            return tool_error(
                "internal_error: a held call has no ticket.", {"status": "internal_error"}
            )
        status = await approvals.wait_for_decision(
            organization_id, decision.ticket_id, settings.mcp_hold_seconds
        )
        if status != "approved":
            return not_approved(status, decision.ticket_id)
        # Asking again is what uses up the approval, so it can run only once.
        decision = await pipeline.decide(
            "mcp", raw_key, upstream_name, tool, arguments, request_id=request_id
        )
        if decision.action != "allow":
            return not_approved("pending", decision.ticket_id)

    return await forward(upstream, tool, arguments)


@router.get("/mcp")
async def refuse_get() -> Response:
    return Response(status_code=405, headers={"Allow": "POST"})


@router.post("/mcp")
async def handle_mcp(request: Request) -> Response:
    request_id = request.state.request_id

    allowed_origins = [origin.strip() for origin in settings.mcp_allowed_origins.split(",")]
    origin = request.headers.get("Origin")
    if origin is not None and origin not in allowed_origins:
        return error_response("forbidden", "This Origin is not allowed.", 403, request_id)

    authorization = request.headers.get("Authorization", "")
    raw_key = authorization.removeprefix("Bearer ").strip()
    key = await auth.authenticate_api_key(raw_key) if raw_key else None
    if key is None:
        return error_response(
            "unauthenticated",
            "Send your agent key as 'Authorization: Bearer <key>'.",
            401,
            request_id,
        )
    if key.kind != "agent":
        return error_response(
            "forbidden", "Only an agent key can use the MCP door.", 403, request_id
        )

    try:
        body = await request.json()
    except ValueError:
        return rpc_error(None, PARSE_ERROR, "The body is not valid JSON.", 400)
    if not isinstance(body, dict) or not isinstance(body.get("method"), str):
        return rpc_error(None, INVALID_REQUEST, "Send one JSON-RPC request object.", 400)
    rpc_id = body.get("id")
    method: str = body["method"]
    params = body.get("params") or {}
    if not isinstance(params, dict):
        return rpc_error(rpc_id, INVALID_PARAMS, "params must be an object.", 400)

    # A modern client repeats the method and tool name in headers so proxies can route on them.
    # If they disagree with the body, one of the two is lying.
    if request.headers.get("MCP-Protocol-Version") == MODERN_VERSION:
        header_method = request.headers.get("Mcp-Method")
        header_name = request.headers.get("Mcp-Name")
        if header_method != method or (
            method == "tools/call" and header_name != params.get("name")
        ):
            return rpc_error(rpc_id, HEADER_MISMATCH, "header and body disagree", 400)

    if "id" not in body or method.startswith("notifications/"):
        return Response(status_code=202)

    server_info = {"name": "gatekeeper", "version": settings.build_sha}
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in LEGACY_VERSIONS else LEGACY_VERSIONS[0]
        response = rpc_result(
            rpc_id,
            {"protocolVersion": version, "capabilities": CAPABILITIES, "serverInfo": server_info},
        )
        response.headers["Mcp-Session-Id"] = uuid.uuid4().hex
        return response
    if method == "ping":
        return rpc_result(rpc_id, {})
    if method == "server/discover":
        supported = [MODERN_VERSION, *LEGACY_VERSIONS]
        return rpc_result(
            rpc_id,
            {
                "supportedVersions": supported,
                "capabilities": CAPABILITIES,
                "serverInfo": server_info,
            },
        )
    if method == "tools/list":
        return rpc_result(rpc_id, await list_tools(key.organization_id))
    if method == "tools/call":
        return rpc_result(rpc_id, await call_tool(raw_key, key.organization_id, params, request_id))
    return rpc_error(rpc_id, METHOD_NOT_FOUND, "That method is not supported.")
