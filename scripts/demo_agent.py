"""A tiny agent for trying a running Gatekeeper: list the tools, then optionally call one.

The agent key comes from DEMO_AGENT_KEY. With --dry-run nothing is sent.
"""

import argparse
import asyncio
import json
import sys
from typing import Any

import httpx2

from gatekeeper.config import settings

DEFAULT_BASE_URL = "http://localhost:8000"
# Longer than the gateway holds a call open while waiting for a reviewer.
REQUEST_TIMEOUT_SECONDS = 90


def planned_requests(tool: str | None, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    requests: list[dict[str, Any]] = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}]
    if tool is not None:
        params = {"name": tool, "arguments": arguments}
        requests.append({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": params})
    return requests


async def main(base_url: str, tool: str | None, arguments: dict[str, Any], dry_run: bool) -> int:
    url = f"{base_url.rstrip('/')}/mcp"
    requests = planned_requests(tool, arguments)
    if dry_run:
        for request in requests:
            name = request.get("params", {}).get("name", "")
            print(f"mcp: POST {url} {request['method']} {name}".rstrip())
        return 0

    if not settings.demo_agent_key:
        print("Set DEMO_AGENT_KEY to an agent key (Keys page in the UI).")
        return 1

    headers = {"Authorization": f"Bearer {settings.demo_agent_key}"}
    async with httpx2.AsyncClient(headers=headers, timeout=REQUEST_TIMEOUT_SECONDS) as client:
        for request in requests:
            try:
                response = await client.post(url, json=request)
                response.raise_for_status()
                result = response.json()["result"]
            except (httpx2.HTTPError, ValueError, KeyError) as exc:
                print(f"{request['method']} failed: {type(exc).__name__}: {exc}")
                return 1
            if request["method"] == "tools/list":
                names = [listed["name"] for listed in result["tools"]]
                print(f"tools: {len(names)}")
                for listed_name in names:
                    print(f"  {listed_name}")
            else:
                print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Call a running Gatekeeper as an agent would.")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--tool", help="a tool to call, as <upstream>.<tool>")
    parser.add_argument("--arguments", default="{}", type=json.loads, help="JSON object")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    sys.exit(asyncio.run(main(args.base_url, args.tool, args.arguments, args.dry_run)))
