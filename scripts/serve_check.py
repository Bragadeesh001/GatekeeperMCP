"""Start the real server, ask /health, stop it. Exit 0 when the endpoint answered correctly."""

import asyncio
import sys

import httpx2
import uvicorn

from gatekeeper.config import SERVE_CHECK_PORT, settings

POLL_INTERVAL_SECONDS = 0.2
POLL_TIMEOUT_SECONDS = 15


async def main() -> int:
    config = uvicorn.Config(
        "gatekeeper.main:app", host="127.0.0.1", port=SERVE_CHECK_PORT, log_level="warning"
    )
    server = uvicorn.Server(config)
    server_task = asyncio.create_task(server.serve())

    url = f"http://127.0.0.1:{SERVE_CHECK_PORT}/health"
    status = 0
    body: dict[str, str] = {}
    waited = 0.0
    async with httpx2.AsyncClient() as client:
        while waited < POLL_TIMEOUT_SECONDS:
            try:
                response = await client.get(url)
            except httpx2.HTTPError:
                await asyncio.sleep(POLL_INTERVAL_SECONDS)
                waited += POLL_INTERVAL_SECONDS
                continue
            status = response.status_code
            body = response.json()
            break

    # The only way the server is stopped: no kill, so it behaves the same on every platform.
    server.should_exit = True
    await server_task

    if status != 200 or body.get("build_sha") != settings.build_sha:
        print(f"serve_check failed: status={status} body={body}")
        return 1
    print("serve_check ok")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
