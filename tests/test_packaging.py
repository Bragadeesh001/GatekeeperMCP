import json
import subprocess
import sys
from collections.abc import Callable

import httpx
import pytest
import structlog
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route
from starlette.types import ASGIApp

from gatekeeper.config import configure_logging, settings
from gatekeeper.main import create_app

SECRET_HEADER = "Bearer do-not-report-this"
SECRET_IN_MESSAGE = "jane@acme.com"


async def explode() -> None:
    raise RuntimeError(f"broke while handling {SECRET_IN_MESSAGE}")


async def write_a_log_line() -> None:
    structlog.get_logger().info("test line")


async def test_an_unhandled_error_is_reported_without_headers_or_messages(
    serve_app: Callable[[ASGIApp], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    reports: list[bytes] = []

    async def receive_report(request: Request) -> Response:
        reports.append(await request.body())
        reports.append(json.dumps(dict(request.headers)).encode())
        return Response(status_code=204)

    webhook = Starlette(routes=[Route("/report", receive_report, methods=["POST"])])
    monkeypatch.setattr(settings, "error_report_webhook_url", serve_app(webhook) + "/report")
    app = create_app("all")
    app.add_api_route("/explode", explode)

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/explode", headers={"Authorization": SECRET_HEADER})

    assert response.status_code == 500
    error = response.json()["error"]
    assert error["code"] == "internal_error"

    body, headers = reports
    report = json.loads(body)
    assert report["request_id"] == error["request_id"]
    assert report["path"] == "/explode"
    assert report["error_type"] == "RuntimeError"
    assert "in explode" in report["message"]
    for sent in (body, headers):
        assert b"do-not-report-this" not in sent
        assert SECRET_IN_MESSAGE.encode() not in sent


async def test_json_logs_are_one_object_per_line(
    capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "log_json", True)
    app = create_app("all")
    app.add_api_route("/log", write_a_log_line)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        await client.get("/log", headers={"X-Request-Id": "request-00000042"})

    lines = capfd.readouterr().out.strip().splitlines()
    monkeypatch.undo()
    configure_logging()

    records = [json.loads(line) for line in lines]
    found = [record for record in records if record["event"] == "test line"]
    assert found[0]["level"] == "info"
    assert found[0]["request_id"] == "request-00000042"


def test_the_demo_agent_dry_run_needs_no_server() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "scripts.demo_agent", "--dry-run", "--tool", "github.list_issues"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert "tools/list" in result.stdout
    assert "tools/call github.list_issues" in result.stdout
