import httpx
import pytest
from pydantic import ValidationError

from gatekeeper.config import EXAMPLE_SECRET_KEY, Settings, settings


async def test_health_returns_ok_and_build_sha(app_client: httpx.AsyncClient) -> None:
    response = await app_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "build_sha": settings.build_sha}


def test_missing_secret_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GATEKEEPER_SECRET_KEY", raising=False)
    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None)
    assert "gatekeeper_secret_key" in str(error.value)


def test_unknown_role_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    # A valid secret key first, so the role is the only invalid value.
    monkeypatch.setenv("GATEKEEPER_SECRET_KEY", "x" * 32)
    monkeypatch.setenv("GATEKEEPER_ROLE", "bogus")
    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None)
    assert "gatekeeper_role" in str(error.value)


def test_example_key_with_secure_cookies_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATEKEEPER_SECRET_KEY", EXAMPLE_SECRET_KEY)
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "true")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
