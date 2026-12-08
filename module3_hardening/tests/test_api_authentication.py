"""Focused tests for the FastAPI authentication boundary."""

from unittest.mock import patch
import os
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from module3_hardening import database
os.environ["AITM_ENV"] = "development"
os.environ.pop("AITM_PUBLIC_ORIGIN", None)
from module3_hardening.api import app


@pytest.fixture
def client():
    db_path = Path(__file__).parent / f".auth-api-{uuid.uuid4().hex}.sqlite3"
    with patch.object(database, "DB_PATH", db_path):
        database.init_db()
        database.create_auth_user("api-test-user", "test-password")
        with TestClient(app, base_url="http://localhost:8000") as test_client:
            yield test_client
    db_path.unlink(missing_ok=True)


def login(client):
    response = client.post("/api/auth/login", json={"username": "api-test-user", "password": "test-password"})
    assert response.status_code == 200
    return response


def test_successful_login_sets_development_cookie_without_returning_session_token(client):
    response = login(client)
    assert "session_token" not in response.json()
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie and "Path=/" in cookie and "Max-Age=3600" in cookie
    assert "Secure" not in cookie
    assert client.cookies.get("aitm_auth_session")


def test_invalid_credentials_are_generic(client):
    response = client.post("/api/auth/login", json={"username": "api-test-user", "password": "wrong"})
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password"


def test_authentication_csrf_and_logout_revoke_session(client):
    assert client.get("/api/v1/dashboard/summary").status_code == 401
    login(client)
    assert client.get("/api/v1/dashboard/summary").status_code == 200
    csrf = client.get("/api/auth/csrf")
    assert csrf.status_code == 200
    token = csrf.json()["csrf_token"]
    assert client.post("/api/v1/lab/reset").status_code == 403
    assert client.post("/api/v1/lab/reset", headers={"X-CSRF-Token": "invalid"}).status_code == 403
    assert client.post("/api/v1/lab/reset", headers={"X-CSRF-Token": token}).status_code == 200
    session_token = client.cookies.get("aitm_auth_session")
    logout = client.post("/api/auth/logout", headers={"X-CSRF-Token": token})
    assert logout.status_code == 200
    assert database.validate_auth_session(session_token) is None
    assert client.get("/api/v1/dashboard/summary").status_code == 401


def test_health_is_public_dashboard_and_lab_are_protected(client):
    assert client.get("/api/defense/health").status_code == 200
    assert client.get("/", follow_redirects=False).status_code == 303
    assert client.get("/api/v1/lab/scenarios").status_code == 401


def test_cookie_is_secure_in_production(client, monkeypatch):
    from module3_hardening import api
    monkeypatch.setattr(api, "DEVELOPMENT_MODE", False)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://testserver")
    with TestClient(app, base_url="https://testserver") as https_client:
        response = https_client.post("/api/auth/login", json={"username": "api-test-user", "password": "test-password"}, headers={"Origin": "https://testserver"})
    assert "Secure" in response.headers["set-cookie"]


def test_login_origin_validation(client, monkeypatch):
    from module3_hardening import api
    monkeypatch.setattr(api, "DEVELOPMENT_MODE", False)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://sentinel.example")
    with TestClient(app, base_url="https://sentinel.example") as https_client:
        payload = {"username": "api-test-user", "password": "test-password"}
        assert https_client.post("/api/auth/login", json=payload, headers={"Origin": "https://sentinel.example"}).status_code == 200
        assert https_client.post("/api/auth/login", json=payload, headers={"Origin": "https://evil.example"}).status_code == 403
        assert https_client.post("/api/auth/login", json=payload).status_code == 403


def test_production_https_redirect_hsts_and_forwarded_header_ignored(client, monkeypatch):
    from module3_hardening import api
    monkeypatch.setattr(api, "DEVELOPMENT_MODE", False)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://sentinel.example")
    with TestClient(app, base_url="http://sentinel.example", follow_redirects=False) as http_client:
        response = http_client.get("/api/defense/health", headers={"X-Forwarded-Proto": "https"})
        assert response.status_code == 308
        assert response.headers["location"].startswith("https://sentinel.example/")
        assert "Strict-Transport-Security" not in response.headers
    with TestClient(app, base_url="https://sentinel.example") as https_client:
        response = https_client.get("/api/defense/health")
        assert response.headers["strict-transport-security"].startswith("max-age=")


def test_login_throttle_threshold_cooldown_expiry_and_independent_clients(client):
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    for _ in range(2):
        database.record_login_failure("192.0.2.1", " Person ", threshold=2, cooldown_seconds=30, now=now)
    assert database.login_is_throttled("192.0.2.1", "person", threshold=2, now=now)
    assert not database.login_is_throttled("192.0.2.2", "person", threshold=2, now=now)
    assert not database.login_is_throttled("192.0.2.1", "person", threshold=2, now=now + timedelta(seconds=31))


def test_api_login_throttle_returns_generic_failure(client, monkeypatch):
    from module3_hardening import api
    monkeypatch.setattr(api, "LOGIN_FAILURE_LIMIT", 2)
    payload = {"username": "api-test-user", "password": "wrong"}
    assert client.post("/api/auth/login", json=payload).status_code == 401
    assert client.post("/api/auth/login", json=payload).status_code == 401
    blocked = client.post("/api/auth/login", json={"username": "api-test-user", "password": "test-password"})
    assert blocked.status_code == 401
    assert blocked.json()["detail"] == "Invalid username or password"


def test_dashboard_dynamic_rendering_escapes_api_values():
    dashboard = (Path(__file__).parents[1] / "static" / "dashboard.html").read_text(encoding="utf-8")
    assert "function escapeHTML" in dashboard
    assert "${escapeHTML(inc.title)}" in dashboard
    assert "${escapeHTML(e.user_alias || e.device_id)}" in dashboard
    assert "${escapeHTML(fb.explanation)}" in dashboard
    assert "onclick=\"investigateIncident(${escapeHTML(jsString(inc.incident_id))})\"" in dashboard
