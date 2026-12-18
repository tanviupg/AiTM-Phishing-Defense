"""Focused tests for the FastAPI authentication boundary."""

from contextlib import contextmanager
from unittest.mock import patch
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from module3_hardening import database
os.environ["AITM_ENV"] = "development"
os.environ.pop("AITM_PUBLIC_ORIGIN", None)
from module3_hardening.api import app


@pytest.fixture
def client(tmp_path):
    db_path = tmp_path / "auth-api.sqlite3"
    with patch.object(database, "DB_PATH", db_path):
        database.init_db()
        database.create_auth_user("api-test-user", "test-password", role="admin")
        with TestClient(app, base_url="http://localhost:8000") as test_client:
            yield test_client


def login(client):
    response = client.post("/api/auth/login", json={"username": "api-test-user", "password": "test-password"})
    assert response.status_code == 200
    return response


@contextmanager
def authenticated_role_client(role):
    username = f"role-{role}"
    database.create_auth_user(username, "role-test-password", role=role)
    with TestClient(app, base_url="http://localhost:8000") as role_client:
        response = role_client.post(
            "/api/auth/login",
            json={"username": username, "password": "role-test-password"},
        )
        assert response.status_code == 200
        csrf = role_client.get("/api/auth/csrf")
        assert csrf.status_code == 200
        role_client.headers.update({"X-CSRF-Token": csrf.json()["csrf_token"]})
        yield role_client


def seed_soc_records():
    database.record_event({
        "session_id": "SES-ROLE-EVENT",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "scenario": "role-test",
        "redirect_chain": [],
    })
    database.record_session(
        "SES-ROLE-REVOKE",
        "role-test@lab.local",
        "synthetic-client",
        "192.0.2.10",
        "role-test",
    )
    database.record_incident({
        "incident_id": "INC-ROLE-TEST",
        "session_id": "SES-ROLE-REVOKE",
        "title": "Synthetic role authorization test",
        "severity": "High",
        "risk_score": 70,
        "risk_level": "HIGH",
        "status": "Open",
        "user_alias": "role-test@lab.local",
        "scenario": "role-test",
        "signals": {},
        "formula_breakdown": {},
        "recommendations": [],
    })


def soc_database_snapshot():
    conn = database.get_db_connection()
    try:
        tables = [
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        return {
            table: [
                tuple(row)
                for row in conn.execute(f'SELECT * FROM "{table}" ORDER BY rowid')
            ]
            for table in tables
        }
    finally:
        conn.close()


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


def test_loopback_ip_login_serves_dashboard_and_unknown_routes_stay_404(client):
    with TestClient(app, base_url="http://127.0.0.1:8000") as loopback_client:
        assert loopback_client.get("/login").status_code == 200
        response = loopback_client.post(
            "/api/auth/login",
            json={"username": "api-test-user", "password": "test-password"},
            headers={"Origin": "http://127.0.0.1:8000"},
        )
        assert response.status_code == 200
        assert "aitm_auth_session" in response.headers["set-cookie"]

        dashboard = loopback_client.get("/")
        expected_dashboard = (Path(__file__).parents[1] / "static" / "dashboard.html").read_text(
            encoding="utf-8"
        )
        assert dashboard.status_code == 200
        assert dashboard.text == expected_dashboard
        assert loopback_client.get("/route-that-does-not-exist").status_code == 404


def test_development_login_rejects_non_loopback_and_wrong_port_origins(client):
    with TestClient(app, base_url="http://127.0.0.1:8000") as loopback_client:
        payload = {"username": "api-test-user", "password": "test-password"}
        for origin in ("http://192.0.2.10:8000", "http://127.0.0.1:8001"):
            response = loopback_client.post(
                "/api/auth/login",
                json=payload,
                headers={"Origin": origin},
            )
            assert response.status_code == 403


def test_dashboard_summary_exposes_authenticated_users_own_role(client):
    with authenticated_role_client("operator") as operator_client:
        summary = operator_client.get("/api/v1/dashboard/summary")

    assert summary.status_code == 200
    assert summary.json()["current_user"]["role"] == "operator"


def test_default_user_cannot_mutate_privileged_soc_state(client):
    database.create_auth_user("read-only-user", "test-password")
    with TestClient(app, base_url="http://localhost:8000") as user_client:
        response = user_client.post(
            "/api/auth/login",
            json={"username": "read-only-user", "password": "test-password"},
        )
        assert response.status_code == 200
        csrf = user_client.get("/api/auth/csrf").json()["csrf_token"]
        response = user_client.post("/api/v1/lab/reset", headers={"X-CSRF-Token": csrf})
        assert response.status_code == 403
        response = user_client.patch(
            "/api/v1/rules/DET-001",
            json={"weight": 20},
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == 403


def test_operator_cannot_change_administrator_settings(client):
    database.create_auth_user("api-operator", "test-password", role="operator")
    with TestClient(app, base_url="http://localhost:8000") as operator_client:
        login = operator_client.post(
            "/api/auth/login",
            json={"username": "api-operator", "password": "test-password"},
        )
        assert login.status_code == 200
        csrf = operator_client.get("/api/auth/csrf").json()["csrf_token"]
        response = operator_client.patch(
            "/api/v1/rules/DET-001",
            json={"weight": 20},
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == 403
        response = operator_client.post(
            "/api/v1/lab/scenarios/SCN-001/run",
            headers={"X-CSRF-Token": csrf},
        )
        assert response.status_code == 200


def test_user_role_cannot_use_operator_or_admin_actions(client):
    seed_soc_records()
    with authenticated_role_client("user") as user_client:
        before = soc_database_snapshot()
        denied_responses = [
            user_client.post("/api/v1/lab/scenarios/SCN-001/run"),
            user_client.post("/api/v1/sessions/SES-ROLE-REVOKE/revoke", json={}),
            user_client.patch(
                "/api/v1/incidents/INC-ROLE-TEST/status",
                json={"status": "Investigating"},
            ),
            user_client.post("/api/v1/sessions/SES-ROLE-REVOKE/test_access"),
            user_client.post("/api/v1/lab/reset"),
            user_client.patch("/api/v1/rules/DET-001", json={"weight": 20}),
            user_client.patch(
                "/api/v1/hardening/checklist/CHK-FIDO2-01",
                json={"status": "In progress"},
            ),
            user_client.post("/api/v1/events/ingest", json={}),
        ]

        assert [response.status_code for response in denied_responses] == [403] * 8
        assert soc_database_snapshot() == before


def test_operator_role_can_run_operate_and_cannot_administer(client):
    seed_soc_records()
    with authenticated_role_client("operator") as operator_client:
        scenario = operator_client.post("/api/v1/lab/scenarios/SCN-003/run")
        assert scenario.status_code == 200
        event = {
            "session_id": "SES-OPERATOR-INGEST",
            "timestamp": "2026-01-01T00:00:00+00:00",
            "auth_result": "success",
            "redirect_count": 1,
            "redirect_chain": ["portal.lab.local"],
            "tls_anomaly": False,
            "replay_indicator": False,
            "source_ip": "192.0.2.10",
            "device_id": "DEVICE-OPERATOR",
            "scenario": "normal",
        }
        assert operator_client.post("/api/v1/events/ingest", json=event).status_code == 200

        access = operator_client.post("/api/v1/sessions/SES-ROLE-REVOKE/test_access")
        assert access.status_code == 200
        assert access.json()["access_granted"] is True

        revoke = operator_client.post(
            "/api/v1/sessions/SES-ROLE-REVOKE/revoke",
            json={"performed_by": "operator-test"},
        )
        assert revoke.status_code == 200
        assert revoke.json()["status"] == "revoked"

        update_incident = operator_client.patch(
            "/api/v1/incidents/INC-ROLE-TEST/status",
            json={"status": "Investigating"},
        )
        assert update_incident.status_code == 200

        conn = database.get_db_connection()
        try:
            assert conn.execute(
                "SELECT status FROM sessions WHERE session_id = ?",
                ("SES-ROLE-REVOKE",),
            ).fetchone()["status"] == "revoked"
            assert conn.execute(
                "SELECT status FROM incidents WHERE incident_id = ?",
                ("INC-ROLE-TEST",),
            ).fetchone()["status"] == "Investigating"
        finally:
            conn.close()

        before_denied = soc_database_snapshot()
        denied_responses = [
            operator_client.post("/api/v1/lab/reset"),
            operator_client.patch("/api/v1/rules/DET-001", json={"weight": 20}),
            operator_client.patch("/api/v1/rules/DET-002", json={"threshold": 2}),
            operator_client.patch(
                "/api/v1/hardening/checklist/CHK-FIDO2-01",
                json={"status": "In progress"},
            ),
        ]
        assert [response.status_code for response in denied_responses] == [403] * 4
        assert soc_database_snapshot() == before_denied


def test_admin_role_can_perform_administrative_operations(client):
    seed_soc_records()
    with authenticated_role_client("admin") as admin_client:
        assert admin_client.post("/api/v1/lab/scenarios/SCN-001/run").status_code == 200
        assert admin_client.post(
            "/api/v1/sessions/SES-ROLE-REVOKE/revoke",
            json={"performed_by": "admin-test"},
        ).status_code == 200
        assert admin_client.patch(
            "/api/v1/incidents/INC-ROLE-TEST/status",
            json={"status": "Investigating"},
        ).status_code == 200

        rule = admin_client.patch(
            "/api/v1/rules/DET-001",
            json={"weight": 35, "enabled": False},
        )
        assert rule.status_code == 200
        assert rule.json()["weight"] == 35
        assert rule.json()["enabled"] == 0

        checklist = admin_client.patch(
            "/api/v1/hardening/checklist/CHK-FIDO2-01",
            json={"status": "In progress"},
        )
        assert checklist.status_code == 200
        assert checklist.json()["status"] == "In progress"

        reset = admin_client.post("/api/v1/lab/reset")
        assert reset.status_code == 200

        conn = database.get_db_connection()
        try:
            assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0
            assert tuple(conn.execute(
                "SELECT weight, enabled FROM detection_rules WHERE rule_id = ?",
                ("DET-001",),
            ).fetchone()) == (35, 0)
            assert conn.execute(
                "SELECT status FROM hardening_checklist_items WHERE item_id = ?",
                ("CHK-FIDO2-01",),
            ).fetchone()["status"] == "In progress"
        finally:
            conn.close()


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


def test_loopback_http_health_probe_returns_readiness_without_redirect(client, monkeypatch):
    from module3_hardening import api
    monkeypatch.setattr(api, "DEVELOPMENT_MODE", False)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://sentinel.example")
    with TestClient(
        app,
        base_url="http://sentinel.example",
        client=("127.0.0.1", 50000),
        follow_redirects=False,
    ) as health_client:
        response = health_client.get("/api/defense/health")

    assert response.status_code == 200
    assert response.json()["checks"]["database"] == "ready"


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


def test_production_import_requires_https_origin_and_development_import_succeeds():
    environment = os.environ.copy()
    environment["AITM_ENV"] = "production"
    environment.pop("AITM_PUBLIC_ORIGIN", None)
    production = subprocess.run(
        [sys.executable, "-c", "import module3_hardening.api"],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    assert production.returncode != 0
    assert "AITM_PUBLIC_ORIGIN" in production.stderr

    environment["AITM_ENV"] = "development"
    development = subprocess.run(
        [sys.executable, "-c", "import module3_hardening.api"],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    assert development.returncode == 0, development.stderr


def test_security_headers_are_present(client):
    response = client.get("/api/defense/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"


def test_wildcard_forwarded_header_trust_is_rejected(client, monkeypatch):
    from module3_hardening import api

    for trusted_proxy in ("*", "0.0.0.0/0", "::/0"):
        monkeypatch.setenv("AITM_TRUSTED_PROXY_HOSTS", trusted_proxy)
        with pytest.raises(RuntimeError, match="must not trust all"):
            api.run_standalone_server(host="127.0.0.1", port=8000)
