"""
Unit & Integration Tests for AiTM Sentinel 8-Screen REST API (v2).
Tests all 8 screen endpoints, SQLite persistence, scenario runner,
containment verification, and interactive training quiz.
"""

import sys
import logging
import json
import sqlite3
from pathlib import Path
from contextlib import closing
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient
from unittest.mock import patch
from module3_hardening.api import app
from module3_hardening import api, database, lab_scenarios
from module3_hardening.database import init_db, reset_test_data
from module3_hardening.database import create_auth_user
import uuid

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_clean_db(tmp_path):
    """Ensure clean database state before each test."""
    with patch.object(database, "DB_PATH", tmp_path / "api-v2.sqlite3"):
        init_db()
        username = f"api-test-{uuid.uuid4().hex}"
        create_auth_user(username, "test-password", role="admin")
        login = client.post("/api/auth/login", json={"username": username, "password": "test-password"})
        assert login.status_code == 200
        csrf = client.get("/api/auth/csrf")
        assert csrf.status_code == 200
        client.headers.update({"X-CSRF-Token": csrf.json()["csrf_token"]})
        yield
        client.headers.pop("X-CSRF-Token", None)
        client.cookies.clear()


def test_api_health():
    database_path = database.DB_PATH
    before = database_path.read_bytes()

    response = client.get("/api/defense/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["checks"]["database"] == "ready"
    assert "detection" in data["readiness_scope"]
    assert "containment are not tested" in data["readiness_scope"]
    assert "AiTM Sentinel" in data["platform"]
    assert database_path.read_bytes() == before


def test_health_missing_database_is_unhealthy_without_creating_file(
    tmp_path, monkeypatch
):
    missing_database = tmp_path / "missing.sqlite3"
    monkeypatch.setattr(database, "DB_PATH", missing_database)

    response = client.get("/api/defense/health")

    assert response.status_code == 503
    assert response.json()["detail"] == "Application database is not ready"
    assert not missing_database.exists()


def test_health_incomplete_schema_is_unhealthy_without_modifying_database(
    tmp_path, monkeypatch
):
    incomplete_database = tmp_path / "incomplete.sqlite3"
    connection = sqlite3.connect(incomplete_database)
    try:
        connection.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY)")
    finally:
        connection.close()
    before = incomplete_database.read_bytes()
    monkeypatch.setattr(database, "DB_PATH", incomplete_database)

    response = client.get("/api/defense/health")

    assert response.status_code == 503
    assert response.json()["detail"] == "Application database is not ready"
    assert incomplete_database.read_bytes() == before


def test_health_missing_login_throttle_table_is_unhealthy_without_modifying_database():
    database_path = database.DB_PATH
    connection = sqlite3.connect(database_path)
    try:
        connection.execute("DROP TABLE auth_login_throttle")
        connection.commit()
    finally:
        connection.close()
    before = database_path.read_bytes()

    response = client.get("/api/defense/health")

    assert response.status_code == 503
    assert response.json()["detail"] == "Application database is not ready"
    assert database_path.read_bytes() == before


def test_health_missing_required_columns_is_unhealthy_without_modifying_database():
    database_path = database.DB_PATH
    connection = sqlite3.connect(database_path)
    try:
        connection.execute("DROP TABLE events")
        connection.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY)")
        connection.commit()
    finally:
        connection.close()
    before = database_path.read_bytes()

    response = client.get("/api/defense/health")

    assert response.status_code == 503
    assert response.json()["detail"] == "Application database is not ready"
    assert database_path.read_bytes() == before


def test_health_inaccessible_database_is_unhealthy_without_creating_files(
    tmp_path, monkeypatch
):
    database_path = tmp_path / "database-directory"
    database_path.mkdir()
    monkeypatch.setattr(database, "DB_PATH", database_path)

    response = client.get("/api/defense/health")

    assert response.status_code == 503
    assert response.json()["detail"] == "Application database is not ready"
    assert list(database_path.iterdir()) == []


def test_screen_01_dashboard_summary():
    response = client.get("/api/v1/dashboard/summary")
    assert response.status_code == 200
    data = response.json()
    assert "summary_cards" in data
    assert "active_alerts" in data["summary_cards"]
    assert "detection_breakdown" in data
    assert data["environment"] == "ISOLATED LAB"


def test_dashboard_summary_tracks_persisted_data_and_empty_state():
    empty = client.get("/api/v1/dashboard/summary").json()
    assert empty["summary_cards"] == {
        "active_incidents": 0,
        "active_alerts": 0,
        "events_processed": 0,
        "suspicious_sessions": 0,
        "contained_sessions": 0,
        "revoked_sessions": 0,
        "total_incidents": 0,
    }
    assert empty["detection_breakdown"]["basis_count"] == 0
    assert set(empty["detection_breakdown"]["counts"].values()) == {0}
    assert set(empty["detection_breakdown"]["percentages"].values()) == {0}

    database.record_event({
        "event_id": "EVT-DASHBOARD-METRIC",
        "session_id": "SES-DASHBOARD-OPEN",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "scenario": "synthetic",
        "redirect_chain": [],
    })
    database.record_incident({
        "incident_id": "INC-DASHBOARD-OPEN",
        "session_id": "SES-DASHBOARD-OPEN",
        "title": "Synthetic open incident",
        "severity": "High",
        "risk_score": 75,
        "risk_level": "HIGH",
        "status": "Open",
        "formula_breakdown": {"variables": {"D": 1, "C": 0, "S": 1, "E": 0, "A": 0}},
    })
    database.record_incident({
        "incident_id": "INC-DASHBOARD-RESOLVED",
        "session_id": "SES-DASHBOARD-CONTAINED",
        "title": "Synthetic resolved incident",
        "severity": "Medium",
        "risk_score": 40,
        "risk_level": "MEDIUM",
        "status": "Resolved",
        "formula_breakdown": {"variables": {"D": 0, "C": 1, "S": 0, "E": 1, "A": 0}},
    })
    database.record_session(
        "SES-DASHBOARD-CONTAINED",
        "synthetic@lab.local",
        "test device",
        "192.0.2.10",
        "synthetic",
    )
    conn = database.get_db_connection()
    try:
        conn.execute(
            "UPDATE sessions SET status = 'revoked' WHERE session_id = ?",
            ("SES-DASHBOARD-CONTAINED",),
        )
        conn.commit()
    finally:
        conn.close()

    populated = client.get("/api/v1/dashboard/summary").json()
    cards = populated["summary_cards"]
    assert cards["events_processed"] == 1
    assert cards["active_incidents"] == 1
    assert cards["suspicious_sessions"] == 2
    assert cards["revoked_sessions"] == 1
    assert cards["contained_sessions"] == 1
    assert cards["revoked_sessions"] == cards["contained_sessions"]
    assert cards["total_incidents"] == 2
    signals = populated["detection_breakdown"]
    assert signals["basis"] == "incidents_with_stored_formula_variables"
    assert signals["basis_count"] == 2
    assert signals["counts"] == {"D": 1, "C": 1, "S": 1, "E": 1, "A": 0}
    assert signals["percentages"] == {"D": 50.0, "C": 50.0, "S": 50.0, "E": 50.0, "A": 0.0}


def test_screen_02_lab_scenarios_and_execution():
    # 1. List scenarios
    list_res = client.get("/api/v1/lab/scenarios")
    assert list_res.status_code == 200
    scenarios = list_res.json()
    assert len(scenarios) == 6

    # 2. Run Normal scenario (SCN-001)
    run_norm = client.post("/api/v1/lab/scenarios/SCN-001/run")
    assert run_norm.status_code == 200
    norm_data = run_norm.json()
    assert norm_data["test_passed"] is True
    assert norm_data["observed_outcome"]["risk_level"] == "LOW"
    assert norm_data["formula_scoring"]["score_out_of_100"] < 60

    # 3. Run Replay scenario (SCN-004)
    run_replay = client.post("/api/v1/lab/scenarios/SCN-004/run")
    assert run_replay.status_code == 200
    replay_data = run_replay.json()
    assert replay_data["observed_outcome"]["risk_level"] == "HIGH"
    assert replay_data["formula_scoring"]["variables"]["S"] == 1
    assert replay_data["formula_scoring"]["score_out_of_100"] >= 60

    # 4. Run Post-Revocation containment scenario (SCN-005)
    run_contain = client.post("/api/v1/lab/scenarios/SCN-005/run")
    assert run_contain.status_code == 200
    contain_data = run_contain.json()
    assert contain_data["observed_outcome"]["containment_proven"] is True


def test_screen_03_event_explorer():
    # Populate events via scenario run
    client.post("/api/v1/lab/scenarios/SCN-002/run")
    res = client.get("/api/v1/events?limit=10")
    assert res.status_code == 200
    events = res.json()
    assert len(events) >= 1
    assert isinstance(events[0]["redirect_chain"], list)


def test_event_get_is_read_only_for_empty_and_unmatched_results(monkeypatch):
    executed_statements = []
    original_get_connection = api.get_db_connection

    def traced_connection():
        connection = original_get_connection()
        connection.set_trace_callback(executed_statements.append)
        return connection

    monkeypatch.setattr(api, "get_db_connection", traced_connection)

    empty_response = client.get("/api/v1/events")
    assert empty_response.status_code == 200
    assert empty_response.json() == []

    database.record_event({
        "session_id": "SES-READ-ONLY",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "scenario": "synthetic",
        "redirect_chain": [],
    })
    before = database.get_db_connection()
    try:
        before_rows = [
            tuple(row)
            for row in before.execute("SELECT event_id, session_id FROM events ORDER BY event_id")
        ]
    finally:
        before.close()

    unmatched_response = client.get("/api/v1/events?scenario=does-not-exist")
    assert unmatched_response.status_code == 200
    assert unmatched_response.json() == []

    after = database.get_db_connection()
    try:
        after_rows = [
            tuple(row)
            for row in after.execute("SELECT event_id, session_id FROM events ORDER BY event_id")
        ]
    finally:
        after.close()

    assert after_rows == before_rows
    assert not any(
        statement.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE", "REPLACE"))
        for statement in executed_statements
    )


def test_scenario_validation_requires_risk_and_detector_verdict():
    scenario_002 = client.post("/api/v1/lab/scenarios/SCN-002/run")
    assert scenario_002.status_code == 200
    result_002 = scenario_002.json()
    assert result_002["observed_outcome"]["risk_level"] == "MEDIUM"
    assert result_002["expected_outcome"]["risk_level"] == "MEDIUM"
    assert result_002["observed_outcome"]["verdict"] == "suspicious"
    assert result_002["expected_outcome"]["verdict"] == "suspicious"
    assert result_002["test_passed"] is True

    scenario_005 = client.post("/api/v1/lab/scenarios/SCN-005/run")
    assert scenario_005.status_code == 200
    result_005 = scenario_005.json()
    assert result_005["observed_outcome"]["containment_proven"] is True
    assert result_005["observed_outcome"]["formula_score"] == 25
    assert result_005["observed_outcome"]["risk_level"] == "LOW"
    assert result_005["observed_outcome"]["verdict"] == "suspicious"
    assert result_005["expected_outcome"]["verdict"] == "suspicious"
    assert result_005["observed_outcome"]["protected_resource_status_code"] == 401
    assert result_005["formula_scoring"]["revoked_session_access"]["status"] == "verified"
    assert "Simulated" in result_005["formula_scoring"]["revoked_session_access"]["label"]
    assert result_005["test_passed"] is True
    incident = client.get(
        f"/api/v1/incidents/{result_005['generated_incident_id']}"
    ).json()
    assert incident["severity"] == "High"
    assert incident["status"] == "Contained"


def test_all_scenarios_meet_their_documented_outcomes():
    for scenario_id in ("SCN-001", "SCN-002", "SCN-003", "SCN-004", "SCN-005", "SCN-006"):
        response = client.post(f"/api/v1/lab/scenarios/{scenario_id}/run")
        assert response.status_code == 200
        result = response.json()
        assert result["test_passed"] is True, scenario_id
        assert result["observed_outcome"]["risk_level"] == result["expected_outcome"]["risk_level"]
        assert result["observed_outcome"]["verdict"] == result["expected_outcome"]["verdict"]
        if result["expected_outcome"]["protected_resource_status_code"] is not None:
            assert result["observed_outcome"]["protected_resource_status_code"] == 401
            assert result["observed_outcome"]["containment_proven"] is True


def test_scenario_005_requires_verified_containment(monkeypatch):
    class ExpectedVerdictDetector:
        def analyze_event_composite(self, event, **kwargs):
            return {
                "session_id": event["session_id"],
                "composite_verdict": "suspicious",
                "composite_risk_score": 0.0,
                "all_triggered_indicators": [],
            }

    monkeypatch.setattr(api, "shared_detector", ExpectedVerdictDetector())
    monkeypatch.setattr(
        lab_scenarios,
        "revoke_session_db",
        lambda *args, **kwargs: {"containment_verified": False},
    )

    response = client.post("/api/v1/lab/scenarios/SCN-005/run")
    assert response.status_code == 200
    result = response.json()
    assert result["observed_outcome"]["risk_level"] == "LOW"
    assert result["observed_outcome"]["verdict"] == "suspicious"
    assert result["observed_outcome"]["containment_proven"] is False
    assert result["test_passed"] is False


def test_admin_rule_changes_affect_subsequent_event_evaluations():
    rule = client.patch("/api/v1/rules/DET-001", json={"weight": 60})
    assert rule.status_code == 200
    assert rule.json()["weight"] == 60

    event = {
        "session_id": "SES-DYNAMIC-RULE-TEST",
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "success",
        "redirect_count": 0,
        "redirect_chain": [],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.20",
        "device_id": "device-dynamic-rule-test",
        "scenario": "suspicious_simulation",
        "destination_host": "login.invalid",
    }
    weighted_result = client.post("/api/v1/events/ingest", json=event)
    assert weighted_result.status_code == 200
    assert weighted_result.json()["detection"]["base_detection"]["risk_score"] == 0.6

    disabled_rule = client.patch("/api/v1/rules/DET-001", json={"enabled": False})
    assert disabled_rule.status_code == 200
    event["session_id"] = "SES-DYNAMIC-RULE-DISABLED"
    disabled_result = client.post("/api/v1/events/ingest", json=event)
    assert disabled_result.status_code == 200
    assert disabled_result.json()["detection"]["base_detection"]["risk_score"] == 0


def test_admin_threshold_updates_are_validated_and_live():
    threshold = client.patch("/api/v1/rules/DET-002", json={"threshold": 2})
    assert threshold.status_code == 200
    assert threshold.json()["threshold"] == 2
    rapid_ip_threshold = client.patch(
        "/api/v1/rules/DET-005",
        json={"threshold": 30},
    )
    assert rapid_ip_threshold.status_code == 200
    assert rapid_ip_threshold.json()["threshold"] == 30
    assert client.patch(
        "/api/v1/rules/DET-002", json={"threshold": 21}
    ).status_code == 422
    assert client.patch(
        "/api/v1/rules/DET-001", json={"threshold": 1}
    ).status_code == 422
    assert client.patch(
        "/api/v1/rules/DET-001", json={"enabled": None}
    ).status_code == 422

    event = {
        "session_id": "SES-DYNAMIC-THRESHOLD",
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "success",
        "redirect_count": 3,
        "redirect_chain": ["one.lab", "two.lab"],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.21",
        "device_id": "device-dynamic-threshold",
        "scenario": "suspicious_simulation",
    }
    evaluated = client.post("/api/v1/events/ingest", json=event)
    assert evaluated.status_code == 200
    assert "base:EXCESSIVE_REDIRECT_COUNT" in (
        evaluated.json()["detection"]["all_triggered_indicators"]
    )


def test_reprocessing_event_preserves_incident_and_containment_audit_history(caplog):
    caplog.set_level(logging.INFO, logger="module3_hardening.event_ingestion")
    event = {
        "event_id": "EVT-REPROCESS-HISTORY",
        "session_id": "SES-REPROCESS-HISTORY",
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "success",
        "redirect_count": 4,
        "redirect_chain": [
            "lab-login.local",
            "proxy-simulation.local",
            "lab-idp.local",
            "lab-login.local",
        ],
        "tls_anomaly": True,
        "replay_indicator": False,
        "source_ip": "192.0.2.40",
        "device_id": "device-reprocess-history",
        "scenario": "suspicious_simulation",
    }
    first = client.post("/api/v1/events/ingest", json=event)
    assert first.status_code == 200
    incident_id = first.json()["incident_id"]
    assert incident_id

    revoked = client.post(
        "/api/v1/sessions/SES-REPROCESS-HISTORY/revoke",
        json={"performed_by": "reprocess-test"},
    )
    assert revoked.status_code == 200
    assert client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        json={"status": "Investigating"},
    ).status_code == 200

    connection = database.get_db_connection()
    try:
        event_before = tuple(connection.execute(
            "SELECT event_id, raw_json FROM events WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone())
        audit_before = [
            tuple(row)
            for row in connection.execute(
                "SELECT timestamp, session_id, action, performed_by, status, details "
                "FROM containment_audit_log WHERE session_id = ? ORDER BY id",
                (event["session_id"],),
            )
        ]
    finally:
        connection.close()

    repeated = client.post("/api/v1/events/ingest", json=event)
    assert repeated.status_code == 200
    assert repeated.json()["incident_id"] == incident_id

    connection = database.get_db_connection()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM events WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT status FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()["status"] == "Investigating"
        assert connection.execute(
            "SELECT status FROM sessions WHERE session_id = ?",
            (event["session_id"],),
        ).fetchone()["status"] == "revoked"
        event_after = tuple(connection.execute(
            "SELECT event_id, raw_json FROM events WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone())
        audit_after = [
            tuple(row)
            for row in connection.execute(
                "SELECT timestamp, session_id, action, performed_by, status, details "
                "FROM containment_audit_log WHERE session_id = ? ORDER BY id",
                (event["session_id"],),
            )
        ]
    finally:
        connection.close()
    assert event_after == event_before
    assert audit_after == audit_before
    process_logs = [
        record.getMessage()
        for record in caplog.records
        if "synthetic_event_processed" in record.getMessage()
    ]
    assert len(process_logs) == 2
    assert all(event["event_id"] in message for message in process_logs)


def test_pipeline_evaluation_fails_explicitly_when_detector_is_unavailable(monkeypatch):
    monkeypatch.setattr(api, "shared_detector", None)

    response = client.post("/api/pipeline/evaluate", json={})

    assert response.status_code == 503
    assert response.json()["detail"] == "Detection engine is unavailable"


def test_pipeline_evaluation_does_not_update_shared_session_tracker(monkeypatch):
    from module2_detection.session_tracker import SessionTracker

    tracker = SessionTracker()
    baseline = {
        "session_id": "SES-EVALUATION-ISOLATION",
        "timestamp": "2026-01-01T00:00:00Z",
        "source_ip": "192.0.2.30",
        "device_id": "device-evaluation-baseline",
    }
    tracker.correlate_event(baseline)
    before = {
        session_id: list(records)
        for session_id, records in tracker._sessions.items()
    }
    monkeypatch.setattr(api, "shared_session_tracker", tracker)

    response = client.post(
        "/api/pipeline/evaluate",
        json={
            **baseline,
            "timestamp": "2026-01-01T00:00:10Z",
            "source_ip": "192.0.2.31",
            "device_id": "device-evaluation-request",
            "auth_result": "success",
            "redirect_count": 1,
            "redirect_chain": ["portal.lab.local"],
            "tls_anomaly": False,
            "replay_indicator": False,
            "scenario": "normal",
        },
    )

    assert response.status_code == 200, response.text
    assert tracker._sessions == before


def test_pipeline_evaluation_uses_active_rules_without_persisting(monkeypatch):
    rule_response = client.patch(
        "/api/v1/rules/DET-001", json={"enabled": False}
    )
    assert rule_response.status_code == 200

    before_events = client.get("/api/v1/events").json()
    before_incidents = client.get("/api/v1/incidents").json()
    event = {
        "event_id": "EVT-EVALUATION-NO-PERSIST",
        "session_id": "SES-EVALUATION-NO-PERSIST",
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "success",
        "redirect_count": 4,
        "redirect_chain": [
            "portal.lab.local",
            "proxy-simulation.local",
            "idp.lab.local",
            "portal.lab.local",
        ],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.32",
        "device_id": "device-evaluation-no-persist",
        "scenario": "suspicious_simulation",
        "destination_host": "login.invalid",
    }

    response = client.post("/api/pipeline/evaluate", json=event)

    assert response.status_code == 200, response.text
    result = response.json()
    assert "UNAPPROVED_DOMAIN" not in result["detection"]["base_detection"]["triggered_rules"]
    assert result["detection"]["composite_verdict"] == "suspicious"
    assert client.get("/api/v1/events").json() == before_events
    assert client.get("/api/v1/incidents").json() == before_incidents


def test_normal_ingestion_still_updates_shared_session_history(monkeypatch):
    from module2_detection.session_tracker import SessionTracker

    tracker = SessionTracker()
    monkeypatch.setattr(api, "shared_session_tracker", tracker)
    first_event = {
        "event_id": "EVT-INGEST-TRACKER-FIRST",
        "session_id": "SES-INGEST-TRACKER",
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "success",
        "redirect_count": 1,
        "redirect_chain": ["portal.lab.local"],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.40",
        "device_id": "device-ingest-tracker",
        "scenario": "normal",
    }
    first = client.post("/api/v1/events/ingest", json=first_event)
    assert first.status_code == 200, first.text

    second_event = {
        **first_event,
        "event_id": "EVT-INGEST-TRACKER-SECOND",
        "timestamp": "2026-01-01T00:00:10Z",
        "source_ip": "192.0.2.41",
    }
    second = client.post("/api/v1/events/ingest", json=second_event)

    assert second.status_code == 200, second.text
    assert "session:RAPID_SOURCE_IP_CHANGE" in second.json()["detection"]["all_triggered_indicators"]
    assert len(tracker._sessions["SES-INGEST-TRACKER"]) == 2


def test_lab_scenario_uses_active_database_rule_configuration():
    disabled = client.patch("/api/v1/rules/DET-001", json={"enabled": False})
    assert disabled.status_code == 200

    response = client.post("/api/v1/lab/scenarios/SCN-002/run")

    assert response.status_code == 200
    result = response.json()
    assert result["observed_outcome"]["risk_level"] == "LOW"
    assert result["observed_outcome"]["verdict"] == "benign"
    assert result["test_passed"] is False
    assert "base:TLS_ANOMALY" not in result["observed_outcome"]["indicators"]
    assert result["formula_scoring"]["signal_provenance"]["tls_anomaly"]["status"] == "simulated"
    assert result["formula_scoring"]["signal_provenance"]["replay_indicator"]["status"] == "simulated"


def test_screen_04_incident_investigation_and_dossier():
    # Run suspicious scenario to create incident
    client.post("/api/v1/lab/scenarios/SCN-004/run")
    inc_res = client.get("/api/v1/incidents")
    assert inc_res.status_code == 200
    incidents = inc_res.json()
    assert len(incidents) >= 1

    inc_id = incidents[0]["incident_id"]
    det_res = client.get(f"/api/v1/incidents/{inc_id}")
    assert det_res.status_code == 200
    det = det_res.json()
    assert "formula_breakdown" in det
    assert "timeline" in det

    # Update status to Investigating
    patch_res = client.patch(f"/api/v1/incidents/{inc_id}/status", json={"status": "Investigating"})
    assert patch_res.status_code == 200
    assert patch_res.json()["new_status"] == "Investigating"

    # Export Dossier
    export_res = client.get(f"/api/v1/incidents/{inc_id}/export")
    assert export_res.status_code == 200
    assert "Security Incident Triage Dossier" in export_res.text
    assert "R = 30D + 20C + 25S + 15E + 10A" in export_res.text


def test_screen_05_session_management_and_revocation():
    session_id = "SES-TEST-REVOKE-01"
    from module3_hardening.database import record_session
    record_session(session_id, "test@lab.local", "TestClient", "127.0.0.1", "manual_test")

    # Before revocation: access should be granted
    access_before = client.post(f"/api/v1/sessions/{session_id}/test_access")
    assert access_before.status_code == 200
    assert access_before.json()["access_granted"] is True

    # Revoke session
    rev_res = client.post(f"/api/v1/sessions/{session_id}/revoke", json={"performed_by": "SOC-Lead"})
    assert rev_res.status_code == 200
    assert rev_res.json()["status"] == "revoked"

    # After revocation: access should be blocked (HTTP 401)
    access_after = client.post(f"/api/v1/sessions/{session_id}/test_access")
    assert access_after.status_code == 200
    assert access_after.json()["access_granted"] is False
    assert access_after.json()["status_code"] == 401
    assert access_after.json()["containment_proven"] is True

    repeated_revoke = client.post(
        f"/api/v1/sessions/{session_id}/revoke",
        json={"performed_by": "SOC-Lead"},
    )
    assert repeated_revoke.status_code == 200
    assert repeated_revoke.json()["status"] == "already_revoked"
    assert repeated_revoke.json()["containment_verified"] is True
    audit_statuses = {
        entry["status"]
        for entry in client.get("/api/v1/containment/audit").json()
    }
    assert audit_statuses == {"SUCCESS", "ALREADY_REVOKED"}
    audit = client.get("/api/v1/containment/audit").json()
    assert all(entry["performed_by"] != "SOC-Lead" for entry in audit)


def test_revoking_nonexistent_session_returns_not_found_without_success():
    response = client.post(
        "/api/v1/sessions/SES-NOT-FOUND/revoke",
        json={"performed_by": "SOC-Lead"},
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "Session not found"

    audit = client.get("/api/v1/containment/audit")
    assert audit.status_code == 200
    assert len(audit.json()) == 1
    assert audit.json()[0]["session_id"] == "SES-NOT-FOUND"
    assert audit.json()[0]["status"] == "NOT_FOUND"


def test_recording_a_revoked_session_cannot_reactivate_it():
    session_id = "SES-PRESERVE-REVOKED"
    database.record_session(session_id, "synthetic@lab.local", "browser", "192.0.2.10", "test")
    assert database.revoke_session_db(session_id, performed_by="test-user")["containment_verified"]

    database.record_session(session_id, "synthetic@lab.local", "browser", "198.51.100.10", "replay")

    assert database.verify_session_access(session_id)["status_code"] == 401
    with closing(database.get_db_connection()) as conn:
        row = conn.execute(
            "SELECT status, revoked_at FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    assert row["status"] == "revoked"
    assert row["revoked_at"] is not None


def test_synthetic_event_ingestion_flows_through_dashboard_and_mock_idp_containment():
    from module1_aitm_poc.mock_idp import create_session, is_valid_session
    from module1_aitm_poc.session_store import MockIdPSessionStore

    token = create_session("synthetic-ingest@lab.local")
    session_id = MockIdPSessionStore().session_id_for_token(token)
    event = {
        "session_id": session_id,
        "timestamp": "2026-01-01T00:00:00+00:00",
        "auth_result": "success",
        "redirect_count": 4,
        "redirect_chain": [
            "client-browser.local",
            "lab-proxy.local:5002",
            "mock-idp.local:5001",
            "lab-proxy.local:5002",
        ],
        "tls_anomaly": True,
        "replay_indicator": True,
        "source_ip": "198.51.100.25",
        "device_id": "DEVICE-SYNTHETIC",
        "scenario": "suspicious_simulation",
        "token_binding_status": "failed",
        "user_alias": "synthetic-ingest@lab.local",
    }

    ingested = client.post("/api/v1/events/ingest", json=event)
    assert ingested.status_code == 200
    result = ingested.json()
    assert result["ingested"] is True
    assert result["detection"]["composite_verdict"] == "suspicious"
    assert result["risk"]["score_out_of_100"] >= 60
    assert result["incident_id"]
    assert is_valid_session(token) is True

    events = client.get("/api/v1/events").json()
    incidents = client.get("/api/v1/incidents").json()
    summary = client.get("/api/v1/dashboard/summary").json()
    assert any(item["event_id"] == result["event"]["event_id"] for item in events)
    assert any(item["incident_id"] == result["incident_id"] for item in incidents)
    assert summary["summary_cards"]["events_processed"] == len(events)
    assert summary["summary_cards"]["total_incidents"] == len(incidents)

    revoked = client.post(f"/api/v1/sessions/{session_id}/revoke", json={"performed_by": "spoofed"})
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    assert client.post(f"/api/v1/sessions/{session_id}/test_access").json()["status_code"] == 401
    assert is_valid_session(token) is False
    audit = client.get("/api/v1/containment/audit").json()
    assert audit[0]["performed_by"].startswith("api-test-")


def test_phase4_end_to_end_dynamic_synthetic_event_flow(tmp_path):
    assert database.DB_PATH == tmp_path / "api-v2.sqlite3"

    def make_event(
        *,
        session_suffix,
        event_suffix,
        scenario,
        destination_host,
        redirect_count=0,
        redirect_chain=None,
        tls_anomaly=False,
        source_ip="192.0.2.80",
    ):
        return {
            "event_id": f"EVT-PHASE4-{event_suffix}-{uuid.uuid4().hex}",
            "session_id": f"SES-PHASE4-{session_suffix}-{uuid.uuid4().hex}",
            "timestamp": "2026-12-18T00:00:00+00:00",
            "auth_result": "success",
            "redirect_count": redirect_count,
            "redirect_chain": redirect_chain or [],
            "tls_anomaly": tls_anomaly,
            "replay_indicator": False,
            "source_ip": source_ip,
            "device_id": f"DEVICE-PHASE4-{session_suffix}",
            "user_alias": f"{session_suffix.lower()}@lab.local",
            "scenario": scenario,
            "destination_host": destination_host,
        }

    before = client.get("/api/v1/dashboard/summary")
    assert before.status_code == 200
    before_metrics = before.json()["summary_cards"]
    assert before_metrics["events_processed"] == 0
    assert before_metrics["total_incidents"] == 0

    event = make_event(
        session_suffix="MULTI-SIGNAL",
        event_suffix="MULTI-SIGNAL",
        scenario="normal",
        destination_host="auth-relay.invalid",
        redirect_count=4,
        redirect_chain=[
            "browser.lab.local",
            "auth-relay.invalid",
            "idp.lab.local",
            "proxy-simulation.local",
        ],
        tls_anomaly=True,
    )
    response = client.post("/api/v1/events/ingest", json=event)
    assert response.status_code == 200, response.text
    result = response.json()
    detection = result["detection"]
    risk = result["risk"]
    assert result["event"] == event
    assert result["ingested"] is True
    assert detection["composite_verdict"] == "suspicious"
    assert {
        "base:UNAPPROVED_DOMAIN",
        "base:TLS_ANOMALY",
        "base:EXCESSIVE_REDIRECT_COUNT",
    }.issubset(set(detection["all_triggered_indicators"]))
    assert risk["variables"] == {"D": 1, "C": 1, "S": 0, "E": 1, "A": 0}
    assert risk["contributions"] == {"D": 30, "C": 20, "S": 0, "E": 15, "A": 0}
    assert risk["score_out_of_100"] == 65
    assert result["incident_id"]

    conn = database.get_db_connection()
    try:
        stored_event = conn.execute(
            "SELECT session_id, raw_json FROM events WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone()
        stored_session = conn.execute(
            "SELECT status, user_alias FROM sessions WHERE session_id = ?",
            (event["session_id"],),
        ).fetchone()
        stored_incident = conn.execute(
            "SELECT session_id, risk_score, risk_level, status, formula_breakdown_json "
            "FROM incidents WHERE incident_id = ?",
            (result["incident_id"],),
        ).fetchone()
    finally:
        conn.close()
    assert stored_event["session_id"] == event["session_id"]
    assert json.loads(stored_event["raw_json"]) == event
    assert stored_session["status"] == "active"
    assert stored_session["user_alias"] == event["user_alias"]
    assert stored_incident["session_id"] == event["session_id"]
    assert stored_incident["risk_score"] == 65
    assert stored_incident["risk_level"] == "HIGH"
    assert stored_incident["status"] == "Open"
    assert json.loads(stored_incident["formula_breakdown_json"])["score_out_of_100"] == 65

    after_high_risk = client.get("/api/v1/dashboard/summary").json()["summary_cards"]
    assert after_high_risk["events_processed"] == 1
    assert after_high_risk["active_incidents"] == 1
    assert after_high_risk["total_incidents"] == 1
    assert after_high_risk["suspicious_sessions"] == 1

    benign_event = make_event(
        session_suffix="BENIGN",
        event_suffix="BENIGN",
        scenario="suspicious_simulation",
        destination_host="login.lab.local",
        source_ip="192.0.2.81",
    )
    benign_response = client.post("/api/v1/events/ingest", json=benign_event)
    assert benign_response.status_code == 200, benign_response.text
    benign = benign_response.json()
    assert benign["detection"]["composite_verdict"] == "benign"
    assert benign["risk"]["score_out_of_100"] == 0
    assert benign["incident_id"] is None
    after_benign = client.get("/api/v1/dashboard/summary").json()["summary_cards"]
    assert after_benign["events_processed"] == 2
    assert after_benign["total_incidents"] == 1

    domain_baseline = make_event(
        session_suffix="RULE-BASELINE",
        event_suffix="RULE-BASELINE",
        scenario="normal",
        destination_host="synthetic-phish.invalid",
        source_ip="192.0.2.82",
    )
    baseline_response = client.post("/api/v1/events/ingest", json=domain_baseline)
    assert baseline_response.status_code == 200, baseline_response.text
    baseline = baseline_response.json()
    assert baseline["detection"]["base_detection"]["risk_score"] == 0.3
    assert baseline["detection"]["composite_verdict"] == "benign"
    assert baseline["risk"]["score_out_of_100"] == 30
    assert baseline["incident_id"] is None

    updated_rule = client.patch("/api/v1/rules/DET-001", json={"weight": 60})
    assert updated_rule.status_code == 200
    assert updated_rule.json()["weight"] == 60
    assert database.get_detection_rule_configuration().rules["DET-001"].weight == 60

    weighted_event = make_event(
        session_suffix="RULE-WEIGHTED",
        event_suffix="RULE-WEIGHTED",
        scenario="normal",
        destination_host="synthetic-phish.invalid",
        source_ip="192.0.2.83",
    )
    weighted_response = client.post("/api/v1/events/ingest", json=weighted_event)
    assert weighted_response.status_code == 200, weighted_response.text
    weighted = weighted_response.json()
    assert weighted["detection"]["base_detection"]["risk_score"] == 0.6
    assert weighted["detection"]["composite_verdict"] == "suspicious"
    assert weighted["risk"]["variables"] == {"D": 1, "C": 0, "S": 0, "E": 0, "A": 0}
    assert weighted["risk"]["score_out_of_100"] == 30
    assert weighted["incident_id"]
    assert baseline["detection"]["base_detection"]["risk_score"] != (
        weighted["detection"]["base_detection"]["risk_score"]
    )

    after_rule_change = client.get("/api/v1/dashboard/summary").json()["summary_cards"]
    assert after_rule_change["events_processed"] == 4
    assert after_rule_change["total_incidents"] == 2

    access_before = client.post(
        f"/api/v1/sessions/{event['session_id']}/test_access"
    ).json()
    assert access_before["access_granted"] is True
    revoked = client.post(
        f"/api/v1/sessions/{event['session_id']}/revoke",
        json={"performed_by": "phase4-test"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["containment_verified"] is True
    access_after = client.post(
        f"/api/v1/sessions/{event['session_id']}/test_access"
    ).json()
    assert access_after["access_granted"] is False
    assert access_after["status_code"] == 401
    assert access_after["containment_proven"] is True
    assert client.patch(
        f"/api/v1/incidents/{result['incident_id']}/status",
        json={"status": "Investigating"},
    ).status_code == 200

    conn = database.get_db_connection()
    try:
        event_before_repeat = tuple(conn.execute(
            "SELECT event_id, raw_json FROM events WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone())
        incident_before_repeat = tuple(conn.execute(
            "SELECT incident_id, status, risk_score, formula_breakdown_json "
            "FROM incidents WHERE incident_id = ?",
            (result["incident_id"],),
        ).fetchone())
        audit_before_repeat = [
            tuple(row)
            for row in conn.execute(
                "SELECT timestamp, session_id, action, performed_by, status, details "
                "FROM containment_audit_log WHERE session_id = ? ORDER BY id",
                (event["session_id"],),
            )
        ]
    finally:
        conn.close()
    assert len(audit_before_repeat) == 1
    assert audit_before_repeat[0][4] == "SUCCESS"

    repeated = client.post("/api/v1/events/ingest", json=event)
    assert repeated.status_code == 200, repeated.text
    assert repeated.json()["incident_id"] == result["incident_id"]

    conn = database.get_db_connection()
    try:
        event_after_repeat = tuple(conn.execute(
            "SELECT event_id, raw_json FROM events WHERE event_id = ?",
            (event["event_id"],),
        ).fetchone())
        incident_after_repeat = tuple(conn.execute(
            "SELECT incident_id, status, risk_score, formula_breakdown_json "
            "FROM incidents WHERE incident_id = ?",
            (result["incident_id"],),
        ).fetchone())
        audit_after_repeat = [
            tuple(row)
            for row in conn.execute(
                "SELECT timestamp, session_id, action, performed_by, status, details "
                "FROM containment_audit_log WHERE session_id = ? ORDER BY id",
                (event["session_id"],),
            )
        ]
        event_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        incident_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        session_status = conn.execute(
            "SELECT status FROM sessions WHERE session_id = ?",
            (event["session_id"],),
        ).fetchone()["status"]
    finally:
        conn.close()
    assert event_after_repeat == event_before_repeat
    assert incident_after_repeat == incident_before_repeat
    assert audit_after_repeat == audit_before_repeat
    assert event_count == 4
    assert incident_count == 2
    assert session_status == "revoked"

    final_metrics = client.get("/api/v1/dashboard/summary").json()["summary_cards"]
    assert final_metrics["events_processed"] == 4
    assert final_metrics["total_incidents"] == 2
    assert final_metrics["contained_sessions"] == 1


def test_event_ingestion_rejects_malformed_and_secret_bearing_events():
    valid_event = {
        "session_id": "SES-INGEST-INVALID",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "auth_result": "success",
        "redirect_count": 1,
        "redirect_chain": ["portal.lab.local"],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.1",
        "device_id": "DEVICE-TEST",
        "scenario": "normal",
    }
    before = len(client.get("/api/v1/events").json())
    for update in (
        {"source_ip": "not-an-ip"},
        {"redirect_count": True},
        {"password": "do-not-store"},
    ):
        response = client.post("/api/v1/events/ingest", json={**valid_event, **update})
        assert response.status_code == 422
    assert len(client.get("/api/v1/events").json()) == before


@pytest.mark.parametrize("session_state", ["missing", "active"])
def test_revoked_attempt_claim_without_revoked_persisted_session_is_unverified(
    session_state,
):
    session_id = f"SES-UNVERIFIED-REVOKED-CLAIM-{session_state}"
    if session_state == "active":
        database.record_session(
            session_id, "test@lab.local", "browser", "192.0.2.40", "normal"
        )
    event = {
        "event_id": f"EVT-UNVERIFIED-REVOKED-CLAIM-{session_state}",
        "session_id": session_id,
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "revoked_attempt",
        "redirect_count": 1,
        "redirect_chain": ["portal.lab.local"],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.41",
        "device_id": "device-unverified-claim",
        "scenario": "normal",
    }

    response = client.post("/api/v1/events/ingest", json=event)

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["revoked_session_access"]["status"] == "unverified"
    assert result["revoked_session_access"]["session_status"] == session_state
    assert "Unverified revoked_attempt claim" in result["revoked_session_access"]["label"]
    assert "REVOKED_SESSION_ACCESS_ATTEMPT" not in result["detection"]["base_detection"]["triggered_rules"]
    assert "base:REVOKED_SESSION_ACCESS_ATTEMPT" not in result["detection"]["all_triggered_indicators"]
    assert result["risk"]["variables"]["S"] == 0
    assert result["risk"]["contributions"]["S"] == 0
    assert result["incident_id"] is None
    assert client.get("/api/v1/incidents").json() == []


def test_revoked_attempt_is_confirmed_only_for_persisted_revoked_session():
    session_id = "SES-VERIFIED-REVOKED-CLAIM"
    database.record_session(
        session_id, "lab-user@lab.local", "synthetic-browser", "192.0.2.50", "SCN-005"
    )
    assert database.revoke_session_db(session_id, performed_by="test-runner")[
        "containment_verified"
    ]
    event = {
        "event_id": "EVT-VERIFIED-REVOKED-CLAIM",
        "session_id": session_id,
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "revoked_attempt",
        "redirect_count": 1,
        "redirect_chain": ["portal.lab.local"],
        "tls_anomaly": False,
        "replay_indicator": True,
        "source_ip": "198.51.100.50",
        "device_id": "device-lab-attacker",
        "scenario": "SCN-005",
        "telemetry_provenance": {
            "transport_protocol": "unknown",
            "observed_fields": [],
            "derived_fields": [],
            "simulated_fields": [
                "auth_result", "redirect_count", "redirect_chain", "tls_anomaly",
                "replay_indicator", "source_ip", "device_id", "scenario",
            ],
            "not_observed_fields": [],
            "replay_basis": "simulated",
        },
    }

    response = client.post("/api/v1/events/ingest", json=event)

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["revoked_session_access"]["status"] == "verified"
    assert result["revoked_session_access"]["session_status"] == "revoked"
    assert "Simulated" in result["revoked_session_access"]["label"]
    assert "REVOKED_SESSION_ACCESS_ATTEMPT" in result["detection"]["base_detection"]["triggered_rules"]
    assert result["risk"]["variables"]["S"] == 1
    assert result["risk"]["contributions"]["S"] == 25
    assert result["risk"]["formula_signal_provenance"]["S"]["status"] == "verified"
    assert result["protected_resource"]["status_code"] == 401
    assert result["incident_id"]
    incident = client.get(f"/api/v1/incidents/{result['incident_id']}").json()
    assert incident["severity"] == "High"
    assert incident["status"] == "Contained"


def test_api_preserves_simulated_signal_provenance_in_events_and_incident_timeline():
    event = {
        "event_id": "EVT-SIMULATED-SIGNAL-PROVENANCE",
        "session_id": "SES-SIMULATED-SIGNAL-PROVENANCE",
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "success",
        "redirect_count": 4,
        "redirect_chain": [
            "portal.lab.local",
            "proxy-simulation.local",
            "idp.lab.local",
            "portal.lab.local",
        ],
        "tls_anomaly": True,
        "replay_indicator": True,
        "source_ip": "192.0.2.50",
        "device_id": "device-simulated-provenance",
        "scenario": "suspicious_simulation",
        "destination_host": "auth-relay.invalid",
        "telemetry_provenance": {
            "transport_protocol": "unknown",
            "observed_fields": [],
            "derived_fields": [],
            "simulated_fields": [
                "auth_result",
                "redirect_count",
                "redirect_chain",
                "tls_anomaly",
                "replay_indicator",
                "source_ip",
                "device_id",
                "scenario",
                "destination_host",
            ],
            "not_observed_fields": [],
            "replay_basis": "simulated",
        },
    }

    ingested = client.post("/api/v1/events/ingest", json=event)

    assert ingested.status_code == 200, ingested.text
    result = ingested.json()
    assert result["signal_provenance"]["tls_anomaly"]["status"] == "simulated"
    assert result["signal_provenance"]["replay_indicator"]["status"] == "simulated"
    assert result["detection"]["signal_provenance"]["tls_anomaly"]["status"] == "simulated"
    assert result["risk"]["formula_signal_provenance"]["C"]["status"] == "simulated"
    assert result["risk"]["score_out_of_100"] == 65

    events = client.get("/api/v1/events", params={"search": event["event_id"]}).json()
    assert len(events) == 1
    assert events[0]["signal_provenance"]["tls_anomaly"]["label"] == "Simulated"
    assert events[0]["signal_provenance"]["replay_indicator"]["label"] == "Simulated"

    details = client.get(f"/api/v1/incidents/{result['incident_id']}").json()
    timeline_event = next(item for item in details["timeline"] if item.get("event_id") == event["event_id"])
    assert "Simulated TLS anomaly indicator" in timeline_event["details"]
    assert "Simulated replay indicator supplied" in timeline_event["details"]
    assert "Observed TLS" not in timeline_event["details"]
    assert "Observed replay" not in timeline_event["details"]


def test_api_labels_source_reported_tls_and_derived_replay_provenance():
    event = {
        "event_id": "EVT-OBSERVED-SIGNAL-PROVENANCE",
        "session_id": "SES-OBSERVED-SIGNAL-PROVENANCE",
        "timestamp": "2026-01-01T00:00:00Z",
        "auth_result": "success",
        "redirect_count": 1,
        "redirect_chain": ["portal.lab.local"],
        "tls_anomaly": True,
        "replay_indicator": True,
        "source_ip": "192.0.2.51",
        "device_id": "device-observed-provenance",
        "scenario": "normal",
        "telemetry_provenance": {
            "transport_protocol": "https",
            "observed_fields": ["tls_anomaly"],
            "derived_fields": ["replay_indicator"],
            "simulated_fields": [],
            "not_observed_fields": [],
            "replay_basis": "client_context_changed",
        },
    }

    response = client.post("/api/v1/events/ingest", json=event)

    assert response.status_code == 200, response.text
    result = response.json()
    tls_provenance = result["signal_provenance"]["tls_anomaly"]
    replay_provenance = result["signal_provenance"]["replay_indicator"]
    assert tls_provenance["status"] == "observed"
    assert tls_provenance["label"] == "Observed (source-reported; not independently verified)"
    assert replay_provenance["status"] == "derived"
    assert replay_provenance["label"] == "Derived from supplied context"


def test_lab_reset_clears_in_memory_session_correlation(monkeypatch):
    class ResettableTracker:
        reset_called = False

        def reset(self):
            self.reset_called = True

    tracker = ResettableTracker()
    monkeypatch.setattr(api, "shared_session_tracker", tracker)

    response = client.post("/api/v1/lab/reset")

    assert response.status_code == 200
    assert tracker.reset_called is True


def test_lab_reset_clears_lab_records_but_preserves_containment_audit_history():
    database.record_event({
        "event_id": "EVT-RESET-TEST",
        "session_id": "SES-RESET-TEST",
        "scenario": "reset-test",
    })
    database.record_incident({
        "incident_id": "INC-RESET-TEST",
        "session_id": "SES-RESET-TEST",
        "title": "Synthetic reset regression",
        "severity": "High",
        "risk_score": 70,
        "risk_level": "HIGH",
    })
    database.record_session(
        "SES-RESET-TEST",
        "reset-test@lab.local",
        "synthetic-client",
        "192.0.2.10",
        "reset-test",
    )
    revocation = database.revoke_session_db("SES-RESET-TEST", "reset-test")
    assert revocation["status"] == "revoked"

    conn = database.get_db_connection()
    try:
        audit_before = [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM containment_audit_log WHERE session_id = ?",
                ("SES-RESET-TEST",),
            )
        ]
    finally:
        conn.close()
    assert len(audit_before) == 1
    assert audit_before[0]["status"] == "SUCCESS"

    response = client.post("/api/v1/lab/reset")

    assert response.status_code == 200
    conn = database.get_db_connection()
    try:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
        audit_after = [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM containment_audit_log WHERE session_id = ?",
                ("SES-RESET-TEST",),
            )
        ]
    finally:
        conn.close()
    assert audit_after == audit_before


def test_screen_06_detection_rules():
    rules_res = client.get("/api/v1/rules")
    assert rules_res.status_code == 200
    rules = rules_res.json()
    assert len(rules) >= 5
    rule_ids = [r["rule_id"] for r in rules]
    assert "DET-001" in rule_ids
    assert "DET-003" in rule_ids

    # Update rule weight
    patch_res = client.patch("/api/v1/rules/DET-001", json={"weight": 35})
    assert patch_res.status_code == 200
    assert patch_res.json()["weight"] == 35
    for invalid_weight in (-1, 101, True, "35"):
        invalid_res = client.patch("/api/v1/rules/DET-001", json={"weight": invalid_weight})
        assert invalid_res.status_code == 422
    assert client.patch("/api/v1/rules/missing", json={"weight": 10}).status_code == 404


def test_screen_07_hardening_checklist():
    chk_res = client.get("/api/v1/hardening/checklist")
    assert chk_res.status_code == 200
    items = chk_res.json()
    assert len(items) >= 8
    by_id = {item["item_id"]: item for item in items}
    expected_controls = {
        "CHK-FIDO2-01": ("Not assessed", "Educational only"),
        "CHK-FIDO2-02": ("In progress", "Planned integration"),
        "CHK-TOK-01": ("Not assessed", "Educational only"),
        "CHK-CA-01": ("Not assessed", "Planned integration"),
        "CHK-DEV-01": ("In progress", "Planned integration"),
        "CHK-MON-01": ("Verified", "Implemented and tested in lab"),
        "CHK-IR-01": ("Verified", "Implemented and tested in lab"),
        "CHK-TRN-01": ("Verified", "Implemented and tested in lab"),
    }
    for item_id, (status, scope) in expected_controls.items():
        assert by_id[item_id]["status"] == status
        assert by_id[item_id]["implementation_scope"]["label"] == scope

    assert "No WebAuthn registration" in by_id["CHK-FIDO2-01"]["implementation_scope"]["detail"]
    assert "No DPoP proof validation" in by_id["CHK-TOK-01"]["implementation_scope"]["detail"]
    assert "not identity-provider CAE integration" in by_id["CHK-CA-01"]["implementation_scope"]["detail"]

    # Update item status
    item_id = items[0]["item_id"]
    patch_res = client.patch(f"/api/v1/hardening/checklist/{item_id}", json={"status": "Verified", "notes": "Tested in lab."})
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "Verified"
    assert client.patch(
        f"/api/v1/hardening/checklist/{item_id}",
        json={"status": "Attacker-controlled"},
    ).status_code == 422
    assert client.patch(
        f"/api/v1/hardening/checklist/{item_id}",
        json={"notes": ["not", "text"]},
    ).status_code == 422


def test_checklist_reinitialization_preserves_existing_admin_status():
    conn = database.get_db_connection()
    try:
        conn.execute(
            "UPDATE hardening_checklist_items SET status = ? WHERE item_id = ?",
            ("In progress", "CHK-MON-01"),
        )
        conn.commit()
    finally:
        conn.close()

    database.init_db()

    conn = database.get_db_connection()
    try:
        status = conn.execute(
            "SELECT status FROM hardening_checklist_items WHERE item_id = ?",
            ("CHK-MON-01",),
        ).fetchone()["status"]
    finally:
        conn.close()
    assert status == "In progress"


def test_health_response_does_not_claim_unimplemented_authentication_controls():
    response = client.get("/api/defense/health")

    assert response.status_code == 200
    health = response.json()
    assert (
        "WebAuthn/FIDO2, DPoP/mTLS, CAE, and managed-device integrations are not implemented"
        in health["module_3"]
    )
    assert "educational training" in health["module_4"]
    assert "Complete (FIDO2/Passkey Defense" not in health["module_3"]


def test_incident_status_requires_a_valid_transition_value():
    client.post("/api/v1/lab/scenarios/SCN-004/run")
    incidents = client.get("/api/v1/incidents").json()
    incident_id = incidents[0]["incident_id"]
    invalid = client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        json={"status": {"unexpected": "object"}},
    )
    assert invalid.status_code == 422
    assert client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        json={"status": "Investigating"},
    ).status_code == 200


def test_screen_08_training_and_quiz():
    mod_res = client.get("/api/v1/training/modules")
    assert mod_res.status_code == 200
    mod_data = mod_res.json()
    assert len(mod_data["lessons"]) == 3
    assert len(mod_data["questions"]) == 8
    assert all("correct_index" not in question for question in mod_data["questions"])

    # Test quiz verification
    # Submit correct answers for Q-01 through Q-08
    answers = {
        "Q-01": 1,
        "Q-02": 1,
        "Q-03": 1,
        "Q-04": 2,
        "Q-05": 1,
        "Q-06": 1,
        "Q-07": 1,
        "Q-08": 1,
    }
    quiz_res = client.post("/api/v1/training/quiz/verify", json={"answers": answers})
    assert quiz_res.status_code == 200
    q_data = quiz_res.json()
    assert q_data["score_percentage"] == 100.0
    assert q_data["correct_answers"] == 8
    assert q_data["total_questions"] == 8
    assert q_data["passed"] is True
    assert q_data["certificate_eligible"] is True
    assert len(q_data["feedback"]) == 8
    assert all(item["is_correct"] for item in q_data["feedback"])
    assert all(item["explanation"] for item in q_data["feedback"])
    assert "correct_index" not in quiz_res.text
    assert all("correct_index" not in item for item in q_data["feedback"])


@pytest.mark.parametrize("submission", [{}, {"answers": {}}])
def test_empty_quiz_submission_does_not_disclose_answer_key(submission):
    response = client.post("/api/v1/training/quiz/verify", json=submission)

    assert response.status_code == 200
    result = response.json()
    assert result["score_percentage"] == 0.0
    assert result["correct_answers"] == 0
    assert result["total_questions"] == 8
    assert len(result["feedback"]) == 8
    assert all(not item["is_correct"] for item in result["feedback"])
    assert "correct_index" not in response.text


def test_partial_quiz_submission_ignores_unknown_question_ids():
    response = client.post(
        "/api/v1/training/quiz/verify",
        json={"answers": {"Q-01": 1, "Q-99": 2}},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["correct_answers"] == 1
    assert result["total_questions"] == 8
    assert result["score_percentage"] == 12.5
    assert result["feedback"][0]["is_correct"] is True
    assert all("correct_index" not in item for item in result["feedback"])
    assert "correct_index" not in response.text


def test_incorrect_quiz_answer_returns_feedback_without_answer_key():
    response = client.post(
        "/api/v1/training/quiz/verify",
        json={"answers": {"Q-01": 0}},
    )

    assert response.status_code == 200
    result = response.json()
    first_answer = result["feedback"][0]
    assert first_answer["is_correct"] is False
    assert first_answer["selected_index"] == 0
    assert first_answer["explanation"]
    assert "correct_index" not in response.text
    assert all("correct_index" not in item for item in result["feedback"])


def test_non_object_quiz_answers_are_rejected():
    response = client.post(
        "/api/v1/training/quiz/verify",
        json={"answers": ["Q-01", 1]},
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "answer",
    [True, False, "1", "A", 1.0, 1.5, None, -1, 4],
    ids=[
        "true",
        "false",
        "numeric-string",
        "letter-string",
        "integral-float",
        "fractional-float",
        "null",
        "negative-index",
        "index-past-options",
    ],
)
def test_quiz_rejects_non_integer_and_out_of_range_answer_indices(answer):
    response = client.post(
        "/api/v1/training/quiz/verify",
        json={"answers": {"Q-01": answer}},
    )

    assert response.status_code == 422
    assert "correct_index" not in response.text


def test_development_quiz_diagnostics_preserve_scoring_for_valid_indices(caplog):
    caplog.set_level(logging.INFO, logger="uvicorn.error")
    answers = {
        "Q-01": 0,
        "Q-02": 1,
        "Q-03": 1,
        "Q-04": 2,
        "Q-05": 1,
        "Q-06": 1,
        "Q-07": 1,
        "Q-08": 1,
        "Q1": 2,
    }

    response = client.post("/api/v1/training/quiz/verify", json={"answers": answers})

    assert response.status_code == 200
    result = response.json()
    assert result["correct_answers"] == 7
    assert result["score_percentage"] == 87.5
    assert "quiz_diagnostic received_question_ids=" in caplog.text
    assert "question_id=Q-01 submitted_type=int submitted_index=0 expected_index=1 correct=False" in caplog.text
    assert "received_answer question_id=Q1 value_type=int submitted_index=2" in caplog.text


def test_quiz_diagnostics_are_disabled_outside_development(monkeypatch, caplog):
    monkeypatch.setattr(api, "DEVELOPMENT_MODE", False)
    caplog.set_level(logging.INFO, logger="uvicorn.error")
    csrf_token = client.headers["X-CSRF-Token"]
    with TestClient(app, base_url="https://testserver") as production_client:
        production_client.cookies.update(client.cookies)
        production_client.headers.update({"X-CSRF-Token": csrf_token})
        response = production_client.post(
            "/api/v1/training/quiz/verify",
            json={
                "answers": {
                    "Q-01": 1,
                    "Q-02": 1,
                    "Q-03": 1,
                    "Q-04": 2,
                    "Q-05": 1,
                    "Q-06": 1,
                    "Q-07": 1,
                    "Q-08": 1,
                }
            },
        )

    assert response.status_code == 200
    assert response.json()["score_percentage"] == 100.0
    assert "quiz_diagnostic" not in caplog.text
