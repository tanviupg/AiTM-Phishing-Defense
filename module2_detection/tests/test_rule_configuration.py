import sqlite3
from dataclasses import replace

import pytest

from module2_detection.detector import AiTMDetector
from module2_detection.rule_config import (
    DEFAULT_RULE_CONFIGURATION,
    DetectionRuleConfiguration,
    RULE_SPECS,
)
from module2_detection.session_tracker import SessionTracker
from module3_hardening import database


def configuration_with(rule_id, **changes):
    rules = dict(DEFAULT_RULE_CONFIGURATION.rules)
    rules[rule_id] = replace(rules[rule_id], **changes)
    return DetectionRuleConfiguration(rules)


def test_enabled_rule_weight_and_redirect_threshold_change_detection():
    detector = AiTMDetector()
    domain_event = {
        "session_id": "SES-RULE-WEIGHT",
        "redirect_count": 0,
        "redirect_chain": [],
        "tls_anomaly": False,
        "destination_host": "login.invalid",
    }

    baseline = detector.analyze_event(domain_event)
    disabled = detector.analyze_event(
        domain_event, configuration_with("DET-001", enabled=False)
    )
    weighted = detector.analyze_event(
        domain_event, configuration_with("DET-001", weight=60)
    )
    assert baseline["risk_score"] == 0.3
    assert "UNAPPROVED_DOMAIN" in baseline["triggered_rules"]
    assert disabled["risk_score"] == 0
    assert disabled["triggered_rules"] == []
    assert weighted["risk_score"] == 0.6

    redirect_event = {
        "session_id": "SES-RULE-THRESHOLD",
        "redirect_count": 3,
        "redirect_chain": ["one.lab", "two.lab"],
        "tls_anomaly": False,
    }
    default_threshold = detector.analyze_event(redirect_event)
    lower_threshold = detector.analyze_event(
        redirect_event, configuration_with("DET-002", threshold=2)
    )
    zero_redirect_event = {
        **redirect_event,
        "session_id": "SES-ZERO-REDIRECT-THRESHOLD",
        "redirect_count": 0,
    }
    zero_threshold = detector.analyze_event(
        zero_redirect_event, configuration_with("DET-002", threshold=0)
    )
    assert "EXCESSIVE_REDIRECT_COUNT" not in default_threshold["triggered_rules"]
    assert "EXCESSIVE_REDIRECT_COUNT" in lower_threshold["triggered_rules"]
    assert "ELEVATED_REDIRECT_COUNT" not in zero_threshold["triggered_rules"]


def test_rapid_ip_threshold_controls_session_detection():
    detector = AiTMDetector()
    first_event = {
        "session_id": "SES-RAPID-IP-THRESHOLD",
        "timestamp": "2026-01-01T00:00:00Z",
        "source_ip": "192.0.2.1",
        "device_id": "device-1",
        "redirect_count": 0,
        "redirect_chain": [],
        "tls_anomaly": False,
    }
    second_event = {
        **first_event,
        "timestamp": "2026-01-01T00:00:30Z",
        "source_ip": "192.0.2.2",
    }

    tracker = SessionTracker()
    detector.analyze_event_composite(
        first_event,
        session_tracker=tracker,
        rule_configuration=configuration_with("DET-005", threshold=60),
    )
    within_window = detector.analyze_event_composite(
        second_event,
        session_tracker=tracker,
        rule_configuration=configuration_with("DET-005", threshold=60),
    )
    assert "session:RAPID_SOURCE_IP_CHANGE" in within_window["all_triggered_indicators"]

    short_window_tracker = SessionTracker()
    detector.analyze_event_composite(
        first_event,
        session_tracker=short_window_tracker,
        rule_configuration=configuration_with("DET-005", threshold=20),
    )
    outside_window = detector.analyze_event_composite(
        second_event,
        session_tracker=short_window_tracker,
        rule_configuration=configuration_with("DET-005", threshold=20),
    )
    assert "session:RAPID_SOURCE_IP_CHANGE" not in outside_window["all_triggered_indicators"]


def test_disabled_session_and_revocation_rules_do_not_emit_signals():
    detector = AiTMDetector()
    token_event = {
        "session_id": "SES-DISABLED-TOKEN-RULE",
        "redirect_count": 0,
        "redirect_chain": [],
        "tls_anomaly": False,
        "token_binding_status": "failed",
    }
    replay_enabled = detector.analyze_event_composite(token_event)
    replay_disabled = detector.analyze_event_composite(
        token_event, rule_configuration=configuration_with("DET-003", enabled=False)
    )
    assert "session:TOKEN_BINDING_FAILURE" in replay_enabled["all_triggered_indicators"]
    assert "session:TOKEN_BINDING_FAILURE" not in replay_disabled["all_triggered_indicators"]

    tracker = SessionTracker()
    context_config = configuration_with("DET-005", enabled=False)
    baseline_event = {
        "session_id": "SES-DISABLED-CONTEXT-RULE",
        "timestamp": "2026-01-01T00:00:00Z",
        "source_ip": "192.0.2.10",
        "device_id": "device-1",
        "redirect_count": 0,
        "redirect_chain": [],
        "tls_anomaly": False,
    }
    detector.analyze_event_composite(
        baseline_event, session_tracker=tracker, rule_configuration=context_config
    )
    changed_context = detector.analyze_event_composite(
        {
            **baseline_event,
            "timestamp": "2026-01-01T00:00:30Z",
            "source_ip": "192.0.2.11",
        },
        session_tracker=tracker,
        rule_configuration=context_config,
    )
    assert not {
        "session:RAPID_SOURCE_IP_CHANGE",
        "session:DEVICE_CONTEXT_CHANGED",
        "session:SUSPICIOUS_CONTEXT_MISMATCH",
        "session:CLIENT_PLATFORM_DIVERGENCE",
        "session:DATACENTER_SOURCE_TRANSITION",
    }.intersection(changed_context["all_triggered_indicators"])

    revoked_event = {
        "session_id": "SES-DISABLED-REVOCATION-RULE",
        "redirect_count": 0,
        "redirect_chain": [],
        "tls_anomaly": False,
        "auth_result": "revoked_attempt",
    }
    verified_session = {
        "status": "verified",
        "session_status": "revoked",
        "label": "Persisted session state verified REVOKED",
    }
    revoked_enabled = detector.analyze_event(
        revoked_event, revoked_session_verification=verified_session
    )
    revoked_disabled = detector.analyze_event(
        revoked_event, configuration_with("DET-004", enabled=False)
    )
    assert "REVOKED_SESSION_ACCESS_ATTEMPT" in revoked_enabled["triggered_rules"]
    assert "REVOKED_SESSION_ACCESS_ATTEMPT" not in revoked_disabled["triggered_rules"]


def test_invalid_rule_configuration_is_rejected():
    with pytest.raises(ValueError, match="threshold must be from"):
        configuration_with("DET-002", threshold=21)
    with pytest.raises(ValueError, match="does not support a threshold"):
        configuration_with("DET-001", threshold=1)
    with pytest.raises(ValueError, match="weight must be an integer"):
        configuration_with("DET-001", weight=True)


def test_each_rule_has_an_explicit_supported_signal_mapping():
    assert set(RULE_SPECS) == {
        "DET-001", "DET-002", "DET-003", "DET-004", "DET-005"
    }
    assert all(spec.signal_names for spec in RULE_SPECS.values())
    assert "REVOKED_SESSION_ACCESS_ATTEMPT" in RULE_SPECS["DET-004"].signal_names


def test_threshold_migration_preserves_existing_rule_settings(tmp_path, monkeypatch):
    path = tmp_path / "old-rules.sqlite3"
    monkeypatch.setattr(database, "DB_PATH", path)
    connection = sqlite3.connect(path)
    connection.execute("""
        CREATE TABLE detection_rules (
            rule_id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
            severity TEXT NOT NULL, weight INTEGER NOT NULL, enabled INTEGER NOT NULL,
            condition_desc TEXT NOT NULL, last_tested TEXT
        )
    """)
    rows = [
        (rule_id, f"name-{rule_id}", "description", "Medium", weight, enabled, "condition", None)
        for rule_id, weight, enabled in (
            ("DET-001", 77, 0),
            ("DET-002", 18, 1),
            ("DET-004", 35, 1),
            ("DET-005", 12, 0),
        )
    ]
    connection.executemany(
        "INSERT INTO detection_rules VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows
    )
    connection.commit()
    connection.close()

    database.init_db()
    connection = database.get_db_connection()
    try:
        preserved = {
            row["rule_id"]: (row["weight"], row["enabled"])
            for row in connection.execute(
                "SELECT rule_id, weight, enabled FROM detection_rules"
            )
        }
        thresholds = {
            row["rule_id"]: row["threshold"]
            for row in connection.execute(
                "SELECT rule_id, threshold FROM detection_rules"
            )
        }
    finally:
        connection.close()

    assert preserved == {
        "DET-001": (77, 0),
        "DET-002": (18, 1),
        "DET-003": (25, 1),
        "DET-004": (35, 1),
        "DET-005": (12, 0),
    }
    assert thresholds["DET-002"] == 3
    assert thresholds["DET-005"] == 60
    assert thresholds["DET-003"] is None
    assert database.get_detection_rule_configuration().rules["DET-001"].enabled is False


def test_invalid_persisted_configuration_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "invalid-rule-config.sqlite3")
    database.init_db()
    connection = database.get_db_connection()
    try:
        connection.execute(
            "UPDATE detection_rules SET threshold = 21 WHERE rule_id = 'DET-002'"
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(ValueError, match="threshold must be from"):
        database.get_detection_rule_configuration()
