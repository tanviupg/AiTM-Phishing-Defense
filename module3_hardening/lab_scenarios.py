"""
Detection Lab Scenario Catalog and Safe Execution Runner (Screen 02 & PoC).
Implements the 6 core scenarios required for reproducible evaluation:
- SCN-001: Normal authentication
- SCN-002: Unexpected login domain
- SCN-003: Suspicious redirect chain
- SCN-004: Synthetic session replay
- SCN-005: Access after session revocation
- SCN-006: Legitimate network change (VPN / Mobile benign test)
"""

from typing import Any, Optional
from datetime import datetime, timezone, timedelta

from module3_hardening.database import (
    record_session, revoke_session_db,
    get_detection_rule_configuration,
)
from module2_detection.rule_config import DetectionRuleConfiguration
from module3_hardening.event_ingestion import process_synthetic_event

LAB_SCENARIOS: list[dict[str, Any]] = [
    {
        "scenario_id": "SCN-001",
        "title": "Normal Authentication",
        "category": "Baseline",
        "description": "Legitimate enterprise employee signs in directly via approved identity provider (login.microsoftonline.com) on a corporate managed workstation.",
        "synthetic_user": "alice@lab.local",
        "synthetic_session_id": "SES-LAB-001",
        "expected_verdict": "benign",
        "expected_risk_level": "LOW",
        "expected_alert": "No high-risk alert (Normal activity)",
        "test_event": {
            "session_id": "SES-LAB-001",
            "user_alias": "alice@lab.local",
            "scenario": "SCN-001",
            "auth_result": "success",
            "redirect_count": 1,
            "redirect_chain": ["login.microsoftonline.com"],
            "tls_anomaly": False,
            "replay_indicator": False,
            "source_ip": "192.0.2.10",
            "device_id": "DEV-WIN-CORP-01",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
            "token_binding_status": "verified",
            "destination_host": "login.microsoftonline.com"
        }
    },
    {
        "scenario_id": "SCN-002",
        "title": "Unexpected Login Domain",
        "category": "Domain Anomaly",
        "description": "User clicks a phishing link that directs them to a lookalike domain (login.microsoftonline.corp-auth-check.invalid) with a certificate CN mismatch.",
        "synthetic_user": "bob@lab.local",
        "synthetic_session_id": "SES-LAB-002",
        "expected_verdict": "suspicious",
        "expected_risk_level": "MEDIUM",
        "expected_alert": "Unexpected identity-provider destination & TLS anomaly",
        "test_event": {
            "session_id": "SES-LAB-002",
            "user_alias": "bob@lab.local",
            "scenario": "SCN-002",
            "auth_result": "success",
            "redirect_count": 2,
            "redirect_chain": ["login.microsoftonline.corp-auth-check.invalid", "login.microsoftonline.corp-auth-check.invalid"],
            "tls_anomaly": True,
            "replay_indicator": False,
            "source_ip": "198.51.100.45",
            "device_id": "DEV-UNMANAGED-01",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            "token_binding_status": "absent",
            "destination_host": "login.microsoftonline.corp-auth-check.invalid",
            "certificate_telemetry": {
                "observed_hostname": "login.microsoftonline.corp-auth-check.invalid",
                "subject_cn": "login.microsoftonline.corp-auth-check.invalid",
                "subject_alt_names": ["corp-auth-check.invalid"],
                "validation_status": "hostname_mismatch"
            }
        }
    },
    {
        "scenario_id": "SCN-003",
        "title": "Suspicious Redirect Chain",
        "category": "Redirect Chain",
        "description": "Authentication flow traverses a multi-hop cyclic loop through an unauthorized reverse-proxy node before landing on the target application.",
        "synthetic_user": "carol@lab.local",
        "synthetic_session_id": "SES-LAB-003",
        "expected_verdict": "suspicious",
        "expected_risk_level": "MEDIUM",
        "expected_alert": "Suspicious authentication redirect chain (Cyclic loop detected)",
        "test_event": {
            "session_id": "SES-LAB-003",
            "user_alias": "carol@lab.local",
            "scenario": "SCN-003",
            "auth_result": "success",
            "redirect_count": 4,
            "redirect_chain": [
                "portal.corp.local",
                "reverse-proxy.attacker-relay.invalid",
                "login.microsoftonline.com",
                "portal.corp.local"
            ],
            "tls_anomaly": False,
            "replay_indicator": False,
            "source_ip": "192.0.2.77",
            "device_id": "DEV-WIN-CORP-03",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/115.0",
            "token_binding_status": "absent",
            "destination_host": "reverse-proxy.attacker-relay.invalid"
        }
    },
    {
        "scenario_id": "SCN-004",
        "title": "Synthetic Session Replay",
        "category": "Token Hijacking",
        "description": "A synthetic session issued to an internal corporate desktop is replayed within 12 seconds from an external IP with an incompatible Linux client context.",
        "synthetic_user": "david@lab.local",
        "synthetic_session_id": "SES-LAB-004",
        "expected_verdict": "suspicious",
        "expected_risk_level": "HIGH",
        "expected_alert": "Possible session replay & token binding failure",
        "prior_setup_event": {
            "session_id": "SES-LAB-004",
            "source_ip": "192.0.2.50",
            "device_id": "DEV-WIN-CORP-04",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
            "timestamp": "2026-10-21T14:30:00Z"
        },
        "test_event": {
            "session_id": "SES-LAB-004",
            "user_alias": "david@lab.local",
            "scenario": "SCN-004",
            "auth_result": "success",
            "redirect_count": 3,
            "redirect_chain": ["auth-relay.proxy.invalid", "login.microsoftonline.com", "app.corp.local"],
            "tls_anomaly": False,
            "replay_indicator": True,
            "source_ip": "203.0.113.88",
            "device_id": "DEV-EXTERNAL-ATTACKER",
            "user_agent": "curl/7.88.1 (Linux x86_64)",
            "token_binding_status": "key_mismatch",
            "destination_host": "auth-relay.proxy.invalid"
        }
    },
    {
        "scenario_id": "SCN-005",
        "title": "Access After Session Revocation",
        "category": "Defensive Containment",
        "description": "SOC analyst has executed session revocation containment on SES-LAB-005. Subsequent access attempts using the stolen token are immediately denied.",
        "synthetic_user": "eve@lab.local",
        "synthetic_session_id": "SES-LAB-005",
        "expected_verdict": "suspicious",
        "expected_risk_level": "LOW",
        "expected_access_status_code": 401,
        "containment_required": True,
        "expected_alert": "Revoked session access attempt detected; protected resource returns HTTP 401",
        "test_event": {
            "session_id": "SES-LAB-005",
            "user_alias": "eve@lab.local",
            "scenario": "SCN-005",
            "auth_result": "revoked_attempt",
            "redirect_count": 1,
            "redirect_chain": ["portal.corp.local"],
            "tls_anomaly": False,
            "replay_indicator": True,
            "source_ip": "198.51.100.200",
            "device_id": "DEV-ATTACKER-BOX",
            "user_agent": "Python-requests/2.31.0",
            "token_binding_status": "revoked",
            "destination_host": "portal.corp.local"
        }
    },
    {
        "scenario_id": "SCN-006",
        "title": "Legitimate Network Change (Benign VPN / Mobile IP)",
        "category": "False-Positive Suppression",
        "description": "Legitimate user transitions from office WiFi to corporate VPN or mobile cellular connection. IP shifts, but device fingerprint, valid certificate, and token binding remain consistent.",
        "synthetic_user": "frank@lab.local",
        "synthetic_session_id": "SES-LAB-006",
        "expected_verdict": "benign",
        "expected_risk_level": "LOW",
        "expected_alert": "No automatic compromise verdict (False positive suppressed)",
        "prior_setup_event": {
            "session_id": "SES-LAB-006",
            "source_ip": "192.0.2.15",
            "device_id": "DEV-CORP-LAPTOP-06",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/120.0.0.0",
            "timestamp": "2026-10-21T14:00:00Z"
        },
        "test_event": {
            "session_id": "SES-LAB-006",
            "user_alias": "frank@lab.local",
            "scenario": "SCN-006",
            "auth_result": "success",
            "redirect_count": 2,
            "redirect_chain": ["app.corp.local", "login.microsoftonline.com", "app.corp.local"],
            "tls_anomaly": False,
            "replay_indicator": False,
            "source_ip": "198.51.100.99",
            "device_id": "DEV-CORP-LAPTOP-06",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/120.0.0.0",
            "token_binding_status": "verified",
            "destination_host": "login.microsoftonline.com"
        }
    }
]


def list_scenarios() -> list[dict[str, Any]]:
    """Returns metadata for all available detection lab scenarios."""
    return [
        {
            "scenario_id": s["scenario_id"],
            "title": s["title"],
            "category": s["category"],
            "description": s["description"],
            "synthetic_user": s["synthetic_user"],
            "synthetic_session_id": s["synthetic_session_id"],
            "expected_verdict": s["expected_verdict"],
            "expected_risk_level": s["expected_risk_level"],
            "expected_access_status_code": s.get("expected_access_status_code"),
            "containment_required": s.get("containment_required", False),
            "expected_alert": s["expected_alert"],
        }
        for s in LAB_SCENARIOS
    ]


def run_lab_scenario(
    scenario_id: str,
    detector: Any,
    hardening_engine: Any,
    session_tracker: Optional[Any] = None,
    tls_analyzer: Optional[Any] = None,
    rule_configuration: Optional[DetectionRuleConfiguration] = None,
) -> dict[str, Any]:
    """
    Executes a controlled lab test scenario end-to-end:
    1. Sets up prior session history if needed (e.g. SCN-004 or SCN-006).
    2. Executes Module 2 composite detection engine.
    3. Calculates explicit formula score: R = 30D + 20C + 25S + 15E + 10A.
    4. Generates Module 3 hardening recommendations.
    5. Saves event, session, and incident to persistent SQLite.
    6. Verifies simulated containment if applicable.
    7. Evaluates test pass/fail (observed vs expected).
    """
    scenario = next((s for s in LAB_SCENARIOS if s["scenario_id"] == scenario_id), None)
    if not scenario:
        raise ValueError(f"Scenario '{scenario_id}' not found in lab catalog.")
    if detector is None:
        raise RuntimeError("A Module 2 detector is required to run lab scenarios")
    rule_configuration = rule_configuration or get_detection_rule_configuration()

    session_id = scenario["synthetic_session_id"]
    user_alias = scenario["synthetic_user"]
    event = dict(scenario["test_event"])
    event["timestamp"] = datetime.now(timezone.utc).isoformat()
    event["telemetry_provenance"] = {
        "transport_protocol": "unknown",
        "observed_fields": [],
        "derived_fields": [],
        "simulated_fields": list(event),
        "not_observed_fields": [],
        "replay_basis": "simulated",
    }

    # If SCN-005 (Access after revocation), explicitly revoke session first
    if scenario_id == "SCN-005":
        record_session(
            session_id=session_id,
            user_alias=user_alias,
            client_context=event.get("user_agent", "TEST-CLIENT"),
            source_ip=event.get("source_ip", "127.0.0.1"),
            scenario=scenario_id,
            replay_indicator=event.get("replay_indicator", False),
        )
        revocation = revoke_session_db(session_id, performed_by="Auto-Test-Runner")
    else:
        revocation = None

    # Seed prior session in tracker if present
    if session_tracker is not None and "prior_setup_event" in scenario:
        prior_event = dict(scenario["prior_setup_event"])
        age_seconds = 12 if scenario_id == "SCN-004" else 30
        prior_event["timestamp"] = (
            datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            - timedelta(seconds=age_seconds)
        ).isoformat()
        session_tracker.correlate_event(prior_event)

    processing_result = process_synthetic_event(
        event,
        detector=detector,
        session_tracker=session_tracker,
        tls_analyzer=tls_analyzer,
        hardening_engine=hardening_engine,
        rule_configuration=rule_configuration,
        persist=True,
    )
    event = processing_result["event"]
    detection = processing_result["detection"]
    formula_breakdown = processing_result["risk"]
    formula_r = formula_breakdown["score_out_of_100"]
    risk_level = formula_breakdown["risk_level"]
    signals = formula_breakdown["variables"]
    access_check = processing_result["protected_resource"]
    containment_verified = bool(
        revocation
        and revocation.get("containment_verified") is True
        and access_check
        and access_check.get("status_code") == 401
        and access_check.get("containment_proven") is True
    )

    # Generate Module 3 Defense Plan
    detection_payload = {
        "session_id": session_id,
        "risk_level": risk_level,
        "risk_score": round(formula_r / 100.0, 2),
        "signals": {
            "unexpected_domain": bool(signals["D"]),
            "tls_anomaly": bool(signals["C"]),
            "replay_indicator": bool(signals["S"]),
            "redirect_anomaly": bool(signals["E"]),
            "context_anomaly": bool(signals["A"]),
        },
        "triggered_rules": detection.get("all_triggered_indicators", [])
    }
    plan = hardening_engine.evaluate_detection(detection_payload)

    incident_id = processing_result["incident_id"]
    incident_created = incident_id is not None

    expected_access_status = scenario.get("expected_access_status_code")
    observed_access_status = access_check.get("status_code") if access_check else None
    access_outcome_matches = (
        expected_access_status is None or observed_access_status == expected_access_status
    )
    test_passed = (
        scenario["expected_risk_level"] == risk_level
        and scenario["expected_verdict"] == detection.get("composite_verdict")
        and access_outcome_matches
        and (not scenario.get("containment_required", False) or containment_verified)
    )

    return {
        "scenario_id": scenario_id,
        "title": scenario["title"],
        "category": scenario["category"],
        "synthetic_user": user_alias,
        "synthetic_session_id": session_id,
        "execution_timestamp": event["timestamp"],
        "test_passed": test_passed,
        "expected_outcome": {
            "verdict": scenario["expected_verdict"],
            "risk_level": scenario["expected_risk_level"],
            "protected_resource_status_code": expected_access_status,
            "containment_expected": scenario.get("containment_required", False),
            "alert": scenario["expected_alert"]
        },
        "observed_outcome": {
            "verdict": detection.get("composite_verdict"),
            "risk_level": risk_level,
            "formula_score": formula_r,
            "indicators": detection.get("all_triggered_indicators", []),
            "containment_proven": containment_verified,
            "protected_resource_status_code": observed_access_status,
        },
        "formula_scoring": formula_breakdown,
        "defense_plan": plan.to_dict(),
        "generated_incident_id": incident_id if incident_created else None
    }
