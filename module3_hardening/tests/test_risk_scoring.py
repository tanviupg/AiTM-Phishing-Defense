from module3_hardening.risk_scoring import calculate_risk


def test_risk_formula_uses_observed_signals_not_scenario_identity():
    event = {
        "scenario": "SCN-002",
        "destination_host": "login.corp-auth-check.invalid",
        "redirect_chain": ["login.corp-auth-check.invalid"],
        "tls_anomaly": True,
        "replay_indicator": False,
        "auth_result": "success",
        "redirect_count": 1,
    }

    scoring = calculate_risk(event, {"all_triggered_indicators": []})

    assert scoring["score_out_of_100"] == 50
    assert scoring["risk_level"] == "MEDIUM"


def test_revoked_access_attempt_contributes_the_session_signal():
    event = {
        "scenario": "SCN-005",
        "destination_host": "portal.lab.local",
        "redirect_chain": ["portal.lab.local"],
        "tls_anomaly": False,
        "replay_indicator": False,
        "auth_result": "revoked_attempt",
        "redirect_count": 1,
    }

    scoring = calculate_risk(
        event,
        {"all_triggered_indicators": ["base:REVOKED_SESSION_ACCESS_ATTEMPT"]},
        revoked_session_verification={
            "status": "verified",
            "session_status": "revoked",
            "label": "Persisted session state verified REVOKED",
        },
    )

    assert scoring["variables"]["S"] == 1
    assert scoring["score_out_of_100"] == 25
    assert scoring["risk_level"] == "LOW"


def test_unverified_revoked_attempt_claim_cannot_add_risk_even_with_detector_tag():
    event = {
        "redirect_chain": [],
        "tls_anomaly": False,
        "replay_indicator": False,
        "auth_result": "revoked_attempt",
        "redirect_count": 0,
    }

    scoring = calculate_risk(
        event,
        {"all_triggered_indicators": ["base:REVOKED_SESSION_ACCESS_ATTEMPT"]},
        revoked_session_verification={
            "status": "unverified",
            "session_status": "active",
            "label": "Unverified revoked_attempt claim; persisted session state is active",
        },
    )

    assert scoring["variables"]["S"] == 0
    assert scoring["score_out_of_100"] == 0
    assert scoring["requires_investigation"] is False


def test_formula_is_unchanged_and_tls_provenance_is_exposed():
    event = {
        "scenario": "suspicious_simulation",
        "destination_host": "login.corp-auth-check.invalid",
        "redirect_chain": ["login.corp-auth-check.invalid"],
        "tls_anomaly": True,
        "replay_indicator": True,
        "auth_result": "success",
        "redirect_count": 1,
        "telemetry_provenance": {
            "transport_protocol": "unknown",
            "observed_fields": [],
            "derived_fields": [],
            "simulated_fields": ["tls_anomaly", "replay_indicator"],
            "not_observed_fields": [],
            "replay_basis": "simulated",
        },
    }

    scoring = calculate_risk(event, {"all_triggered_indicators": []})

    assert scoring["formula"] == "R = 30D + 20C + 25S + 15E + 10A"
    assert scoring["score_out_of_100"] == 50
    assert scoring["variables"] == {"D": 1, "C": 1, "S": 0, "E": 0, "A": 0}
    assert scoring["signal_provenance"]["tls_anomaly"]["status"] == "simulated"
    assert scoring["signal_provenance"]["replay_indicator"]["status"] == "simulated"
    assert scoring["formula_signal_provenance"]["C"]["status"] == "simulated"
    assert scoring["formula_signal_provenance"]["C"]["label"].startswith("Simulated")


def test_missing_tls_provenance_is_returned_as_unverified():
    event = {
        "redirect_chain": [],
        "tls_anomaly": True,
        "replay_indicator": False,
        "auth_result": "success",
        "redirect_count": 0,
    }

    scoring = calculate_risk(event, {"all_triggered_indicators": []})

    assert scoring["signal_provenance"]["tls_anomaly"]["status"] == "unverified"
    assert scoring["formula_signal_provenance"]["C"]["status"] == "unverified"
