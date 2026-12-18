import copy
import json
from pathlib import Path

import pytest

from integration.event_validation import get_signal_provenance, validate_event


@pytest.fixture
def valid_event():
    return {
        "session_id": "SES-VALIDATION",
        "timestamp": "2026-10-21T14:30:00+00:00",
        "auth_result": "success",
        "redirect_count": 1,
        "redirect_chain": ["portal.lab.local"],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.10",
        "device_id": "DEVICE-LAB",
        "scenario": "normal",
    }


def test_accepts_valid_synthetic_event(valid_event):
    assert validate_event(valid_event) is True


def test_synthetic_lab_fixture_validates_with_simulated_signals():
    fixture_path = (
        Path(__file__).resolve().parents[1]
        / "module1_aitm_poc"
        / "events"
        / "live_intercepted_event.json"
    )
    event = json.loads(fixture_path.read_text(encoding="utf-8"))

    assert validate_event(event) is True
    assert event["session_id"].startswith("SYNTHETIC-LAB-")
    assert event["device_id"] == "DEVICE-SYNTHETIC-LAB"
    assert event["scenario"] == "suspicious_simulation"
    assert event["telemetry_provenance"]["observed_fields"] == []
    provenance = get_signal_provenance(event)
    assert provenance["tls_anomaly"]["status"] == "simulated"
    assert provenance["replay_indicator"]["status"] == "simulated"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("timestamp", "2026-10-21T14:30:00"),
        ("source_ip", "not-an-ip"),
        ("redirect_count", True),
        ("redirect_count", 21),
        ("tls_anomaly", "false"),
        ("redirect_chain", ["portal.lab.local/path"]),
        ("redirect_chain", ["https://outside.invalid"]),
    ],
)
def test_rejects_malformed_event_fields(valid_event, field, value):
    event = copy.deepcopy(valid_event)
    event[field] = value
    with pytest.raises(ValueError):
        validate_event(event)


def test_rejects_unknown_and_secret_bearing_fields(valid_event):
    for field in ("password", "session_token", "unrecognized"):
        event = {**valid_event, field: "synthetic-only"}
        with pytest.raises(ValueError):
            validate_event(event)


def test_rejects_malformed_certificate_telemetry(valid_event):
    event = {
        **valid_event,
        "certificate_telemetry": {
            "observed_hostname": "portal.lab.local",
            "subject_alt_names": ["portal.lab.local"],
            "is_self_signed": "false",
        },
    }
    with pytest.raises(ValueError, match="is_self_signed"):
        validate_event(event)


def test_accepts_loopback_redirect_observations_and_provenance(valid_event):
    event = {
        **valid_event,
        "observed_redirect_destinations": ["http://127.0.0.1:5002/portal"],
        "telemetry_provenance": {
            "transport_protocol": "http",
            "observed_fields": ["redirect_count", "redirect_chain", "source_ip"],
            "derived_fields": ["session_id"],
            "simulated_fields": ["scenario"],
            "not_observed_fields": ["tls_anomaly", "replay_indicator"],
            "replay_basis": "not_assessed",
        },
    }

    assert validate_event(event) is True


def test_rejects_external_observed_redirect_destination(valid_event):
    event = {
        **valid_event,
        "observed_redirect_destinations": ["https://outside.invalid/portal"],
    }

    with pytest.raises(ValueError, match="loopback"):
        validate_event(event)


def test_http_provenance_cannot_claim_tls_observation(valid_event):
    event = {
        **valid_event,
        "telemetry_provenance": {
            "transport_protocol": "http",
            "observed_fields": ["tls_anomaly"],
            "derived_fields": [],
            "simulated_fields": [],
            "not_observed_fields": ["replay_indicator"],
            "replay_basis": "not_assessed",
        },
    }

    with pytest.raises(ValueError, match="TLS anomaly"):
        validate_event(event)


def test_simulated_tls_and_replay_are_classified_as_simulated(valid_event):
    event = {
        **valid_event,
        "tls_anomaly": True,
        "replay_indicator": True,
        "telemetry_provenance": {
            "transport_protocol": "unknown",
            "observed_fields": [],
            "derived_fields": [],
            "simulated_fields": ["tls_anomaly", "replay_indicator"],
            "not_observed_fields": [],
            "replay_basis": "simulated",
        },
    }

    assert validate_event(event) is True
    provenance = get_signal_provenance(event)
    assert provenance["tls_anomaly"]["status"] == "simulated"
    assert provenance["replay_indicator"]["status"] == "simulated"


def test_observed_tls_and_derived_replay_keep_distinct_provenance(valid_event):
    event = {
        **valid_event,
        "tls_anomaly": True,
        "replay_indicator": True,
        "telemetry_provenance": {
            "transport_protocol": "https",
            "observed_fields": ["tls_anomaly"],
            "derived_fields": ["replay_indicator"],
            "simulated_fields": [],
            "not_observed_fields": [],
            "replay_basis": "client_context_changed",
        },
    }

    assert validate_event(event) is True
    provenance = get_signal_provenance(event)
    assert provenance["tls_anomaly"]["status"] == "observed"
    assert provenance["replay_indicator"]["status"] == "derived"


def test_missing_signal_provenance_is_an_unverified_claim(valid_event):
    event = {**valid_event, "tls_anomaly": True, "replay_indicator": True}

    assert validate_event(event) is True
    provenance = get_signal_provenance(event)
    assert provenance["tls_anomaly"]["status"] == "unverified"
    assert provenance["replay_indicator"]["status"] == "unverified"


@pytest.mark.parametrize(
    "field",
    [
        "tls_anomaly",
        "replay_indicator",
    ],
)
def test_rejects_signal_values_contradicting_provenance(valid_event, field):
    event = {
        **valid_event,
        field: True,
        "telemetry_provenance": {
            "transport_protocol": "https",
            "observed_fields": [],
            "derived_fields": [],
            "simulated_fields": [],
            "not_observed_fields": ["tls_anomaly", "replay_indicator"],
            "replay_basis": "not_assessed",
        },
    }

    with pytest.raises(ValueError, match="cannot be true"):
        validate_event(event)
