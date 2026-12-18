import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from integration.event_validation import validate_event as validate_shared_event

OUTPUT_DIR = Path(__file__).parent / "events"
SIMULATED_PROVENANCE = {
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
    ],
    "not_observed_fields": [],
    "replay_basis": "simulated",
}


def validate_event(event):
    return validate_shared_event(event)


def generate_events() -> Path:
    timestamp = datetime.now(timezone.utc).isoformat()

    events = [
        {
            "session_id": "LAB-001",
            "timestamp": timestamp,
            "auth_result": "success",
            "redirect_count": 1,
            "redirect_chain": ["lab-idp.local"],
            "tls_anomaly": False,
            "replay_indicator": False,
            "source_ip": "192.0.2.10",
            "device_id": "DEVICE-A",
            "scenario": "normal",
            "telemetry_provenance": SIMULATED_PROVENANCE,
        },
        {
            "session_id": "LAB-002",
            "timestamp": timestamp,
            "auth_result": "success",
            "redirect_count": 4,
            "redirect_chain": [
                "lab-login.local",
                "proxy-simulation.local",
                "lab-idp.local",
                "lab-login.local"
            ],
            "tls_anomaly": True,
            "replay_indicator": True,
            "source_ip": "198.51.100.20",
            "device_id": "DEVICE-B",
            "scenario": "suspicious_simulation",
            "telemetry_provenance": SIMULATED_PROVENANCE,
        }
    ]

    for event in events:
        validate_event(event)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    output_file = OUTPUT_DIR / f"sample_events_{uuid.uuid4().hex}.json"
    with output_file.open("x", encoding="utf-8") as event_file:
        json.dump(events, event_file, indent=2)



    print(f"Generated {len(events)} synthetic events.")
    print(f"Saved to: {output_file}")
    return output_file


if __name__ == "__main__":
    generate_events()