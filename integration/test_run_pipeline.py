import contextlib
import io
import json
import unittest
from pathlib import Path

from integration.run_pipeline import process_events

ROOT_DIR = Path(__file__).resolve().parents[1]
SCHEMA_FILE = ROOT_DIR / "integration" / "event_schema.json"


def synthetic_event(session_id, suspicious=False):
    if suspicious:
        return {
            "session_id": session_id,
            "timestamp": "2026-01-01T00:00:00+00:00",
            "auth_result": "success",
            "redirect_count": 4,
            "redirect_chain": [
                "lab-login.local",
                "proxy-simulation.local",
                "lab-idp.local",
                "lab-login.local",
            ],
            "tls_anomaly": True,
            "replay_indicator": True,
            "source_ip": "198.51.100.20",
            "device_id": "DEVICE-LAB-B",
            "scenario": "suspicious_simulation",
        }
    return {
        "session_id": session_id,
        "timestamp": "2026-01-01T00:00:00+00:00",
        "auth_result": "success",
        "redirect_count": 1,
        "redirect_chain": ["lab-idp.local"],
        "tls_anomaly": False,
        "replay_indicator": False,
        "source_ip": "192.0.2.10",
        "device_id": "DEVICE-LAB-A",
        "scenario": "normal",
    }


class TestIntegrationPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with SCHEMA_FILE.open(encoding="utf-8") as file:
            cls.schema = json.load(file)

    def run_batch(self, events):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            process_events(events, self.schema)
        return output.getvalue()

    def test_pipeline_detects_events_and_prints_recommendations(self):
        output = self.run_batch(
            [synthetic_event("LAB-001"), synthetic_event("LAB-002", suspicious=True)]
        )

        self.assertIn("RESULT | LAB-001 | score=0.00 | verdict=benign", output)
        self.assertIn("RESULT | LAB-002 | score=0.90 | verdict=suspicious", output)
        self.assertIn("Recommendations:", output)
        self.assertIn("Continue monitoring", output)
        self.assertIn("Prefer FIDO2/passkey", output)

    def test_invalid_event_does_not_stop_remaining_batch(self):
        invalid = synthetic_event("LAB-BAD")
        invalid["scenario"] = "unknown_scenario"

        output = self.run_batch(
            [invalid, synthetic_event("LAB-AFTER", suspicious=True)]
        )

        self.assertIn("INVALID | LAB-BAD | Unknown scenario", output)
        self.assertIn("RESULT | LAB-AFTER | score=0.90 | verdict=suspicious", output)
        self.assertIn("Prefer FIDO2/passkey", output)

    def test_schema_field_types_and_timestamp_are_validated(self):
        invalid_values = {
            "session_id": 123,
            "timestamp": "not-a-timestamp",
            "auth_result": None,
            "redirect_count": True,
            "redirect_chain": ["lab-idp.local", 7],
            "tls_anomaly": "false",
            "replay_indicator": 0,
            "source_ip": 123,
            "device_id": None,
            "scenario": 123,
        }

        for field, value in invalid_values.items():
            with self.subTest(field=field):
                invalid = synthetic_event(f"LAB-BAD-{field}")
                invalid[field] = value
                valid = synthetic_event(f"LAB-AFTER-{field}")

                output = self.run_batch([invalid, valid])

                self.assertIn("INVALID |", output)
                self.assertIn(f"RESULT | LAB-AFTER-{field} |", output)

    def test_redirect_count_rejects_non_integer_values(self):
        for value in (1.5, "1", False):
            with self.subTest(value=value):
                invalid = synthetic_event("LAB-BAD-COUNT")
                invalid["redirect_count"] = value

                output = self.run_batch([invalid])

                self.assertIn("INVALID | LAB-BAD-COUNT |", output)

    def test_timestamp_requires_time_component(self):
        invalid = synthetic_event("LAB-DATE-ONLY")
        invalid["timestamp"] = "2026-01-01"

        output = self.run_batch([invalid])

        self.assertIn("INVALID | LAB-DATE-ONLY | timestamp must be ISO-8601 datetime", output)

    def test_timezone_offset_timestamps_are_accepted(self):
        events = [synthetic_event("LAB-TZ-POSITIVE"), synthetic_event("LAB-TZ-NEGATIVE")]
        events[0]["timestamp"] = "2026-01-01T12:30:00+05:30"
        events[1]["timestamp"] = "2026-01-01T12:30:00-04:00"

        output = self.run_batch(events)

        self.assertIn("RESULT | LAB-TZ-POSITIVE |", output)
        self.assertIn("RESULT | LAB-TZ-NEGATIVE |", output)


if __name__ == "__main__":
    unittest.main()
