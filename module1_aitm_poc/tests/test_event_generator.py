import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_DIR))

import event_generator


class TestEventGenerator(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.output_dir = tempfile.TemporaryDirectory()
        cls.output_patch = patch.object(
            event_generator, "OUTPUT_DIR", Path(cls.output_dir.name)
        )
        cls.output_patch.start()
        file_path = event_generator.generate_events()
        cls.events = json.loads(file_path.read_text(encoding="utf-8"))
        cls.first_output = file_path

    @classmethod
    def tearDownClass(cls):
        cls.output_patch.stop()
        cls.output_dir.cleanup()

    def test_two_events_generated(self):
        self.assertEqual(len(self.events), 2)

    def test_required_fields_exist(self):
        required = {
            "session_id", "timestamp", "auth_result",
            "redirect_count", "tls_anomaly",
            "replay_indicator", "scenario"
        }
        for event in self.events:
            self.assertTrue(required.issubset(event.keys()))

    def test_session_ids_are_unique(self):
        ids = [event["session_id"] for event in self.events]
        self.assertEqual(len(ids), len(set(ids)))

    def test_normal_and_suspicious_scenarios_exist(self):
        scenarios = {event["scenario"] for event in self.events}
        self.assertIn("normal", scenarios)
        self.assertIn("suspicious_simulation", scenarios)
    
    def test_events_match_shared_schema(self):
        schema_path = (
            Path(__file__).resolve().parents[2]
            / "integration"
            / "event_schema.json"
        )

        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        required_fields = set(schema["required_fields"])

        for event in self.events:
            self.assertTrue(
                required_fields.issubset(event.keys()),
                f"Event {event.get('session_id')} is missing required fields"
            )
            self.assertEqual(event["telemetry_provenance"]["observed_fields"], [])
            self.assertIn("tls_anomaly", event["telemetry_provenance"]["simulated_fields"])
            self.assertIn("replay_indicator", event["telemetry_provenance"]["simulated_fields"])
    
    
    def test_invalid_event_is_rejected(self):
        from event_generator import validate_event

        invalid_event = {"session_id": "LAB-003"}

        with self.assertRaises(ValueError):
            validate_event(invalid_event)

    def test_suspicious_event_contains_expected_indicators(self):
        suspicious = next(
            event for event in self.events
            if event["scenario"] == "suspicious_simulation"
        )

        self.assertTrue(suspicious["tls_anomaly"])
        self.assertTrue(suspicious["replay_indicator"])
        self.assertGreater(suspicious["redirect_count"], 1)

    def test_generation_uses_unique_output_without_overwriting(self):
        first_content = self.first_output.read_text(encoding="utf-8")
        second_output = event_generator.generate_events()

        self.assertNotEqual(self.first_output, second_output)
        self.assertTrue(self.first_output.exists())
        self.assertEqual(self.first_output.read_text(encoding="utf-8"), first_content)
        self.assertTrue(second_output.exists())
       


if __name__ == "__main__":
    unittest.main()