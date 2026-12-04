"""Run synthetic Module 1 events through detection and hardening."""

import json
import sys
from datetime import datetime
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
EVENTS_FILE = ROOT_DIR / "module1_aitm_poc" / "events" / "sample_events.json"
SCHEMA_FILE = ROOT_DIR / "integration" / "event_schema.json"

sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "module1_aitm_poc"))

from event_generator import validate_event
from module2_detection.detector import AiTMDetector
from module3_hardening.recommendation_engine import HardeningEngine


def validate_against_schema(event, schema):
    """Apply Module 1 validation and the shared integration schema checks."""
    validate_event(event)

    for field in schema["required_fields"]:
        if field not in event:
            raise ValueError(f"Missing required field: {field}")

    for field, field_type in schema["field_types"].items():
        value = event[field]
        if field_type == "string":
            valid = isinstance(value, str)
        elif field_type == "integer":
            valid = isinstance(value, int) and not isinstance(value, bool)
        elif field_type == "boolean":
            valid = isinstance(value, bool)
        elif field_type == "array of strings":
            valid = isinstance(value, list) and all(
                isinstance(item, str) for item in value
            )
        elif field_type == "ISO-8601 datetime":
            valid = (
                isinstance(value, str)
                and len(value) > 10
                and value[10] in "Tt"
            )
            if valid:
                try:
                    datetime.fromisoformat(value.replace("Z", "+00:00"))
                except ValueError:
                    valid = False
        else:
            raise ValueError(f"Unsupported schema type for {field}: {field_type}")

        if not valid:
            raise ValueError(f"{field} must be {field_type}")

    if event["scenario"] not in schema["scenarios"]:
        raise ValueError(f"Unknown scenario: {event['scenario']}")

    return True


def process_events(events, schema, detector=None, hardening_engine=None):
    """Validate and process each event without letting invalid records stop the batch."""
    detector = detector or AiTMDetector()
    hardening_engine = hardening_engine or HardeningEngine()

    for index, event in enumerate(events, start=1):
        fallback_id = f"EVENT-{index}"
        session_id = event.get("session_id", fallback_id) if isinstance(event, dict) else fallback_id

        try:
            validate_against_schema(event, schema)
        except (ValueError, TypeError, KeyError) as error:
            print(f"INVALID | {session_id} | {error}")
            continue

        detection = detector.analyze_event_composite(event)
        plan = hardening_engine.evaluate_detection(detection)

        print(
            f"RESULT | {detection['session_id']} | "
            f"score={detection['composite_risk_score']:.2f} | "
            f"verdict={detection['composite_verdict']}"
        )
        print("Recommendations:")
        for recommendation in plan.primary_recommendations:
            print(f"  - {recommendation}")


def main():
    if not EVENTS_FILE.exists():
        raise FileNotFoundError(
            f"Events file not found: {EVENTS_FILE}\n"
            "Run event_generator.py first."
        )

    with SCHEMA_FILE.open(encoding="utf-8") as file:
        schema = json.load(file)

    with EVENTS_FILE.open(encoding="utf-8") as file:
        events = json.load(file)

    if not isinstance(events, list):
        raise ValueError("The events file must contain a JSON list")

    print(f"Loaded {len(events)} synthetic events from Module 1.")
    process_events(events, schema)


if __name__ == "__main__":
    main()
