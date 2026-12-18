"""Run synthetic Module 1 events through detection and hardening."""

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
EVENTS_DIRECTORY = ROOT_DIR / "module1_aitm_poc" / "events"
EVENTS_FILE = EVENTS_DIRECTORY / "sample_events.json"
SCHEMA_FILE = ROOT_DIR / "integration" / "event_schema.json"

sys.path.insert(0, str(ROOT_DIR))

from module2_detection.session_tracker import SessionTracker
from module2_detection.tls_analyzer import TLSAnalyzer
from module2_detection.detector import AiTMDetector
from module3_hardening.recommendation_engine import HardeningEngine
from module3_hardening.database import init_db
from module3_hardening.event_ingestion import (
    EventValidationError,
    process_synthetic_event,
)
from integration.event_validation import validate_event


def validate_against_schema(event, schema):
    """Validate an event against the shared Modules 1-3 contract."""
    return validate_event(event, schema)


def process_events(events, schema, detector=None, hardening_engine=None, persist=False):
    """Validate and process each event without letting invalid records stop the batch."""
    detector = detector or AiTMDetector()
    hardening_engine = hardening_engine or HardeningEngine()
    session_tracker = SessionTracker()
    tls_analyzer = TLSAnalyzer()
    processed = []

    for index, event in enumerate(events, start=1):
        fallback_id = f"EVENT-{index}"
        session_id = event.get("session_id", fallback_id) if isinstance(event, dict) else fallback_id

        try:
            result = process_synthetic_event(
                event,
                detector=detector,
                session_tracker=session_tracker,
                tls_analyzer=tls_analyzer,
                hardening_engine=hardening_engine,
                persist=persist,
                schema=schema,
            )
        except EventValidationError as error:
            print(f"INVALID | {session_id} | {error}")
            continue

        detection = result["detection"]
        plan = hardening_engine.evaluate_detection(detection)

        print(
            f"RESULT | {detection['session_id']} | "
            f"score={detection['composite_risk_score']:.2f} | "
            f"verdict={detection['composite_verdict']}"
        )
        print("Recommendations:")
        for recommendation in plan.primary_recommendations:
            print(f"  - {recommendation}")
        processed.append(result)
    return processed


def latest_events_file() -> Path:
    generated_files = sorted(
        EVENTS_DIRECTORY.glob("sample_events_*.json"),
        key=lambda path: (path.stat().st_mtime_ns, path.name),
    )
    return generated_files[-1] if generated_files else EVENTS_DIRECTORY / EVENTS_FILE.name


def main():
    init_db()
    events_file = latest_events_file()
    if not events_file.exists():
        raise FileNotFoundError(
            f"Events file not found: {events_file}\n"
            "Run event_generator.py first."
        )

    with SCHEMA_FILE.open(encoding="utf-8") as file:
        schema = json.load(file)

    with events_file.open(encoding="utf-8") as file:
        events = json.load(file)

    if not isinstance(events, list):
        raise ValueError("The events file must contain a JSON list")

    print(f"Loaded {len(events)} synthetic events from Module 1.")
    process_events(events, schema, persist=True)


if __name__ == "__main__":
    main()
