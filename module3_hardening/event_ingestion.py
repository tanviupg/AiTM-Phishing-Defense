"""Shared validation, detection, risk-scoring, and persistence for synthetic events."""

import hashlib
import logging
import uuid
from typing import Any, Optional

from integration.event_validation import (
    get_field_provenance,
    get_signal_provenance,
    validate_event,
)
from module2_detection.detector import AiTMDetector
from module2_detection.rule_config import (
    DetectionRuleConfiguration,
)
from module3_hardening.database import (
    get_detection_rule_configuration,
    get_db_connection,
    persist_event_processing_result,
    verify_session_access,
)
from module3_hardening.recommendation_engine import HardeningEngine
from module3_hardening.risk_scoring import calculate_risk


logger = logging.getLogger(__name__)


class EventValidationError(ValueError):
    """The submitted event does not match the shared synthetic-event contract."""


def _normalize_and_validate_event(
    event: dict[str, Any],
    schema: Optional[dict[str, Any]],
) -> dict[str, Any]:
    if not isinstance(event, dict):
        raise EventValidationError("Event must be a JSON object")
    normalized_event = dict(event)
    if "event_id" not in normalized_event:
        normalized_event["event_id"] = f"EVT-{uuid.uuid4().hex}"
    try:
        validate_event(normalized_event, schema)
    except (TypeError, ValueError, KeyError) as exc:
        raise EventValidationError(str(exc)) from exc
    return normalized_event


def _evaluate_synthetic_event(
    normalized_event: dict[str, Any],
    detector: Any,
    session_tracker: Optional[Any],
    tls_analyzer: Optional[Any],
    rule_configuration: DetectionRuleConfiguration,
    revoked_session_verification: dict[str, Any],
) -> dict[str, Any]:
    detection = detector.analyze_event_composite(
        normalized_event,
        session_tracker=session_tracker,
        tls_analyzer=tls_analyzer,
        rule_configuration=rule_configuration,
        revoked_session_verification=revoked_session_verification,
    )
    scoring = calculate_risk(
        normalized_event,
        detection,
        rule_configuration,
        revoked_session_verification=revoked_session_verification,
    )
    return {
        "event": normalized_event,
        "detection": detection,
        "risk": scoring,
    }


def process_synthetic_event(
    event: dict[str, Any],
    detector: Optional[Any] = None,
    session_tracker: Optional[Any] = None,
    tls_analyzer: Optional[Any] = None,
    hardening_engine: Optional[Any] = None,
    rule_configuration: Optional[DetectionRuleConfiguration] = None,
    *,
    persist: bool = True,
    schema: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Process an event, serializing revoked-session checks with persistence."""
    claim_supplied = isinstance(event, dict) and event.get("auth_result") == "revoked_attempt"
    connection = None
    if persist and claim_supplied:
        connection = get_db_connection()
    try:
        if connection is not None:
            connection.execute("BEGIN IMMEDIATE")
        result = _process_synthetic_event(
            event,
            detector=detector,
            session_tracker=session_tracker,
            tls_analyzer=tls_analyzer,
            hardening_engine=hardening_engine,
            rule_configuration=rule_configuration,
            persist=persist,
            schema=schema,
            connection=connection,
        )
        if connection is not None:
            connection.commit()
        return result
    except Exception:
        if connection is not None:
            connection.rollback()
        raise
    finally:
        if connection is not None:
            connection.close()


def _process_synthetic_event(
    event: dict[str, Any],
    detector: Optional[Any] = None,
    session_tracker: Optional[Any] = None,
    tls_analyzer: Optional[Any] = None,
    hardening_engine: Optional[Any] = None,
    rule_configuration: Optional[DetectionRuleConfiguration] = None,
    *,
    persist: bool = True,
    schema: Optional[dict[str, Any]] = None,
    connection: Any = None,
) -> dict[str, Any]:
    """Run one synthetic event through the common evaluation and persistence path."""
    if detector is None:
        detector = AiTMDetector()
    normalized_event = _normalize_and_validate_event(event, schema)
    active_configuration = (
        rule_configuration or get_detection_rule_configuration()
    )
    access_check = None
    claim_supplied = normalized_event["auth_result"] == "revoked_attempt"
    if claim_supplied:
        access_check = verify_session_access(
            normalized_event["session_id"], connection=connection
        )
        session_status = {
            401: "revoked",
            200: "active",
            404: "missing",
        }.get(access_check.get("status_code"), "unknown")
        claim_provenance = get_field_provenance(normalized_event, "auth_result")
        verified = (
            session_status == "revoked"
            and access_check.get("containment_proven") is True
        )
        if verified:
            claim_label = (
                f"Persisted session state verified REVOKED; access-attempt event is "
                f"{claim_provenance['label']}"
            )
        else:
            claim_label = (
                f"Unverified revoked_attempt claim; persisted session state is "
                f"{session_status}; event provenance: {claim_provenance['label']}"
            )
        revoked_session_verification = {
            "status": "verified" if verified else "unverified",
            "session_status": session_status,
            "label": claim_label,
            "claim_provenance": claim_provenance,
        }
    else:
        revoked_session_verification = {
            "status": "not_claimed",
            "session_status": "not_checked",
            "label": "No revoked_attempt claim supplied",
        }
    result = _evaluate_synthetic_event(
        normalized_event,
        detector,
        session_tracker,
        tls_analyzer,
        active_configuration,
        revoked_session_verification,
    )
    normalized_event = result["event"]
    detection = result["detection"]
    scoring = result["risk"]
    risk_level = scoring["risk_level"]
    severity = (
        "High"
        if (
            revoked_session_verification["status"] == "verified"
            and active_configuration.is_enabled("DET-004")
        )
        else {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}[risk_level]
    )

    incident_id = None
    incident = None
    if scoring["requires_investigation"] or detection.get("composite_verdict") == "suspicious":
        event_id_digest = hashlib.sha256(
            normalized_event["event_id"].encode("utf-8")
        ).hexdigest()[:16]
        incident_id = f"INC-{event_id_digest}"
        recommendations_engine = hardening_engine or HardeningEngine()
        plan = recommendations_engine.evaluate_detection({
            "session_id": normalized_event["session_id"],
            "risk_level": risk_level,
            "risk_score": scoring["score_out_of_100"] / 100,
            "signals": scoring["variables"],
            "triggered_rules": detection.get("all_triggered_indicators", []),
        })
        contained = bool(
            access_check
            and access_check.get("status_code") == 401
            and access_check.get("containment_proven") is True
        )
        incident = {
            "incident_id": incident_id,
            "session_id": normalized_event["session_id"],
            "title": f"Synthetic detection: {normalized_event['scenario']}",
            "severity": severity,
            "risk_score": scoring["score_out_of_100"],
            "risk_level": risk_level,
            "status": "Contained" if contained else "Open",
            "user_alias": normalized_event.get(
                "user_alias", normalized_event["device_id"]
            ),
            "scenario": normalized_event["scenario"],
            "signals": scoring["variables"],
            "formula_breakdown": scoring,
            "recommendations": plan.primary_recommendations,
        }

    session = None
    if normalized_event["auth_result"] == "success":
        session = {
            "session_id": normalized_event["session_id"],
            "user_alias": normalized_event.get(
                "user_alias", normalized_event["device_id"]
            ),
            "client_context": normalized_event.get(
                "user_agent", normalized_event["device_id"]
            ),
            "source_ip": normalized_event["source_ip"],
            "scenario": normalized_event["scenario"],
            "replay_indicator": normalized_event["replay_indicator"],
        }

    if persist:
        persistence = persist_event_processing_result(
            normalized_event,
            severity,
            session,
            incident,
            connection=connection,
        )
    else:
        persistence = {"event_inserted": False, "incident_inserted": False}

    logger.info(
        "synthetic_event_processed event_id=%s session_id=%s verdict=%s "
        "risk_level=%s persisted=%s duplicate=%s incident_id=%s",
        normalized_event["event_id"],
        normalized_event["session_id"],
        detection.get("composite_verdict", "unknown"),
        risk_level,
        persist,
        persist and not persistence["event_inserted"],
        incident_id,
    )
    return {
        **result,
        "signal_provenance": get_signal_provenance(normalized_event),
        "revoked_session_access": revoked_session_verification,
        "incident_id": incident_id,
        "protected_resource": access_check,
        "ingested": persist,
        "event_persisted": persistence["event_inserted"],
    }


def analyze_synthetic_event(
    event: dict[str, Any],
    detector: Optional[Any] = None,
    session_tracker: Optional[Any] = None,
    tls_analyzer: Optional[Any] = None,
    rule_configuration: Optional[DetectionRuleConfiguration] = None,
    schema: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Backward-compatible evaluation-only wrapper using the shared service."""
    result = process_synthetic_event(
        event,
        detector=detector,
        session_tracker=session_tracker,
        tls_analyzer=tls_analyzer,
        rule_configuration=rule_configuration,
        persist=False,
        schema=schema,
    )
    return {
        key: result[key]
        for key in (
            "event", "detection", "risk", "signal_provenance",
            "revoked_session_access",
        )
    }


def ingest_synthetic_event(
    event: dict[str, Any],
    detector: Optional[Any] = None,
    session_tracker: Optional[Any] = None,
    tls_analyzer: Optional[Any] = None,
    hardening_engine: Optional[Any] = None,
    rule_configuration: Optional[DetectionRuleConfiguration] = None,
    schema: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Backward-compatible persisted wrapper used by authenticated ingestion routes."""
    result = process_synthetic_event(
        event,
        detector=detector,
        session_tracker=session_tracker,
        tls_analyzer=tls_analyzer,
        hardening_engine=hardening_engine,
        rule_configuration=rule_configuration,
        persist=True,
        schema=schema,
    )
    return {
        key: result[key]
        for key in (
            "event",
            "detection",
            "risk",
            "signal_provenance",
            "revoked_session_access",
            "incident_id",
            "protected_resource",
            "ingested",
        )
    }
