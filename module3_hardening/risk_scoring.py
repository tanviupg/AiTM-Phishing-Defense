"""Shared implementation of the documented AiTM risk formula."""

from typing import Any

from module2_detection.rule_config import (
    DEFAULT_RULE_CONFIGURATION,
    DetectionRuleConfiguration,
)
from integration.event_validation import get_field_provenance, get_signal_provenance


RISK_WEIGHTS = {"D": 30, "C": 20, "S": 25, "E": 15, "A": 10}
RISK_FORMULA = "R = 30D + 20C + 25S + 15E + 10A"
TLS_RISK_INDICATORS = {
    "CERT_HOSTNAME_MISMATCH",
    "UNTRUSTED_AUTH_HOST",
    "UNTRUSTED_SELF_SIGNED_CERT",
    "CERT_EXPIRED",
    "CERT_NOT_YET_VALID",
    "SNI_HOST_MISMATCH",
}


def calculate_risk(
    event: dict[str, Any],
    detection: dict[str, Any],
    rule_configuration: DetectionRuleConfiguration | None = None,
    *,
    revoked_session_verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rule_configuration = rule_configuration or DEFAULT_RULE_CONFIGURATION
    revoked_session_verification = revoked_session_verification or {
        "status": "unverified" if event.get("auth_result") == "revoked_attempt" else "not_claimed",
        "session_status": "unknown",
        "label": "Unverified revoked_attempt claim; persisted session state not checked"
        if event.get("auth_result") == "revoked_attempt"
        else "No revoked_attempt claim supplied",
    }
    indicators = set(detection.get("all_triggered_indicators", []))
    destination = event.get("destination_host", "")
    redirects = event.get("redirect_chain", [])
    domain_hosts = [destination, *redirects]
    has_unapproved_domain = any(
        isinstance(host, str)
        and any(
            marker in host.lower()
            for marker in (".invalid", "reverse-proxy", "auth-relay")
        )
        for host in domain_hosts
    )
    redirect_threshold = rule_configuration.threshold_for("DET-002")
    if redirect_threshold is None:
        raise ValueError("DET-002 requires a redirect-count threshold")

    signals = {
        "D": int(
            rule_configuration.is_enabled("DET-001")
            and (has_unapproved_domain or "base:UNAPPROVED_DOMAIN" in indicators)
        ),
        "C": int(
            rule_configuration.is_enabled("DET-001")
            and (
                event.get("tls_anomaly") is True
                or "base:TLS_ANOMALY" in indicators
                or any(
                    indicator == f"tls:{tls_indicator}"
                    for tls_indicator in TLS_RISK_INDICATORS
                    for indicator in indicators
                )
            )
        ),
        "S": int(
            (
                rule_configuration.is_enabled("DET-003")
                and (
                    "session:TOKEN_BINDING_FAILURE" in indicators
                    or "session:CONCURRENT_SESSION_BIFURCATION" in indicators
                )
            )
            or (
                rule_configuration.is_enabled("DET-004")
                and revoked_session_verification.get("status") == "verified"
            )
        ),
        "E": int(
            rule_configuration.is_enabled("DET-002")
            and (
                event.get("redirect_count", 0) > redirect_threshold
                or "base:ELEVATED_REDIRECT_COUNT" in indicators
                or "base:SUSPICIOUS_REDIRECT_CYCLE" in indicators
                or "base:HIGH_TRANSITION_COMPLEXITY" in indicators
            )
        ),
        "A": int(any(
            rule_configuration.is_enabled("DET-005")
            and signal in indicators
            for signal in (
                "session:SUSPICIOUS_CONTEXT_MISMATCH",
                "session:CLIENT_PLATFORM_DIVERGENCE",
                "session:DEVICE_CONTEXT_CHANGED",
                "session:RAPID_SOURCE_IP_CHANGE",
            )
        )),
    }
    contributions = {
        signal: RISK_WEIGHTS[signal] * value for signal, value in signals.items()
    }
    score = sum(contributions.values())
    tls_sources = []
    if event.get("tls_anomaly") is True or "base:TLS_ANOMALY" in indicators:
        tls_sources.append("tls_anomaly")
    if any(
        indicator == f"tls:{tls_indicator}"
        for tls_indicator in TLS_RISK_INDICATORS
        for indicator in indicators
    ):
        tls_sources.append("certificate_telemetry")
    formula_signal_provenance = {
        "C": _formula_signal_provenance(event, signals["C"], tls_sources),
        "S": _replay_signal_provenance(
            event, signals["S"], indicators, revoked_session_verification
        ),
    }
    return {
        "formula": RISK_FORMULA,
        "variables": signals,
        "weights": dict(RISK_WEIGHTS),
        "contributions": contributions,
        "score_out_of_100": score,
        "signal_provenance": get_signal_provenance(event),
        "formula_signal_provenance": formula_signal_provenance,
        "revoked_session_access": revoked_session_verification,
        "risk_level": risk_level_for_score(score),
        "investigation_threshold": 60,
        "requires_investigation": score >= 60 or (
            rule_configuration.is_enabled("DET-004")
            and revoked_session_verification.get("status") == "verified"
        ),
    }


def _formula_signal_provenance(
    event: dict[str, Any], value: int, source_fields: list[str]
) -> dict[str, Any]:
    if not value:
        return {"status": "no_signal", "label": "No TLS risk signal", "sources": []}
    sources = [get_field_provenance(event, field) for field in source_fields]
    statuses = {source["status"] for source in sources}
    status = "simulated" if "simulated" in statuses else (
        "unverified" if "unverified" in statuses or "unobserved" in statuses else "derived"
    )
    labels = {
        "simulated": "Simulated TLS evidence contributes to this formula signal",
        "unverified": "Unverified TLS claim contributes to this formula signal",
        "derived": "Derived TLS risk signal from source-reported telemetry",
    }
    return {"status": status, "label": labels[status], "sources": sources}


def _replay_signal_provenance(
    event: dict[str, Any],
    value: int,
    indicators: set[str],
    revoked_session_verification: dict[str, Any],
) -> dict[str, Any]:
    if not value:
        return {"status": "no_signal", "label": "No replay-related formula signal", "sources": []}
    source_fields: set[str] = set()
    if "base:REVOKED_SESSION_ACCESS_ATTEMPT" in indicators:
        if revoked_session_verification.get("status") == "verified":
            return {
                "status": "verified",
                "label": revoked_session_verification["label"],
                "sources": [revoked_session_verification],
            }
        source_fields.add("auth_result")
    if "session:TOKEN_BINDING_FAILURE" in indicators:
        source_fields.add("token_binding_status")
    if "session:CONCURRENT_SESSION_BIFURCATION" in indicators:
        source_fields.update({"timestamp", "source_ip"})
    sources = [get_field_provenance(event, field) for field in sorted(source_fields)]
    statuses = {source["status"] for source in sources}
    status = "simulated" if "simulated" in statuses else (
        "unverified" if not sources or "unverified" in statuses or "unobserved" in statuses else "derived"
    )
    labels = {
        "simulated": "Simulated replay-related evidence contributes to this formula signal",
        "unverified": "Unverified replay-related claim contributes to this formula signal; token reuse is not verified",
        "derived": "Derived replay-related heuristic from source-reported inputs; token reuse is not verified",
    }
    return {"status": status, "label": labels[status], "sources": sources}


def risk_level_for_score(score: int) -> str:
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"
