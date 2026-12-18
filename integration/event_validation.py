"""Strict validation for the shared synthetic event contract."""

import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


SCHEMA_PATH = Path(__file__).with_name("event_schema.json")
REQUIRED_FIELDS = {
    "session_id",
    "timestamp",
    "auth_result",
    "redirect_count",
    "redirect_chain",
    "tls_anomaly",
    "replay_indicator",
    "source_ip",
    "device_id",
    "scenario",
}
OPTIONAL_FIELDS = {
    "event_id",
    "user_alias",
    "user_agent",
    "destination_host",
    "token_binding_status",
    "certificate_telemetry",
    "observed_tls_host",
    "asn_type",
    "client_platform",
    "client_tls_fingerprint",
    "observed_redirect_destinations",
    "telemetry_provenance",
}
SENSITIVE_FIELDS = {
    "authorization",
    "cookie",
    "password",
    "passwd",
    "otp",
    "secret",
    "sessiontoken",
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "bearertoken",
    "idtoken",
    "token",
}
MAX_REDIRECTS = 20
MAX_TEXT_LENGTH = 512


def load_event_schema() -> dict[str, Any]:
    with SCHEMA_PATH.open(encoding="utf-8") as schema_file:
        schema = json.load(schema_file)
    if not isinstance(schema, dict):
        raise ValueError("The shared event schema must be a JSON object")
    return schema


def validate_event(event: Any, schema: dict[str, Any] | None = None) -> bool:
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")
    contract = schema if schema is not None else load_event_schema()
    required = set(contract.get("required_fields", REQUIRED_FIELDS))
    allowed = required | set(contract.get("optional_fields", OPTIONAL_FIELDS))

    missing = required - event.keys()
    if missing:
        raise ValueError(f"Missing required field(s): {', '.join(sorted(missing))}")
    unknown = event.keys() - allowed
    if unknown:
        raise ValueError(f"Unsupported field(s): {', '.join(sorted(unknown))}")
    _reject_sensitive_fields(event)

    for field in ("session_id", "device_id"):
        _bounded_string(event[field], field, 1, 128)
    if "event_id" in event:
        _bounded_string(event["event_id"], "event_id", 1, 128)
    for field in ("user_alias", "user_agent", "destination_host", "observed_tls_host",
                  "asn_type", "client_platform", "client_tls_fingerprint", "token_binding_status"):
        if field in event and event[field] is not None:
            _bounded_string(event[field], field, 0, MAX_TEXT_LENGTH)

    timestamp = event["timestamp"]
    _bounded_string(timestamp, "timestamp", 1, 64)
    try:
        parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("timestamp must be an ISO-8601 datetime") from exc
    if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")

    if not isinstance(event["auth_result"], str) or event["auth_result"] not in contract.get(
        "auth_results", ("success", "failure")
    ):
        raise ValueError("auth_result is not supported")
    if not isinstance(event["scenario"], str) or event["scenario"] not in contract.get("scenarios", ()):
        raise ValueError(f"Unknown scenario: {event['scenario']}")
    if isinstance(event["redirect_count"], bool) or not isinstance(event["redirect_count"], int):
        raise ValueError("redirect_count must be an integer")
    if not 0 <= event["redirect_count"] <= MAX_REDIRECTS:
        raise ValueError(f"redirect_count must be between 0 and {MAX_REDIRECTS}")
    if not isinstance(event["redirect_chain"], list):
        raise ValueError("redirect_chain must be a list")
    if len(event["redirect_chain"]) > MAX_REDIRECTS:
        raise ValueError(f"redirect_chain may contain at most {MAX_REDIRECTS} hosts")
    for host in event["redirect_chain"]:
        _validate_host(host, "redirect_chain entry")
    for field in ("tls_anomaly", "replay_indicator"):
        if not isinstance(event[field], bool):
            raise ValueError(f"{field} must be a boolean")
    source_ip = _bounded_string(event["source_ip"], "source_ip", 1, 45)
    try:
        ipaddress.ip_address(source_ip)
    except (TypeError, ValueError) as exc:
        raise ValueError("source_ip must be a valid IP address") from exc
    if "destination_host" in event and event["destination_host"]:
        _validate_host(event["destination_host"], "destination_host")

    redirect_destinations = event.get("observed_redirect_destinations")
    if redirect_destinations is not None:
        if not isinstance(redirect_destinations, list) or len(redirect_destinations) > MAX_REDIRECTS:
            raise ValueError("observed_redirect_destinations must be a bounded list")
        for destination in redirect_destinations:
            _validate_observed_redirect_destination(destination)

    provenance = event.get("telemetry_provenance")
    if provenance is not None:
        _validate_telemetry_provenance(provenance, allowed, set(event), event)

    telemetry = event.get("certificate_telemetry")
    if telemetry is not None:
        if not isinstance(telemetry, dict):
            raise ValueError("certificate_telemetry must be an object")
        allowed_telemetry = {
            "observed_hostname", "subject_cn", "issuer_org", "subject_alt_names",
            "is_self_signed", "not_before", "not_after", "validation_status",
        }
        unknown_telemetry = telemetry.keys() - allowed_telemetry
        if unknown_telemetry:
            raise ValueError(
                f"Unsupported certificate telemetry field(s): {', '.join(sorted(unknown_telemetry))}"
            )
        for field in ("observed_hostname", "subject_cn", "issuer_org", "validation_status"):
            if field in telemetry and telemetry[field] is not None:
                _bounded_string(telemetry[field], f"certificate_telemetry.{field}", 0, MAX_TEXT_LENGTH)
        for field in ("not_before", "not_after"):
            if field in telemetry and telemetry[field] is not None:
                date_value = _bounded_string(
                    telemetry[field], f"certificate_telemetry.{field}", 1, 64
                )
                try:
                    parsed_date = datetime.fromisoformat(date_value.replace("Z", "+00:00"))
                except ValueError as exc:
                    raise ValueError(f"certificate_telemetry.{field} must be ISO-8601") from exc
                if parsed_date.tzinfo is None or parsed_date.utcoffset() is None:
                    raise ValueError(f"certificate_telemetry.{field} must include a timezone")
        sans = telemetry.get("subject_alt_names", [])
        if not isinstance(sans, list) or len(sans) > MAX_REDIRECTS:
            raise ValueError("certificate_telemetry.subject_alt_names must be a bounded list")
        for host in sans:
            _validate_host(host, "certificate_telemetry.subject_alt_names entry")
        if "is_self_signed" in telemetry and telemetry["is_self_signed"] is not None \
                and not isinstance(telemetry["is_self_signed"], bool):
            raise ValueError("certificate_telemetry.is_self_signed must be a boolean")

    return True


_PROVENANCE_GROUPS = {
    "observed": "observed_fields",
    "derived": "derived_fields",
    "simulated": "simulated_fields",
    "unobserved": "not_observed_fields",
}
_PROVENANCE_LABELS = {
    "observed": "Observed (source-reported; not independently verified)",
    "derived": "Derived from supplied context",
    "simulated": "Simulated",
    "unobserved": "Not observed / unavailable",
    "unverified": "Unverified claim (provenance missing)",
    "contradictory": "Inconsistent provenance",
}


def get_field_provenance(event: dict[str, Any], field: str) -> dict[str, Any]:
    """Return a conservative, display-ready provenance classification for a field."""
    provenance = event.get("telemetry_provenance")
    status = "unverified"
    if isinstance(provenance, dict):
        for candidate, group in _PROVENANCE_GROUPS.items():
            values = provenance.get(group, [])
            if isinstance(values, list) and field in values:
                status = candidate
                break
        if event.get(field) is True and status == "unobserved":
            status = "contradictory"
        if (
            field == "tls_anomaly"
            and provenance.get("transport_protocol") == "http"
            and status == "observed"
        ):
            status = "contradictory"
    result = {
        "status": status,
        "label": _PROVENANCE_LABELS[status],
        "value": event.get(field),
    }
    if isinstance(provenance, dict):
        result["transport_protocol"] = provenance.get("transport_protocol", "unknown")
        if field == "replay_indicator":
            result["replay_basis"] = provenance.get("replay_basis", "unknown")
    return result


def get_signal_provenance(event: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Expose provenance for the TLS and replay flags without implying verification."""
    return {
        field: get_field_provenance(event, field)
        for field in ("tls_anomaly", "replay_indicator")
    }


def _validate_observed_redirect_destination(value: Any) -> None:
    destination = _bounded_string(value, "observed redirect destination", 1, 1024)
    parsed = urlsplit(destination)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or any(character.isspace() for character in destination)
    ):
        raise ValueError("observed redirect destinations must be absolute HTTP(S) URLs without credentials")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("observed redirect destination has an invalid port") from exc
    try:
        address = ipaddress.ip_address(parsed.hostname)
        if not address.is_loopback:
            raise ValueError("observed redirect destinations must remain on loopback")
    except ValueError as exc:
        if parsed.hostname.lower() != "localhost":
            raise ValueError("observed redirect destinations must remain on loopback") from exc


def _validate_telemetry_provenance(
    provenance: Any,
    allowed_event_fields: set[str],
    present_event_fields: set[str],
    event: dict[str, Any],
) -> None:
    groups = (
        "observed_fields",
        "derived_fields",
        "simulated_fields",
        "not_observed_fields",
    )
    expected_keys = {*groups, "transport_protocol", "replay_basis"}
    if not isinstance(provenance, dict) or set(provenance) != expected_keys:
        raise ValueError("telemetry_provenance has an invalid structure")
    if not isinstance(provenance["transport_protocol"], str) or provenance["transport_protocol"] not in {
        "http", "https", "unknown"
    }:
        raise ValueError("telemetry_provenance transport_protocol is invalid")
    if not isinstance(provenance["replay_basis"], str) or provenance["replay_basis"] not in {
        "not_assessed",
        "simulated",
        "same_context",
        "client_context_changed",
    }:
        raise ValueError("telemetry_provenance replay_basis is invalid")

    assigned_fields: set[str] = set()
    for group in groups:
        fields = provenance[group]
        if (
            not isinstance(fields, list)
            or any(
                not isinstance(field, str)
                or field not in allowed_event_fields
                or field not in present_event_fields
                or field == "telemetry_provenance"
                for field in fields
            )
            or len(fields) != len(set(fields))
        ):
            raise ValueError(f"telemetry_provenance {group} must contain unique event field names")
        if assigned_fields.intersection(fields):
            raise ValueError("telemetry_provenance field groups must not overlap")
        assigned_fields.update(fields)

    tls_groups = {
        group
        for group in ("observed_fields", "derived_fields", "simulated_fields", "not_observed_fields")
        if "tls_anomaly" in provenance[group]
    }
    if event["tls_anomaly"] is True and "not_observed_fields" in tls_groups:
        raise ValueError("tls_anomaly cannot be true when provenance says it was not observed")
    if provenance["transport_protocol"] == "http":
        if "observed_fields" in tls_groups:
            raise ValueError("TLS anomaly cannot be marked observed for an HTTP transaction")
        if tls_groups and not tls_groups.intersection({"simulated_fields", "not_observed_fields"}):
            raise ValueError("HTTP TLS anomaly must be simulated or marked not observed")

    replay_basis = provenance["replay_basis"]
    if replay_basis == "not_assessed":
        if "replay_indicator" not in provenance["not_observed_fields"]:
            raise ValueError("unassessed replay indicators must be marked not observed")
    elif replay_basis == "simulated":
        if "replay_indicator" not in provenance["simulated_fields"]:
            raise ValueError("simulated replay indicators must be marked simulated")
    elif "replay_indicator" not in provenance["derived_fields"]:
        raise ValueError("replay indicators must be derived from observed context")

    if (
        event["replay_indicator"] is True
        and "replay_indicator" in provenance["not_observed_fields"]
    ):
        raise ValueError("replay_indicator cannot be true when provenance says it was not observed")


def _bounded_string(value: Any, field: str, minimum: int, maximum: int) -> str:
    if not isinstance(value, str) or not minimum <= len(value) <= maximum:
        raise ValueError(f"{field} must be a string between {minimum} and {maximum} characters")
    if minimum > 0 and not value.strip():
        raise ValueError(f"{field} must not be empty")
    if "\x00" in value:
        raise ValueError(f"{field} must not contain NUL characters")
    return value


def _validate_host(value: Any, field: str) -> None:
    host_value = _bounded_string(value, field, 1, 300)
    try:
        if any(character.isspace() for character in host_value) or "\\" in host_value:
            raise ValueError
        parsed = urlsplit(f"//{host_value}")
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError
        parsed.port
        hostname = parsed.hostname.rstrip(".")
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            labels = hostname.split(".")
            if labels and labels[0] == "*":
                labels = labels[1:]
            if not labels or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label.lower())
                for label in labels
            ):
                raise ValueError
    except ValueError as exc:
        raise ValueError(f"{field} must be a hostname or host:port value") from exc


def _reject_sensitive_fields(value: Any) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = "".join(character for character in str(key).lower() if character.isalnum())
            if normalized in SENSITIVE_FIELDS:
                raise ValueError(f"Sensitive field is not allowed in event data: {key}")
            _reject_sensitive_fields(child)
    elif isinstance(value, list):
        for child in value:
            _reject_sensitive_fields(child)
