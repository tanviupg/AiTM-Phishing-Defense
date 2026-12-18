"""Typed configuration for the five supported synthetic-lab detection rules."""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping


@dataclass(frozen=True)
class RuleSpec:
    signal_names: tuple[str, ...]
    default_weight: int
    threshold_default: int | None = None
    threshold_min: int | None = None
    threshold_max: int | None = None
    threshold_description: str | None = None


RULE_SPECS: Mapping[str, RuleSpec] = MappingProxyType({
    "DET-001": RuleSpec(
        signal_names=(
            "UNAPPROVED_DOMAIN",
            "TLS_ANOMALY",
            "CERT_HOSTNAME_MISMATCH",
            "UNTRUSTED_AUTH_HOST",
            "UNTRUSTED_SELF_SIGNED_CERT",
            "CERT_EXPIRED",
            "CERT_NOT_YET_VALID",
            "SNI_HOST_MISMATCH",
        ),
        default_weight=30,
    ),
    "DET-002": RuleSpec(
        signal_names=(
            "SUSPICIOUS_REDIRECT_CYCLE",
            "HIGH_TRANSITION_COMPLEXITY",
            "EXCESSIVE_REDIRECT_COUNT",
            "ELEVATED_REDIRECT_COUNT",
            "REDIRECT_TELEMETRY_DIVERGENCE",
        ),
        default_weight=15,
        threshold_default=3,
        threshold_min=0,
        threshold_max=20,
        threshold_description="Redirect count at which the elevated signal fires; counts above it are excessive.",
    ),
    "DET-003": RuleSpec(
        signal_names=("TOKEN_BINDING_FAILURE", "CONCURRENT_SESSION_BIFURCATION"),
        default_weight=25,
    ),
    "DET-004": RuleSpec(
        signal_names=("REVOKED_SESSION_ACCESS_ATTEMPT",),
        default_weight=35,
    ),
    "DET-005": RuleSpec(
        signal_names=(
            "CLIENT_PLATFORM_DIVERGENCE",
            "DATACENTER_SOURCE_TRANSITION",
            "SUSPICIOUS_CONTEXT_MISMATCH",
            "DEVICE_CONTEXT_CHANGED",
            "RAPID_SOURCE_IP_CHANGE",
        ),
        default_weight=10,
        threshold_default=60,
        threshold_min=1,
        threshold_max=3600,
        threshold_description="Rapid source-IP change window in seconds; fires when a change occurs within this window.",
    ),
})


@dataclass(frozen=True)
class DetectionRuleSetting:
    enabled: bool
    weight: int
    threshold: int | None = None

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("rule enabled must be a boolean")
        if type(self.weight) is not int or not 0 <= self.weight <= 100:
            raise ValueError("rule weight must be an integer from 0 to 100")
        if self.threshold is not None and type(self.threshold) is not int:
            raise ValueError("rule threshold must be an integer or null")


@dataclass(frozen=True)
class DetectionRuleConfiguration:
    rules: Mapping[str, DetectionRuleSetting]

    def __post_init__(self) -> None:
        rules = dict(self.rules)
        if set(rules) != set(RULE_SPECS):
            raise ValueError("configuration must contain exactly DET-001 through DET-005")
        for rule_id, setting in rules.items():
            if not isinstance(setting, DetectionRuleSetting):
                raise ValueError(f"{rule_id} must have a DetectionRuleSetting")
            spec = RULE_SPECS[rule_id]
            if spec.threshold_default is None:
                if setting.threshold is not None:
                    raise ValueError(f"{rule_id} does not support a threshold")
            elif (
                setting.threshold is None
                or not spec.threshold_min <= setting.threshold <= spec.threshold_max
            ):
                raise ValueError(
                    f"{rule_id} threshold must be from {spec.threshold_min} to {spec.threshold_max}"
                )
        object.__setattr__(self, "rules", MappingProxyType(rules))

    @classmethod
    def from_database_rows(
        cls, rows: list[Mapping[str, Any]]
    ) -> "DetectionRuleConfiguration":
        rows_by_id = {
            row["rule_id"]: row
            for row in rows
            if row["rule_id"] in RULE_SPECS
        }
        missing = set(RULE_SPECS) - set(rows_by_id)
        if missing:
            raise ValueError(f"Missing detection rule configuration: {', '.join(sorted(missing))}")

        settings: dict[str, DetectionRuleSetting] = {}
        for rule_id, row in rows_by_id.items():
            enabled_value = row["enabled"]
            if type(enabled_value) is bool:
                enabled = enabled_value
            elif type(enabled_value) is int and enabled_value in (0, 1):
                enabled = bool(enabled_value)
            else:
                raise ValueError(f"{rule_id} enabled value must be 0 or 1")
            settings[rule_id] = DetectionRuleSetting(
                enabled=enabled,
                weight=row["weight"],
                threshold=row["threshold"],
            )
        return cls(settings)

    def is_enabled(self, rule_id: str) -> bool:
        return self.rules[rule_id].enabled

    def threshold_for(self, rule_id: str) -> int | None:
        return self.rules[rule_id].threshold

    def scale_contribution(self, rule_id: str, contribution: float) -> float:
        setting = self.rules[rule_id]
        if not setting.enabled:
            return 0.0
        return contribution * setting.weight / RULE_SPECS[rule_id].default_weight


DEFAULT_RULE_CONFIGURATION = DetectionRuleConfiguration({
    rule_id: DetectionRuleSetting(
        enabled=True,
        weight=spec.default_weight,
        threshold=spec.threshold_default,
    )
    for rule_id, spec in RULE_SPECS.items()
})
