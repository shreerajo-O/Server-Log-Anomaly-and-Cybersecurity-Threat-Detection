"""Adaptive severity evaluation and dynamic priority scoring (Part 4)."""

from __future__ import annotations

import math
import threading
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from typing import Optional

from sentinellog.parser import classify_severity

PRIORITY_THRESHOLDS: tuple[tuple[float, str], ...] = (
    (80.0, "P1"),
    (60.0, "P2"),
    (35.0, "P3"),
    (0.0, "P4"),
)

ATTACK_TYPE_WEIGHTS: dict[str, float] = {
    "BRUTE_FORCE": 10.0,
    "TRAFFIC_SPIKE": 8.0,
    "PORT_SCAN": 5.0,
}


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def classify_priority(priority_score: float) -> str:
    """Map a numeric priority score (0-100) to P1-P4 label."""
    for min_score, label in PRIORITY_THRESHOLDS:
        if priority_score >= min_score:
            return label
    return "P4"


@dataclass(frozen=True)
class SeverityAssessment:
    """Outcome of evaluating an incident's risk score against thresholds & baseline."""

    base_score: float
    base_severity: str
    adjusted_score: float
    severity: str
    z_score: float = 0.0
    baseline_mean: float = 0.0
    baseline_std: float = 0.0
    sample_count: int = 0


class BaseSeverityPolicy(ABC):
    """Abstract base class for severity scoring policies."""

    @abstractmethod
    def evaluate(self, risk_score: float) -> SeverityAssessment:
        """Compute a SeverityAssessment for the given raw detector risk score."""


class ThresholdSeverityPolicy(BaseSeverityPolicy):
    """Universal standard threshold policy delegating to parser.classify_severity."""

    def evaluate(self, risk_score: float) -> SeverityAssessment:
        clamped = round(_clamp(float(risk_score)), 2)
        label = classify_severity(clamped)
        return SeverityAssessment(
            base_score=clamped,
            base_severity=label,
            adjusted_score=clamped,
            severity=label,
            z_score=0.0,
            baseline_mean=0.0,
            baseline_std=0.0,
            sample_count=0,
        )


class AdaptiveSeverityPolicy(ThresholdSeverityPolicy):
    """Extends universal thresholds with a thread-safe rolling statistical baseline.

    Falls back cleanly to universal thresholds until ``min_samples`` observations
    have been recorded (cold-start protection).
    """

    def __init__(
        self,
        window_size: int = 200,
        min_samples: int = 10,
        baseline_weight: float = 0.25,
    ) -> None:
        if window_size <= 0 or min_samples <= 0:
            raise ValueError("window_size and min_samples must be positive.")
        if not (0.0 <= baseline_weight <= 1.0):
            raise ValueError("baseline_weight must be between 0.0 and 1.0.")
        self._history: deque[float] = deque(maxlen=window_size)
        self._min_samples = min_samples
        self._baseline_weight = baseline_weight
        self._lock = threading.Lock()

    def evaluate(self, risk_score: float) -> SeverityAssessment:
        base = super().evaluate(risk_score)
        clamped = base.base_score

        with self._lock:
            count = len(self._history)
            if count < self._min_samples:
                result = SeverityAssessment(
                    base_score=clamped,
                    base_severity=base.base_severity,
                    adjusted_score=clamped,
                    severity=base.severity,
                    z_score=0.0,
                    baseline_mean=0.0,
                    baseline_std=0.0,
                    sample_count=count,
                )
            else:
                values = list(self._history)
                mean = sum(values) / count
                variance = sum((v - mean) ** 2 for v in values) / count
                std = math.sqrt(variance)
                safe_std = std if std >= 1e-9 else 1.0
                z_score = (clamped - mean) / safe_std

                relative_component = _clamp(50.0 + z_score * 15.0)
                adjusted = _clamp(
                    (1.0 - self._baseline_weight) * clamped
                    + self._baseline_weight * relative_component
                )
                adjusted = round(adjusted, 2)
                result = SeverityAssessment(
                    base_score=clamped,
                    base_severity=base.base_severity,
                    adjusted_score=adjusted,
                    severity=classify_severity(adjusted),
                    z_score=round(z_score, 3),
                    baseline_mean=round(mean, 2),
                    baseline_std=round(std, 2),
                    sample_count=count,
                )

            # Record AFTER scoring so a sudden spike is measured against prior baseline.
            self._history.append(clamped)

        return result


@dataclass(frozen=True)
class PriorityAssessment:
    """Dynamic priority rating composed with its underlying SeverityAssessment."""

    priority: str
    priority_score: float
    severity: SeverityAssessment
    relative_percentile: float
    context_boost: float
    factors: tuple[str, ...]


class PriorityEngine:
    """Computes on-the-fly incident priority (P1-P4) from severity, peer rank, and context."""

    def __init__(self, window_size: int = 200) -> None:
        if window_size <= 0:
            raise ValueError("window_size must be positive.")
        self._peer_scores: deque[float] = deque(maxlen=window_size)
        self._ip_counts: dict[str, int] = {}
        self._lock = threading.Lock()

    def _compute_percentile(self, score: float, peers: list[float]) -> float:
        if not peers:
            return 50.0
        at_or_below = sum(1 for val in peers if val <= score)
        return round((at_or_below / len(peers)) * 100.0, 1)

    def prioritize(
        self,
        severity: SeverityAssessment,
        ip_address: str,
        attack_type: str,
        is_blacklisted: bool = False,
        is_whitelisted: bool = False,
    ) -> PriorityAssessment:
        """Compute priority score combining severity, relative peer percentile, and context."""
        if is_whitelisted:
            return PriorityAssessment(
                priority="P4",
                priority_score=0.0,
                severity=severity,
                relative_percentile=0.0,
                context_boost=0.0,
                factors=(f"base={severity.base_severity}", "whitelisted:suppressed"),
            )

        with self._lock:
            peers = list(self._peer_scores)
            rel_pct = self._compute_percentile(severity.adjusted_score, peers)
            self._peer_scores.append(severity.adjusted_score)

            seen_count = self._ip_counts.get(ip_address, 0) + 1
            self._ip_counts[ip_address] = seen_count

        factors: list[str] = [
            f"base={severity.base_severity}",
            f"sev={severity.severity}",
            f"rel_pct={rel_pct:.1f}",
        ]
        if severity.z_score != 0.0:
            factors.append(f"z={severity.z_score:+.2f}")

        context_boost = 0.0
        type_boost = ATTACK_TYPE_WEIGHTS.get(attack_type, 0.0)
        if type_boost > 0.0:
            context_boost += type_boost
            factors.append(f"{attack_type.lower()}:+{type_boost:.0f}")

        if is_blacklisted:
            context_boost += 15.0
            factors.append("blacklisted:+15")

        if seen_count > 1:
            repeat_boost = min((seen_count - 1) * 5.0, 15.0)
            context_boost += repeat_boost
            factors.append(f"repeat_x{seen_count}:+{repeat_boost:.0f}")

        raw_score = 0.55 * severity.adjusted_score + 0.25 * rel_pct + context_boost
        priority_score = round(_clamp(raw_score), 2)

        # Guardrail: universal CRITICAL threats from blacklisted IPs always stay P1.
        if severity.base_severity == "CRITICAL" and is_blacklisted and priority_score < 85.0:
            priority_score = 85.0
            factors.append("guardrail:critical_blacklisted_P1")

        return PriorityAssessment(
            priority=classify_priority(priority_score),
            priority_score=priority_score,
            severity=severity,
            relative_percentile=rel_pct,
            context_boost=round(context_boost, 2),
            factors=tuple(factors),
        )


def enrich_incident(
    incident: dict,
    severity_policy: BaseSeverityPolicy,
    priority_engine: PriorityEngine,
    whitelist: Optional[set[str]] = None,
    blacklist: Optional[set[str]] = None,
    source_file: str = "",
) -> dict:
    """Return a copy of ``incident`` enriched with adaptive severity and priority fields."""
    wl = whitelist or set()
    bl = blacklist or set()
    ip = str(incident["ip_address"])
    attack_type = str(incident["attack_type"])
    raw_score = float(incident["risk_score"])

    sev = severity_policy.evaluate(raw_score)
    prio = priority_engine.prioritize(
        severity=sev,
        ip_address=ip,
        attack_type=attack_type,
        is_blacklisted=ip in bl,
        is_whitelisted=ip in wl,
    )

    enriched = dict(incident)
    enriched["base_severity"] = sev.base_severity
    enriched["severity"] = sev.severity
    enriched["risk_score"] = sev.adjusted_score
    enriched["z_score"] = sev.z_score
    enriched["priority"] = prio.priority
    enriched["priority_score"] = prio.priority_score
    enriched["relative_percentile"] = prio.relative_percentile
    if source_file:
        enriched["source_file"] = source_file
    enriched["scoring"] = {
        "base_score": sev.base_score,
        "base_severity": sev.base_severity,
        "adjusted_score": sev.adjusted_score,
        "severity": sev.severity,
        "z_score": sev.z_score,
        "baseline_mean": sev.baseline_mean,
        "baseline_std": sev.baseline_std,
        "sample_count": sev.sample_count,
        "priority": prio.priority,
        "priority_score": prio.priority_score,
        "relative_percentile": prio.relative_percentile,
        "context_boost": prio.context_boost,
        "factors": list(prio.factors),
    }
    return enriched
