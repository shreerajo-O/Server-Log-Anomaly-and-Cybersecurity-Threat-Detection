#"OOP threat detectors using ABC, inheritance, and polymorphism (Labs 6, 7 & 8)

from abc import ABC, abstractmethod
from datetime import datetime
from sentinellog.exceptions import InvalidThresholdError
from sentinellog.parser import classify_severity

class BaseThreatDetector(ABC):
    """Abstract base class for rule-based log threat detectors."""

    def __init__(self, name, threshold, window_start=""):
        if threshold < 0:
            raise InvalidThresholdError("Detector threshold must be non-negative.")
        self.name = name
        self.threshold = float(threshold)
        self.window_start = window_start

    def _build_incident(self, ip, attack_type, risk_score, details):
        capped_score = round(min(float(risk_score), 100.0), 2)
        detected_at = self.window_start or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return {
            "ip_address": ip,
            "attack_type": attack_type,
            "severity": classify_severity(capped_score),
            "risk_score": capped_score,
            "detected_at": detected_at,
            "details": details,
        }

    @abstractmethod
    def evaluate(self, window_stats):
        """Evaluate a {ip: stats_dict} mapping and return incident dicts."""


class BruteForceDetector(BaseThreatDetector):
    """Detects credential stuffing / brute-force login attempts."""

    def __init__(self, threshold=15.0, window_start=""):
        super().__init__("BruteForceDetector", threshold, window_start)

    def evaluate(self, window_stats):
        incidents = []
        for ip, rec in window_stats.items():
            status_counts = rec.get("status_counts", {})
            auth_failures = status_counts.get(401, 0) + status_counts.get(403, 0)
            err_4xx = rec.get("err_4xx", 0)
            usernames = sorted(rec.get("usernames_tried", set()))

            score = err_4xx * 2.2 + auth_failures * 1.5 + len(usernames) * 8.0
            if score >= self.threshold:
                incidents.append(
                    self._build_incident(
                        ip=ip,
                        attack_type="BRUTE_FORCE",
                        risk_score=score,
                        details={
                            "detector": self.name,
                            "err_4xx": err_4xx,
                            "auth_failures": auth_failures,
                            "usernames_tried": usernames,
                            "raw_samples": list(rec.get("raw_samples", []))[:3],
                        },
                    )
                )
        return incidents


class PortScanDetector(BaseThreatDetector):
    """Detects horizontal/vertical port probing across endpoints."""

    def __init__(self, threshold=6.0, window_start=""):
        super().__init__("PortScanDetector", threshold, window_start)

    def evaluate(self, window_stats):
        incidents = []
        for ip, rec in window_stats.items():
            unique_ports = sorted(rec.get("unique_ports", set()))
            port_count = len(unique_ports)
            score = port_count * 9.5 + rec.get("err_4xx", 0) * 1.2

            if port_count >= 4 and score >= self.threshold:
                incidents.append(
                    self._build_incident(
                        ip=ip,
                        attack_type="PORT_SCAN",
                        risk_score=score,
                        details={
                            "detector": self.name,
                            "unique_ports": unique_ports,
                            "port_count": port_count,
                            "raw_samples": list(rec.get("raw_samples", []))[:3],
                        },
                    )
                )
        return incidents


class TrafficSpikeDetector(BaseThreatDetector):
    """Detects bandwidth floods, latency spikes, or server 5xx bursts."""

    def __init__(self, threshold=40.0, window_start=""):
        super().__init__("TrafficSpikeDetector", threshold, window_start)

    def evaluate(self, window_stats):
        incidents = []
        for ip, rec in window_stats.items():
            err_5xx = rec.get("err_5xx", 0)
            avg_latency = rec.get("avg_latency_ms", 0.0)
            bytes_tx = rec.get("bytes_transferred", 0)

            score = (
                err_5xx * 4.5
                + (avg_latency / 25.0)
                + (bytes_tx / 250000.0)
            )
            if score >= self.threshold:
                incidents.append(
                    self._build_incident(
                        ip=ip,
                        attack_type="TRAFFIC_SPIKE",
                        risk_score=score,
                        details={
                            "detector": self.name,
                            "err_5xx": err_5xx,
                            "avg_latency_ms": avg_latency,
                            "bytes_transferred": bytes_tx,
                            "raw_samples": list(rec.get("raw_samples", []))[:3],
                        },
                    )
                )
        return incidents


def default_detectors(window_start=""):
    """Return the standard polymorphic detector suite."""
    return [
        BruteForceDetector(window_start=window_start),
        PortScanDetector(window_start=window_start),
        TrafficSpikeDetector(window_start=window_start),
    ]


def run_detectors(detectors, window_stats):
    """Run all detectors polymorphically and deduplicate by (ip, attack_type)."""
    merged = {}
    for detector in detectors:
        for incident in detector.evaluate(window_stats):
            key = (incident["ip_address"], incident["attack_type"])
            existing = merged.get(key)
            if existing is None or incident["risk_score"] > existing["risk_score"]:
                merged[key] = incident
    return list(merged.values())
