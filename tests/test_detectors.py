"""Unit tests for Part 2: OOP threat detectors and polymorphic runner."""

import unittest

from sentinellog.detectors import (
    BaseThreatDetector,
    BruteForceDetector,
    PortScanDetector,
    TrafficSpikeDetector,
    default_detectors,
    run_detectors,
)
from sentinellog.exceptions import InvalidThresholdError


def make_stats(**overrides: object) -> dict:
    base = {
        "total_requests": 10,
        "err_4xx": 0,
        "err_5xx": 0,
        "status_counts": {200: 10},
        "unique_ports": {80, 443},
        "usernames_tried": set(),
        "bytes_transferred": 5000,
        "avg_latency_ms": 25.0,
        "raw_samples": ["sample-line"],
    }
    base.update(overrides)
    return base


class TestDetectors(unittest.TestCase):
    def test_negative_threshold_rejected(self) -> None:
        with self.assertRaises(InvalidThresholdError):
            BruteForceDetector(threshold=-1.0)
        with self.assertRaises(InvalidThresholdError):
            PortScanDetector(threshold=-0.5)
        with self.assertRaises(InvalidThresholdError):
            TrafficSpikeDetector(threshold=-10.0)

    def test_brute_force_detector(self) -> None:
        stats = {
            "192.168.1.10": make_stats(),
            "203.0.113.77": make_stats(
                total_requests=30,
                err_4xx=30,
                status_counts={401: 30},
                usernames_tried={"admin", "root", "ubuntu"},
            ),
        }
        incidents = BruteForceDetector(window_start="2026-12-19 10:01:00").evaluate(stats)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["ip_address"], "203.0.113.77")
        self.assertEqual(incidents[0]["attack_type"], "BRUTE_FORCE")
        self.assertEqual(incidents[0]["severity"], "CRITICAL")
        self.assertEqual(incidents[0]["risk_score"], 100.0)
        self.assertEqual(incidents[0]["detected_at"], "2026-12-19 10:01:00")

    def test_port_scan_detector(self) -> None:
        stats = {
            "192.168.1.11": make_stats(unique_ports={80, 443, 8080}),  # 3 ports -> below min 4
            "198.51.100.19": make_stats(
                unique_ports={21, 22, 23, 25, 80, 443, 3306},
                err_4xx=15,
            ),
        }
        incidents = PortScanDetector().evaluate(stats)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["ip_address"], "198.51.100.19")
        self.assertEqual(incidents[0]["attack_type"], "PORT_SCAN")
        self.assertEqual(incidents[0]["details"]["port_count"], 7)

    def test_traffic_spike_detector(self) -> None:
        stats = {
            "192.168.1.12": make_stats(),
            "198.51.100.88": make_stats(
                total_requests=100,
                err_5xx=40,
                avg_latency_ms=800.0,
                bytes_transferred=3_000_000,
            ),
        }
        incidents = TrafficSpikeDetector().evaluate(stats)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["ip_address"], "198.51.100.88")
        self.assertEqual(incidents[0]["attack_type"], "TRAFFIC_SPIKE")
        self.assertEqual(incidents[0]["severity"], "CRITICAL")

    def test_default_detectors_and_deduplication(self) -> None:
        suite = default_detectors(window_start="2026-12-19 10:00:00")
        self.assertEqual(len(suite), 3)
        self.assertTrue(all(isinstance(d, BaseThreatDetector) for d in suite))

        stats = {
            "203.0.113.77": make_stats(err_4xx=20, status_counts={401: 20}, usernames_tried={"admin"}),
        }
        dup_detectors = [BruteForceDetector(threshold=10.0), BruteForceDetector(threshold=50.0)]
        merged = run_detectors(dup_detectors, stats)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["ip_address"], "203.0.113.77")

        # Keep the highest risk_score when two detectors emit the same (ip, attack_type).
        class LowerScoreDetector(BaseThreatDetector):
            def __init__(self) -> None:
                super().__init__("Low", 0.0)

            def evaluate(self, window_stats: dict) -> list[dict]:
                return [self._build_incident("203.0.113.77", "BRUTE_FORCE", 20.0, {})]

        class HigherScoreDetector(BaseThreatDetector):
            def __init__(self) -> None:
                super().__init__("High", 0.0)

            def evaluate(self, window_stats: dict) -> list[dict]:
                return [self._build_incident("203.0.113.77", "BRUTE_FORCE", 75.0, {})]

        best = run_detectors([LowerScoreDetector(), HigherScoreDetector()], stats)
        self.assertEqual(len(best), 1)
        self.assertEqual(best[0]["risk_score"], 75.0)
        self.assertEqual(best[0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
