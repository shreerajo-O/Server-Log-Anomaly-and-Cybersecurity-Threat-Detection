"""Unit tests for adaptive severity and dynamic priority scoring."""

import threading
import unittest

from sentinellog.scoring import (
    AdaptiveSeverityPolicy,
    PriorityEngine,
    ThresholdSeverityPolicy,
    enrich_incident,
)


class TestScoring(unittest.TestCase):
    def test_threshold_policy_uses_universal_standards(self) -> None:
        policy = ThresholdSeverityPolicy()
        self.assertEqual(policy.evaluate(90.0).severity, "CRITICAL")
        self.assertEqual(policy.evaluate(65.0).severity, "HIGH")
        self.assertEqual(policy.evaluate(40.0).severity, "MEDIUM")
        self.assertEqual(policy.evaluate(10.0).severity, "LOW")

    def test_adaptive_policy_cold_start_then_baseline_zscore(self) -> None:
        policy = AdaptiveSeverityPolicy(window_size=50, min_samples=5, baseline_weight=0.25)
        for _ in range(5):
            early = policy.evaluate(20.0)
            self.assertEqual(early.z_score, 0.0)
            self.assertEqual(early.adjusted_score, 20.0)

        spike = policy.evaluate(90.0)
        self.assertGreater(spike.z_score, 0.0)
        self.assertEqual(spike.base_severity, "CRITICAL")
        self.assertEqual(spike.sample_count, 5)

    def test_relative_priority_shifts_with_peer_context(self) -> None:
        policy = ThresholdSeverityPolicy()
        sev = policy.evaluate(45.0)  # MEDIUM

        quiet_engine = PriorityEngine()
        for _ in range(10):
            quiet_engine.prioritize(policy.evaluate(10.0), "192.168.1.20", "PORT_SCAN")
        quiet_prio = quiet_engine.prioritize(sev, "198.51.100.19", "PORT_SCAN")

        flood_engine = PriorityEngine()
        for _ in range(10):
            flood_engine.prioritize(policy.evaluate(95.0), "192.168.1.21", "PORT_SCAN")
        flood_prio = flood_engine.prioritize(sev, "198.51.100.19", "PORT_SCAN")

        self.assertGreater(quiet_prio.relative_percentile, flood_prio.relative_percentile)
        self.assertGreater(quiet_prio.priority_score, flood_prio.priority_score)

    def test_blacklist_repeat_guardrail_and_whitelist_suppression(self) -> None:
        policy = ThresholdSeverityPolicy()
        engine = PriorityEngine()

        critical = policy.evaluate(85.0)
        first = engine.prioritize(critical, "203.0.113.77", "BRUTE_FORCE", is_blacklisted=True)
        self.assertEqual(first.priority, "P1")
        self.assertGreaterEqual(first.priority_score, 85.0)
        self.assertIn("blacklisted:+15", first.factors)

        second = engine.prioritize(critical, "203.0.113.77", "BRUTE_FORCE", is_blacklisted=True)
        self.assertGreaterEqual(second.context_boost, first.context_boost)
        self.assertTrue(any(f.startswith("repeat_x2") for f in second.factors))

        wl = engine.prioritize(critical, "192.168.1.10", "BRUTE_FORCE", is_whitelisted=True)
        self.assertEqual(wl.priority, "P4")
        self.assertEqual(wl.priority_score, 0.0)
        self.assertIn("whitelisted:suppressed", wl.factors)

    def test_enrich_incident_and_thread_safety(self) -> None:
        policy = AdaptiveSeverityPolicy(min_samples=3)
        engine = PriorityEngine()
        results: list[dict] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            raw = {
                "ip_address": f"198.51.100.{idx % 4}",
                "attack_type": "BRUTE_FORCE",
                "severity": "HIGH",
                "risk_score": 40.0 + (idx % 5) * 12.0,
                "detected_at": "2026-12-25 12:00:00",
                "details": {},
            }
            enriched = enrich_incident(raw, policy, engine, blacklist={"198.51.100.1"})
            with lock:
                results.append(enriched)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(results), 16)
        for item in results:
            self.assertIn(item["priority"], {"P1", "P2", "P3", "P4"})
            self.assertIn("scoring", item)


if __name__ == "__main__":
    unittest.main()
