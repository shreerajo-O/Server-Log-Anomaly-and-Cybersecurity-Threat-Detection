"""Unit tests for SQLite relational store and JSON NoSQL document store."""

import tempfile
import threading
import unittest
from pathlib import Path

from sentinellog.db_nosql import JsonDocumentStore
from sentinellog.db_sql import SQLiteIncidentStore
from sentinellog.exceptions import DatabaseConnectionError


def sample_incident(ip: str, severity: str, priority: str, p_score: float, r_score: float) -> dict:
    return {
        "ip_address": ip,
        "attack_type": "BRUTE_FORCE",
        "base_severity": severity,
        "severity": severity,
        "risk_score": r_score,
        "z_score": 1.25,
        "priority": priority,
        "priority_score": p_score,
        "relative_percentile": 90.0,
        "detected_at": "2026-12-25 12:00:00",
        "source_file": "server_node1.log",
        "details": {"usernames_tried": ["admin"]},
        "scoring": {"factors": ["base=" + severity]},
    }


class TestDatabases(unittest.TestCase):
    def test_sqlite_store_crud_filters_and_fk_summary(self) -> None:
        with SQLiteIncidentStore(":memory:") as store:
            run_id = store.create_run("scan", files_scanned=2, valid_lines=500, malformed_lines=3)
            inserted = store.insert_incidents(
                [
                    sample_incident("203.0.113.77", "CRITICAL", "P1", 95.0, 92.0),
                    sample_incident("198.51.100.19", "HIGH", "P2", 72.0, 68.0),
                    sample_incident("198.51.100.88", "MEDIUM", "P3", 48.0, 45.0),
                ],
                run_id=run_id,
            )
            self.assertEqual(inserted, 3)

            all_rows = store.query_incidents(limit=10)
            self.assertEqual([r["ip_address"] for r in all_rows], ["203.0.113.77", "198.51.100.19", "198.51.100.88"])
            self.assertEqual(all_rows[0]["run_mode"], "scan")

            p1_rows = store.query_incidents(severity="CRITICAL", priority="P1", limit=5)
            self.assertEqual(len(p1_rows), 1)
            self.assertEqual(store.summary_by_severity()["CRITICAL"], 1)

    def test_json_store_crud_filters_and_corrupt_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "docs.json"
            store = JsonDocumentStore(path)
            ids = store.insert_many(
                [
                    sample_incident("203.0.113.77", "CRITICAL", "P1", 95.0, 92.0),
                    sample_incident("198.51.100.19", "HIGH", "P2", 72.0, 68.0),
                ]
            )
            self.assertEqual(len(ids), 2)

            # Reopen to confirm persistence.
            reopened = JsonDocumentStore(path)
            found = reopened.find(filters={"priority": "P1"}, limit=5)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["details"]["usernames_tried"], ["admin"])
            self.assertEqual(reopened.count_by_field("severity"), {"CRITICAL": 1, "HIGH": 1})

            corrupt = Path(tmp) / "corrupt.json"
            corrupt.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(DatabaseConnectionError):
                JsonDocumentStore(corrupt)

    def test_json_store_concurrent_writes_stay_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "concurrent.json"
            store = JsonDocumentStore(path)

            def writer(tid: int) -> None:
                for i in range(5):
                    store.insert_one(sample_incident(f"10.0.{tid}.{i}", "HIGH", "P2", 70.0 + i, 65.0))

            threads = [threading.Thread(target=writer, args=(t,)) for t in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            docs = store.find()
            self.assertEqual(len(docs), 20)


if __name__ == "__main__":
    unittest.main()
