"""Unit tests for parallel batch scan, live threaded stream, and CLI report."""

import io
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sentinellog.cli import main as cli_main
from sentinellog.db_nosql import JsonDocumentStore
from sentinellog.db_sql import SQLiteIncidentStore
from sentinellog.engine import run_live_stream, scan_files_parallel


SAMPLE_LINES = [
    "2026-12-25 10:00:01 | 203.0.113.77 | 22 | POST | /login | 401 | 310 | 20 | user=admin",
    "2026-12-25 10:00:02 | 203.0.113.77 | 22 | POST | /login | 401 | 310 | 22 | user=root",
    "2026-12-25 10:00:03 | 203.0.113.77 | 22 | POST | /login | 401 | 310 | 19 | user=ubuntu",
    "2026-12-25 10:00:04 | 203.0.113.77 | 22 | POST | /login | 401 | 310 | 25 | user=service",
    "2026-12-25 10:00:05 | 192.168.1.10 | 80 | GET | /health | 200 | 150 | 12",
]


class TestEngine(unittest.TestCase):
    def test_scan_files_parallel_matches_sequential(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            files = []
            for idx in range(2):
                p = tmp_dir / f"node{idx}.log"
                p.write_text("\n".join(SAMPLE_LINES) + "\n", encoding="utf-8")
                files.append(p)

            seq = scan_files_parallel(files, window_seconds=60, workers=1)
            par = scan_files_parallel(files, window_seconds=60, workers=2)
            self.assertEqual(seq["parsed_count"], par["parsed_count"])
            self.assertEqual(seq["window_count"], par["window_count"])
            self.assertEqual(len(seq["incidents"]), len(par["incidents"]))
            self.assertEqual(seq["mode"], "sequential")
            self.assertEqual(par["mode"], "parallel(2)")

    def test_run_live_stream_simulated_persists_sql_and_nosql(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "test.db"
            nosql_path = tmp_dir / "test_nosql.json"
            alerts: list[dict] = []
            seen_entries: list[object] = []
            ticks: list[dict] = []

            summary = run_live_stream(
                duration=2,
                log_file=None,
                window_seconds=60,
                whitelist_path=None,
                blacklist_path=None,
                db_path=db_path,
                nosql_path=nosql_path,
                sim_interval=0.02,
                flush_interval=0.4,
                tick_interval=0.2,
                on_incident=alerts.append,
                on_entry=seen_entries.append,
                on_tick=ticks.append,
            )

            self.assertGreater(summary["parsed_lines"], 0)
            self.assertEqual(len(seen_entries), summary["parsed_lines"])
            self.assertGreater(len(ticks), 0)
            self.assertGreater(summary["incidents_saved"], 0)
            self.assertEqual(len(alerts), summary["incidents_saved"])

            with SQLiteIncidentStore(db_path) as sql_store:
                rows = sql_store.query_incidents(limit=20)
                self.assertEqual(len(rows), summary["incidents_saved"])
            docs = JsonDocumentStore(nosql_path).find()
            self.assertEqual(len(docs), summary["incidents_saved"])

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli_main(
                    [
                        "report",
                        "--source",
                        "both",
                        "--db",
                        str(db_path),
                        "--nosql",
                        str(nosql_path),
                        "--no-color",
                        "--limit",
                        "5",
                    ]
                )
            self.assertEqual(code, 0)
            output = buf.getvalue()
            self.assertIn("SQLite Incident Report", output)
            self.assertIn("NoSQL JSON Incident Report", output)
            self.assertNotIn("\033[", output)

    def test_run_live_stream_tails_external_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_path = tmp_dir / "external.log"
            log_path.touch()
            db_path = tmp_dir / "ext.db"
            nosql_path = tmp_dir / "ext.json"

            def append_later() -> None:
                time.sleep(0.15)
                with log_path.open("a", encoding="utf-8") as fh:
                    for line in SAMPLE_LINES:
                        fh.write(line + "\n")
                        fh.flush()

            writer = threading.Thread(target=append_later, daemon=True)
            writer.start()
            summary = run_live_stream(
                duration=1,
                log_file=log_path,
                window_seconds=60,
                whitelist_path=None,
                blacklist_path=None,
                db_path=db_path,
                nosql_path=nosql_path,
                poll_interval=0.05,
                flush_interval=0.3,
            )
            writer.join(timeout=2.0)

            self.assertEqual(summary["parsed_lines"], len(SAMPLE_LINES))
            self.assertGreaterEqual(summary["incidents_saved"], 1)


if __name__ == "__main__":
    unittest.main()
