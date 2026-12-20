"""Unit tests for Part 1: parser, sets, exceptions, generator, iterator, and CLI."""

import tempfile
import unittest
from pathlib import Path

from sentinellog.cli import build_parser
from sentinellog.exceptions import MalformedLogLineError
from sentinellog.parser import (
    TimeWindowIterator,
    aggregate_window_stats,
    classify_severity,
    filter_ips_with_sets,
    is_private_ip,
    parse_log_line,
    stream_log_lines,
)


class TestPartOneIngestion(unittest.TestCase):
    def test_parse_valid_line_with_meta(self) -> None:
        line = "2026-12-19 10:14:03 | 203.0.113.77 | 22 | POST | /login | 401 | 312 | 18 | user=admin"
        entry = parse_log_line(line, line_no=1)
        self.assertEqual(entry.ip, "203.0.113.77")
        self.assertEqual(entry.port, 22)
        self.assertEqual(entry.status, 401)
        self.assertEqual(entry.meta["user"], "admin")

    def test_parse_malformed_lines_raise_custom_exception(self) -> None:
        bad_lines = [
            "CORRUPT_LINE###missing_fields",
            "2026-99-99 10:00:00 | 192.168.1.1 | 80 | GET | / | 200 | 100 | 10",
            "2026-12-19 10:00:00 | 999.1.1.1 | 80 | GET | / | 200 | 100 | 10",
            "2026-12-19 10:00:00 | 192.168.1.1 | 70000 | GET | / | 200 | 100 | 10",
        ]
        for bad in bad_lines:
            with self.assertRaises(MalformedLogLineError):
                parse_log_line(bad, line_no=5)

    def test_stream_log_lines_skips_bad_unless_strict(self) -> None:
        content = (
            "2026-12-19 10:00:01 | 192.168.1.10 | 80 | GET | / | 200 | 500 | 20\n"
            "BAD_CORRUPT_ROW\n"
            "2026-12-19 10:00:02 | 192.168.1.11 | 443 | GET | /api | 200 | 900 | 35\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.log"
            p.write_text(content, encoding="utf-8")

            errors: list[str] = []
            entries = list(stream_log_lines(p, strict=False, error_records=errors))
            self.assertEqual(len(entries), 2)
            self.assertEqual(len(errors), 1)

            with self.assertRaises(MalformedLogLineError):
                list(stream_log_lines(p, strict=True))

    def test_time_window_iterator_buckets_and_stop_iteration(self) -> None:
        raw = [
            "2026-12-19 10:00:10 | 192.168.1.10 | 80 | GET | / | 200 | 100 | 10",
            "2026-12-19 10:00:45 | 192.168.1.10 | 80 | GET | / | 200 | 200 | 20",
            "2026-12-19 10:01:05 | 203.0.113.77 | 22 | POST | /login | 401 | 300 | 15 | user=root",
        ]
        entries = (parse_log_line(r) for r in raw)
        it = TimeWindowIterator(entries, window_seconds=60)

        w1_start, w1_bucket = next(it)
        w2_start, w2_bucket = next(it)
        self.assertEqual(len(w1_bucket), 2)
        self.assertEqual(len(w2_bucket), 1)
        self.assertNotEqual(w1_start, w2_start)

        with self.assertRaises(StopIteration):
            next(it)

        stats = aggregate_window_stats(w1_bucket)
        self.assertEqual(stats["192.168.1.10"]["avg_latency_ms"], 15.0)

    def test_set_operations_and_helpers(self) -> None:
        res = filter_ips_with_sets(
            flagged_ips={"192.168.1.10", "203.0.113.77", "198.51.100.19"},
            whitelist={"192.168.1.10"},
            blacklist={"203.0.113.77"},
        )
        self.assertEqual(res["actionable"], {"203.0.113.77", "198.51.100.19"})
        self.assertEqual(res["known_threats"], {"203.0.113.77"})
        self.assertEqual(res["new_threats"], {"198.51.100.19"})
        self.assertEqual(classify_severity(85.0), "CRITICAL")
        self.assertTrue(is_private_ip("192.168.1.10"))
        self.assertFalse(is_private_ip("203.0.113.77"))

    def test_cli_argparse_parsing(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["scan", "--workers", "4", "--strict"])
        self.assertEqual(args.command, "scan")
        self.assertEqual(args.workers, 4)
        self.assertTrue(args.strict)


if __name__ == "__main__":
    unittest.main()