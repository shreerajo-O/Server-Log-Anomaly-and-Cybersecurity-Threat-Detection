"""Unit tests for ANSI colored CLI UI helpers and entry-point parsing."""

import io
import os
import unittest
from unittest.mock import patch

from sentinellog.cli import build_parser
from sentinellog.ui import (
    format_incident_line,
    format_incident_table,
    format_live_status,
    format_log_feed_line,
    priority_badge,
    risk_bar,
    severity_badge,
    supports_color,
)


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


class TestUI(unittest.TestCase):
    def test_supports_color_respects_flags_env_and_tty(self) -> None:
        self.assertFalse(supports_color(io.StringIO(), no_color=False))
        self.assertFalse(supports_color(_FakeTTY(), no_color=True))
        with patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(supports_color(_FakeTTY(), no_color=False))

    def test_badges_and_risk_bar_color_vs_plain(self) -> None:
        self.assertIn("\033[", severity_badge("CRITICAL", use_color=True))
        self.assertNotIn("\033[", severity_badge("CRITICAL", use_color=False))
        self.assertIn("\033[", priority_badge("P1", use_color=True))
        self.assertNotIn("\033[", priority_badge("P1", use_color=False))
        self.assertIn("\033[", risk_bar(85.0, use_color=True))
        self.assertNotIn("\033[", risk_bar(85.0, use_color=False))
        self.assertIn("85.0", risk_bar(85.0, use_color=False))

    def test_formatters_handle_incidents_and_empty_list(self) -> None:
        inc = {
            "priority": "P1",
            "severity": "CRITICAL",
            "base_severity": "CRITICAL",
            "ip_address": "203.0.113.77",
            "attack_type": "BRUTE_FORCE",
            "priority_score": 92.4,
            "risk_score": 88.0,
            "z_score": 2.1,
            "relative_percentile": 96.0,
            "detected_at": "2026-12-25 12:00:00",
        }
        line = format_incident_line(inc, use_color=False)
        self.assertIn("[P1]", line)
        self.assertIn("CRITICAL", line)
        self.assertIn("203.0.113.77", line)
        self.assertIn("92.4", line)

        table = format_incident_table([inc], use_color=False)
        self.assertIn("PRIO", table)
        self.assertIn("BRUTE_FORCE", table)
        self.assertIn("(no incidents)", format_incident_table([], use_color=False))

    def test_cli_parser_supports_run_all_and_no_color(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["run-all", "--duration", "4", "--workers", "2", "--no-color"])
        self.assertEqual(args.command, "run-all")
        self.assertEqual(args.duration, 4)
        self.assertEqual(args.workers, 2)
        self.assertTrue(args.no_color)

        args_before = parser.parse_args(["--no-color", "report", "--priority", "P1"])
        self.assertEqual(args_before.command, "report")
        self.assertEqual(args_before.priority, "P1")
        self.assertTrue(args_before.no_color)

        args_stream = parser.parse_args(["stream", "--duration", "0", "--show-logs", "--interval", "0.2"])
        self.assertEqual(args_stream.duration, 0)
        self.assertTrue(args_stream.show_logs)
        self.assertAlmostEqual(args_stream.interval, 0.2)

    def test_live_status_and_log_feed_formatters(self) -> None:
        from datetime import datetime
        from sentinellog.parser import LogEntry

        snap = {
            "elapsed": 65.0,
            "parsed_lines": 120,
            "malformed_lines": 2,
            "windows_processed": 3,
            "incidents_saved": 4,
            "priority_counts": {"P1": 2, "P2": 2},
            "rate": 18.5,
        }
        status = format_live_status(snap, use_color=False)
        self.assertIn("[LIVE 01:05]", status)
        self.assertIn("lines=120", status)
        self.assertIn("P1=2", status)
        self.assertIn("18.5/s", status)

        entry = LogEntry(
            timestamp=datetime(2026, 12, 25, 15, 0, 5),
            ip="192.168.1.10",
            port=80,
            method="GET",
            path="/health",
            status=200,
            bytes_sent=120,
            latency_ms=10,
            meta={},
            raw="",
        )
        line = format_log_feed_line(entry, use_color=False)
        self.assertIn("15:00:05", line)
        self.assertIn("192.168.1.10", line)
        self.assertIn("/health", line)


if __name__ == "__main__":
    unittest.main()
