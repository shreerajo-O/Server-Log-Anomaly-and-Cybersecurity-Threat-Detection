"""Command-line entry point for SentinelLog CLI (Labs 2, 9, 10, 11 & 12)."""

from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

from sentinellog.analytics import load_metrics_file, score_matrix
from sentinellog.db_nosql import DEFAULT_NOSQL_FILE, JsonDocumentStore
from sentinellog.db_sql import DEFAULT_SQL_DB, SQLiteIncidentStore
from sentinellog.engine import run_live_stream, scan_files_parallel
from sentinellog.exceptions import InvalidThresholdError, SentinelLogError
from sentinellog.log_generator import generate_dataset
from sentinellog.parser import classify_severity, filter_ips_with_sets, is_private_ip, load_ip_set
from sentinellog.scoring import AdaptiveSeverityPolicy, PriorityEngine, enrich_incident
from sentinellog.ui import (
    format_banner,
    format_counts_strip,
    format_incident_line,
    format_incident_table,
    format_live_status,
    format_log_feed_line,
    supports_color,
)


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable ANSI color output",
    )

    parser = argparse.ArgumentParser(
        prog="sentinellog",
        description="SentinelLog CLI: Server Log Anomaly & Cybersecurity Threat Detector",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. generate
    p_gen = sub.add_parser("generate", parents=[common], help="Generate synthetic logs & traffic_metrics.csv")
    p_gen.add_argument("--out-dir", type=Path, default=Path("sample_data"))
    p_gen.add_argument("--files", type=int, default=4, help="Number of .log files")
    p_gen.add_argument("--lines-per-file", type=int, default=2500)
    p_gen.add_argument("--seed", type=int, default=42)

    # 2. scan (Lab 10 multiprocessing + Part 2 detectors/NumPy + Part 4 scoring/storage)
    p_scan = sub.add_parser("scan", parents=[common], help="Scan log files for anomalies and threats")
    p_scan.add_argument("--log-dir", type=Path, default=Path("sample_data"))
    p_scan.add_argument("--whitelist", type=Path, default=Path("sample_data/whitelist.txt"))
    p_scan.add_argument("--blacklist", type=Path, default=Path("sample_data/blacklist.txt"))
    p_scan.add_argument(
        "--metrics",
        type=Path,
        default=None,
        help="Path to traffic_metrics.csv for NumPy anomaly scoring (defaults to <log-dir>/traffic_metrics.csv)",
    )
    p_scan.add_argument(
        "--percentile",
        type=float,
        default=95.0,
        help="Top-percentile cutoff for NumPy anomaly outliers (0-100, default: 95)",
    )
    p_scan.add_argument("--window", type=int, default=60, help="Window size in seconds")
    p_scan.add_argument("--workers", type=int, default=1, help="Parallel worker processes (Lab 10)")
    p_scan.add_argument(
        "--strict",
        action="store_true",
        help="Abort immediately on the first malformed log line",
    )
    p_scan.add_argument("--save", action="store_true", help="Persist detected incidents to SQLite & JSON stores")
    p_scan.add_argument("--db", type=Path, default=DEFAULT_SQL_DB, help="SQLite database path")
    p_scan.add_argument("--nosql", type=Path, default=DEFAULT_NOSQL_FILE, help="JSON NoSQL store path")

    # 3. stream (Lab 9 live threaded monitor)
    p_stream = sub.add_parser("stream", parents=[common], help="Run live threaded log monitor (Lab 9)")
    p_stream.add_argument("--duration", type=int, default=10, help="Monitor length in seconds (0 = run until Ctrl+C)")
    p_stream.add_argument("--log-file", type=Path, default=None, help="Existing log file to tail (simulates if omitted)")
    p_stream.add_argument("--show-logs", action="store_true", help="Print incoming parsed log lines as they arrive")
    p_stream.add_argument("--interval", type=float, default=0.05, help="Seconds between simulated lines (default: 0.05)")
    p_stream.add_argument("--window", type=int, default=60, help="Window size in seconds")
    p_stream.add_argument("--whitelist", type=Path, default=Path("sample_data/whitelist.txt"))
    p_stream.add_argument("--blacklist", type=Path, default=Path("sample_data/blacklist.txt"))
    p_stream.add_argument("--db", type=Path, default=DEFAULT_SQL_DB, help="SQLite database path")
    p_stream.add_argument("--nosql", type=Path, default=DEFAULT_NOSQL_FILE, help="JSON NoSQL store path")

    # 4. report (Labs 11 & 12 SQL/NoSQL)
    p_report = sub.add_parser("report", parents=[common], help="Query saved incidents from SQL/NoSQL (Labs 11 & 12)")
    p_report.add_argument("--severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    p_report.add_argument("--priority", choices=["P1", "P2", "P3", "P4"])
    p_report.add_argument("--source", choices=["sql", "nosql", "both"], default="sql")
    p_report.add_argument("--limit", type=int, default=10)
    p_report.add_argument("--db", type=Path, default=DEFAULT_SQL_DB, help="SQLite database path")
    p_report.add_argument("--nosql", type=Path, default=DEFAULT_NOSQL_FILE, help="JSON NoSQL store path")

    # 5. run-all (wired end-to-end demo pipeline)
    p_all = sub.add_parser("run-all", parents=[common], help="Run generate -> scan -> stream -> report end-to-end")
    p_all.add_argument("--log-dir", type=Path, default=Path("sample_data"))
    p_all.add_argument("--duration", type=int, default=4, help="Live stream duration in seconds")
    p_all.add_argument("--workers", type=int, default=2, help="Parallel worker processes for scan")
    p_all.add_argument("--limit", type=int, default=10, help="Report row limit")
    p_all.add_argument("--regenerate", action="store_true", help="Regenerate sample .log files even if present")
    p_all.add_argument("--db", type=Path, default=DEFAULT_SQL_DB, help="SQLite database path")
    p_all.add_argument("--nosql", type=Path, default=DEFAULT_NOSQL_FILE, help="JSON NoSQL store path")

    return parser


def _use_color(args: argparse.Namespace) -> bool:
    return supports_color(sys.stdout, no_color=bool(getattr(args, "no_color", False)))


def handle_generate(args: argparse.Namespace) -> int:
    if args.files <= 0 or args.lines_per_file <= 0:
        raise InvalidThresholdError("--files and --lines-per-file must be positive integers.")
    summary = generate_dataset(
        out_dir=args.out_dir,
        num_files=args.files,
        lines_per_file=args.lines_per_file,
        seed=args.seed,
    )
    print(f"[OK] Generated {summary['files_created']} log files ({summary['total_log_lines']} lines)")
    print(f"[OK] Exported {summary['csv_rows']} rows to {args.out_dir / 'traffic_metrics.csv'}")
    return 0


def handle_scan(args: argparse.Namespace) -> int:
    use_color = _use_color(args)
    if not args.log_dir.exists():
        raise FileNotFoundError(f"Log directory not found: {args.log_dir}")
    if args.window <= 0 or args.workers <= 0:
        raise InvalidThresholdError("--window and --workers must be positive.")

    log_files = sorted(args.log_dir.glob("*.log"))
    if not log_files:
        print(f"[WARN] No .log files found in {args.log_dir}")
        return 0

    whitelist = load_ip_set(args.whitelist)
    blacklist = load_ip_set(args.blacklist)

    scan_result = scan_files_parallel(
        log_files=log_files,
        window_seconds=args.window,
        workers=args.workers,
        strict=args.strict,
    )

    raw_incidents = scan_result["incidents"]
    severity_policy = AdaptiveSeverityPolicy()
    priority_engine = PriorityEngine()
    enriched_incidents = [
        enrich_incident(
            inc,
            severity_policy=severity_policy,
            priority_engine=priority_engine,
            whitelist=whitelist,
            blacklist=blacklist,
            source_file=str(inc.get("source_file", "")),
        )
        for inc in raw_incidents
    ]

    flagged_ips = {inc["ip_address"] for inc in enriched_incidents}
    classified = filter_ips_with_sets(flagged_ips, whitelist, blacklist)
    actionable_incidents = [
        inc for inc in enriched_incidents if inc["ip_address"] in classified["actionable"]
    ]
    actionable_incidents.sort(key=lambda d: d.get("priority_score", 0.0), reverse=True)

    print(format_banner(f"SentinelLog Scan Summary [{scan_result['mode']}]", use_color))
    print(f"Files scanned       : {scan_result['files_scanned']}")
    print(f"Valid lines parsed  : {scan_result['parsed_count']}")
    print(f"Malformed skipped   : {len(scan_result['errors'])}")
    print(f"Time windows ({args.window}s)  : {scan_result['window_count']}")
    print(f"Incidents detected  : {len(enriched_incidents)} ({len(actionable_incidents)} actionable)")
    print(f"Actionable IPs      : {sorted(classified['actionable'])}")
    print(f"Known blacklist hits: {sorted(classified['known_threats'])}")
    print(f"New threat IPs      : {sorted(classified['new_threats'])}")
    for ip in sorted(classified["actionable"]):
        scope = "PRIVATE" if is_private_ip(ip) else "EXTERNAL"
        ip_incs = [inc for inc in actionable_incidents if inc["ip_address"] == ip]
        attack_types = sorted({inc["attack_type"] for inc in ip_incs})
        best = max(ip_incs, key=lambda d: d["priority_score"])
        print(
            f"  -> {ip:15s} | {scope:8s} | types={','.join(attack_types)} "
            f"| best={best['priority']} ({best['priority_score']:.1f}, {best['severity']})"
        )

    if actionable_incidents:
        print()
        print(format_incident_table(actionable_incidents[:10], use_color=use_color))

    if getattr(args, "save", False):
        with SQLiteIncidentStore(args.db) as sql_store:
            run_id = sql_store.create_run(
                mode="scan",
                files_scanned=scan_result["files_scanned"],
                valid_lines=scan_result["parsed_count"],
                malformed_lines=len(scan_result["errors"]),
            )
            saved_sql = sql_store.insert_incidents(actionable_incidents, run_id=run_id)
        nosql_store = JsonDocumentStore(args.nosql)
        saved_nosql = len(nosql_store.insert_many(actionable_incidents))
        print(f"\n[OK] Saved {saved_sql} incident(s) to {args.db} and {saved_nosql} document(s) to {args.nosql}")

    metrics_path = args.metrics if args.metrics is not None else args.log_dir / "traffic_metrics.csv"
    if metrics_path.exists():
        metrics = load_metrics_file(metrics_path)
        analysis = score_matrix(metrics.matrix, percentile=args.percentile)
        risk_scores = analysis["risk_scores"]
        outlier_count = int(analysis["outlier_mask"].sum())
        print()
        print(format_banner(f"NumPy Anomaly Analysis ({metrics_path})", use_color))
        print(f"Matrix shape        : {metrics.matrix.shape[0]} rows x {metrics.matrix.shape[1]} features")
        print(f"Outliers (>={args.percentile:.1f}%)  : {outlier_count}")
        top_indices = risk_scores.argsort()[::-1][:5]
        for idx in top_indices:
            score = round(float(risk_scores[idx]), 2)
            print(
                f"  -> {metrics.ips[idx]:15s} | {metrics.windows[idx]} "
                f"| score={score:6.2f} ({classify_severity(score)})"
            )
    elif args.metrics is not None:
        raise FileNotFoundError(f"Metrics file not found: {metrics_path}")

    if scan_result["errors"]:
        print(f"\nSample skipped error: {scan_result['errors'][0]}")
    return 0


def handle_stream(args: argparse.Namespace) -> int:
    use_color = _use_color(args)
    if args.duration < 0 or args.window <= 0 or args.interval <= 0:
        raise InvalidThresholdError("--duration must be >= 0, and --window/--interval must be positive.")

    dur_label = "until Ctrl+C" if args.duration == 0 else f"{args.duration}s"
    print(format_banner(f"SentinelLog Live Monitor ({dur_label})", use_color))
    source_desc = str(args.log_file) if args.log_file else "simulated live stream"
    print(f"Source: {source_desc} | SQL: {args.db} | NoSQL: {args.nosql}")

    is_tty = sys.stdout.isatty()
    print_lock = threading.Lock()
    clear_seq = "\r\033[K" if (is_tty and use_color) else ("\r" + " " * 96 + "\r" if is_tty else "")
    show_logs = bool(getattr(args, "show_logs", False))
    last_status = {"text": ""}

    def _clear_ticker() -> None:
        if is_tty and last_status["text"]:
            sys.stdout.write(clear_seq)

    def _draw_ticker() -> None:
        if is_tty and last_status["text"]:
            sys.stdout.write("\r" + last_status["text"])
            sys.stdout.flush()

    def on_entry(entry: object) -> None:
        if not show_logs:
            return
        with print_lock:
            _clear_ticker()
            sys.stdout.write(format_log_feed_line(entry, use_color=use_color) + "\n")
            _draw_ticker()
            sys.stdout.flush()

    def on_alert(inc: dict) -> None:
        with print_lock:
            _clear_ticker()
            sys.stdout.write(format_incident_line(inc, use_color=use_color) + "\n")
            _draw_ticker()
            sys.stdout.flush()

    def on_tick(snapshot: dict) -> None:
        if not is_tty:
            return
        line = format_live_status(snapshot, use_color=use_color)
        with print_lock:
            last_status["text"] = line
            sys.stdout.write(clear_seq + line)
            sys.stdout.flush()

    summary = run_live_stream(
        duration=args.duration,
        log_file=args.log_file,
        window_seconds=args.window,
        whitelist_path=args.whitelist,
        blacklist_path=args.blacklist,
        db_path=args.db,
        nosql_path=args.nosql,
        sim_interval=args.interval,
        on_incident=on_alert,
        on_entry=on_entry if show_logs else None,
        on_tick=on_tick if is_tty else None,
    )

    if is_tty and last_status["text"]:
        with print_lock:
            _clear_ticker()
            sys.stdout.flush()

    print()
    print(format_banner("Live Stream Summary", use_color))
    print(f"Lines parsed        : {summary['parsed_lines']}")
    print(f"Malformed skipped   : {summary['malformed_lines']}")
    print(f"Windows processed   : {summary['windows_processed']}")
    print(f"Incidents saved     : {summary['incidents_saved']} (run_id={summary['run_id']})")
    if summary["top_incidents"]:
        print()
        print(format_incident_table(summary["top_incidents"][:5], use_color=use_color))
    return 0


def handle_report(args: argparse.Namespace) -> int:
    use_color = _use_color(args)
    if args.limit <= 0:
        raise InvalidThresholdError("--limit must be a positive integer.")

    if args.source in ("sql", "both"):
        if not args.db.exists():
            raise FileNotFoundError(f"SQLite database not found: {args.db}")
        with SQLiteIncidentStore(args.db) as sql_store:
            rows = sql_store.query_incidents(
                severity=args.severity,
                priority=args.priority,
                limit=args.limit,
            )
            sev_counts = sql_store.summary_by_field("severity")
            prio_counts = sql_store.summary_by_field("priority")
        print(format_banner(f"SQLite Incident Report ({args.db})", use_color))
        print(format_counts_strip("Severity", sev_counts, use_color))
        print(format_counts_strip("Priority", prio_counts, use_color))
        print(format_incident_table(rows, use_color=use_color))

    if args.source in ("nosql", "both"):
        if args.source == "both":
            print()
        if not args.nosql.exists():
            raise FileNotFoundError(f"JSON NoSQL store not found: {args.nosql}")
        nosql_store = JsonDocumentStore(args.nosql)
        filters: dict[str, object] = {}
        if args.severity:
            filters["severity"] = args.severity
        if args.priority:
            filters["priority"] = args.priority
        docs = nosql_store.find(filters=filters, sort_by="priority_score", descending=True, limit=args.limit)
        sev_counts = nosql_store.count_by_field("severity")
        prio_counts = nosql_store.count_by_field("priority")
        print(format_banner(f"NoSQL JSON Incident Report ({args.nosql})", use_color))
        print(format_counts_strip("Severity", sev_counts, use_color))
        print(format_counts_strip("Priority", prio_counts, use_color))
        print(format_incident_table(docs, use_color=use_color))

    return 0


def handle_run_all(args: argparse.Namespace) -> int:
    use_color = _use_color(args)
    no_color = bool(getattr(args, "no_color", False))

    print(format_banner("SentinelLog End-to-End Pipeline", use_color))
    existing_logs = sorted(args.log_dir.glob("*.log")) if args.log_dir.exists() else []
    if args.regenerate or not existing_logs:
        gen_args = argparse.Namespace(out_dir=args.log_dir, files=4, lines_per_file=2500, seed=42)
        handle_generate(gen_args)
        print()

    scan_args = argparse.Namespace(
        log_dir=args.log_dir,
        whitelist=args.log_dir / "whitelist.txt",
        blacklist=args.log_dir / "blacklist.txt",
        metrics=None,
        percentile=95.0,
        window=60,
        workers=args.workers,
        strict=False,
        save=True,
        db=args.db,
        nosql=args.nosql,
        no_color=no_color,
    )
    handle_scan(scan_args)
    print()

    stream_args = argparse.Namespace(
        duration=args.duration,
        log_file=None,
        show_logs=False,
        interval=0.05,
        window=60,
        whitelist=args.log_dir / "whitelist.txt",
        blacklist=args.log_dir / "blacklist.txt",
        db=args.db,
        nosql=args.nosql,
        no_color=no_color,
    )
    handle_stream(stream_args)
    print()

    report_args = argparse.Namespace(
        severity=None,
        priority=None,
        source="both",
        limit=args.limit,
        db=args.db,
        nosql=args.nosql,
        no_color=no_color,
    )
    return handle_report(report_args)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            return handle_generate(args)
        if args.command == "scan":
            return handle_scan(args)
        if args.command == "stream":
            return handle_stream(args)
        if args.command == "report":
            return handle_report(args)
        if args.command == "run-all":
            return handle_run_all(args)
        return 1
    except SentinelLogError as err:
        print(f"[ERROR] {err}", file=sys.stderr)
        return 2
    except OSError as err:
        print(f"[IO ERROR] {err}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\n[INFO] Interrupted by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
