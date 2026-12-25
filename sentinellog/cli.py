"""Command-line entry point for SentinelLog CLI (Lab 2)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sentinellog.analytics import load_metrics_file, score_matrix
from sentinellog.detectors import default_detectors, run_detectors
from sentinellog.exceptions import InvalidThresholdError, SentinelLogError
from sentinellog.log_generator import generate_dataset
from sentinellog.parser import (
    TimeWindowIterator,
    aggregate_window_stats,
    classify_severity,
    filter_ips_with_sets,
    is_private_ip,
    load_ip_set,
    stream_log_lines,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinellog",
        description="SentinelLog CLI: Server Log Anomaly & Cybersecurity Threat Detector",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. generate
    p_gen = sub.add_parser("generate", help="Generate synthetic logs & traffic_metrics.csv")
    p_gen.add_argument("--out-dir", type=Path, default=Path("sample_data"))
    p_gen.add_argument("--files", type=int, default=4, help="Number of .log files")
    p_gen.add_argument("--lines-per-file", type=int, default=2500)
    p_gen.add_argument("--seed", type=int, default=42)

    # 2. scan
    p_scan = sub.add_parser("scan", help="Scan log files for anomalies and threats")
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

    # 3. stream (hook for Member 3 - Lab 9 Threads)
    p_stream = sub.add_parser("stream", help="Run live threaded log monitor (Member 3)")
    p_stream.add_argument("--duration", type=int, default=10, help="Simulation length in seconds")

    # 4. report (hook for Member 3 - Labs 11 & 12 SQL/NoSQL)
    p_report = sub.add_parser("report", help="Query saved incidents from SQL/NoSQL (Member 3)")
    p_report.add_argument("--severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    p_report.add_argument("--limit", type=int, default=10)

    return parser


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

    parsed_count = 0
    window_count = 0
    malformed_errors: list[str] = []
    incidents: list[dict] = []

    # NOTE: Member 3 will replace this sequential loop with ProcessPoolExecutor when workers > 1
    for lf in log_files:
        stream = stream_log_lines(lf, strict=args.strict, error_records=malformed_errors)
        for win_start, bucket in TimeWindowIterator(stream, window_seconds=args.window):
            window_count += 1
            parsed_count += len(bucket)
            win_stats = aggregate_window_stats(bucket)
            detectors = default_detectors(window_start=win_start.strftime("%Y-%m-%d %H:%M:%S"))
            incidents.extend(run_detectors(detectors, win_stats))

    flagged_ips = {inc["ip_address"] for inc in incidents}
    classified = filter_ips_with_sets(flagged_ips, whitelist, blacklist)
    actionable_incidents = [inc for inc in incidents if inc["ip_address"] in classified["actionable"]]

    print("=== SentinelLog Scan Summary ===")
    print(f"Files scanned       : {len(log_files)}")
    print(f"Valid lines parsed  : {parsed_count}")
    print(f"Malformed skipped   : {len(malformed_errors)}")
    print(f"Time windows ({args.window}s)  : {window_count}")
    print(f"Incidents detected  : {len(incidents)} ({len(actionable_incidents)} actionable)")
    print(f"Actionable IPs      : {sorted(classified['actionable'])}")
    print(f"Known blacklist hits: {sorted(classified['known_threats'])}")
    print(f"New threat IPs      : {sorted(classified['new_threats'])}")
    for ip in sorted(classified["actionable"]):
        ip_incidents = [inc for inc in actionable_incidents if inc["ip_address"] == ip]
        scope = "PRIVATE" if is_private_ip(ip) else "EXTERNAL"
        attack_types = sorted({inc["attack_type"] for inc in ip_incidents})
        max_score = max(inc["risk_score"] for inc in ip_incidents)
        print(
            f"  -> {ip:15s} | {scope:8s} | types={','.join(attack_types)} "
            f"| max_score={max_score} ({classify_severity(max_score)})"
        )

    metrics_path = args.metrics if args.metrics is not None else args.log_dir / "traffic_metrics.csv"
    if metrics_path.exists():
        metrics = load_metrics_file(metrics_path)
        analysis = score_matrix(metrics.matrix, percentile=args.percentile)
        risk_scores = analysis["risk_scores"]
        outlier_count = int(analysis["outlier_mask"].sum())
        print(f"\n=== NumPy Anomaly Analysis ({metrics_path}) ===")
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

    if malformed_errors:
        print(f"\nSample skipped error: {malformed_errors[0]}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            return handle_generate(args)
        if args.command == "scan":
            return handle_scan(args)
        if args.command == "stream":
            print("[TODO - Member 3] Connect engine.run_live_stream() here.")
            return 0
        if args.command == "report":
            print("[TODO - Member 3] Connect db_sql & db_nosql report queries here.")
            return 0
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