"""Generate synthetic server logs, IP lists, and traffic_metrics.csv for testing/demos."""

from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

from sentinellog.parser import TimeWindowIterator, aggregate_window_stats, stream_log_lines

NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 40)]
ATTACKER_BRUTE = "203.0.113.77"
ATTACKER_SCAN = "198.51.100.19"
ATTACKER_SPIKE = "198.51.100.88"

NORMAL_PATHS = ["/", "/api/items", "/api/orders", "/dashboard", "/static/app.js", "/health"]
CORRUPT_SAMPLES = [
    "CORRUPT_LINE###missing_delimiters",
    "2026-99-99 25:00:00 | 192.168.1.10 | 80 | GET | / | 200 | 120 | 10",
    "2026-12-19 10:05:00 | 999.999.1.1 | 80 | GET | / | 200 | 120 | 10",
    "2026-12-19 10:05:01 | 192.168.1.15 | 70000 | GET | / | 200 | -50 | 10",
]


def generate_dataset(
    out_dir: Path,
    num_files: int = 4,
    lines_per_file: int = 2500,
    seed: int = 42,
) -> dict[str, int]:
    """Create synthetic .log files, whitelist/blacklist files, and traffic_metrics.csv."""
    rng = random.Random(seed)
    out_dir.mkdir(parents=True, exist_ok=True)

    log_paths: list[Path] = []
    base_time = datetime(2026, 12, 19, 10, 0, 0)
    total_lines = 0

    for file_idx in range(1, num_files + 1):
        log_path = out_dir / f"server_node{file_idx}.log"
        log_paths.append(log_path)
        current_ts = base_time + timedelta(hours=file_idx - 1)
        lines: list[str] = []

        for i in range(lines_per_file):
            if i % 15 == 0:
                current_ts += timedelta(seconds=rng.randint(1, 4))
            ts_str = current_ts.strftime("%Y-%m-%d %H:%M:%S")
            roll = rng.random()

            if roll < 0.03:
                # Intentionally malformed line (~3%)
                lines.append(rng.choice(CORRUPT_SAMPLES))
            elif 400 <= i < 435:
                # Brute-force login burst
                user = rng.choice(["admin", "root", "ubuntu", "service", "test"])
                lines.append(
                    f"{ts_str} | {ATTACKER_BRUTE} | 22 | POST | /login | 401 | 310 | "
                    f"{rng.randint(15, 35)} | user={user}"
                )
            elif 900 <= i < 925:
                # Multi-port scan burst
                port = rng.choice([21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080])
                lines.append(
                    f"{ts_str} | {ATTACKER_SCAN} | {port} | HEAD | / | 403 | 120 | "
                    f"{rng.randint(5, 20)}"
                )
            elif 1400 <= i < 1520:
                # Traffic / DoS spike burst
                status = rng.choice([500, 502, 503, 200])
                lines.append(
                    f"{ts_str} | {ATTACKER_SPIKE} | 80 | GET | /api/search | {status} | "
                    f"{rng.randint(15000, 45000)} | {rng.randint(400, 1200)}"
                )
            else:
                # Normal baseline traffic
                ip = rng.choice(NORMAL_IPS)
                path = rng.choice(NORMAL_PATHS)
                method = "POST" if path == "/api/orders" else "GET"
                status = rng.choices([200, 201, 304, 404], weights=[85, 5, 6, 4])[0]
                port = rng.choice([80, 443])
                lines.append(
                    f"{ts_str} | {ip} | {port} | {method} | {path} | {status} | "
                    f"{rng.randint(200, 4500)} | {rng.randint(10, 95)}"
                )

        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        total_lines += len(lines)

    # Write whitelist and blacklist for Lab 1 set operations
    (out_dir / "whitelist.txt").write_text(
        "# Trusted internal monitors\n192.168.1.10\n192.168.1.11\n",
        encoding="utf-8",
    )
    (out_dir / "blacklist.txt").write_text(
        f"# Previously confirmed hostile IPs\n{ATTACKER_BRUTE}\n198.51.100.250\n",
        encoding="utf-8",
    )

    # Export aggregated 2D metrics CSV for Member 2's NumPy analysis (Lab 4 & 5)
    csv_path = out_dir / "traffic_metrics.csv"
    csv_rows = 0
    with csv_path.open("w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow([
            "ip_address",
            "window_start",
            "total_requests",
            "err_4xx",
            "err_5xx",
            "unique_ports",
            "avg_latency_ms",
            "bytes_transferred",
        ])
        for lp in log_paths:
            for win_start, bucket in TimeWindowIterator(stream_log_lines(lp), window_seconds=60):
                for ip, rec in aggregate_window_stats(bucket).items():
                    writer.writerow([
                        ip,
                        win_start.strftime("%Y-%m-%d %H:%M:%S"),
                        rec["total_requests"],
                        rec["err_4xx"],
                        rec["err_5xx"],
                        len(rec["unique_ports"]),
                        rec["avg_latency_ms"],
                        rec["bytes_transferred"],
                    ])
                    csv_rows += 1

    return {
        "files_created": num_files,
        "total_log_lines": total_lines,
        "csv_rows": csv_rows,
    }