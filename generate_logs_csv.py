#!/usr/bin/env python3
"""Generate synthetic server logs, IP lists, and aggregated traffic metrics.

Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random
from typing import Dict, List, Tuple

LOG_HEADER = [
    "timestamp",
    "ip",
    "port",
    "method",
    "path",
    "status",
    "bytes",
    "latency_ms",
    "meta",
]

METRICS_HEADER = [
    "ip",
    "window",
    "total_requests",
    "err_4xx",
    "err_5xx",
    "unique_ports",
    "avg_latency_ms",
    "bytes_transferred",
]

NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 40)]
NORMAL_PORTS = [80, 443]
NORMAL_METHODS = ["GET", "GET", "GET", "GET", "POST", "POST", "PUT", "DELETE", "HEAD"]
NORMAL_PATHS = [
    "/",
    "/home",
    "/about",
    "/products",
    "/products/list",
    "/api/items",
    "/api/users",
    "/api/orders",
    "/api/status",
    "/dashboard",
    "/profile",
    "/health",
    "/static/app.js",
    "/static/style.css",
    "/favicon.ico",
]
NORMAL_STATUSES = [200] * 78 + [201] * 6 + [204] * 4 + [301] * 2 + [302] * 2 + [304] * 4 + [404] * 3 + [500] * 1
NORMAL_META = ["", "", "", "ua=browser", "ua=mobile", "cache=hit", "cache=miss", "ref=/home"]

BRUTE_FORCE_IPS = ["203.0.113.77", "198.51.100.42"]
BRUTE_FORCE_PATHS = ["/login", "/api/auth"]
BRUTE_FORCE_USERS = [
    "admin",
    "root",
    "administrator",
    "operator",
    "jsmith",
    "alice",
    "bob",
    "svc_auth",
    "deploy",
    "manager",
    "guest",
    "support",
]

PORT_SCAN_IPS = ["198.51.100.19", "203.0.113.105"]
PORT_SCAN_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    1433,
    3306,
    3389,
    5432,
    8080,
]
PORT_SCAN_STATUSES = [400, 403, 404]
PORT_SCAN_METHODS = ["GET", "HEAD", "POST"]
PORT_SCAN_PATHS = ["/", "/admin", "/probe", "/.env", "/wp-login.php", "/robots.txt", "/status"]

SPIKE_IPS = ["203.0.113.200", "198.51.100.250"]
SPIKE_PATHS = ["/api/search", "/checkout"]
SPIKE_STATUSES = [200] * 45 + [429] * 35 + [503] * 20

WHITELIST_IP = "10.0.0.10"
BLACKLIST_IPS = [
    "203.0.113.77",
    "198.51.100.42",
    "198.51.100.19",
    "203.0.113.105",
]

TOTAL_WINDOWS = 60
START_TIME = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)


def format_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def format_window(dt: datetime) -> str:
    return dt.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def pick_windows(rng: random.Random, count: int, total_windows: int = TOTAL_WINDOWS) -> List[int]:
    count = max(1, min(count, total_windows))
    return sorted(rng.sample(range(total_windows), count))


def allocate_counts(total_rows: int) -> Dict[str, int]:
    brute = round(total_rows * 0.03)
    scan = round(total_rows * 0.015)
    spike = round(total_rows * 0.02)
    whitelist = round(total_rows * 0.01)
    malformed = round(total_rows * 0.025)
    normal = total_rows - (brute + scan + spike + whitelist + malformed)
    if normal < 0:
        raise ValueError(f"--rows is too small ({total_rows}) to satisfy target ratios.")
    return {
        "normal": normal,
        "brute_force": brute,
        "port_scan": scan,
        "traffic_spike": spike,
        "whitelisted": whitelist,
        "malformed": malformed,
    }


def make_normal_rows(rng: random.Random, count: int) -> List[Tuple[datetime, List[str]]]:
    rows: List[Tuple[datetime, List[str]]] = []
    span_seconds = TOTAL_WINDOWS * 60
    for _ in range(count):
        ts = START_TIME + timedelta(seconds=rng.randint(0, span_seconds - 1))
        ip = rng.choice(NORMAL_IPS)
        port = rng.choice(NORMAL_PORTS)
        method = rng.choice(NORMAL_METHODS)
        path = rng.choice(NORMAL_PATHS)
        status = rng.choice(NORMAL_STATUSES)
        if status == 204:
            nbytes = 0
        elif method == "HEAD":
            nbytes = rng.randint(120, 450)
        else:
            nbytes = rng.randint(250, 42000)
        latency = round(rng.uniform(4.0, 240.0), 2)
        meta = rng.choice(NORMAL_META)
        rows.append((ts, [format_ts(ts), ip, str(port), method, path, str(status), str(nbytes), f"{latency:.2f}", meta]))
    return rows


def make_brute_force_rows(rng: random.Random, count: int) -> List[Tuple[datetime, List[str]]]:
    rows: List[Tuple[datetime, List[str]]] = []
    if count == 0:
        return rows
    # Spread bursts across ~12 distinct 60s windows so each burst is concentrated.
    burst_windows = pick_windows(rng, min(12, max(2, count // 60)))
    for i in range(count):
        win_idx = burst_windows[i % len(burst_windows)]
        ts = START_TIME + timedelta(minutes=win_idx, seconds=rng.randint(0, 59))
        ip = BRUTE_FORCE_IPS[i % len(BRUTE_FORCE_IPS)]
        port = rng.choice([80, 443, 443])
        path = rng.choice(BRUTE_FORCE_PATHS)
        user = rng.choice(BRUTE_FORCE_USERS)
        nbytes = rng.randint(320, 1450)
        latency = round(rng.uniform(18.0, 160.0), 2)
        rows.append((ts, [format_ts(ts), ip, str(port), "POST", path, "401", str(nbytes), f"{latency:.2f}", f"user={user}"]))
    return rows


def make_port_scan_rows(rng: random.Random, count: int) -> List[Tuple[datetime, List[str]]]:
    rows: List[Tuple[datetime, List[str]]] = []
    if count == 0:
        return rows
    burst_windows = pick_windows(rng, min(8, max(2, count // 60)))
    per_ip_counter = {ip: 0 for ip in PORT_SCAN_IPS}
    for i in range(count):
        win_idx = burst_windows[i % len(burst_windows)]
        ts = START_TIME + timedelta(minutes=win_idx, seconds=rng.randint(0, 59))
        ip = PORT_SCAN_IPS[i % len(PORT_SCAN_IPS)]
        port_idx = per_ip_counter[ip] % len(PORT_SCAN_PORTS)
        per_ip_counter[ip] += 1
        port = PORT_SCAN_PORTS[port_idx]
        method = rng.choice(PORT_SCAN_METHODS)
        path = rng.choice(PORT_SCAN_PATHS)
        status = rng.choice(PORT_SCAN_STATUSES)
        nbytes = rng.randint(120, 950)
        latency = round(rng.uniform(2.0, 45.0), 2)
        rows.append((ts, [format_ts(ts), ip, str(port), method, path, str(status), str(nbytes), f"{latency:.2f}", "scan=seq"]))
    return rows


def make_spike_rows(rng: random.Random, count: int) -> List[Tuple[datetime, List[str]]]:
    rows: List[Tuple[datetime, List[str]]] = []
    if count == 0:
        return rows
    burst_windows = pick_windows(rng, min(6, max(2, count // 90)))
    for i in range(count):
        win_idx = burst_windows[i % len(burst_windows)]
        ts = START_TIME + timedelta(minutes=win_idx, seconds=rng.randint(0, 59))
        ip = SPIKE_IPS[i % len(SPIKE_IPS)]
        port = rng.choice([80, 443, 443])
        path = rng.choice(SPIKE_PATHS)
        method = "POST" if path == "/checkout" else "GET"
        status = rng.choice(SPIKE_STATUSES)
        nbytes = rng.randint(85000, 920000)
        latency = round(rng.uniform(850.0, 6200.0), 2)
        rows.append((ts, [format_ts(ts), ip, str(port), method, path, str(status), str(nbytes), f"{latency:.2f}", "spike=burst"]))
    return rows


def make_whitelisted_rows(rng: random.Random, count: int) -> List[Tuple[datetime, List[str]]]:
    rows: List[Tuple[datetime, List[str]]] = []
    if count == 0:
        return rows
    span_seconds = TOTAL_WINDOWS * 60
    step = span_seconds / count
    for i in range(count):
        offset = int(i * step) % span_seconds
        ts = START_TIME + timedelta(seconds=offset)
        nbytes = rng.randint(1800, 6400)
        latency = round(rng.uniform(1.5, 18.0), 2)
        rows.append((ts, [format_ts(ts), WHITELIST_IP, "8080", "GET", "/metrics", "200", str(nbytes), f"{latency:.2f}", "monitor=prometheus"]))
    return rows


def make_malformed_lines(rng: random.Random, count: int) -> List[Tuple[str, str]]:
    """Return list of (kind, raw_csv_line) tuples for malformed rows."""
    kinds = [
        "blank_line",
        "missing_columns",
        "invalid_ip",
        "non_numeric_port",
        "port_out_of_range",
        "negative_bytes",
        "invalid_timestamp",
    ]
    samples: List[Tuple[str, str]] = []
    span_seconds = TOTAL_WINDOWS * 60
    for i in range(count):
        kind = kinds[i % len(kinds)]
        ts = format_ts(START_TIME + timedelta(seconds=rng.randint(0, span_seconds - 1)))
        ip = rng.choice(NORMAL_IPS)
        if kind == "blank_line":
            raw = ""
        elif kind == "missing_columns":
            raw = f"{ts},{ip},443,GET,/api/items"
        elif kind == "invalid_ip":
            raw = f"{ts},999.999.1.1,443,GET,/home,200,1200,25.40,bad=ip"
        elif kind == "non_numeric_port":
            raw = f"{ts},{ip},abc,GET,/products,200,2048,31.20,bad=port"
        elif kind == "port_out_of_range":
            raw = f"{ts},{ip},70000,GET,/dashboard,200,1540,19.80,bad=port_range"
        elif kind == "negative_bytes":
            neg = -rng.randint(10, 5000)
            raw = f"{ts},{ip},443,GET,/api/orders,200,{neg},42.10,bad=bytes"
        else:  # invalid_timestamp
            bad_ts = rng.choice(["not-a-timestamp", "2026-13-45T99:99:99Z", "invalid-date"])
            raw = f"{bad_ts},{ip},80,GET,/health,200,512,12.30,bad=timestamp"
        samples.append((kind, raw))
    rng.shuffle(samples)
    return samples


def csv_escape_row(fields: List[str]) -> str:
    # Our generated values never contain commas, quotes, or newlines,
    # so joining cleanly matches standard RFC 4180 CSV output.
    escaped = []
    for value in fields:
        if any(ch in value for ch in [",", '"', "\n", "\r"]):
            escaped.append('"' + value.replace('"', '""') + '"')
        else:
            escaped.append(value)
    return ",".join(escaped)


def generate_dataset(total_rows: int, seed: int, out_dir: Path) -> None:
    rng = random.Random(seed)
    counts = allocate_counts(total_rows)
    out_dir.mkdir(parents=True, exist_ok=True)

    valid_rows: List[Tuple[datetime, List[str]]] = []
    valid_rows.extend(make_normal_rows(rng, counts["normal"]))
    valid_rows.extend(make_brute_force_rows(rng, counts["brute_force"]))
    valid_rows.extend(make_port_scan_rows(rng, counts["port_scan"]))
    valid_rows.extend(make_spike_rows(rng, counts["traffic_spike"]))
    valid_rows.extend(make_whitelisted_rows(rng, counts["whitelisted"]))
    valid_rows.sort(key=lambda item: item[0])

    malformed_items = make_malformed_lines(rng, counts["malformed"])

    # Aggregate traffic metrics from valid rows only, grouped by (ip, 60s window).
    metrics: Dict[Tuple[str, str], Dict[str, object]] = defaultdict(
        lambda: {
            "total_requests": 0,
            "err_4xx": 0,
            "err_5xx": 0,
            "ports": set(),
            "latency_sum": 0.0,
            "bytes_transferred": 0,
        }
    )
    for ts, fields in valid_rows:
        ip = fields[1]
        port = int(fields[2])
        status = int(fields[5])
        nbytes = int(fields[6])
        latency = float(fields[7])
        win = format_window(ts)
        bucket = metrics[(ip, win)]
        bucket["total_requests"] = int(bucket["total_requests"]) + 1
        if 400 <= status < 500:
            bucket["err_4xx"] = int(bucket["err_4xx"]) + 1
        elif 500 <= status < 600:
            bucket["err_5xx"] = int(bucket["err_5xx"]) + 1
        bucket["ports"].add(port)  # type: ignore[union-attr]
        bucket["latency_sum"] = float(bucket["latency_sum"]) + latency
        bucket["bytes_transferred"] = int(bucket["bytes_transferred"]) + nbytes

    # Randomly interleave malformed rows into the chronologically sorted valid rows.
    combined_lines: List[str] = [csv_escape_row(fields) for _, fields in valid_rows]
    # Pick random insertion slots in [0, len(valid_rows) + len(malformed_items) - 1].
    # Build final sequence in O(N) by picking unique indices for malformed entries.
    total_len = len(combined_lines) + len(malformed_items)
    malformed_positions = set(rng.sample(range(total_len), len(malformed_items)))
    logs_path = out_dir / "server_logs.csv"
    first_10_rows: List[str] = []
    malformed_examples: List[Tuple[int, str, str]] = []
    seen_kinds = set()

    valid_iter = iter(combined_lines)
    mal_iter = iter(malformed_items)
    with logs_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(",".join(LOG_HEADER) + "\n")
        for idx in range(total_len):
            if idx in malformed_positions:
                kind, raw = next(mal_iter)
                line = raw
                if kind not in seen_kinds and len(malformed_examples) < 7:
                    seen_kinds.add(kind)
                    malformed_examples.append((idx + 2, kind, raw))  # 1-based file line incl. header
            else:
                line = next(valid_iter)
            f.write(line + "\n")
            if len(first_10_rows) < 10:
                first_10_rows.append(line)

    # Write whitelist.txt and blacklist.txt.
    whitelist_path = out_dir / "whitelist.txt"
    with whitelist_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(f"{WHITELIST_IP}\n")

    blacklist_path = out_dir / "blacklist.txt"
    with blacklist_path.open("w", encoding="utf-8", newline="\n") as f:
        for ip in BLACKLIST_IPS:
            f.write(f"{ip}\n")

    # Write traffic_metrics.csv sorted by (window, ip).
    metrics_path = out_dir / "traffic_metrics.csv"
    sorted_keys = sorted(metrics.keys(), key=lambda k: (k[1], k[0]))
    with metrics_path.open("w", encoding="utf-8", newline="\n") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(METRICS_HEADER)
        for ip, win in sorted_keys:
            b = metrics[(ip, win)]
            total_req = int(b["total_requests"])
            avg_lat = float(b["latency_sum"]) / total_req if total_req else 0.0
            writer.writerow([
                ip,
                win,
                total_req,
                int(b["err_4xx"]),
                int(b["err_5xx"]),
                len(b["ports"]),  # type: ignore[arg-type]
                f"{avg_lat:.2f}",
                int(b["bytes_transferred"]),
            ])

    # Print summary only (never dump raw CSV file).
    print("=== Generation Summary ===")
    print(f"seed: {seed}")
    print(f"target_rows: {total_rows}")
    print(f"actual_data_rows: {total_len}")
    print(f"valid_rows: {len(valid_rows)}")
    print(f"  normal:        {counts['normal']} ({counts['normal'] / total_len * 100:.2f}%)")
    print(f"  brute_force:   {counts['brute_force']} ({counts['brute_force'] / total_len * 100:.2f}%)")
    print(f"  port_scan:     {counts['port_scan']} ({counts['port_scan'] / total_len * 100:.2f}%)")
    print(f"  traffic_spike: {counts['traffic_spike']} ({counts['traffic_spike'] / total_len * 100:.2f}%)")
    print(f"  whitelisted:   {counts['whitelisted']} ({counts['whitelisted'] / total_len * 100:.2f}%)")
    print(f"  malformed:     {counts['malformed']} ({counts['malformed'] / total_len * 100:.2f}%)")
    print(f"metrics_rows: {len(sorted_keys)}")
    print(f"whitelist_entries: 1 ({whitelist_path})")
    print(f"blacklist_entries: {len(BLACKLIST_IPS)} ({blacklist_path})")
    print(f"logs_file: {logs_path}")
    print(f"metrics_file: {metrics_path}")
    print()
    print("=== First 10 Rows of server_logs.csv (after header) ===")
    print(",".join(LOG_HEADER))
    for i, row in enumerate(first_10_rows, start=1):
        print(f"{i:2d}: {row if row else '<BLANK LINE>'}")
    print()
    print("=== 3 Malformed Examples ===")
    # Show 3 distinct malformed examples (including blank/missing/invalid types deterministically)
    for line_no, kind, raw in malformed_examples[:3]:
        display = "<BLANK LINE>" if raw == "" else raw
        print(f"- line {line_no} [{kind}]: {display}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate synthetic server logs CSV, IP lists, and traffic metrics CSV."
    )
    parser.add_argument(
        "--rows",
        type=int,
        default=35000,
        help="Total number of data rows to generate in server_logs.csv (default: 35000)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="PRNG seed for reproducible output (default: 42)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("data"),
        help="Output directory for generated files (default: data)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    generate_dataset(total_rows=args.rows, seed=args.seed, out_dir=args.out_dir)


if __name__ == "__main__":
    main()
