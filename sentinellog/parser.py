"""Log parser, set-based IP filtering, streaming generator, and time-window iterator."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator, NamedTuple, Optional

from sentinellog.exceptions import MalformedLogLineError

# Lab 1: Immutable tuple of (minimum_risk_score, severity_label)
SEVERITY_THRESHOLDS: tuple[tuple[float, str], ...] = (
    (80.0, "CRITICAL"),
    (60.0, "HIGH"),
    (35.0, "MEDIUM"),
    (0.0, "LOW"),
)

VALID_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
)


class LogEntry(NamedTuple):
    """Immutable tuple-based representation of a single parsed log line."""

    timestamp: datetime
    ip: str
    port: int
    method: str
    path: str
    status: int
    bytes_sent: int
    latency_ms: int
    meta: dict[str, str]
    raw: str


# --- Lab 1: Pure Helper Functions ---

def classify_severity(risk_score: float) -> str:
    """Map a numeric risk score to a severity label using tuple thresholds."""
    if risk_score < 0:
        raise ValueError("risk_score cannot be negative")
    for min_score, label in SEVERITY_THRESHOLDS:
        if risk_score >= min_score:
            return label
    return "LOW"


PRIVATE_LAN_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def is_private_ip(ip: str) -> bool:
    """Return True if the IP is an RFC 1918 private LAN address or loopback."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback:
            return True
        if isinstance(addr, ipaddress.IPv4Address):
            return any(addr in net for net in PRIVATE_LAN_NETWORKS)
        return addr.is_private
    except ValueError:
        return False

def load_ip_set(filepath: Optional[Path]) -> set[str]:
    """Load one IP address per line from a text file into a set."""
    if filepath is None or not filepath.exists():
        return set()
    ips: set[str] = set()
    with filepath.open("r", encoding="utf-8") as fh:
        for line in fh:
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                ips.add(cleaned)
    return ips


def filter_ips_with_sets(
    flagged_ips: set[str],
    whitelist: set[str],
    blacklist: set[str],
) -> dict[str, set[str]]:
    """Apply set difference, intersection, and union to classify flagged IPs."""
    actionable = flagged_ips - whitelist          # Set difference: ignore safe IPs
    known_threats = actionable & blacklist        # Set intersection: repeat offenders
    new_threats = actionable - blacklist          # Set difference: newly discovered
    updated_blacklist = blacklist | actionable    # Set union: expanded blocklist
    return {
        "actionable": actionable,
        "known_threats": known_threats,
        "new_threats": new_threats,
        "updated_blacklist": updated_blacklist,
    }


def parse_log_line(raw_line: str, line_no: int = 0) -> LogEntry:
    """Parse and validate one pipe-delimited server log line.

    Expected format:
        YYYY-MM-DD HH:MM:SS | ip | port | method | path | status | bytes | latency_ms [| k=v;...]
    """
    parts = [p.strip() for p in raw_line.strip().split("|")]
    if len(parts) not in (8, 9):
        raise MalformedLogLineError(
            line_no, raw_line, f"expected 8 or 9 fields, got {len(parts)}"
        )

    ts_str, ip_str, port_str, method, path, status_str, bytes_str, lat_str = parts[:8]

    try:
        timestamp = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except ValueError as exc:
        raise MalformedLogLineError(line_no, raw_line, "invalid timestamp") from exc

    try:
        ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise MalformedLogLineError(line_no, raw_line, "invalid IP address") from exc

    if method not in VALID_METHODS:
        raise MalformedLogLineError(line_no, raw_line, f"unsupported method '{method}'")

    try:
        port = int(port_str)
        status = int(status_str)
        bytes_sent = int(bytes_str)
        latency_ms = int(lat_str)
    except ValueError as exc:
        raise MalformedLogLineError(line_no, raw_line, "non-integer numeric field") from exc

    if not (1 <= port <= 65535):
        raise MalformedLogLineError(line_no, raw_line, f"port out of range: {port}")
    if not (100 <= status <= 599):
        raise MalformedLogLineError(line_no, raw_line, f"HTTP status out of range: {status}")
    if bytes_sent < 0 or latency_ms < 0:
        raise MalformedLogLineError(line_no, raw_line, "negative bytes or latency")

    meta: dict[str, str] = {}
    if len(parts) == 9 and parts[8]:
        for pair in parts[8].split(";"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                meta[k.strip()] = v.strip()

    return LogEntry(
        timestamp=timestamp,
        ip=ip_str,
        port=port,
        method=method,
        path=path,
        status=status,
        bytes_sent=bytes_sent,
        latency_ms=latency_ms,
        meta=meta,
        raw=raw_line.strip(),
    )


# --- Lab 3: Generator ---

def stream_log_lines(
    filepath: Path,
    strict: bool = False,
    error_records: Optional[list[str]] = None,
) -> Iterator[LogEntry]:
    """Lazily yield LogEntry objects from a log file with O(1) memory overhead.

    If strict=False (default), malformed lines are recorded and skipped so a single
    corrupt line never crashes a batch scan.
    """
    with filepath.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            if not raw_line.strip():
                continue
            try:
                yield parse_log_line(raw_line, line_no=line_no)
            except MalformedLogLineError as err:
                if strict:
                    raise
                if error_records is not None:
                    error_records.append(str(err))


# --- Lab 3: Custom Iterator Class ---

class TimeWindowIterator:
    """Custom iterator grouping chronological LogEntry streams into fixed time windows."""

    def __init__(
        self,
        entries: Iterator[LogEntry],
        window_seconds: int = 60,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self._entries = iter(entries)
        self.window_seconds = window_seconds
        self._buffered: Optional[LogEntry] = None
        self._exhausted = False

    def __iter__(self) -> TimeWindowIterator:
        return self

    def _window_floor(self, ts: datetime) -> datetime:
        epoch = int(ts.timestamp())
        floored = epoch - (epoch % self.window_seconds)
        return datetime.fromtimestamp(floored)

    def __next__(self) -> tuple[datetime, list[LogEntry]]:
        if self._exhausted:
            raise StopIteration

        if self._buffered is not None:
            first = self._buffered
            self._buffered = None
        else:
            try:
                first = next(self._entries)
            except StopIteration:
                self._exhausted = True
                raise

        win_start = self._window_floor(first.timestamp)
        win_end = win_start + timedelta(seconds=self.window_seconds)
        bucket: list[LogEntry] = [first]

        for entry in self._entries:
            if entry.timestamp < win_end:
                bucket.append(entry)
            else:
                self._buffered = entry
                break
        else:
            self._exhausted = True

        return win_start, bucket


# --- Shared Contract Helper for Member 2 (Detectors & NumPy CSV) ---

def aggregate_window_stats(entries: list[LogEntry]) -> dict[str, dict]:
    """Aggregate a window of LogEntry items into per-IP statistics dictionaries."""
    stats: dict[str, dict] = {}
    for e in entries:
        rec = stats.get(e.ip)
        if rec is None:
            rec = {
                "ip": e.ip,
                "total_requests": 0,
                "err_4xx": 0,
                "err_5xx": 0,
                "status_counts": {},      # dict[int, int]
                "unique_ports": set(),    # set[int]
                "endpoints": set(),       # set[tuple[str, int]]
                "paths": {},              # dict[str, int]
                "usernames_tried": set(), # set[str]
                "bytes_transferred": 0,
                "total_latency_ms": 0,
                "raw_samples": [],
            }
            stats[e.ip] = rec

        rec["total_requests"] += 1
        if 400 <= e.status < 500:
            rec["err_4xx"] += 1
        elif 500 <= e.status < 600:
            rec["err_5xx"] += 1

        rec["status_counts"][e.status] = rec["status_counts"].get(e.status, 0) + 1
        rec["unique_ports"].add(e.port)
        rec["endpoints"].add((e.ip, e.port))  # Tuple endpoint key
        rec["paths"][e.path] = rec["paths"].get(e.path, 0) + 1
        if "user" in e.meta:
            rec["usernames_tried"].add(e.meta["user"])
        rec["bytes_transferred"] += e.bytes_sent
        rec["total_latency_ms"] += e.latency_ms
        if len(rec["raw_samples"]) < 5:
            rec["raw_samples"].append(e.raw)

    for rec in stats.values():
        count = rec["total_requests"]
        rec["avg_latency_ms"] = round(rec.pop("total_latency_ms") / count, 2)

    return stats