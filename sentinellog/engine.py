"""Concurrency engine: parallel batch scan (Lab 10) & live threaded monitor (Lab 9)."""

from __future__ import annotations

import queue
import random
import tempfile
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional, Sequence

from sentinellog.db_nosql import DEFAULT_NOSQL_FILE, JsonDocumentStore
from sentinellog.db_sql import DEFAULT_SQL_DB, SQLiteIncidentStore
from sentinellog.detectors import default_detectors, run_detectors
from sentinellog.exceptions import MalformedLogLineError
from sentinellog.log_generator import ATTACKER_BRUTE, ATTACKER_SCAN, ATTACKER_SPIKE, NORMAL_IPS, NORMAL_PATHS
from sentinellog.parser import (
    LogEntry,
    TimeWindowIterator,
    aggregate_window_stats,
    load_ip_set,
    parse_log_line,
    stream_log_lines,
)
from sentinellog.scoring import AdaptiveSeverityPolicy, PriorityEngine, enrich_incident


# --- Lab 10: Multiprocessing (top-level picklable worker for Windows spawn) ---

def _scan_single_file(file_path_str: str, window_seconds: int, strict: bool) -> dict:
    """Scan one .log file and return plain serializable counts and incident dicts."""
    path = Path(file_path_str)
    errors: list[str] = []
    incidents: list[dict] = []
    parsed_count = 0
    window_count = 0

    stream = stream_log_lines(path, strict=strict, error_records=errors)
    for win_start, bucket in TimeWindowIterator(stream, window_seconds=window_seconds):
        window_count += 1
        parsed_count += len(bucket)
        win_stats = aggregate_window_stats(bucket)
        detectors = default_detectors(window_start=win_start.strftime("%Y-%m-%d %H:%M:%S"))
        for inc in run_detectors(detectors, win_stats):
            inc["source_file"] = path.name
            incidents.append(inc)

    return {
        "file": path.name,
        "parsed_count": parsed_count,
        "window_count": window_count,
        "errors": errors,
        "incidents": incidents,
    }


def scan_files_parallel(
    log_files: Sequence[Path],
    window_seconds: int = 60,
    workers: int = 1,
    strict: bool = False,
) -> dict:
    """Scan multiple log files sequentially or in parallel with ``ProcessPoolExecutor``."""
    ordered_files = sorted(Path(p) for p in log_files)
    if not ordered_files:
        return {
            "files_scanned": 0,
            "parsed_count": 0,
            "window_count": 0,
            "errors": [],
            "incidents": [],
            "mode": "sequential",
        }

    if workers <= 1 or len(ordered_files) == 1:
        per_file = [_scan_single_file(str(p), window_seconds, strict) for p in ordered_files]
        mode = "sequential"
    else:
        max_workers = min(workers, len(ordered_files))
        with ProcessPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(_scan_single_file, str(p), window_seconds, strict)
                for p in ordered_files
            ]
            per_file = [fut.result() for fut in futures]
        mode = f"parallel({max_workers})"

    per_file.sort(key=lambda item: item["file"])
    parsed_count = sum(item["parsed_count"] for item in per_file)
    window_count = sum(item["window_count"] for item in per_file)
    errors: list[str] = []
    incidents: list[dict] = []
    for item in per_file:
        errors.extend(item["errors"])
        incidents.extend(item["incidents"])

    return {
        "files_scanned": len(ordered_files),
        "parsed_count": parsed_count,
        "window_count": window_count,
        "errors": errors,
        "incidents": incidents,
        "mode": mode,
    }


# --- Lab 9: Live Multi-Threaded Stream Monitor (Producer-Consumer) ---

def _simulator_worker(
    log_path: Path,
    stop_event: threading.Event,
    interval: float = 0.04,
    seed: int = 42,
) -> None:
    """Continuously append synthetic normal + burst log lines to ``log_path``."""
    rng = random.Random(seed)
    current_ts = datetime.now().replace(microsecond=0)
    line_idx = 0

    with log_path.open("a", encoding="utf-8") as fh:
        while not stop_event.is_set():
            phase = line_idx % 60
            ts_str = current_ts.strftime("%Y-%m-%d %H:%M:%S")
            if 10 <= phase < 25:
                # Brute-force login burst
                user = rng.choice(["admin", "root", "ubuntu", "deploy"])
                line = (
                    f"{ts_str} | {ATTACKER_BRUTE} | 22 | POST | /login | 401 | 310 | "
                    f"{rng.randint(15, 35)} | user={user}"
                )
            elif 30 <= phase < 40:
                # Multi-port scan burst
                port = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306][phase - 30]
                line = (
                    f"{ts_str} | {ATTACKER_SCAN} | {port} | HEAD | / | 403 | 120 | "
                    f"{rng.randint(5, 20)}"
                )
            elif 45 <= phase < 58:
                # Latency / 5xx traffic spike burst
                status = rng.choice([500, 502, 503])
                line = (
                    f"{ts_str} | {ATTACKER_SPIKE} | 80 | GET | /api/search | {status} | "
                    f"{rng.randint(250000, 600000)} | {rng.randint(700, 1400)}"
                )
            else:
                ip = rng.choice(NORMAL_IPS)
                path = rng.choice(NORMAL_PATHS)
                status = rng.choices([200, 201, 304, 404], weights=[86, 5, 6, 3])[0]
                port = rng.choice([80, 443])
                line = (
                    f"{ts_str} | {ip} | {port} | GET | {path} | {status} | "
                    f"{rng.randint(250, 4000)} | {rng.randint(10, 85)}"
                )

            fh.write(line + "\n")
            fh.flush()
            line_idx += 1
            if line_idx % 20 == 0:
                current_ts += timedelta(seconds=1)
            stop_event.wait(interval)


def _tail_producer_worker(
    log_path: Path,
    entry_queue: queue.Queue,
    stop_event: threading.Event,
    counters: dict,
    lock: threading.Lock,
    poll_interval: float = 0.1,
    on_entry: Optional[Callable[[LogEntry], None]] = None,
) -> None:
    """Tail ``log_path`` for newly appended lines and enqueue parsed ``LogEntry`` items."""
    line_no = 0
    partial = ""
    while not log_path.exists() and not stop_event.is_set():
        stop_event.wait(poll_interval)
    if not log_path.exists():
        return

    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        while True:
            chunk = fh.readline()
            if chunk:
                if not chunk.endswith("\n"):
                    partial += chunk
                    if stop_event.is_set():
                        # Handle final line without trailing newline on clean shutdown.
                        chunk = partial
                        partial = ""
                    else:
                        continue
                else:
                    chunk = partial + chunk
                    partial = ""

                line_no += 1
                if not chunk.strip():
                    continue
                try:
                    entry = parse_log_line(chunk, line_no=line_no)
                except MalformedLogLineError as err:
                    with lock:
                        counters["malformed_lines"] += 1
                        if len(counters["errors"]) < 20:
                            counters["errors"].append(str(err))
                    continue

                while True:
                    try:
                        entry_queue.put(entry, timeout=0.1)
                        with lock:
                            counters["parsed_lines"] += 1
                        if on_entry is not None:
                            on_entry(entry)
                        break
                    except queue.Full:
                        if stop_event.is_set():
                            return
            else:
                if stop_event.is_set():
                    break
                stop_event.wait(poll_interval)


def _window_floor(ts: datetime, window_seconds: int) -> datetime:
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - (epoch % window_seconds))


def _analyzer_consumer_worker(
    entry_queue: queue.Queue,
    stop_event: threading.Event,
    producer_done: threading.Event,
    window_seconds: int,
    source_name: str,
    whitelist: set[str],
    blacklist: set[str],
    severity_policy: AdaptiveSeverityPolicy,
    priority_engine: PriorityEngine,
    sql_store: SQLiteIncidentStore,
    nosql_store: JsonDocumentStore,
    run_id: int,
    live_board: list[dict],
    counters: dict,
    lock: threading.Lock,
    on_incident: Optional[Callable[[dict], None]] = None,
    flush_interval: float = 1.0,
) -> None:
    """Consume ``LogEntry`` items, score threats dynamically, and persist to SQL/NoSQL."""
    bucket: list[LogEntry] = []
    current_win: Optional[datetime] = None
    last_flush = time.monotonic()

    def flush_bucket() -> None:
        nonlocal bucket, current_win, last_flush
        if not bucket:
            return
        win_start = current_win or _window_floor(bucket[0].timestamp, window_seconds)
        stats = aggregate_window_stats(bucket)
        detectors = default_detectors(window_start=win_start.strftime("%Y-%m-%d %H:%M:%S"))
        raw_incidents = run_detectors(detectors, stats)

        enriched_batch: list[dict] = []
        for raw_inc in raw_incidents:
            enriched = enrich_incident(
                raw_inc,
                severity_policy=severity_policy,
                priority_engine=priority_engine,
                whitelist=whitelist,
                blacklist=blacklist,
                source_file=source_name,
            )
            enriched_batch.append(enriched)

        if enriched_batch:
            sql_store.insert_incidents(enriched_batch, run_id=run_id, source_file=source_name)
            nosql_store.insert_many(enriched_batch)
            with lock:
                counters["incidents_saved"] += len(enriched_batch)
                for inc in enriched_batch:
                    p = str(inc.get("priority", "P4"))
                    counters["priority_counts"][p] = counters["priority_counts"].get(p, 0) + 1
                live_board.extend(enriched_batch)
                live_board.sort(key=lambda d: d.get("priority_score", 0.0), reverse=True)
                del live_board[50:]
            if on_incident is not None:
                for inc in enriched_batch:
                    on_incident(inc)

        with lock:
            counters["windows_processed"] += 1
        bucket = []
        current_win = None
        last_flush = time.monotonic()

    while True:
        try:
            entry: LogEntry = entry_queue.get(timeout=0.1)
        except queue.Empty:
            if bucket and (time.monotonic() - last_flush >= flush_interval):
                flush_bucket()
            if producer_done.is_set() and entry_queue.empty():
                break
            if stop_event.is_set() and producer_done.is_set():
                break
            continue

        entry_win = _window_floor(entry.timestamp, window_seconds)
        if current_win is None:
            current_win = entry_win
        elif entry_win != current_win:
            flush_bucket()
            current_win = entry_win

        bucket.append(entry)
        if time.monotonic() - last_flush >= flush_interval:
            flush_bucket()

    flush_bucket()


def run_live_stream(
    duration: int = 10,
    log_file: Optional[Path] = None,
    simulate: Optional[bool] = None,
    window_seconds: int = 60,
    whitelist_path: Optional[Path] = Path("sample_data/whitelist.txt"),
    blacklist_path: Optional[Path] = Path("sample_data/blacklist.txt"),
    db_path: Path | str = DEFAULT_SQL_DB,
    nosql_path: Path | str = DEFAULT_NOSQL_FILE,
    poll_interval: float = 0.08,
    sim_interval: float = 0.05,
    flush_interval: float = 1.0,
    tick_interval: float = 0.25,
    on_incident: Optional[Callable[[dict], None]] = None,
    on_entry: Optional[Callable[[LogEntry], None]] = None,
    on_tick: Optional[Callable[[dict], None]] = None,
    seed: int = 42,
) -> dict:
    """Run the multi-threaded producer-consumer live log monitor."""
    use_temp_file = log_file is None
    should_simulate = use_temp_file if simulate is None else simulate
    temp_dir: Optional[tempfile.TemporaryDirectory] = None

    if use_temp_file:
        temp_dir = tempfile.TemporaryDirectory(prefix="sentinellog_stream_")
        target_log = Path(temp_dir.name) / "live_stream.log"
        target_log.touch()
    else:
        target_log = Path(log_file)

    whitelist = load_ip_set(whitelist_path)
    blacklist = load_ip_set(blacklist_path)
    severity_policy = AdaptiveSeverityPolicy()
    priority_engine = PriorityEngine()

    entry_queue: queue.Queue = queue.Queue(maxsize=2048)
    stop_event = threading.Event()
    producer_done = threading.Event()
    lock = threading.Lock()
    counters: dict = {
        "parsed_lines": 0,
        "malformed_lines": 0,
        "windows_processed": 0,
        "incidents_saved": 0,
        "priority_counts": {},
        "errors": [],
    }
    live_board: list[dict] = []

    sql_store = SQLiteIncidentStore(db_path)
    nosql_store = JsonDocumentStore(nosql_path)
    run_id = sql_store.create_run(mode="stream", files_scanned=1)

    def producer_runner() -> None:
        try:
            _tail_producer_worker(
                log_path=target_log,
                entry_queue=entry_queue,
                stop_event=stop_event,
                counters=counters,
                lock=lock,
                poll_interval=poll_interval,
                on_entry=on_entry,
            )
        finally:
            producer_done.set()

    threads: list[threading.Thread] = []
    if should_simulate:
        sim_thread = threading.Thread(
            target=_simulator_worker,
            args=(target_log, stop_event, sim_interval, seed),
            name="sentinellog-simulator",
            daemon=True,
        )
        threads.append(sim_thread)

    prod_thread = threading.Thread(
        target=producer_runner,
        name="sentinellog-tail-producer",
        daemon=True,
    )
    cons_thread = threading.Thread(
        target=_analyzer_consumer_worker,
        kwargs={
            "entry_queue": entry_queue,
            "stop_event": stop_event,
            "producer_done": producer_done,
            "window_seconds": window_seconds,
            "source_name": target_log.name,
            "whitelist": whitelist,
            "blacklist": blacklist,
            "severity_policy": severity_policy,
            "priority_engine": priority_engine,
            "sql_store": sql_store,
            "nosql_store": nosql_store,
            "run_id": run_id,
            "live_board": live_board,
            "counters": counters,
            "lock": lock,
            "on_incident": on_incident,
            "flush_interval": flush_interval,
        },
        name="sentinellog-analyzer-consumer",
        daemon=True,
    )
    threads.extend([prod_thread, cons_thread])

    try:
        for t in threads:
            t.start()

        start_time = time.monotonic()
        deadline = None if duration <= 0 else start_time + float(duration)
        while not stop_event.is_set():
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                break
            if on_tick is not None:
                elapsed = max(0.001, now - start_time)
                with lock:
                    snap = {
                        "elapsed": elapsed,
                        "parsed_lines": counters["parsed_lines"],
                        "malformed_lines": counters["malformed_lines"],
                        "windows_processed": counters["windows_processed"],
                        "incidents_saved": counters["incidents_saved"],
                        "priority_counts": dict(counters["priority_counts"]),
                        "rate": counters["parsed_lines"] / elapsed,
                    }
                on_tick(snap)
            sleep_for = tick_interval
            if deadline is not None:
                sleep_for = min(sleep_for, max(0.01, deadline - time.monotonic()))
            time.sleep(sleep_for)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        for t in threads:
            t.join(timeout=5.0)
        sql_store.update_run_stats(
            run_id=run_id,
            files_scanned=1,
            valid_lines=counters["parsed_lines"],
            malformed_lines=counters["malformed_lines"],
        )
        sql_store.close()
        if temp_dir is not None:
            temp_dir.cleanup()

    return {
        "run_id": run_id,
        "log_file": str(target_log),
        "simulated": should_simulate,
        "parsed_lines": counters["parsed_lines"],
        "malformed_lines": counters["malformed_lines"],
        "windows_processed": counters["windows_processed"],
        "incidents_saved": counters["incidents_saved"],
        "top_incidents": live_board[:10],
        "errors": counters["errors"],
    }
