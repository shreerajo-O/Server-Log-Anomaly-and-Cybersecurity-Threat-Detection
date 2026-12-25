# SentinelLog — Server Log Anomaly & Cybersecurity Threat Detection

A Python CLI tool for parsing server logs, detecting cyber threats, computing adaptive severity and dynamic priority scores, running vectorized NumPy anomaly analysis, monitoring live log streams concurrently, and persisting incidents to both SQLite (SQL) and JSON (NoSQL document store).

## Project Structure

```text
main.py                      # Unified CLI entry point (delegates to sentinellog.cli.main)
sentinellog/
  __main__.py                # Allows `python -m sentinellog`
  cli.py                     # Commands: generate, scan, stream, report, run-all
  exceptions.py              # Custom exception hierarchy
  parser.py                  # Pipe-delimited log parser, IP set ops, generator & TimeWindowIterator
  log_generator.py           # Synthetic .log + traffic_metrics.csv + whitelist/blacklist generator
  analytics.py               # 2D vectorized NumPy z-score & percentile outlier analysis
  detectors.py               # OOP detectors (BruteForce, PortScan, TrafficSpike)
  scoring.py                 # AdaptiveSeverityPolicy (rolling baseline) & PriorityEngine (P1-P4)
  db_sql.py                  # Thread-safe SQLite store (scan_runs + incidents tables)
  db_nosql.py                # Thread-safe atomic JSON document store (nested evidence)
  engine.py                  # ProcessPoolExecutor batch scanner & threaded live tail/simulator
  ui.py                      # Zero-dependency ANSI color badges, risk bars, live ticker & tables
sample_data/
  traffic_metrics.csv        # Generated 912-row metrics matrix
  whitelist.txt              # Trusted internal IPs
  blacklist.txt              # Known hostile IPs
tests/
  test_parser.py
  test_analytics.py
  test_detectors.py
  test_scoring.py
  test_db.py
  test_engine.py
  test_ui.py
```

> **Note:** Generated `.log` files (`sample_data/*.log`), `sentinellog.db`, and `sentinellog_nosql.json` are gitignored. Run `python main.py generate` (or `run-all`) once after cloning to create `sample_data/server_node1..4.log`.

---

## Requirements & Setup

- **Python 3.10+** (uses standard library only except `numpy`)
- **NumPy:**
  ```powershell
  pip install numpy
  ```

---

## Quick Start

Run the full wired pipeline (`generate` if needed → parallel `scan --save` → live threaded `stream` → SQLite & NoSQL `report`):

```powershell
python main.py run-all --duration 4 --workers 4
```

You can also invoke the package directly:

```powershell
python -m sentinellog run-all --duration 4 --workers 4
```

Pass `--no-color` (before or after any subcommand) to disable ANSI colors. Colors also disable automatically when stdout is piped or `NO_COLOR` is set.

---

## How to Use (All Commands)

### 1. Generate synthetic logs & metrics
Creates 4 pipe-delimited `.log` files (`10,000` lines total, ~3% malformed rows), `whitelist.txt`, `blacklist.txt`, and `traffic_metrics.csv` under `sample_data/`:

```powershell
python main.py generate
# Optional flags: --out-dir sample_data --files 4 --lines-per-file 2500 --seed 42
```

### 2. Batch scan logs + NumPy anomaly analysis
Runs sequential or multi-process (`ProcessPoolExecutor`) scanning across `sample_data/*.log`, applies whitelist/blacklist set operations, enriches incidents with adaptive severity & `P1`–`P4` priority, and analyzes `traffic_metrics.csv`:

```powershell
python main.py scan --workers 4
python main.py scan --workers 4 --save     # also persists incidents to SQLite & JSON
```

Useful flags: `--log-dir`, `--whitelist`, `--blacklist`, `--metrics`, `--percentile` (default `95.0`), `--window` (default `60`), `--workers`, `--strict` (abort on first malformed line), `--save`, `--db`, `--nosql`.

### 3. Live threaded stream monitor
Runs a multi-threaded producer–consumer pipeline (`queue.Queue`, `threading.Event`, `threading.Lock`) with an in-place ticking status counter and live colored alert pop-ins. Incidents are saved to **both** `sentinellog.db` and `sentinellog_nosql.json`:

```powershell
# Simulated live feed with ticking counter (run until Ctrl+C)
python main.py stream --duration 0

# Simulated live feed with dimmed scrolling log lines + slower pace
python main.py stream --show-logs --interval 0.15 --duration 0

# Fixed 10-second run
python main.py stream --duration 10
```

**Tail an external live log file (2 terminals):**
- Terminal 1:
  ```powershell
  python main.py stream --log-file live_test.log --duration 30
  ```
- Terminal 2:
  ```powershell
  1..6 | ForEach-Object {
    Add-Content live_test.log "2026-12-25 15:10:0$_ | 203.0.113.77 | 22 | POST | /login | 401 | 310 | 20 | user=user$_"
  }
  ```

In the live status bar (`[LIVE 00:08] lines=192 | bad=0 | win=3 | alerts=5 ...`), `bad` counts malformed log lines that failed `parse_log_line()` validation and were safely skipped.

### 4. Query saved incident reports
```powershell
python main.py report --limit 10
python main.py report --severity CRITICAL --limit 10
python main.py report --priority P1 --limit 10
python main.py report --source nosql --limit 10
python main.py report --source both --limit 10
```

### 5. Inspect raw storage directly
- **NoSQL JSON (`sentinellog_nosql.json`)** — includes full nested `details` (`raw_samples`, `usernames_tried`, `unique_ports`) and `scoring.factors`:
  ```powershell
  Get-Content sentinellog_nosql.json -TotalCount 60
  ```
- **SQLite (`sentinellog.db`)** — relational `scan_runs` and `incidents` tables linked by `run_id`:
  ```powershell
  python -c "import sqlite3; c=sqlite3.connect('sentinellog.db'); print('runs:', c.execute('SELECT * FROM scan_runs').fetchall()); print('incidents:', c.execute('SELECT COUNT(*) FROM incidents').fetchone()[0])"
  ```

---

## Log Format

Pipe-delimited lines (optional 9th `meta` field with `k=v;...`):

```text
YYYY-MM-DD HH:MM:SS | ip | port | method | path | status | bytes | latency_ms [| k=v;...]
```

Example:
```text
2026-12-19 10:14:03 | 203.0.113.77 | 22 | POST | /login | 401 | 312 | 18 | user=admin
```

---

## How Classification, Severity & Priority Work

### Attack Detectors (`sentinellog/detectors.py`, capped at `100.0`)
- **`BRUTE_FORCE`**: `err_4xx * 2.2 + (status_401 + status_403) * 1.5 + unique_usernames * 8.0` (triggers at `>= 15.0`)
- **`PORT_SCAN`**: `unique_ports * 9.5 + err_4xx * 1.2` (triggers at `unique_ports >= 4` and `>= 6.0`)
- **`TRAFFIC_SPIKE`**: `err_5xx * 4.5 + (avg_latency_ms / 25.0) + (bytes_transferred / 250000.0)` (triggers at `>= 40.0`)

### Severity (`parser.py` + `scoring.py`)
- Universal thresholds (`base_severity`): `>= 80` `CRITICAL`, `>= 60` `HIGH`, `>= 35` `MEDIUM`, `< 35` `LOW`.
- Adaptive severity (`severity`): falls back to universal thresholds for the first 10 incidents (cold-start guard, `z=0.0`), then blends `0.75 * raw + 0.25 * clamp(50 + z * 15, 0, 100)` using a rolling baseline of the last 200 scores.

### Priority (`PriorityEngine` in `scoring.py`)
- `priority_score = clamp(0.55 * adjusted_risk + 0.25 * relative_percentile + context_boost, 0, 100)`
- Context boosts: `BRUTE_FORCE` `+10`, `TRAFFIC_SPIKE` `+8`, `PORT_SCAN` `+5`, blacklisted IP `+15`, repeat offender `+5` per repeat (capped at `+15`).
- Guardrails: universal `CRITICAL` + blacklisted is floored at `85.0` (`P1`); whitelisted IPs are suppressed to `P4` (`0.0`).
- Bands: `>= 80` `P1`, `>= 60` `P2`, `>= 35` `P3`, `< 35` `P4`.

### NumPy Anomaly Model (`sentinellog/analytics.py`)
Computes `|z-score| @ weights` over `traffic_metrics.csv` (`total_requests=0.10`, `err_4xx=0.30`, `err_5xx=0.25`, `unique_ports=0.20`, `avg_latency_ms=0.10`, `bytes_transferred=0.05`), normalizes to `0–100`, and flags the top percentile (`>= 95%` by default).

---

## Sample Output

Output from `python main.py run-all --duration 3 --workers 4 --limit 4 --no-color`:

```text
=== SentinelLog End-to-End Pipeline ===
=== SentinelLog Scan Summary [parallel(4)] ===
Files scanned       : 4
Valid lines parsed  : 9703
Malformed skipped   : 297
Time windows (60s)  : 30
Incidents detected  : 19 (19 actionable)
Actionable IPs      : ['198.51.100.19', '198.51.100.88', '203.0.113.77']
Known blacklist hits: ['203.0.113.77']
New threat IPs      : ['198.51.100.19', '198.51.100.88']
  -> 198.51.100.19   | EXTERNAL | types=BRUTE_FORCE,PORT_SCAN | best=P1 (100.0, CRITICAL)
  -> 198.51.100.88   | EXTERNAL | types=TRAFFIC_SPIKE | best=P1 (98.0, CRITICAL)
  -> 203.0.113.77    | EXTERNAL | types=BRUTE_FORCE | best=P1 (100.0, CRITICAL)

PRIO SEVERITY   IP ADDRESS      ATTACK TYPE   PRIORITY SCORE     RISK      Z   REL%  DETECTED AT
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   ########## 100.0  100.0  +0.00 100.0%  2026-12-19 11:01:00
[P1] [CRITICAL] 198.51.100.19   PORT_SCAN     ########## 100.0  100.0  +0.00 100.0%  2026-12-19 11:02:00
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   ########## 100.0  100.0  +0.00 100.0%  2026-12-19 12:01:00
[P1] [CRITICAL] 198.51.100.88   TRAFFIC_SPIKE ##########  98.0  100.0  +0.00 100.0%  2026-12-19 11:04:00
[P1] [CRITICAL] 198.51.100.88   TRAFFIC_SPIKE #########-  93.0  100.0  +0.00 100.0%  2026-12-19 10:04:00
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   #########-  92.5  100.0  +0.00  50.0%  2026-12-19 10:01:00
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   #########-  91.0   89.5  +0.52   7.1%  2026-12-19 13:01:00
[P1] [CRITICAL] 198.51.100.19   PORT_SCAN     #########-  90.0  100.0  +0.00 100.0%  2026-12-19 10:02:00
[P1] [CRITICAL] 198.51.100.88   TRAFFIC_SPIKE #########-  88.0  100.0  +0.00 100.0%  2026-12-19 10:03:00
[P2] [CRITICAL] 198.51.100.88   TRAFFIC_SPIKE ########--  75.1   89.3  +0.49  11.8%  2026-12-19 13:03:00

[OK] Saved 19 incident(s) to sentinellog.db and 19 document(s) to sentinellog_nosql.json

=== NumPy Anomaly Analysis (sample_data\traffic_metrics.csv) ===
Matrix shape        : 912 rows x 6 features
Outliers (>=95.0%)  : 46
  -> 198.51.100.88   | 2026-12-19 11:04:00 | score=100.00 (CRITICAL)
  -> 198.51.100.88   | 2026-12-19 12:04:00 | score= 80.81 (CRITICAL)
  -> 198.51.100.19   | 2026-12-19 11:02:00 | score= 70.27 (HIGH)
  -> 198.51.100.19   | 2026-12-19 12:02:00 | score= 66.65 (HIGH)
  -> 198.51.100.19   | 2026-12-19 10:02:00 | score= 66.62 (HIGH)

Sample skipped error: Line 1 malformed (invalid IP address): '2026-12-19 10:05:00 | 999.999.1.1 | 80 | GET | / | 200 | 120'

=== SentinelLog Live Monitor (3s) ===
Source: simulated live stream | SQL: sentinellog.db | NoSQL: sentinellog_nosql.json
2026-12-25 15:42:00 [P2] [MEDIUM  ] 203.0.113.77    BRUTE_FORCE   ######----  64.9 (risk= 49.9, base=MEDIUM, z=+0.00, rel=50.0%)
2026-12-25 15:42:00 [P1] [HIGH    ] 203.0.113.77    BRUTE_FORCE   #########-  88.9 (risk= 61.6, base=HIGH, z=+0.00, rel=100.0%)
2026-12-25 15:42:00 [P4] [LOW     ] 198.51.100.19   BRUTE_FORCE   ##--------  24.2 (risk= 25.9, base=LOW, z=+0.00, rel= 0.0%)
2026-12-25 15:42:00 [P2] [HIGH    ] 198.51.100.19   PORT_SCAN     ########--  76.2 (risk= 74.9, base=HIGH, z=+0.00, rel=100.0%)
2026-12-25 15:42:00 [P3] [MEDIUM  ] 198.51.100.88   TRAFFIC_SPIKE #####-----  51.8 (risk= 56.9, base=MEDIUM, z=+0.00, rel=50.0%)

=== Live Stream Summary ===
Lines parsed        : 49
Malformed skipped   : 0
Windows processed   : 3
Incidents saved     : 5 (run_id=2)

=== SQLite Incident Report (sentinellog.db) ===
Severity: CRITICAL=17  HIGH=4  MEDIUM=2  LOW=1
Priority: P2=11  P1=10  P3=2  P4=1
PRIO SEVERITY   IP ADDRESS      ATTACK TYPE   PRIORITY SCORE     RISK      Z   REL%  DETECTED AT
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   ########## 100.0  100.0  +0.00 100.0%  2026-12-19 12:01:00
[P1] [CRITICAL] 198.51.100.19   PORT_SCAN     ########## 100.0  100.0  +0.00 100.0%  2026-12-19 11:02:00
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   ########## 100.0  100.0  +0.00 100.0%  2026-12-19 11:01:00
[P1] [CRITICAL] 198.51.100.88   TRAFFIC_SPIKE ##########  98.0  100.0  +0.00 100.0%  2026-12-19 11:04:00

=== NoSQL JSON Incident Report (sentinellog_nosql.json) ===
Severity: CRITICAL=17  HIGH=4  MEDIUM=2  LOW=1
Priority: P2=11  P1=10  P3=2  P4=1
PRIO SEVERITY   IP ADDRESS      ATTACK TYPE   PRIORITY SCORE     RISK      Z   REL%  DETECTED AT
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   ########## 100.0  100.0  +0.00 100.0%  2026-12-19 11:01:00
[P1] [CRITICAL] 198.51.100.19   PORT_SCAN     ########## 100.0  100.0  +0.00 100.0%  2026-12-19 11:02:00
[P1] [CRITICAL] 203.0.113.77    BRUTE_FORCE   ########## 100.0  100.0  +0.00 100.0%  2026-12-19 12:01:00
[P1] [CRITICAL] 198.51.100.88   TRAFFIC_SPIKE ##########  98.0  100.0  +0.00 100.0%  2026-12-19 11:04:00
```

*(In an interactive terminal, priority and severity badges and risk bars render in ANSI colors, and `stream` displays a live ticking status counter.)*
