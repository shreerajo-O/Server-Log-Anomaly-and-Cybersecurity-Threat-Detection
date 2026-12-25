"""Zero-dependency ANSI colored CLI presentation helpers (Part 4)."""

from __future__ import annotations

import os
import sys
from typing import Mapping, Sequence, TextIO

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
CYAN = "\033[36m"
BRIGHT_RED = "\033[91m"
BRIGHT_CYAN = "\033[96m"
WHITE_ON_RED = "\033[1;37;41m"

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": f"{BOLD}{RED}",
    "HIGH": BRIGHT_RED,
    "MEDIUM": YELLOW,
    "LOW": GREEN,
}

PRIORITY_COLORS: dict[str, str] = {
    "P1": WHITE_ON_RED,
    "P2": f"{BOLD}{BRIGHT_RED}",
    "P3": YELLOW,
    "P4": f"{DIM}{CYAN}",
}

_VT_ENABLED = False


def enable_windows_ansi() -> bool:
    """Enable ANSI VT100 escape processing on Windows consoles when supported."""
    global _VT_ENABLED
    if _VT_ENABLED:
        return True
    if os.name != "nt":
        _VT_ENABLED = True
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
            _VT_ENABLED = True
            return True
    except Exception:
        return False
    return False


def supports_color(stream: TextIO | None = None, no_color: bool = False) -> bool:
    """Return True if ANSI color output should be used for ``stream``."""
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    target = stream if stream is not None else sys.stdout
    isatty = getattr(target, "isatty", None)
    if not callable(isatty) or not isatty():
        return False
    if os.name == "nt":
        return enable_windows_ansi()
    return True


def _paint(text: str, color: str, use_color: bool) -> str:
    if not use_color or not color:
        return text
    return f"{color}{text}{RESET}"


def severity_badge(label: str, use_color: bool = True) -> str:
    """Render a padded, color-coded severity badge."""
    normalized = str(label).upper()
    padded = f"[{normalized:<8}]"
    return _paint(padded, SEVERITY_COLORS.get(normalized, ""), use_color)


def priority_badge(label: str, use_color: bool = True) -> str:
    """Render a color-coded priority badge (P1-P4)."""
    normalized = str(label).upper()
    padded = f"[{normalized}]"
    return _paint(padded, PRIORITY_COLORS.get(normalized, ""), use_color)


def risk_bar(score: float, width: int = 10, use_color: bool = True) -> str:
    """Render a compact horizontal risk bar colored by score tier."""
    clamped = max(0.0, min(100.0, float(score)))
    filled = int(round((clamped / 100.0) * width))
    bar = "#" * filled + "-" * (width - filled)
    if clamped >= 80.0:
        color = f"{BOLD}{RED}"
    elif clamped >= 60.0:
        color = BRIGHT_RED
    elif clamped >= 35.0:
        color = YELLOW
    else:
        color = GREEN
    return f"{_paint(bar, color, use_color)} {clamped:5.1f}"


def format_banner(title: str, use_color: bool = True) -> str:
    """Render a clean section banner."""
    return _paint(f"=== {title} ===", f"{BOLD}{BRIGHT_CYAN}", use_color)


def format_incident_line(incident: Mapping[str, object], use_color: bool = True) -> str:
    """Render one compact incident line suitable for live stream alerts."""
    prio = str(incident.get("priority", "P4"))
    sev = str(incident.get("severity", "LOW"))
    base_sev = str(incident.get("base_severity", sev))
    ip = str(incident.get("ip_address", "?"))
    attack = str(incident.get("attack_type", "UNKNOWN"))
    p_score = float(incident.get("priority_score", incident.get("risk_score", 0.0)))
    r_score = float(incident.get("risk_score", 0.0))
    z_score = float(incident.get("z_score", 0.0))
    rel_pct = float(incident.get("relative_percentile", 0.0))
    detected_at = str(incident.get("detected_at", ""))

    ts_part = f"{detected_at} " if detected_at else ""
    return (
        f"{ts_part}{priority_badge(prio, use_color)} {severity_badge(sev, use_color)} "
        f"{ip:<15} {attack:<13} {risk_bar(p_score, width=10, use_color=use_color)} "
        f"(risk={r_score:5.1f}, base={base_sev}, z={z_score:+.2f}, rel={rel_pct:4.1f}%)"
    )


def format_incident_table(incidents: Sequence[Mapping[str, object]], use_color: bool = True) -> str:
    """Render an aligned table of prioritized incidents."""
    if not incidents:
        return _paint("  (no incidents)", DIM, use_color)

    lines = [
        _paint(
            f"{'PRIO':<4} {'SEVERITY':<10} {'IP ADDRESS':<15} {'ATTACK TYPE':<13} "
            f"{'PRIORITY SCORE':<16} {'RISK':>6} {'Z':>6} {'REL%':>6}  {'DETECTED AT'}",
            BOLD,
            use_color,
        )
    ]
    for inc in incidents:
        prio = str(inc.get("priority", "P4"))
        sev = str(inc.get("severity", "LOW"))
        ip = str(inc.get("ip_address", "?"))
        attack = str(inc.get("attack_type", "UNKNOWN"))
        p_score = float(inc.get("priority_score", inc.get("risk_score", 0.0)))
        r_score = float(inc.get("risk_score", 0.0))
        z_score = float(inc.get("z_score", 0.0))
        rel_pct = float(inc.get("relative_percentile", 0.0))
        detected_at = str(inc.get("detected_at", ""))
        lines.append(
            f"{priority_badge(prio, use_color)} {severity_badge(sev, use_color)} "
            f"{ip:<15} {attack:<13} {risk_bar(p_score, width=10, use_color=use_color)} "
            f"{r_score:6.1f} {z_score:+6.2f} {rel_pct:5.1f}%  {detected_at}"
        )
    return "\n".join(lines)


def format_counts_strip(label: str, counts: Mapping[str, int], use_color: bool = True) -> str:
    """Render a compact summary strip of severity or priority counts."""
    if not counts:
        return f"{label}: none"
    parts = []
    for key, val in counts.items():
        if key in SEVERITY_COLORS:
            parts.append(f"{_paint(key, SEVERITY_COLORS[key], use_color)}={val}")
        elif key in PRIORITY_COLORS:
            parts.append(f"{_paint(key, PRIORITY_COLORS[key], use_color)}={val}")
        else:
            parts.append(f"{key}={val}")
    return f"{label}: " + "  ".join(parts)


def format_live_status(snapshot: Mapping[str, object], use_color: bool = True) -> str:
    """Render a single-line live ticking status counter for ``stream``."""
    elapsed = int(float(snapshot.get("elapsed", 0.0)))
    mins, secs = divmod(elapsed, 60)
    parsed = int(snapshot.get("parsed_lines", 0))
    malformed = int(snapshot.get("malformed_lines", 0))
    windows = int(snapshot.get("windows_processed", 0))
    alerts = int(snapshot.get("incidents_saved", 0))
    rate = float(snapshot.get("rate", 0.0))
    prio_counts = snapshot.get("priority_counts") or {}
    prio_str = " ".join(
        f"{_paint(k, PRIORITY_COLORS.get(k, ''), use_color)}={v}"
        for k, v in sorted(prio_counts.items())
    )
    prio_part = f" ({prio_str})" if prio_str else ""
    tag = _paint(f"[LIVE {mins:02d}:{secs:02d}]", f"{BOLD}{BRIGHT_CYAN}", use_color)
    return (
        f"{tag} lines={parsed} | bad={malformed} | win={windows} "
        f"| alerts={alerts}{prio_part} | {rate:4.1f}/s"
    )


def format_log_feed_line(entry: object, use_color: bool = True) -> str:
    """Render a dimmed incoming log line for ``stream --show-logs``."""
    ts = entry.timestamp.strftime("%H:%M:%S")
    raw = f"  {ts}  {entry.ip:<15} :{entry.port:<4} {entry.method:<4} {entry.path:<14} {entry.status}"
    return _paint(raw, DIM, use_color)
