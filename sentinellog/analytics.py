# 2D vectorized numpy
import csv
from dataclasses import dataclass
from pathlib import Path
import numpy as np
from sentinellog.exceptions import (
    InvalidCSVMatrixError,
    InvalidThresholdError,
    MissingColumnError,
)

FEATURE_COLUMNS = (
    "total_requests",
    "err_4xx",
    "err_5xx",
    "unique_ports",
    "avg_latency_ms",
    "bytes_transferred",
)
DEFAULT_WEIGHTS = np.array([0.10, 0.30, 0.25, 0.20, 0.10, 0.05],dtype=np.float64)

@dataclass
class MetricsMatrix:
    ips: list
    windows: list
    matrix: object

def load_metrics_file(csv_path):
    csv_path = Path(csv_path)
    if not csv_path.exists():
        raise FileNotFoundError("Metrics csv file not found")
    with open(csv_path,"r") as fh:
        reader=csv.DictReader(fh)
        if reader.fieldnames is None:
            raise InvalidCSVMatrixError("CSV file is empty (or does not have headers)")
        fieldnames = set(reader.fieldnames)
        required = {"ip_address", "window_start"} | set(FEATURE_COLUMNS)
        missing = sorted(required - fieldnames)
        if missing:
            raise MissingColumnError("Missing required CSV columns: %s" % ", ".join(missing))
        ips = []
        windows = []
        rows = []
        row_idx = 2
        for row in reader:
            try:
                numeric_row = [float(row[col]) for col in FEATURE_COLUMNS]
            except (TypeError, ValueError) as exc:
                raise InvalidCSVMatrixError("Non-numeric metric value at %s:%d" % (csv_path, row_idx)) from exc
            if not all(np.isfinite(numeric_row)):
                raise InvalidCSVMatrixError("Non-finite metric value at %s:%d" % (csv_path, row_idx))

            ips.append((row.get("ip_address") or "").strip())
            windows.append((row.get("window_start") or "").strip())
            rows.append(numeric_row)
            row_idx += 1

    if not rows:
        raise InvalidCSVMatrixError("No data rows found in %s" % csv_path)

    matrix = np.asarray(rows, dtype=np.float64)
    if matrix.ndim != 2 or matrix.shape[1] != len(FEATURE_COLUMNS):
        raise InvalidCSVMatrixError("Expected 2D matrix with %d columns" % len(FEATURE_COLUMNS))
    return MetricsMatrix(ips, windows, matrix)

def compute_zscores(matrix):
    if matrix.ndim != 2 or matrix.size == 0:
        raise InvalidCSVMatrixError("Matrix must be a non-empty 2D NumPy array")

    mean = matrix.mean(axis=0)
    std = matrix.std(axis=0)
    safe_std = np.where(std < 1e-9, 1.0, std)
    z_scores = (matrix - mean) / safe_std
    return z_scores, mean, safe_std


def score_matrix(matrix, weights=None, percentile=95.0):
    """Compute vectorized risk scores, correlation matrix, and top-percentile mask."""
    if weights is None:
        weights = DEFAULT_WEIGHTS

    if not (0.0 <= percentile <= 100.0):
        raise InvalidThresholdError("percentile must be between 0 and 100.")

    w = np.asarray(weights, dtype=np.float64)
    if w.shape != (matrix.shape[1],):
        raise InvalidCSVMatrixError(
            "Weights shape %s does not match feature count %d."% (w.shape, matrix.shape[1]))

    z_scores, _, _ = compute_zscores(matrix)
    raw_risk = np.abs(z_scores)@w

    max_val = float(raw_risk.max()) if raw_risk.size else 0.0
    if max_val > 0:
        risk_scores = (raw_risk / max_val) * 100.0
    else:
        risk_scores = raw_risk.copy()

    cutoff = float(np.percentile(risk_scores, percentile))
    outlier_mask = risk_scores >= cutoff

    if matrix.shape[0] >= 2:
        corr = np.corrcoef(matrix, rowvar=False)
        corr = np.nan_to_num(corr, nan=0.0)
    else:
        corr = np.eye(matrix.shape[1], dtype=np.float64)

    return {
        "z_scores": z_scores,
        "risk_scores": risk_scores,
        "outlier_mask": outlier_mask,
        "correlation_matrix": corr,
    }