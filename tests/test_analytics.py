"""Unit tests for Part 2: NumPy CSV loader, z-scores, and anomaly scoring."""

import tempfile
import unittest
from pathlib import Path

import numpy as np

from sentinellog.analytics import (
    FEATURE_COLUMNS,
    compute_zscores,
    load_metrics_file,
    score_matrix,
)
from sentinellog.exceptions import (
    InvalidCSVMatrixError,
    InvalidThresholdError,
    MissingColumnError,
)


HEADER = "ip_address,window_start," + ",".join(FEATURE_COLUMNS)


class TestAnalytics(unittest.TestCase):
    def test_load_metrics_file_valid_and_accepts_str(self) -> None:
        csv_text = (
            f"{HEADER}\n"
            "192.168.1.10,2026-12-19 10:00:00,10,0,0,2,25.5,5000\n"
            "203.0.113.77,2026-12-19 10:01:00,40,35,0,1,22.0,12000\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "metrics.csv"
            path.write_text(csv_text, encoding="utf-8")

            metrics = load_metrics_file(str(path))
            self.assertEqual(metrics.ips, ["192.168.1.10", "203.0.113.77"])
            self.assertEqual(metrics.windows, ["2026-12-19 10:00:00", "2026-12-19 10:01:00"])
            self.assertEqual(metrics.matrix.shape, (2, 6))

    def test_load_metrics_file_missing_and_invalid_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            with self.assertRaises(FileNotFoundError):
                load_metrics_file(tmp_dir / "does_not_exist.csv")

            empty = tmp_dir / "empty.csv"
            empty.write_text("", encoding="utf-8")
            with self.assertRaises(InvalidCSVMatrixError):
                load_metrics_file(empty)

            missing_col = tmp_dir / "missing_col.csv"
            missing_col.write_text("ip_address,window_start,total_requests\n1.2.3.4,t,5\n", encoding="utf-8")
            with self.assertRaises(MissingColumnError):
                load_metrics_file(missing_col)

            header_only = tmp_dir / "header_only.csv"
            header_only.write_text(f"{HEADER}\n", encoding="utf-8")
            with self.assertRaises(InvalidCSVMatrixError):
                load_metrics_file(header_only)

            bad_num = tmp_dir / "bad_num.csv"
            bad_num.write_text(
                f"{HEADER}\n192.168.1.10,2026-12-19 10:00:00,abc,0,0,2,25.5,5000\n",
                encoding="utf-8",
            )
            with self.assertRaises(InvalidCSVMatrixError):
                load_metrics_file(bad_num)

            non_finite = tmp_dir / "non_finite.csv"
            non_finite.write_text(
                f"{HEADER}\n192.168.1.10,2026-12-19 10:00:00,inf,0,0,2,25.5,5000\n",
                encoding="utf-8",
            )
            with self.assertRaises(InvalidCSVMatrixError):
                load_metrics_file(non_finite)

    def test_compute_zscores_handles_constant_columns(self) -> None:
        matrix = np.array(
            [
                [10.0, 5.0],
                [20.0, 5.0],
                [30.0, 5.0],
            ],
            dtype=np.float64,
        )
        z, mean, safe_std = compute_zscores(matrix)
        self.assertEqual(z.shape, (3, 2))
        self.assertTrue(np.all(np.isfinite(z)))
        self.assertAlmostEqual(float(safe_std[1]), 1.0)
        self.assertAlmostEqual(float(mean[0]), 20.0)
        self.assertTrue(np.allclose(z[:, 1], 0.0))

        with self.assertRaises(InvalidCSVMatrixError):
            compute_zscores(np.array([1.0, 2.0, 3.0]))

    def test_score_matrix_ranks_outlier_and_validates_inputs(self) -> None:
        matrix = np.array(
            [
                [10.0, 0.0, 0.0, 2.0, 20.0, 2000.0],
                [11.0, 0.0, 0.0, 2.0, 22.0, 2100.0],
                [9.0, 1.0, 0.0, 2.0, 19.0, 1900.0],
                [120.0, 5.0, 80.0, 10.0, 950.0, 450000.0],
            ],
            dtype=np.float64,
        )
        result = score_matrix(matrix, percentile=75.0)
        self.assertAlmostEqual(float(result["risk_scores"][3]), 100.0)
        self.assertTrue(bool(result["outlier_mask"][3]))
        self.assertEqual(result["correlation_matrix"].shape, (6, 6))
        self.assertTrue(np.all(np.isfinite(result["correlation_matrix"])))

        single = score_matrix(matrix[:1])
        self.assertTrue(np.allclose(single["correlation_matrix"], np.eye(6)))

        with self.assertRaises(InvalidThresholdError):
            score_matrix(matrix, percentile=120.0)

        with self.assertRaises(InvalidCSVMatrixError):
            score_matrix(matrix, weights=np.array([0.5, 0.5]))


if __name__ == "__main__":
    unittest.main()
