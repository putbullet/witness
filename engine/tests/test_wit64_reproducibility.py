"""Automated reproducibility checks for WIT-64 (T30)."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from training.verify_wit64_reproducibility import APPROVED_MODEL_VERSION, verify_reproducibility

LOCAL_CORPUS_CANDIDATES: tuple[Path, ...] = (
    Path(
        r"C:\Users\soula\.gemini\antigravity\brain\1e27fd77-0615-48db-a7c6-6de3e36fd8d7"
        r"\scratch\v1_2_corpus\corpus_v1_2_scan58_clean.csv"
    ),
)


def _resolve_local_corpus() -> Path | None:
    env_path = os.environ.get("WITNESS_V1_2_CORPUS_CSV", "").strip()
    if env_path:
        candidate = Path(env_path)
        if candidate.is_file():
            return candidate
    for candidate in LOCAL_CORPUS_CANDIDATES:
        if candidate.is_file():
            return candidate
    return None


class Wit64ReproducibilityTests(unittest.TestCase):
    """Verify frozen v1.2.0 artifact reports, PostgreSQL view formulas, and held-out split."""

    def test_published_artifacts_and_sql_view_math_reconcile(self) -> None:
        report = verify_reproducibility(corpus_csv=None)
        self.assertEqual(report["model_version"], APPROVED_MODEL_VERSION)
        self.assertFalse(report["corpus_verified"])

        checks = report["artifact_consistency"]["checks"]
        self.assertTrue(checks["model_version_match"])
        self.assertTrue(checks["artifact_sha256_match"])
        self.assertTrue(checks["preprocessing_sha256_match"])
        self.assertTrue(checks["confusion_matrix_csv_matches_eval_report"])
        self.assertTrue(checks["classification_report_matches_eval_report"])
        self.assertTrue(all(checks["sql_checks"].values()))

        sql_view = report["sql_view_derivations"]
        self.assertTrue(sql_view["sql_counts_present"])
        for key in ("accuracy", "precision", "recall", "f1_score"):
            self.assertTrue(sql_view[key]["within_tolerance"], f"SQL view mismatch for {key}")

    def test_reproduces_official_test_and_validation_with_evaluate_classifier(self) -> None:
        corpus_path = _resolve_local_corpus()
        if corpus_path is None:
            self.skipTest(
                "Untracked corpus_v1_2_scan58_clean.csv not present locally; "
                "set WITNESS_V1_2_CORPUS_CSV to reproduce full 28,823-flow test metrics."
            )

        report = verify_reproducibility(corpus_csv=corpus_path)
        self.assertTrue(report["corpus_verified"])

        for partition_name, expected_rows in (("test", 28823), ("validation", 40338)):
            part = report["reproduced_partitions"][partition_name]
            self.assertEqual(part["rows"], expected_rows)
            self.assertEqual(part["positive_class"], "ATTACK")
            self.assertTrue(part["confusion_matrix_labels_match"])
            self.assertTrue(part["confusion_matrix_match"])
            self.assertTrue(part["all_within_tolerance"])


if __name__ == "__main__":
    unittest.main()
