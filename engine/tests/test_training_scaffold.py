"""Unit tests verifying the WIT-46 reproducible training & evaluation scaffold."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import numpy as np
import pandas as pd

from training.train import (
    TrainingConfig,
    TrainingConfigurationError,
    run_training_pipeline,
    split_leakage_free,
)


def _synthetic_grouped_dataset() -> pd.DataFrame:
    rng = np.random.default_rng(123)
    rows = []
    for group_idx in range(10):
        is_attack = group_idx % 2 == 1
        for _ in range(12):
            if is_attack:
                rows.append(
                    {
                        "capture_group": f"day-{group_idx}",
                        "flow_duration": float(rng.uniform(0.01, 0.05)),
                        "tot_fwd_pkts": float(rng.integers(40, 80)),
                        "flow_byts_s": float(rng.uniform(8000, 12000)),
                        "label": "DDoS" if group_idx < 6 else "PortScan",
                    }
                )
            else:
                rows.append(
                    {
                        "capture_group": f"day-{group_idx}",
                        "flow_duration": float(rng.uniform(0.8, 1.5)),
                        "tot_fwd_pkts": float(rng.integers(1, 5)),
                        "flow_byts_s": float(rng.uniform(50, 200)),
                        "label": "BENIGN",
                    }
                )
    return pd.DataFrame(rows)


class TrainingScaffoldTests(unittest.TestCase):
    def test_refuses_blocked_placeholder_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "blocked.json"
            cfg_path.write_text(
                json.dumps({"status": "BLOCKED_PENDING_WIT_44_AND_WIT_45"}),
                encoding="utf-8",
            )
            with self.assertRaises(TrainingConfigurationError):
                TrainingConfig.from_json_file(cfg_path)

    def test_group_split_prevents_capture_group_leakage(self) -> None:
        df = _synthetic_grouped_dataset()
        train_df, val_df, test_df, strategy = split_leakage_free(
            df,
            label_column="label",
            group_column="capture_group",
            test_size=0.2,
            validation_size=0.2,
            random_seed=42,
        )
        self.assertIn("group_shuffle_split", strategy)
        train_groups = set(train_df["capture_group"])
        val_groups = set(val_df["capture_group"])
        test_groups = set(test_df["capture_group"])
        self.assertTrue(train_groups.isdisjoint(val_groups))
        self.assertTrue(train_groups.isdisjoint(test_groups))
        self.assertTrue(val_groups.isdisjoint(test_groups))
        self.assertEqual(len(train_df) + len(val_df) + len(test_df), len(df))

    def test_reproducible_scaffold_exports_versioned_artifacts_and_evaluation(self) -> None:
        df = _synthetic_grouped_dataset()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "artifacts"
            config = TrainingConfig(
                status="READY_FOR_TRAINING",
                model_version="scaffold-test-v1",
                dataset_name="synthetic-unit-test",
                dataset_version="1.0",
                source_path=Path(tmp) / "unused.csv",
                output_dir=out_dir,
                feature_columns=("flow_duration", "tot_fwd_pkts", "flow_byts_s"),
                label_column="label",
                group_column="capture_group",
                iterations=25,
                early_stopping_rounds=10,
                limitations=("Synthetic unit test fixture only.",),
            )
            manifest_1, report_1 = run_training_pipeline(config, dataframe=df)
            manifest_2, report_2 = run_training_pipeline(config, dataframe=df)

            self.assertEqual(manifest_1["preprocessing_sha256"], manifest_2["preprocessing_sha256"])
            self.assertEqual(report_1.true_positive, report_2.true_positive)
            self.assertEqual(report_1.true_negative, report_2.true_negative)
            self.assertEqual(report_1.false_positive, report_2.false_positive)
            self.assertEqual(report_1.false_negative, report_2.false_negative)

            version_dir = out_dir / "scaffold-test-v1"
            self.assertTrue((version_dir / "scaffold-test-v1.cbm").is_file())
            self.assertTrue((version_dir / "scaffold-test-v1-preprocessor.joblib").is_file())
            self.assertTrue((version_dir / "manifest.json").is_file())
            self.assertTrue((version_dir / "evaluation_report.json").is_file())


if __name__ == "__main__":
    unittest.main()
