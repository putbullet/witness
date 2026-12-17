"""Unit tests verifying the WIT-46 reproducible training & evaluation scaffold."""

from __future__ import annotations

import json
import hashlib
from pathlib import Path
import tempfile
import unittest

import numpy as np
import pandas as pd

from training.sample import generate_deterministic_sample
from app.services.predictor import CatBoostPredictor
from training.train import (
    TrainingConfig,
    TrainingConfigurationError,
    compute_feature_hash_groups,
    load_training_dataframe,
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
            predictor = CatBoostPredictor()
            loaded = predictor.load_from_manifest(
                version_dir / "manifest.json",
                trusted_dir=out_dir,
                expected_model_version="scaffold-test-v1",
                expected_manifest_sha256=hashlib.sha256((version_dir / "manifest.json").read_bytes()).hexdigest(),
            )
            self.assertTrue(predictor.is_ready)
            self.assertEqual(loaded.feature_schema, config.feature_columns)

    def test_split_csv_alignment_feature_hash_groups_binary_mode_and_deterministic_sample(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            data_csv = tmp_path / "Data.csv"
            label_csv = tmp_path / "Label.csv"
            readme_txt = tmp_path / "Readme.txt"

            # Build synthetic split files with deliberate duplicate rows and multiple classes.
            rows = []
            labels = []
            for idx in range(30):
                cls = 0 if idx < 18 else (3 if idx < 24 else 4)
                # Force repeated identical rows inside each class to test feature-hash grouping.
                bucket = idx % 6
                rows.append(
                    {
                        "Flow Duration": float(1000 * (bucket + 1) if cls == 0 else 50 * (bucket + 1)),
                        "Total Fwd Packet": float(2 + bucket if cls == 0 else 40 + bucket),
                        "Flow Bytes/s": float(100 + bucket if cls == 0 else 8000 + bucket * 10),
                    }
                )
                labels.append({"Label": cls})

            pd.DataFrame(rows).to_csv(data_csv, index=False)
            pd.DataFrame(labels).to_csv(label_csv, index=False)
            readme_txt.write_text("Benign\t\t0\nDoS\t\t3\nExploits\t4\n", encoding="utf-8")

            # Verify deterministic local sampler produces identical SHA-256 outputs.
            sample_a = tmp_path / "sample_a"
            sample_b = tmp_path / "sample_b"
            m_a = json.loads(
                generate_deterministic_sample(data_csv, label_csv, sample_a, sample_size=15, seed=42).read_text(
                    encoding="utf-8"
                )
            )
            m_b = json.loads(
                generate_deterministic_sample(data_csv, label_csv, sample_b, sample_size=15, seed=42).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(m_a["data_sha256"], m_b["data_sha256"])
            self.assertEqual(m_a["label_sha256"], m_b["label_sha256"])

            # Verify binary target mode + feature_hash_group splitting prevents duplicate leakage.
            cfg = TrainingConfig(
                status="READY_FOR_TRAINING",
                model_version="binary-smoke-v1",
                dataset_name="synthetic-cic-unsw",
                dataset_version="1.0",
                source_path=data_csv,
                label_path=label_csv,
                readme_path=readme_txt,
                output_dir=tmp_path / "out",
                feature_columns=("Flow Duration", "Total Fwd Packet", "Flow Bytes/s"),
                label_column="Label",
                split_strategy="feature_hash_group",
                target_mode="binary",
                benign_labels=("Benign",),
                iterations=15,
                early_stopping_rounds=5,
            )
            loaded_df, mapping = load_training_dataframe(cfg)
            self.assertEqual(mapping["3"], "DoS")
            self.assertEqual(len(loaded_df), 30)

            train_df, val_df, test_df, strategy = split_leakage_free(
                loaded_df,
                label_column="Label",
                group_column=None,
                feature_columns=cfg.feature_columns,
                split_strategy="feature_hash_group",
                test_size=0.2,
                validation_size=0.2,
                random_seed=42,
            )
            self.assertEqual(strategy, "feature_hash_group_split")
            train_hashes = set(compute_feature_hash_groups(train_df, cfg.feature_columns))
            val_hashes = set(compute_feature_hash_groups(val_df, cfg.feature_columns))
            test_hashes = set(compute_feature_hash_groups(test_df, cfg.feature_columns))
            self.assertTrue(train_hashes.isdisjoint(val_hashes))
            self.assertTrue(train_hashes.isdisjoint(test_hashes))
            self.assertTrue(val_hashes.isdisjoint(test_hashes))

            manifest, report = run_training_pipeline(cfg)
            self.assertEqual(manifest["target_mode"], "binary")
            self.assertEqual(set(report.per_class_metrics.keys()) & {"BENIGN", "ATTACK"}, {"BENIGN", "ATTACK"})

            # Verify mismatched row counts between Data.csv and Label.csv are rejected.
            bad_label_csv = tmp_path / "BadLabel.csv"
            pd.DataFrame(labels[:-1]).to_csv(bad_label_csv, index=False)
            bad_cfg = TrainingConfig(
                status="READY_FOR_TRAINING",
                model_version="bad-align",
                dataset_name="synthetic-cic-unsw",
                dataset_version="1.0",
                source_path=data_csv,
                label_path=bad_label_csv,
                output_dir=tmp_path / "out_bad",
                feature_columns=("Flow Duration", "Total Fwd Packet", "Flow Bytes/s"),
                label_column="Label",
            )
            with self.assertRaises(ValueError):
                load_training_dataframe(bad_cfg)

    def test_excludes_conflicting_feature_hash_groups_and_writes_structured_reports(self) -> None:
        rows = []
        for idx in range(44):
            bucket = idx % 11
            # Bucket 0 intentionally receives conflicting labels (Benign and DoS).
            if bucket == 0:
                lbl = "DoS" if (idx // 11) % 2 == 1 else "Benign"
            elif bucket <= 5:
                lbl = "Benign"
            elif bucket <= 8:
                lbl = "Exploits"
            else:
                lbl = "DoS"
            rows.append(
                {
                    "Flow Duration": float(1000 * (bucket + 1)),
                    "Total Fwd Packet": float(2 + bucket * 5),
                    "Flow Bytes/s": float(100 + bucket * 500),
                    "Label": lbl,
                }
            )
        df = pd.DataFrame(rows)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "artifacts"
            cfg = TrainingConfig(
                status="READY_FOR_TRAINING",
                model_name="WITNESS-CatBoost-Test",
                model_version="conflict-filter-v1",
                dataset_name="synthetic-conflict",
                dataset_version="1.0",
                source_path=Path(tmp) / "unused.csv",
                output_dir=out_dir,
                feature_columns=("Flow Duration", "Total Fwd Packet", "Flow Bytes/s"),
                label_column="Label",
                split_strategy="feature_hash_group",
                target_mode="multiclass",
                benign_labels=("Benign", "BENIGN"),
                exclude_conflicting_feature_hash_groups=True,
                label_mapping_overrides={"Benign": "BENIGN"},
                iterations=15,
                early_stopping_rounds=5,
            )
            manifest, report = run_training_pipeline(cfg, dataframe=df)
            self.assertEqual(manifest["model_name"], "WITNESS-CatBoost-Test")
            self.assertEqual(report.protocol["excluded_conflicting_groups"], 1)
            self.assertEqual(report.protocol["excluded_conflicting_rows"], 4)
            version_dir = out_dir / "conflict-filter-v1"
            for name in (
                "metrics.json",
                "classification_report.json",
                "confusion_matrix.csv",
                "validation_report.json",
                "training_config.json",
                "evaluation_report.json",
                "manifest.json",
            ):
                self.assertTrue((version_dir / name).is_file(), f"Missing {name}")


if __name__ == "__main__":
    unittest.main()
