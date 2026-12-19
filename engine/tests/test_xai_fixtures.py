"""Integrity, schema, and XAI-readiness tests for WIT-57 reference fixtures."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import tempfile
import unittest

from catboost import CatBoostClassifier
import pandas as pd

from app.services.explainer import ShapTreeExplainerService
from app.services.predictor import CatBoostPredictor, ObservationInput
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor
from app.services.schemas import (
    FEATURE_SCHEMA_VERSION_SCAN_NO_WIN_58,
    WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS,
)

ENGINE_ROOT = Path(__file__).resolve().parents[1]
XAI_DIR = ENGINE_ROOT / "tests" / "fixtures" / "xai"
REGISTERED_MANIFEST = (
    ENGINE_ROOT / "training" / "artifacts" / "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0" / "manifest.json"
)


def _canonical_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


class XaiReferenceFixturesTests(unittest.TestCase):
    def test_manifest_ids_labels_checksums_and_schema_ordering(self) -> None:
        manifest_path = XAI_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file(), "XAI fixture manifest.json missing.")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        self.assertEqual(manifest["fixture_version"], "witness-xai-fixtures-v1.0.0")
        self.assertEqual(manifest["feature_schema_version"], FEATURE_SCHEMA_VERSION_SCAN_NO_WIN_58)
        self.assertEqual(tuple(manifest["feature_order"]), WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS)
        self.assertEqual(manifest["feature_count"], len(WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS))
        self.assertEqual(manifest["provenance"], "SYNTHETIC_FIXTURE_ONLY")
        self.assertFalse(manifest["is_production_model_data"])

        fixtures = manifest["fixtures"]
        self.assertGreaterEqual(len(fixtures), 2)

        seen_ids: set[str] = set()
        label_counts = {"normal": 0, "suspicious": 0}
        for entry in fixtures:
            obs_id = entry["observation_id"]
            self.assertNotIn(obs_id, seen_ids)
            seen_ids.add(obs_id)

            fixture_path = XAI_DIR / entry["path"]
            self.assertTrue(fixture_path.is_file(), f"Missing fixture {fixture_path}")
            self.assertEqual(_canonical_sha256(fixture_path), entry["sha256"])

            payload = json.loads(fixture_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["observation_id"], obs_id)
            self.assertEqual(payload["fixture_label"], entry["fixture_label"])
            self.assertEqual(payload["canonical_label"], entry["canonical_label"])
            self.assertEqual(payload["feature_schema_version"], FEATURE_SCHEMA_VERSION_SCAN_NO_WIN_58)
            self.assertEqual(payload["provenance"]["type"], "SYNTHETIC_FIXTURE_ONLY")
            self.assertFalse(payload["provenance"]["contains_real_traffic"])
            self.assertFalse(payload["reference_model_distinction"]["is_production_model_data"])

            self.assertEqual(tuple(payload["feature_order"]), WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS)
            features = payload["features"]
            self.assertEqual(tuple(features.keys()), WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS)
            for fname, fval in features.items():
                self.assertNotIsInstance(fval, bool, f"Boolean feature disallowed: {fname}")
                self.assertIsInstance(fval, (int, float), f"Non-numeric feature {fname}")
                self.assertTrue(math.isfinite(float(fval)), f"Non-finite feature {fname}")

            label_counts[entry["fixture_label"]] += 1

        self.assertGreaterEqual(label_counts["normal"], 1)
        self.assertGreaterEqual(label_counts["suspicious"], 1)

        bg_info = manifest["background_reference"]
        bg_path = XAI_DIR / bg_info["path"]
        self.assertTrue(bg_path.is_file())
        self.assertEqual(_canonical_sha256(bg_path), bg_info["sha256"])
        bg_df = pd.read_csv(bg_path)
        self.assertEqual(len(bg_df), bg_info["row_count"])
        self.assertEqual(set(bg_df["canonical_label"]), {"BENIGN", "MALICIOUS"})

    def test_fixtures_pass_preprocessor_and_shap_helper_with_explicit_fixture_test_model(self) -> None:
        manifest = json.loads((XAI_DIR / "manifest.json").read_text(encoding="utf-8"))
        bg_df = pd.read_csv(XAI_DIR / manifest["background_reference"]["path"])

        contract = FeatureSchemaContract(
            schema_version=FEATURE_SCHEMA_VERSION_SCAN_NO_WIN_58,
            feature_columns=WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS,
            observation_id_column="observation_id",
            metadata_columns=("src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp", "fixture_label", "canonical_label"),
            strict_column_order=True,
            non_finite_policy="REJECT",
            preprocessing_version="xai-fixture-test-v1",
        )
        preprocessor = FlowPreprocessor(contract)
        prepared_bg = preprocessor.prepare_dataframe(bg_df, expected_flow_count=len(bg_df))
        self.assertEqual(prepared_bg.features.shape, (len(bg_df), 58))

        # Train an explicitly isolated synthetic test model (never production) to verify SHAP contract mechanics.
        fixture_test_model = CatBoostClassifier(
            iterations=20, depth=3, verbose=0, random_seed=7, allow_writing_files=False
        )
        y_bg = ["BENIGN" if lbl == "BENIGN" else "ATTACK" for lbl in bg_df["canonical_label"]]
        fixture_test_model.fit(prepared_bg.features, y_bg)
        explainer = ShapTreeExplainerService(
            fixture_test_model,
            WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS,
            benign_labels=("BENIGN",),
        )

        for entry in manifest["fixtures"]:
            payload = json.loads((XAI_DIR / entry["path"]).read_text(encoding="utf-8"))
            row_df = pd.DataFrame([payload["features"]], columns=list(WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS))
            target = "BENIGN" if payload["canonical_label"] == "BENIGN" else "MALICIOUS"
            explanation = explainer.explain_row(row_df, row_index=0, explained_label=target)
            self.assertTrue(explanation.is_complete)
            self.assertEqual(len(explanation.contributions), 58)
            self.assertAlmostEqual(
                explanation.base_value + sum(explanation.contributions.values()),
                explanation.model_output,
                places=5,
            )

    def test_fixtures_align_with_registered_v1_2_0_model_when_available(self) -> None:
        if not REGISTERED_MANIFEST.is_file():
            self.skipTest("Registered v1.2.0 manifest is unavailable.")

        manifest_bytes = REGISTERED_MANIFEST.read_bytes()
        predictor = CatBoostPredictor()
        model_manifest = predictor.load_from_manifest(
            REGISTERED_MANIFEST,
            trusted_dir=REGISTERED_MANIFEST.parent,
            expected_model_version="WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
            expected_manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        )
        contract = FeatureSchemaContract(
            schema_version=model_manifest.feature_schema_version or model_manifest.model_version,
            feature_columns=model_manifest.feature_schema,
            strict_column_order=True,
            non_finite_policy="IMPUTE_WITH_ARTIFACT",
            preprocessing_version=model_manifest.preprocessing_version or "median-imputer-v1",
        )
        preprocessor = FlowPreprocessor.from_artifact_file(
            contract,
            model_manifest.preprocessing_artifact_path,
            expected_sha256=model_manifest.preprocessing_sha256,
        )

        xai_manifest = json.loads((XAI_DIR / "manifest.json").read_text(encoding="utf-8"))
        observations = []
        expected_labels = []
        rows = []
        for idx, entry in enumerate(xai_manifest["fixtures"]):
            payload = json.loads((XAI_DIR / entry["path"]).read_text(encoding="utf-8"))
            rows.append(payload["features"])
            meta = payload["metadata"]
            expected_labels.append(payload["canonical_label"])
            observations.append(
                ObservationInput(
                    observation_id=payload["observation_id"],
                    flow_index=idx,
                    features=payload["features"],
                    source_ip=meta["src_ip"],
                    destination_ip=meta["dst_ip"],
                    source_port=meta["src_port"],
                    destination_port=meta["dst_port"],
                    protocol_number=meta["protocol"],
                    flow_started_at=meta["timestamp"],
                )
            )

        prepared = preprocessor.prepare_dataframe(pd.DataFrame(rows))
        self.assertEqual(prepared.features.shape, (len(xai_manifest["fixtures"]), 58))
        batch = predictor.predict_observations(observations, expected_model_version=model_manifest.model_version)
        self.assertTrue(batch.complete)
        self.assertEqual([p.canonical_label for p in batch.predictions], expected_labels)


if __name__ == "__main__":
    unittest.main()
