"""Unit tests for WIT-58 FEATURES artifact retention during analysis completion."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from typing import Any
from unittest.mock import patch

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.main import FeaturesArtifactRequest, _require_internal_access
from app.services.explanation_contract import validator
from app.services.features_artifact import retain_features_artifact
from app.services.predictor import CatBoostPredictor
from app.services.preprocessing import FeatureSchemaContract
from fastapi import HTTPException
from pydantic import ValidationError
from app.services.schemas import (
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    WITNESS_CAUSAL_WINDOW_FEATURES,
    WITNESS_STRUCTURAL_SCAN_FEATURES,
    WITNESS_TCP_TRANSPORT_FEATURES,
)


class FeaturesArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.artifact_dir = (
            ENGINE_ROOT / "training" / "artifacts" / "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
        ).resolve()
        manifest_path = cls.artifact_dir / "manifest.json"
        manifest_bytes = manifest_path.read_bytes()
        cls.manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        manifest_raw = json.loads(manifest_bytes.decode("utf-8"))

        cls.predictor = CatBoostPredictor()
        manifest = cls.predictor.load_from_manifest(
            manifest_path,
            trusted_dir=cls.artifact_dir,
            expected_model_version=str(manifest_raw["model_version"]),
            expected_manifest_sha256=cls.manifest_sha,
        )
        assert cls.predictor.manifest is not None
        ordered = (
            CIC_UNSW_NB15_FEATURE_COLUMNS
            + WITNESS_STRUCTURAL_SCAN_FEATURES
            + WITNESS_TCP_TRANSPORT_FEATURES
            + WITNESS_CAUSAL_WINDOW_FEATURES
        )
        excluded = tuple(c for c in ordered if c not in set(manifest.feature_schema))
        cls.contract = FeatureSchemaContract(
            schema_version=manifest.feature_schema_version or manifest.model_version,
            feature_columns=manifest.feature_schema,
            excluded_columns=excluded,
            strict_column_order=True,
            non_finite_policy="IMPUTE_WITH_ARTIFACT",
            preprocessing_version=manifest.preprocessing_version or "median-imputer-v1",
        )
        cls.profiles_envelope = json.loads(
            (cls.artifact_dir / "xai_explanation_profiles.json").read_text(encoding="utf-8")
        )
        cls.profiles_data = cls.profiles_envelope["models"][0]
        cls.catalog_path = cls.artifact_dir / "xai_feature_catalog.json"
        cls.pipeline_revision = cls.profiles_data["provenance"]["pipelineRevision"]
        cls.analysis_id = "11111111-1111-4111-8111-111111111111"
        cls.features = {
            name: 1.0 if name == "Total Fwd Packet" else 0.0
            for name in manifest.feature_schema
        }

    def retain(
        self,
        *,
        profiles: dict[str, Any] | None = None,
        expected_profiles_sha256: str | None = None,
        model_version: str | None = None,
        features: dict[str, float] | None = None,
    ) -> tuple[dict[str, Any], bytes | None]:
        with tempfile.TemporaryDirectory() as tmp:
            profiles_path = Path(tmp) / "profiles.json"
            profiles_bytes = (
                json.dumps(
                    profiles if profiles is not None else self.profiles_envelope,
                    indent=2,
                )
                + "\n"
            ).encode("utf-8")
            profiles_path.write_bytes(profiles_bytes)
            env = {
                "WITNESS_TRUSTED_MODEL_DIR": str(self.artifact_dir.parent),
                "WITNESS_EXPECTED_MANIFEST_SHA256": self.manifest_sha,
                "WITNESS_EXPLANATION_PROFILES_PATH": str(profiles_path),
                "WITNESS_EXPLANATION_PROFILES_SHA256": (
                    expected_profiles_sha256
                    if expected_profiles_sha256 is not None
                    else hashlib.sha256(profiles_bytes).hexdigest()
                ),
                "WITNESS_EXPLANATION_CATALOG_PATH": str(self.catalog_path),
                "WITNESS_EXPLANATION_PIPELINE_REVISION": self.pipeline_revision,
            }
            with patch.dict(os.environ, env, clear=False):
                result = retain_features_artifact(
                    analysis_id=self.analysis_id,
                    model_version_id=self.profiles_data["modelVersionId"],
                    model_version=(
                        model_version
                        if model_version is not None
                        else self.predictor.manifest.model_version
                    ),
                    observations=[{
                        "observation_id": "flow-000000",
                        "flow_index": 0,
                        "prediction_id": "42",
                        "predicted_class": "MALICIOUS",
                        "canonical_label": "MALICIOUS",
                        "malicious_probability": 0.91,
                        "confidence": 0.91,
                        "features": features if features is not None else self.features,
                    }],
                    predictor=self.predictor,
                    contract=self.contract,
                    results_root=Path(tmp) / "results",
                )
            saved_bytes = None
            if result["retained"]:
                saved_bytes = (
                    Path(tmp) / "results" / result["storageKey"]
                ).read_bytes()
            return result, saved_bytes

    def test_retains_valid_wit58_features_artifact_for_approved_v1_2_model(self) -> None:
        result, saved_bytes = self.retain()
        self.assertTrue(result["retained"], result)
        self.assertEqual(result["storageKey"], f"{self.analysis_id}/features.json")
        self.assertIsNotNone(saved_bytes)
        assert saved_bytes is not None
        self.assertEqual(len(saved_bytes), result["sizeBytes"])
        self.assertEqual(hashlib.sha256(saved_bytes).hexdigest(), result["sha256"])
        parsed = json.loads(saved_bytes.decode("utf-8"))
        self.assertEqual(parsed["contractVersion"], "1.0.0")
        self.assertEqual(len(parsed["observations"]), 1)
        self.assertTrue(validator("InternalRequest").is_valid(parsed["observations"][0]))

    def test_rejects_wrong_model_version(self) -> None:
        result, _ = self.retain(model_version="WITNESS-CatBoost-CIC-UNSW-NB15-v9.9.9")
        self.assertFalse(result["retained"])
        self.assertEqual(result["reason"], "MODEL_VERSION_MISMATCH")

    def test_rejects_incompatible_feature_schema(self) -> None:
        profiles = copy.deepcopy(self.profiles_envelope)
        profiles["models"][0]["featureSchemaVersion"] = "wrong-schema"
        result, _ = self.retain(profiles=profiles)
        self.assertFalse(result["retained"])
        self.assertEqual(result["reason"], "PROFILE_INCOMPATIBLE")

    def test_rejects_missing_or_extra_observation_features(self) -> None:
        missing = dict(self.features)
        missing.pop(next(iter(missing)))
        result, _ = self.retain(features=missing)
        self.assertFalse(result["retained"])
        self.assertEqual(result["reason"], "FEATURE_SCHEMA_INCOMPATIBLE")

        extra = dict(self.features, unexpected=1.0)
        result, _ = self.retain(features=extra)
        self.assertFalse(result["retained"])
        self.assertEqual(result["reason"], "FEATURE_SCHEMA_INCOMPATIBLE")

        profiles = copy.deepcopy(self.profiles_envelope)
        features = profiles["models"][0]["features"]
        features[0], features[1] = features[1], features[0]
        result, _ = self.retain(profiles=profiles)
        self.assertFalse(result["retained"])
        self.assertEqual(result["reason"], "PROFILE_INCOMPATIBLE")

    def test_rejects_incompatible_preprocessing_and_extraction_profiles(self) -> None:
        for key in ("preprocessingVersion", "extractorName", "extractorVersion"):
            with self.subTest(provenance_field=key):
                profiles = copy.deepcopy(self.profiles_envelope)
                profiles["models"][0]["provenance"][key] = "incompatible"
                result, _ = self.retain(profiles=profiles)
                self.assertFalse(result["retained"])
                self.assertEqual(result["reason"], "PROFILE_INCOMPATIBLE")

    def test_rejects_profiles_hash_mismatch(self) -> None:
        result, _ = self.retain(expected_profiles_sha256="0" * 64)
        self.assertFalse(result["retained"])
        self.assertEqual(result["reason"], "PROFILE_INCOMPATIBLE")

    def test_provisioned_profile_calibration_method_matches_model_registration(self) -> None:
        artifact_dir = (
            ENGINE_ROOT / "training" / "artifacts" / "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
        ).resolve()
        manifest_raw = json.loads((artifact_dir / "manifest.json").read_text(encoding="utf-8"))
        profile = json.loads((artifact_dir / "xai_explanation_profiles.json").read_text(encoding="utf-8"))["models"][0]
        expected_calibration = (
            manifest_raw.get("calibration_method")
            or manifest_raw.get("calibration_metrics", {}).get("method")
            or "none"
        )
        self.assertEqual(profile["extractorConfig"]["calibration_method"], expected_calibration)
        self.assertEqual(profile["extractorConfig"]["calibration_method"], "none")
        self.assertEqual(profile["extractorConfig"], {
            "profile": "witness_v1_2",
            "timing_units": "microseconds",
            "packet_length": "l4_payload_bytes",
            "header_length": "l4_transport_bytes",
            "target_mode": "binary",
            "feature_schema_version": "witness-scan-no-win-58-v1",
            "calibration_method": "none",
        })
        self.assertEqual(profile["decisionThreshold"], manifest_raw["decision_threshold"])
        self.assertEqual([item["name"] for item in profile["features"]], manifest_raw["feature_schema"])

    def test_skips_gracefully_when_xai_provisioning_is_unconfigured(self) -> None:
        predictor = CatBoostPredictor()
        contract = FeatureSchemaContract(
            schema_version="v1",
            feature_columns=("Flow Duration",),
            excluded_columns=(),
            strict_column_order=True,
            non_finite_policy="REJECT",
            preprocessing_version="v1",
        )
        with patch.dict(os.environ, {"WITNESS_EXPLANATION_PROFILES_PATH": ""}, clear=False):
            result = retain_features_artifact(
                analysis_id="11111111-1111-4111-8111-111111111111",
                model_version_id="22222222-2222-4222-8222-222222222222",
                model_version="v1",
                observations=[],
                predictor=predictor,
                contract=contract,
            )
        self.assertFalse(result["retained"])
        self.assertEqual(result["reason"], "XAI_UNCONFIGURED")

    def test_features_request_rejects_unknown_properties_at_each_level(self) -> None:
        request = {
            "analysisId": self.analysis_id,
            "modelVersionId": self.profiles_data["modelVersionId"],
            "modelVersion": self.predictor.manifest.model_version,
            "observations": [{
                "observationId": "flow-000000",
                "flowIndex": 0,
                "predictionId": "42",
                "predictedClass": "MALICIOUS",
                "canonicalLabel": "MALICIOUS",
                "maliciousProbability": 0.91,
                "features": self.features,
            }],
        }
        FeaturesArtifactRequest.model_validate(request)

        with self.assertRaises(ValidationError):
            FeaturesArtifactRequest.model_validate({**request, "unexpected": True})

        observation = dict(request["observations"][0], unexpected=True)
        with self.assertRaises(ValidationError):
            FeaturesArtifactRequest.model_validate({**request, "observations": [observation]})

    def test_internal_features_route_authentication_requires_configured_bearer(self) -> None:
        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": "test-token"}, clear=False):
            self.assertIsNone(_require_internal_access("Bearer test-token"))
            for header in (None, "Basic test-token", "Bearer wrong-token"):
                with self.subTest(header=header):
                    with self.assertRaises(HTTPException) as error:
                        _require_internal_access(header)
                    self.assertEqual(error.exception.status_code, 401)

        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": ""}, clear=False):
            with self.assertRaises(HTTPException) as error:
                _require_internal_access("Bearer test-token")
            self.assertEqual(error.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
