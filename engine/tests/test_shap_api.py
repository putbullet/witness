"""WIT-15 individual SHAP explanation unit and internal API integration tests."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from catboost import CatBoostClassifier
import numpy as np
import pandas as pd

from app import main as engine
from app.services.explainer import (
    SHAP_ABSOLUTE_TOLERANCE,
    SHAP_RELATIVE_TOLERANCE,
    ShapTreeExplainerService,
)
from app.services.explanation_contract import validator
from app.services.predictor import (
    CatBoostPredictor,
    ClassificationError,
    ModelManifest,
    ModelNotReadyError,
    ObservationInput,
)
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor

ROOT = Path(__file__).resolve().parents[1]
VERSION = "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
MODEL_DIR = ROOT / "training" / "artifacts" / VERSION
FIXTURES = ROOT / "tests" / "fixtures" / "xai"
TOKEN = "wit15-isolated-test-token"
CANONICAL_UNITS = {
    "microseconds": "microsecond",
    "count": "packet",
    "bytes": "byte",
    "ratio": "dimensionless",
    "binary {0,1}": "dimensionless",
}
UNIT_OVERRIDES = {
    "Fwd Segment Size Avg": "byte",
    "Bwd Segment Size Avg": "byte",
    "Packet Length Variance": "byte_squared",
    "Flow Bytes/s": "byte_per_second",
    "Flow Packets/s": "packet_per_second",
    "Fwd Packets/s": "packet_per_second",
    "Bwd Packets/s": "packet_per_second",
}


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, allow_nan=False), encoding="utf-8")


async def _call_explain(payload: dict | bytes, token: str = TOKEN) -> tuple[int, dict]:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    sent: list[dict] = []

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: dict) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/internal/explanations",
        "root_path": "",
        "query_string": b"",
        "headers": [
            (b"content-type", b"application/json"),
            (b"authorization", f"Bearer {token}".encode("utf-8")),
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("test", 80),
    }
    await engine.app(scope, receive, send)
    return sent[0]["status"], json.loads(b"".join(m.get("body", b"") for m in sent[1:]))


def _train_fixture_test_predictor(
    directory: Path,
    *,
    multiclass: bool = False,
    benign_first: bool = False,
) -> tuple[CatBoostPredictor, pd.DataFrame, FlowPreprocessor]:
    """Train a synthetic, test-only CatBoost model (never production) for isolated unit checks."""
    feature_cols = ("dur", "pkts", "rate")
    if multiclass:
        rows = [
            [12.0, 2.0, 10.0], [11.0, 3.0, 12.0], [13.0, 2.0, 9.0],
            [0.2, 80.0, 950.0], [0.15, 85.0, 980.0], [0.18, 82.0, 960.0],
            [0.01, 1.0, 0.0], [0.02, 1.0, 0.0], [0.01, 2.0, 5.0],
        ]
        labels = ["BENIGN", "BENIGN", "BENIGN", "DoS", "DoS", "DoS", "Scan", "Scan", "Scan"]
        label_map = {"BENIGN": "BENIGN", "DoS": "DoS", "Scan": "Scan"}
        benign = ("BENIGN",)
        target_mode: str | None = "multiclass"
    else:
        rows = [
            [12.0, 2.0, 10.0], [11.0, 3.0, 12.0], [13.0, 2.0, 9.0],
            [0.1, 55.0, 920.0], [0.2, 60.0, 960.0], [0.15, 58.0, 940.0],
        ]
        if benign_first:
            ben, atk = "0_BENIGN", "1_ATTACK"
            target_mode = None
            benign = (ben, "BENIGN")
        else:
            ben, atk = "BENIGN", "ATTACK"
            target_mode = "binary"
            benign = (ben,)
        labels = [ben, ben, ben, atk, atk, atk]
        label_map = {ben: "BENIGN", atk: "ATTACK"}

    frame = pd.DataFrame(rows, columns=list(feature_cols))
    model = CatBoostClassifier(
        iterations=25, depth=3, verbose=0, random_seed=17, allow_writing_files=False
    )
    model.fit(frame, labels)
    model_path = directory / "fixture-test.cbm"
    model.save_model(str(model_path))

    manifest_path = directory / "manifest.json"
    manifest_payload = {
        "model_version": "fixture-test-model-v1",
        "algorithm": "CATBOOST",
        "artifact_path": model_path.name,
        "artifact_sha256": _digest(model_path),
        "feature_schema": list(feature_cols),
        "feature_schema_version": "fixture-test-schema-v1",
        "benign_labels": list(benign),
        "label_mapping": label_map,
        "decision_threshold": 0.5,
    }
    if target_mode is not None:
        manifest_payload["target_mode"] = target_mode
    _write_json(manifest_path, manifest_payload)

    predictor = CatBoostPredictor()
    manifest = predictor.load_from_manifest(
        manifest_path,
        trusted_dir=directory,
        expected_model_version="fixture-test-model-v1",
        expected_manifest_sha256=_digest(manifest_path),
    )
    contract = FeatureSchemaContract(
        schema_version="fixture-test-schema-v1",
        feature_columns=manifest.feature_schema,
        strict_column_order=True,
        non_finite_policy="REJECT",
        preprocessing_version="fixture-identity-v1",
    )
    return predictor, frame, FlowPreprocessor(contract)


class ShapServiceUnitTests(unittest.TestCase):
    def test_binary_class_0_and_class_1_orientations_and_raw_additivity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Case 1: ATTACK at classes_[0], BENIGN at classes_[1] (matches v1.2.0 order).
            predictor, _, preprocessor = _train_fixture_test_predictor(root, benign_first=False)
            assert predictor.model is not None and predictor.manifest is not None
            self.assertEqual(list(predictor.model.classes_), ["ATTACK", "BENIGN"])

            service = ShapTreeExplainerService.from_predictor(predictor)
            attack_obs = ObservationInput("obs-atk", 0, {"dur": 0.12, "pkts": 57.0, "rate": 935.0})
            benign_obs = ObservationInput("obs-ben", 1, {"dur": 12.0, "pkts": 2.0, "rate": 10.0})

            exp_atk = service.explain_observation(
                predictor,
                attack_obs,
                expected_model_version="fixture-test-model-v1",
                explained_class="ATTACK",
                target_class_index=0,
                preprocessor=preprocessor,
            )
            exp_ben = service.explain_observation(
                predictor,
                benign_obs,
                expected_model_version="fixture-test-model-v1",
                explained_class="BENIGN",
                target_class_index=1,
                preprocessor=preprocessor,
            )

            raw_atk = float(np.asarray(
                predictor.model.predict(pd.DataFrame([attack_obs.features]), prediction_type="RawFormulaVal")
            ).ravel()[0])
            raw_ben = float(np.asarray(
                predictor.model.predict(pd.DataFrame([benign_obs.features]), prediction_type="RawFormulaVal")
            ).ravel()[0])

            # classes_[0] raw margin must negate CatBoost's native classes_[1] margin.
            self.assertAlmostEqual(exp_atk.model_output, -raw_atk, places=10)
            self.assertAlmostEqual(exp_ben.model_output, raw_ben, places=10)
            self.assertGreater(exp_atk.model_output, 0.0)
            self.assertGreater(exp_ben.model_output, 0.0)
            self.assertEqual(exp_atk.target_class_index, 0)
            self.assertEqual(exp_ben.target_class_index, 1)
            self.assertTrue(exp_atk.additivity_validated)
            self.assertTrue(exp_ben.additivity_validated)
            self.assertLessEqual(
                abs(exp_atk.additivity_residual),
                SHAP_ABSOLUTE_TOLERANCE + SHAP_RELATIVE_TOLERANCE * abs(exp_atk.model_output),
            )
            self.assertEqual(tuple(exp_atk.contributions.keys()), predictor.manifest.feature_schema)

            # Case 2: Reversed binary order where BENIGN is classes_[0] and ATTACK is classes_[1].
            rev_dir = root / "reversed"
            rev_dir.mkdir()
            rev_pred, _, rev_prep = _train_fixture_test_predictor(rev_dir, benign_first=True)
            assert rev_pred.model is not None
            self.assertEqual(list(rev_pred.model.classes_), ["0_BENIGN", "1_ATTACK"])
            rev_service = ShapTreeExplainerService.from_predictor(rev_pred)
            rev_atk = rev_service.explain_observation(
                rev_pred,
                attack_obs,
                expected_model_version="fixture-test-model-v1",
                explained_class="ATTACK",
                target_class_index=1,
                preprocessor=rev_prep,
            )
            rev_raw = float(np.asarray(
                rev_pred.model.predict(pd.DataFrame([attack_obs.features]), prediction_type="RawFormulaVal")
            ).ravel()[0])
            self.assertAlmostEqual(rev_atk.model_output, rev_raw, places=10)
            self.assertGreater(rev_atk.model_output, 0.0)

    def test_multiclass_explicit_class_selection_matches_raw_logit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            predictor, _, preprocessor = _train_fixture_test_predictor(root, multiclass=True)
            assert predictor.model is not None
            classes = [str(c) for c in predictor.model.classes_]
            dos_idx = classes.index("DoS")
            scan_idx = classes.index("Scan")

            service = ShapTreeExplainerService.from_predictor(predictor)
            dos_obs = ObservationInput("obs-dos", 0, {"dur": 0.17, "pkts": 83.0, "rate": 965.0})
            exp_dos = service.explain_observation(
                predictor,
                dos_obs,
                expected_model_version="fixture-test-model-v1",
                explained_class="DoS",
                target_class_index=dos_idx,
                preprocessor=preprocessor,
            )
            raw_logits = np.asarray(
                predictor.model.predict(pd.DataFrame([dos_obs.features]), prediction_type="RawFormulaVal"),
                dtype=np.float64,
            ).reshape(1, len(classes))[0]
            self.assertAlmostEqual(exp_dos.model_output, float(raw_logits[dos_idx]), places=10)
            self.assertEqual(exp_dos.target_class_index, dos_idx)
            self.assertAlmostEqual(
                exp_dos.base_value + sum(exp_dos.contributions.values()),
                exp_dos.model_output,
                places=10,
            )

            # Requesting an arbitrary generic alias or wrong index on multiclass must fail explicitly.
            with self.assertRaises(ClassificationError) as bad_alias:
                service.explain_row(pd.DataFrame([dos_obs.features]), explained_label="MALICIOUS")
            self.assertEqual(bad_alias.exception.code, "EXPLAINED_CLASS_MISMATCH")

            with self.assertRaises(ClassificationError) as bad_idx:
                service.explain_row(
                    pd.DataFrame([dos_obs.features]),
                    explained_label="DoS",
                    class_index=scan_idx,
                )
            self.assertEqual(bad_idx.exception.code, "EXPLAINED_CLASS_MISMATCH")

    def test_rejects_unavailable_schema_type_version_and_additivity_failures(self) -> None:
        with self.assertRaises(ModelNotReadyError):
            ShapTreeExplainerService(None, ("a", "b"))  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            predictor, frame, preprocessor = _train_fixture_test_predictor(root)
            assert predictor.model is not None and predictor.manifest is not None

            with self.assertRaises(ClassificationError) as bad_perturb:
                ShapTreeExplainerService(
                    predictor.model,
                    predictor.manifest.feature_schema,
                    feature_perturbation="interventional",
                )
            self.assertEqual(bad_perturb.exception.code, "EXPLANATION_UNAVAILABLE")

            with patch("app.services.explainer.shap.TreeExplainer", side_effect=RuntimeError("boom")):
                with self.assertRaises(ClassificationError) as init_fail:
                    ShapTreeExplainerService.from_predictor(predictor)
                self.assertEqual(init_fail.exception.code, "EXPLANATION_UNAVAILABLE")

            service = ShapTreeExplainerService.from_predictor(predictor)
            valid_obs = ObservationInput("obs-1", 0, {"dur": 0.12, "pkts": 57.0, "rate": 935.0})

            with self.assertRaises(ClassificationError) as wrong_ver:
                service.explain_observation(
                    predictor,
                    valid_obs,
                    expected_model_version="other-model-v9",
                    explained_class="ATTACK",
                )
            self.assertEqual(wrong_ver.exception.code, "MODEL_VERSION_MISMATCH")

            # Missing / additional / reordered / boolean / NaN / Inf inputs must fail cleanly.
            bad_frames = [
                pd.DataFrame([{"dur": 0.1, "pkts": 2.0}]),
                pd.DataFrame([{"dur": 0.1, "pkts": 2.0, "rate": 3.0, "extra": 4.0}]),
                pd.DataFrame([[57.0, 0.12, 935.0]], columns=["pkts", "dur", "rate"]),
            ]
            for bad_df in bad_frames:
                with self.assertRaises(ClassificationError) as err:
                    service.explain_row(bad_df, explained_label="ATTACK")
                self.assertEqual(err.exception.code, "SCHEMA_MISMATCH")

            for bad_row in (
                pd.DataFrame([{"dur": True, "pkts": 2.0, "rate": 3.0}]),
                pd.DataFrame([{"dur": float("nan"), "pkts": 2.0, "rate": 3.0}]),
                pd.DataFrame([{"dur": float("inf"), "pkts": 2.0, "rate": 3.0}]),
                pd.DataFrame([{"dur": "bad", "pkts": 2.0, "rate": 3.0}]),
            ):
                with self.assertRaises(ClassificationError) as err:
                    service.explain_row(bad_row, explained_label="ATTACK")
                self.assertEqual(err.exception.code, "INVALID_OBSERVATIONS")

            # Tamper RawFormulaVal return to force genuine additivity failure detection.
            with patch.object(predictor.model, "predict", return_value=np.array([42.5])):
                with self.assertRaises(ClassificationError) as add_fail:
                    service.explain_observation(
                        predictor,
                        valid_obs,
                        expected_model_version="fixture-test-model-v1",
                        explained_class="ATTACK",
                        preprocessor=preprocessor,
                    )
                self.assertEqual(add_fail.exception.code, "ADDITIVITY_FAILED")


class ShapApiIntegrationTests(unittest.TestCase):
    def test_production_v1_2_0_and_wit57_fixtures_over_internal_endpoint(self) -> None:
        if not MODEL_DIR.is_dir():
            self.skipTest("v1.2.0 artifact directory is unavailable.")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            model_dir = root / "model"
            shutil.copytree(MODEL_DIR, model_dir)
            manifest_path = model_dir / "manifest.json"
            profile_path = root / "profiles.json"
            catalog_path = root / "test-catalog.json"
            environment = {
                "WITNESS_MODEL_MANIFEST_PATH": str(manifest_path),
                "WITNESS_TRUSTED_MODEL_DIR": str(root),
                "WITNESS_EXPECTED_MODEL_VERSION": VERSION,
                "WITNESS_EXPECTED_MANIFEST_SHA256": _digest(manifest_path),
                "WITNESS_ENGINE_INTERNAL_TOKEN": TOKEN,
                "WITNESS_EXPLANATION_PROFILES_PATH": str(profile_path),
                "WITNESS_EXPLANATION_CATALOG_PATH": str(catalog_path),
                "WITNESS_EXPLANATION_PIPELINE_REVISION": "b" * 40,
            }

            async def check() -> None:
                async with engine.lifespan(engine.app):
                    manifest = engine.predictor.manifest
                    preprocessor = engine.analysis_preprocessor
                    assert manifest is not None and preprocessor is not None and engine.predictor.model is not None
                    contract = preprocessor.contract
                    classes = [str(label) for label in engine.predictor.model.classes_]
                    self.assertEqual(classes, ["ATTACK", "BENIGN"])

                    raw_catalog = json.loads((model_dir / "feature_catalog.json").read_text(encoding="utf-8"))
                    catalog = [
                        {
                            "name": item["name"],
                            "unit": UNIT_OVERRIDES[item["name"]]
                            if item["name"] in UNIT_OVERRIDES
                            else CANONICAL_UNITS[item["unit"]],
                        }
                        for item in raw_catalog
                    ]
                    _write_json(catalog_path, catalog)

                    provenance = {
                        "manifestSha256": _digest(manifest_path),
                        "artifactSha256": manifest.artifact_sha256,
                        "preprocessingSha256": manifest.preprocessing_sha256,
                        "preprocessingVersion": contract.preprocessing_version,
                        "extractorName": manifest.extractor_name,
                        "extractorVersion": manifest.extractor_version,
                        "featureSchemaSha256": contract.contract_sha256(),
                        "featureCatalogSha256": _digest(catalog_path),
                        "pipelineRevision": "b" * 40,
                    }
                    model_id = "22222222-2222-4222-8222-222222222222"
                    _write_json(
                        profile_path,
                        {
                            "models": [
                                {
                                    "modelVersionId": model_id,
                                    "modelVersion": VERSION,
                                    "featureSchemaVersion": contract.schema_version,
                                    "decisionThreshold": manifest.decision_threshold,
                                    "classes": classes,
                                    "features": catalog,
                                    "provenance": provenance,
                                    "references": [],
                                }
                            ]
                        },
                    )
                    os.environ["WITNESS_EXPLANATION_PROFILES_SHA256"] = _digest(profile_path)

                    shap_service = ShapTreeExplainerService.from_predictor(engine.predictor)

                    fixtures_to_test = (
                        ("normal/xai-normal-dns-01.json", "BENIGN"),
                        ("normal/xai-normal-https-02.json", "BENIGN"),
                        ("suspicious/xai-suspicious-syn-scan-01.json", "MALICIOUS"),
                        ("suspicious/xai-suspicious-rst-probe-02.json", "MALICIOUS"),
                    )
                    last_request: dict = {}
                    for index, (fixture_rel, expected_canonical) in enumerate(fixtures_to_test):
                        fixture_data = json.loads((FIXTURES / fixture_rel).read_text(encoding="utf-8"))
                        prepared_df = preprocessor.prepare_dataframe(
                            pd.DataFrame([fixture_data["features"]], columns=manifest.feature_schema)
                        ).features
                        observation = ObservationInput(
                            fixture_data["observation_id"], index, prepared_df.iloc[0].to_dict()
                        )
                        prediction = engine.predictor.predict_observations([observation]).predictions[0]
                        self.assertEqual(prediction.canonical_label, expected_canonical)
                        mapped = [manifest.label_mapping.get(label, label) for label in classes]
                        target_index = mapped.index(prediction.predicted_class)

                        request = {
                            "contractVersion": "1.0.0",
                            "method": "SHAP",
                            "timeoutMs": 10000,
                            "identity": {
                                "analysisId": "11111111-1111-4111-8111-111111111111",
                                "predictionId": str(index + 1),
                                "observationId": observation.observation_id,
                                "flowIndex": index,
                                "modelVersionId": model_id,
                                "modelVersion": VERSION,
                                "featureSchemaVersion": contract.schema_version,
                                "predictedClass": prediction.predicted_class,
                                "targetClass": prediction.predicted_class,
                                "targetClassIndex": target_index,
                            },
                            "features": [
                                {**item, "value": observation.features[item["name"]]} for item in catalog
                            ],
                            "provenance": provenance,
                            "expectedPrediction": {
                                "canonicalLabel": prediction.canonical_label,
                                "maliciousProbability": prediction.malicious_probability,
                                "confidence": prediction.confidence,
                            },
                        }
                        last_request = request

                        # No WITNESS_LIME_REFERENCE_* env vars configured: SHAP TREE_PATH_DEPENDENT succeeds.
                        status, result = await _call_explain(request)
                        self.assertEqual(status, 200, result)
                        self.assertTrue(validator("ShapResponse").is_valid(result))
                        self.assertTrue(validator("ExplanationResponse").is_valid(result))
                        self.assertEqual(result["method"], "SHAP")
                        self.assertEqual(result["outputSpace"], "RAW")
                        self.assertEqual(result["identity"], request["identity"])
                        self.assertEqual(result["features"], request["features"])
                        self.assertIsNone(result["calculation"]["referenceData"])
                        self.assertLessEqual(result["calculation"]["durationMs"], request["timeoutMs"])

                        shap_block = result["shap"]
                        self.assertTrue(shap_block["additivityValidated"])
                        self.assertEqual(shap_block["featurePerturbation"], "TREE_PATH_DEPENDENT")
                        self.assertFalse(shap_block["approximate"])
                        self.assertEqual(
                            [c["featureName"] for c in shap_block["contributions"]],
                            list(manifest.feature_schema),
                        )

                        # Cross-check API output directly against CatBoost RawFormulaVal margin.
                        raw_margin = float(np.asarray(
                            engine.predictor.model.predict(prepared_df, prediction_type="RawFormulaVal")
                        ).ravel()[0])
                        expected_raw = -raw_margin if target_index == 0 else raw_margin
                        self.assertAlmostEqual(shap_block["modelOutput"], expected_raw, places=10)

                        contribs_sum = shap_block["baseline"] + sum(
                            c["value"] for c in shap_block["contributions"]
                        )
                        residual = shap_block["modelOutput"] - contribs_sum
                        self.assertAlmostEqual(residual, shap_block["additivityResidual"], places=12)
                        self.assertLessEqual(
                            abs(residual),
                            shap_block["absoluteTolerance"]
                            + shap_block["relativeTolerance"] * abs(shap_block["modelOutput"]),
                        )

                        direct = shap_service.explain_observation(
                            engine.predictor,
                            observation,
                            expected_model_version=VERSION,
                            explained_class=prediction.predicted_class,
                            target_class_index=target_index,
                            preprocessor=preprocessor,
                        )
                        self.assertAlmostEqual(direct.model_output, shap_block["modelOutput"], places=12)

                    # Negative controls over HTTP /internal/explanations:
                    self.assertEqual((await _call_explain(last_request, token="wrong-token"))[0], 401)

                    bad_ver = json.loads(json.dumps(last_request))
                    bad_ver["identity"]["modelVersion"] = "WITNESS-Other-v9.9.9"
                    st, body = await _call_explain(bad_ver)
                    self.assertEqual(st, 422)
                    self.assertEqual(body["detail"]["code"], "MODEL_VERSION_MISMATCH")

                    reordered = json.loads(json.dumps(last_request))
                    reordered["features"][0], reordered["features"][1] = (
                        reordered["features"][1],
                        reordered["features"][0],
                    )
                    st, body = await _call_explain(reordered)
                    self.assertEqual(st, 422)
                    self.assertEqual(body["detail"]["code"], "FEATURE_SCHEMA_INCOMPATIBLE")

                    bad_target = json.loads(json.dumps(last_request))
                    bad_target["identity"]["targetClass"] = "UNKNOWN"
                    bad_target["identity"]["predictedClass"] = "UNKNOWN"
                    st, body = await _call_explain(bad_target)
                    self.assertEqual(st, 409)
                    self.assertEqual(body["detail"]["code"], "FEATURES_UNAVAILABLE")

                    bad_bool = json.loads(json.dumps(last_request))
                    bad_bool["features"][0]["value"] = True
                    st, body = await _call_explain(bad_bool)
                    self.assertEqual(st, 422)
                    self.assertTrue(validator("InternalValidationError").is_valid(body))

            with patch.dict(os.environ, environment):
                asyncio.run(check())

    def test_unloaded_model_returns_503_without_fabricated_shap(self) -> None:
        async def check() -> None:
            with patch("app.main.predictor", CatBoostPredictor()):
                request = json.loads((ROOT.parent / "docs/api/xai/v1/fixtures/internal-request.json").read_text())
                request["method"] = "SHAP"
                status, body = await _call_explain(request)
                self.assertEqual(status, 503)
                self.assertEqual(body["detail"]["code"], "HISTORICAL_MODEL_UNAVAILABLE")
                self.assertNotIn("shap", body)

        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": TOKEN}):
            asyncio.run(check())

    def test_worker_additivity_failure_returns_500_without_fabricated_shap(self) -> None:
        from app.services.explanation_api import explain_request
        from app.services.explanation_contract import ExplanationError

        async def check() -> None:
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                predictor, _, preprocessor = _train_fixture_test_predictor(root)
                assert predictor.manifest is not None
                request = {
                    "contractVersion": "1.0.0",
                    "method": "SHAP",
                    "timeoutMs": 10000,
                    "identity": {
                        "analysisId": "11111111-1111-4111-8111-111111111111",
                        "predictionId": "1",
                        "observationId": "obs-add",
                        "flowIndex": 0,
                        "modelVersionId": "22222222-2222-4222-8222-222222222222",
                        "modelVersion": predictor.manifest.model_version,
                        "featureSchemaVersion": preprocessor.contract.schema_version,
                        "predictedClass": "ATTACK",
                        "targetClass": "ATTACK",
                        "targetClassIndex": 0,
                    },
                    "features": [
                        {"name": "dur", "value": 0.12, "unit": "microsecond"},
                        {"name": "pkts", "value": 57.0, "unit": "packet"},
                        {"name": "rate", "value": 935.0, "unit": "byte_per_second"},
                    ],
                    "provenance": {
                        "manifestSha256": "0" * 64,
                        "artifactSha256": predictor.manifest.artifact_sha256,
                        "preprocessingSha256": None,
                        "preprocessingVersion": preprocessor.contract.preprocessing_version,
                        "extractorName": "cicflowmeter",
                        "extractorVersion": "0.5.0",
                        "featureSchemaSha256": preprocessor.contract.contract_sha256(),
                        "featureCatalogSha256": "1" * 64,
                        "pipelineRevision": "a" * 40,
                    },
                    "expectedPrediction": {
                        "canonicalLabel": "MALICIOUS",
                        "maliciousProbability": 0.85,
                        "confidence": 0.85,
                    },
                }

                # Force an additivity discrepancy in the isolated worker result.
                with patch(
                    "app.services.explanation_api.run_worker",
                    side_effect=ExplanationError("ENGINE_INVALID_RESPONSE"),
                ):
                    status, body = await _call_explain_with_predictor(request, predictor)
                    self.assertEqual(status, 500)
                    self.assertEqual(body["detail"]["code"], "ENGINE_INVALID_RESPONSE")
                    self.assertNotIn("shap", body)

        async def _call_explain_with_predictor(payload: dict, predictor_obj: CatBoostPredictor) -> tuple[int, dict]:
            class DummyRequest:
                headers = {"content-encoding": "identity", "content-type": "application/json"}

                async def stream(self):
                    yield json.dumps(payload).encode("utf-8")

            resp = await explain_request(DummyRequest(), predictor_obj)  # type: ignore[arg-type]
            return resp.status_code, json.loads(resp.body)

        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": TOKEN}):
            asyncio.run(check())


if __name__ == "__main__":
    unittest.main()
