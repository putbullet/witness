"""Tests for WIT-17 global mean-absolute SHAP feature importance and sampling."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import pandas as pd

from app import main as engine
from app.services.explainer import ShapTreeExplainerService
from app.services.explanation_contract import validator
from app.services.global_importance import (
    MAX_GLOBAL_SAMPLE_SIZE,
    GlobalObservationCandidate,
    ShapExplanationRecord,
    aggregate_global_shap_importance,
    compute_global_shap_from_observations,
    select_global_population,
)
from app.services.predictor import ClassificationError, ModelNotReadyError, ObservationInput

ROOT = Path(__file__).resolve().parents[1]
VERSION = "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0"
MODEL_DIR = ROOT / "training/artifacts" / VERSION
FIXTURES_DIR = ROOT / "tests/fixtures/xai"
TOKEN = "wit17-isolated-test-token"


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _synthetic_record(
    obs_id: str,
    flow_index: int,
    contribs: dict[str, float],
    *,
    model_version: str = "synthetic-static-model-v1",
    explained_label: str = "MALICIOUS",
    target_class_index: int = 0,
    output_space: str = "RAW",
    shap_version: str = "synthetic-shap-1",
    additivity_validated: bool = True,
) -> ShapExplanationRecord:
    return ShapExplanationRecord(
        observation_id=obs_id,
        flow_index=flow_index,
        model_version=model_version,
        feature_schema=tuple(contribs.keys()),
        contributions=contribs,
        explained_label=explained_label,
        target_class_index=target_class_index,
        output_space=output_space,
        shap_version=shap_version,
        additivity_validated=additivity_validated,
    )


async def _call_global_api(payload: dict | bytes, token: str = TOKEN) -> tuple[int, dict]:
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
        "path": "/internal/explanations/global",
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
    return sent[0]["status"], json.loads(
        b"".join(message.get("body", b"") for message in sent[1:])
    )


class GlobalShapAggregationUnitTests(unittest.TestCase):
    """Deterministic unit tests using SYNTHETIC static SHAP contributions only."""

    def test_manual_reference_takes_abs_before_mean_and_ranks_descending(self) -> None:
        # Synthetic static example: F_A has signed mean 0.0 (-3 + 3 + 0)/3,
        # but mean(|SHAP|) = (3 + 3 + 0)/3 = 2.0 -> rank 1.
        records = [
            _synthetic_record("obs-1", 0, {"F_A": -3.0, "F_B": 1.0, "F_C": 0.0, "F_D": -0.2}),
            _synthetic_record("obs-2", 1, {"F_A": 3.0, "F_B": -1.0, "F_C": 0.0, "F_D": 0.8}),
            _synthetic_record("obs-3", 2, {"F_A": 0.0, "F_B": -1.0, "F_C": 0.0, "F_D": 0.5}),
        ]
        result = aggregate_global_shap_importance(records, scope="ALL_FLOWS", requested_sample_size=10)
        self.assertEqual(result.sample_size, 3)
        self.assertEqual(result.population_size, 3)
        self.assertEqual(result.requested_sample_size, 10)
        self.assertEqual(result.output_space, "RAW")
        self.assertEqual(result.aggregation, "MEAN_ABSOLUTE_SHAP")
        self.assertEqual(
            [(e.feature_name, e.rank) for e in result.importance],
            [("F_A", 1), ("F_B", 2), ("F_D", 3), ("F_C", 4)],
        )
        expected = {"F_A": 2.0, "F_B": 1.0, "F_D": 0.5, "F_C": 0.0}
        for entry in result.importance:
            self.assertGreaterEqual(entry.value, 0.0)
            self.assertAlmostEqual(entry.value, expected[entry.feature_name], places=12)

    def test_single_observation_negative_and_zero_contributions(self) -> None:
        rec = _synthetic_record("single-01", 0, {"X": -2.5, "Y": 0.0, "Z": 0.75})
        result = aggregate_global_shap_importance([rec])
        self.assertEqual(result.sample_size, 1)
        self.assertEqual([(e.feature_name, e.value, e.rank) for e in result.importance], [
            ("X", 2.5, 1),
            ("Z", 0.75, 2),
            ("Y", 0.0, 3),
        ])

    def test_rejects_empty_and_incompatible_inputs(self) -> None:
        with self.assertRaises(ClassificationError) as empty_err:
            aggregate_global_shap_importance([])
        self.assertEqual(empty_err.exception.code, "INVALID_OBSERVATIONS")

        base = _synthetic_record("obs-1", 0, {"A": 1.0, "B": -0.5})

        # Missing / extra / reordered features
        for bad in (
            _synthetic_record("obs-2", 1, {"A": 1.0}),
            _synthetic_record("obs-2", 1, {"A": 1.0, "B": -0.5, "C": 0.2}),
            _synthetic_record("obs-2", 1, {"B": -0.5, "A": 1.0}),
        ):
            with self.assertRaises(ClassificationError) as err:
                aggregate_global_shap_importance([base, bad])
            self.assertEqual(err.exception.code, "SCHEMA_MISMATCH")

        # Mixed model version
        with self.assertRaises(ClassificationError) as ver_err:
            aggregate_global_shap_importance([
                base,
                _synthetic_record("obs-2", 1, {"A": 1.0, "B": -0.5}, model_version="other-v2"),
            ])
        self.assertEqual(ver_err.exception.code, "MODEL_VERSION_MISMATCH")

        # Mixed explained classes
        with self.assertRaises(ClassificationError) as cls_err:
            aggregate_global_shap_importance([
                base,
                _synthetic_record("obs-2", 1, {"A": 1.0, "B": -0.5}, explained_label="BENIGN", target_class_index=1),
            ])
        self.assertEqual(cls_err.exception.code, "EXPLAINED_CLASS_MISMATCH")

        # Non-RAW output space
        with self.assertRaises(ClassificationError) as space_err:
            aggregate_global_shap_importance([
                _synthetic_record("obs-1", 0, {"A": 1.0, "B": -0.5}, output_space="PROBABILITY"),
            ])
        self.assertEqual(space_err.exception.code, "EXPLANATION_UNAVAILABLE")

        # NaN, Inf, boolean, non-numeric, duplicate observation IDs, unvalidated additivity
        for bad_val in (float("nan"), float("inf"), float("-inf"), True, "1.0"):
            with self.assertRaises(ClassificationError) as val_err:
                aggregate_global_shap_importance([
                    base,
                    _synthetic_record("obs-2", 1, {"A": bad_val, "B": 0.1}),  # type: ignore[dict-item]
                ])
            self.assertEqual(val_err.exception.code, "INVALID_OBSERVATIONS")

        with self.assertRaises(ClassificationError) as dup_err:
            aggregate_global_shap_importance([
                base,
                _synthetic_record("obs-1", 1, {"A": 0.2, "B": 0.3}),
            ])
        self.assertEqual(dup_err.exception.code, "INVALID_OBSERVATIONS")

        with self.assertRaises(ClassificationError) as add_err:
            aggregate_global_shap_importance([
                _synthetic_record("obs-bad-add", 0, {"A": 1.0, "B": 2.0}, additivity_validated=False),
            ])
        self.assertEqual(add_err.exception.code, "ADDITIVITY_FAILED")


class GlobalSamplingReproducibilityTests(unittest.TestCase):
    """Deterministic bounded population selection and scope exclusions."""

    @staticmethod
    def _candidates(count: int = 12) -> list[GlobalObservationCandidate]:
        items: list[GlobalObservationCandidate] = []
        for idx in range(count):
            obs = ObservationInput(f"flow-{idx:04d}", idx, {"f1": float(idx)})
            pred_cls = "MALICIOUS" if idx % 3 == 0 else "BENIGN"
            items.append(GlobalObservationCandidate(observation=obs, predicted_class=pred_cls))
        return items

    def test_sampling_is_order_independent_bounded_and_reproducible(self) -> None:
        forward = self._candidates(12)
        reversed_order = list(reversed(forward))

        chosen_a, sel_a = select_global_population(
            forward, scope="ALL_FLOWS", requested_sample_size=5, strategy="AUTO", seed=42
        )
        chosen_b, sel_b = select_global_population(
            reversed_order, scope="ALL_FLOWS", requested_sample_size=5, strategy="AUTO", seed=42
        )
        self.assertEqual(sel_a.population_size, 12)
        self.assertEqual(sel_a.sample_size, 5)
        self.assertEqual(sel_a.strategy, "UNIFORM_DETERMINISTIC")
        self.assertEqual(sel_a.seed, 42)
        self.assertEqual(sel_a.included_observation_ids, sel_b.included_observation_ids)
        self.assertEqual(sel_a.observation_set_sha256, sel_b.observation_set_sha256)
        self.assertEqual([c.observation.observation_id for c in chosen_a], [c.observation.observation_id for c in chosen_b])

        # Requesting more than available returns ALL available rows without fabrication
        chosen_all, sel_all = select_global_population(
            forward, scope="MALICIOUS_FLOWS", requested_sample_size=50, strategy="AUTO", seed=42
        )
        self.assertEqual(sel_all.population_size, 12)
        self.assertEqual(sel_all.eligible_size, 4)
        self.assertEqual(sel_all.sample_size, 4)
        self.assertEqual(sel_all.strategy, "ALL")
        self.assertIsNone(sel_all.seed)
        self.assertEqual(len(sel_all.excluded_observations), 8)
        self.assertTrue(all(c.predicted_class == "MALICIOUS" for c in chosen_all))

    def test_rejects_empty_scope_and_invalid_sample_bounds(self) -> None:
        benign_only = [
            GlobalObservationCandidate(ObservationInput("b-1", 0, {"f1": 1.0}), "BENIGN"),
        ]
        with self.assertRaises(ClassificationError) as no_mal:
            select_global_population(benign_only, scope="MALICIOUS_FLOWS", requested_sample_size=5)
        self.assertEqual(no_mal.exception.code, "FEATURES_UNAVAILABLE")

        with self.assertRaises(ClassificationError) as cap_err:
            select_global_population(
                benign_only, scope="ALL_FLOWS", requested_sample_size=MAX_GLOBAL_SAMPLE_SIZE + 1
            )
        self.assertEqual(cap_err.exception.code, "INVALID_EXPLANATION_PARAMETERS")


class GlobalImportanceProductionApiTests(unittest.TestCase):
    """Integration with WIT-15, approved v1.2.0 CatBoost model, and internal endpoint."""

    def test_wit15_and_internal_global_api_with_approved_v1_2_0(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            model_dir = root / "model"
            shutil.copytree(MODEL_DIR, model_dir)
            manifest_path = model_dir / "manifest.json"
            profile_path = root / "profiles.json"
            catalog_path = root / "catalog.json"

            env = {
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
                    assert manifest is not None and preprocessor is not None
                    contract = preprocessor.contract
                    classes = [str(lbl) for lbl in engine.predictor.model.classes_]
                    mapped = [manifest.label_mapping.get(lbl, lbl) for lbl in classes]

                    raw_catalog = json.loads((model_dir / "feature_catalog.json").read_text(encoding="utf-8"))
                    unit_mapping = {
                        "microseconds": "microsecond",
                        "count": "packet",
                        "bytes": "byte",
                        "ratio": "dimensionless",
                        "binary {0,1}": "dimensionless",
                    }
                    overrides = {
                        "Fwd Segment Size Avg": "byte",
                        "Bwd Segment Size Avg": "byte",
                        "Packet Length Variance": "byte_squared",
                        "Flow Bytes/s": "byte_per_second",
                        "Flow Packets/s": "packet_per_second",
                        "Fwd Packets/s": "packet_per_second",
                        "Bwd Packets/s": "packet_per_second",
                    }
                    catalog = [
                        {
                            "name": item["name"],
                            "unit": overrides[item["name"]]
                            if item["name"] in overrides
                            else unit_mapping[item["unit"]],
                        }
                        for item in raw_catalog
                    ]
                    catalog_path.write_text(json.dumps(catalog, allow_nan=False), encoding="utf-8")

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
                    profile_path.write_text(
                        json.dumps(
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
                            allow_nan=False,
                        ),
                        encoding="utf-8",
                    )
                    os.environ["WITNESS_EXPLANATION_PROFILES_SHA256"] = _digest(profile_path)

                    fixture_files = (
                        "normal/xai-normal-dns-01.json",
                        "normal/xai-normal-https-02.json",
                        "suspicious/xai-suspicious-syn-scan-01.json",
                        "suspicious/xai-suspicious-rst-probe-02.json",
                    )
                    candidates: list[GlobalObservationCandidate] = []
                    obs_payloads: list[dict] = []
                    individual_shap_mal: list[dict[str, float]] = []
                    shap_svc = ShapTreeExplainerService.from_predictor(engine.predictor)
                    mal_idx = mapped.index("MALICIOUS")

                    for idx, rel in enumerate(fixture_files):
                        data = json.loads((FIXTURES_DIR / rel).read_text(encoding="utf-8"))
                        prepared = preprocessor.prepare_dataframe(
                            pd.DataFrame([data["features"]], columns=manifest.feature_schema)
                        ).features
                        obs = ObservationInput(data["observation_id"], idx, prepared.iloc[0].to_dict())
                        pred = engine.predictor.predict_observations([obs]).predictions[0]
                        self.assertEqual(pred.canonical_label, data["canonical_label"])
                        candidates.append(
                            GlobalObservationCandidate(
                                observation=obs,
                                predicted_class=pred.predicted_class,
                                canonical_label=pred.canonical_label,
                                malicious_probability=pred.malicious_probability,
                                confidence=pred.confidence,
                            )
                        )
                        obs_payloads.append(
                            {
                                "observationId": obs.observation_id,
                                "flowIndex": idx,
                                "values": [obs.features[col] for col in manifest.feature_schema],
                                "expectedPrediction": {
                                    "predictedClass": pred.predicted_class,
                                    "canonicalLabel": pred.canonical_label,
                                    "maliciousProbability": pred.malicious_probability,
                                    "confidence": pred.confidence,
                                },
                            }
                        )
                        # Independently verify individual WIT-15 SHAP values toward MALICIOUS (class 0)
                        indiv = shap_svc.explain_observation(
                            engine.predictor,
                            obs,
                            expected_model_version=VERSION,
                            explained_class="MALICIOUS",
                            target_class_index=mal_idx,
                            preprocessor=preprocessor,
                            require_predicted_class_match=False,
                        )
                        individual_shap_mal.append(dict(indiv.contributions))

                    # 1) Service-level ALL_FLOWS global SHAP verified directly against mean(|indiv|)
                    all_res = compute_global_shap_from_observations(
                        engine.predictor,
                        candidates,
                        scope="ALL_FLOWS",
                        explained_class="MALICIOUS",
                        target_class_index=mal_idx,
                        requested_sample_size=200,
                        seed=42,
                        preprocessor=preprocessor,
                        model_version_id=model_id,
                        provenance=provenance,
                    )
                    self.assertEqual(all_res.sample_size, 4)
                    self.assertEqual(all_res.population_size, 4)
                    for entry in all_res.importance:
                        expected_mean = sum(abs(row[entry.feature_name]) for row in individual_shap_mal) / 4.0
                        self.assertAlmostEqual(entry.value, expected_mean, places=12)

                    # 2) HTTP POST /internal/explanations/global (ALL_FLOWS & MALICIOUS_FLOWS)
                    req_base = {
                        "contractVersion": "1.0.0",
                        "analysisId": "11111111-1111-4111-8111-111111111111",
                        "modelVersionId": model_id,
                        "modelVersion": VERSION,
                        "featureSchemaVersion": contract.schema_version,
                        "method": "SHAP",
                        "scope": "ALL_FLOWS",
                        "populationSize": 4,
                        "targetClass": "MALICIOUS",
                        "targetClassIndex": mal_idx,
                        "requestedSampleSize": 200,
                        "samplingStrategy": "ALL",
                        "seed": None,
                        "timeoutMs": 10000,
                        "featureCatalog": catalog,
                        "provenance": provenance,
                        "observations": obs_payloads,
                    }
                    status, result = await _call_global_api(req_base)
                    self.assertEqual(status, 200, result)
                    self.assertTrue(validator("GlobalImportance").is_valid(result))
                    self.assertEqual(result["scope"], "ALL_FLOWS")
                    self.assertEqual(result["sampleSize"], 4)
                    self.assertEqual(result["samplingDetails"]["populationSize"], 4)
                    self.assertEqual(result["samplingDetails"]["strategy"], "ALL")
                    self.assertIsNone(result["samplingDetails"]["seed"])
                    self.assertEqual(len(result["importance"]), 58)
                    values = [item["value"] for item in result["importance"]]
                    self.assertEqual(values, sorted(values, reverse=True))
                    self.assertTrue(all(v >= 0.0 and math.isfinite(v) for v in values))
                    self.assertAlmostEqual(result["importance"][0]["value"], all_res.importance[0].value, places=12)

                    partial_req = {
                        **req_base,
                        "populationSize": 10,
                        "requestedSampleSize": 2,
                        "samplingStrategy": "EVENLY_SPACED_DETERMINISTIC",
                        "observations": obs_payloads[:2],
                    }
                    partial_status, partial_result = await _call_global_api(partial_req)
                    self.assertEqual(partial_status, 200, partial_result)
                    self.assertEqual(partial_result["sampleSize"], 2)
                    self.assertEqual(partial_result["samplingDetails"]["populationSize"], 10)
                    self.assertEqual(
                        partial_result["samplingDetails"]["strategy"],
                        "EVENLY_SPACED_DETERMINISTIC",
                    )

                    # MALICIOUS_FLOWS filters out the 2 BENIGN flows -> sampleSize=2 of populationSize=4
                    mal_req = {**req_base, "scope": "MALICIOUS_FLOWS"}
                    status_mal, result_mal = await _call_global_api(mal_req)
                    self.assertEqual(status_mal, 200, result_mal)
                    self.assertTrue(validator("GlobalImportance").is_valid(result_mal))
                    self.assertEqual(result_mal["sampleSize"], 2)
                    self.assertEqual(result_mal["samplingDetails"]["populationSize"], 4)
                    for item in result_mal["importance"]:
                        expected_mal_mean = (
                            abs(individual_shap_mal[2][item["featureName"]])
                            + abs(individual_shap_mal[3][item["featureName"]])
                        ) / 2.0
                        self.assertAlmostEqual(item["value"], expected_mal_mean, places=12)

                    # Negative API security & validation controls
                    self.assertEqual((await _call_global_api(req_base, token="wrong-token"))[0], 401)
                    bad_ver = {**req_base, "modelVersion": "WITNESS-WRONG-v0"}
                    self.assertEqual((await _call_global_api(bad_ver))[0], 422)
                    bad_prov = {
                        **req_base,
                        "provenance": {**provenance, "featureSchemaSha256": "0" * 64},
                    }
                    self.assertEqual((await _call_global_api(bad_prov))[0], 422)
                    tampered_obs = [dict(obs_payloads[0]), *obs_payloads[1:]]
                    tampered_obs[0] = {
                        **tampered_obs[0],
                        "expectedPrediction": {
                            **tampered_obs[0]["expectedPrediction"],
                            "maliciousProbability": 0.999,
                        },
                    }
                    bad_pred = {**req_base, "observations": tampered_obs}
                    self.assertEqual((await _call_global_api(bad_pred))[0], 409)

            with patch.dict(os.environ, env):
                asyncio.run(check())

    def test_fails_explicitly_when_model_is_unloaded(self) -> None:
        from app.services.predictor import CatBoostPredictor

        unloaded = CatBoostPredictor()
        candidate = GlobalObservationCandidate(
            observation=ObservationInput("flow-0", 0, {"f1": 1.0}),
            predicted_class="MALICIOUS",
        )
        with self.assertRaises(ModelNotReadyError):
            compute_global_shap_from_observations(unloaded, [candidate])


if __name__ == "__main__":
    unittest.main()
