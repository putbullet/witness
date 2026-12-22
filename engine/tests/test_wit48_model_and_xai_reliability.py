"""Reproducible verification tests for WIT-48 (model performance & SHAP/LIME reliability)."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import sys
import unittest

from catboost import CatBoostClassifier
import numpy as np
import pandas as pd

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.explainer import ShapTreeExplainerService
from app.services.lime_explainer import LimeExplanationService
from app.services.predictor import ClassificationError, ObservationInput
from training.evaluate import evaluate_classifier
from training.evaluate_wit48_reliability import (
    APPROVED_MODEL_VERSION,
    DEFAULT_ARTIFACT_DIR,
    DEFAULT_XAI_FIXTURES_DIR,
    evaluate_common_observations,
    load_approved_bundle,
    load_clean_corpus_splits,
    load_wit57_observations,
    recompute_partition_metrics,
    verify_artifact_and_registry_consistency,
)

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


class ModelEvaluationReliabilityTests(unittest.TestCase):
    """Independent checks of approved v1.2.0 artifact metadata, metrics, and split integrity."""

    def test_approved_v1_2_artifact_manifest_and_db_sql_consistency(self) -> None:
        consistency = verify_artifact_and_registry_consistency()
        checks = consistency["checks"]
        self.assertEqual(consistency["model_version"], APPROVED_MODEL_VERSION)
        self.assertTrue(checks["model_version_match"])
        self.assertTrue(checks["artifact_sha256_match"])
        self.assertTrue(checks["preprocessing_sha256_match"])
        self.assertEqual(checks["feature_count"], 58)
        self.assertEqual(checks["class_to_index"], {"ATTACK": 0, "BENIGN": 1})
        self.assertEqual(checks["decision_threshold"], 0.54)
        self.assertTrue(checks["confusion_matrix_csv_matches_eval_report"])
        self.assertTrue(checks["classification_report_matches_eval_report"])
        for name, passed in checks["sql_checks"].items():
            self.assertTrue(passed, f"DB SQL consistency check failed: {name}")

        reported = consistency["reported_test_metrics"]
        self.assertEqual(reported["rows"], 28823)
        self.assertEqual(
            (
                reported["true_positive"],
                reported["false_negative"],
                reported["false_positive"],
                reported["true_negative"],
            ),
            (21314, 4398, 15, 3096),
        )

    def test_evaluate_classifier_orientation_support_and_rejection(self) -> None:
        rng = np.random.default_rng(7)
        X = pd.DataFrame(
            {
                "f1": np.concatenate([rng.normal(0.0, 0.3, 20), rng.normal(3.0, 0.3, 20)]),
                "f2": np.concatenate([rng.normal(0.0, 0.3, 20), rng.normal(3.0, 0.3, 20)]),
            }
        )
        y = ["BENIGN"] * 20 + ["ATTACK"] * 20
        model = CatBoostClassifier(
            iterations=25,
            depth=3,
            learning_rate=0.2,
            random_seed=7,
            verbose=False,
            allow_writing_files=False,
        )
        model.fit(X, y)
        self.assertEqual([str(c) for c in model.classes_], ["ATTACK", "BENIGN"])

        report = evaluate_classifier(
            model,
            X,
            y,
            model_version="synthetic-eval-check",
            dataset_name="synthetic-unit",
            dataset_version="0.0.0",
            split_strategy="unit",
            benign_labels=("BENIGN",),
            decision_threshold=0.5,
        )
        self.assertEqual(report.confusion_matrix_labels, ("ATTACK", "BENIGN"))
        self.assertEqual(report.true_positive + report.false_negative, 20)
        self.assertEqual(report.true_negative + report.false_positive, 20)
        self.assertEqual(int(report.per_class_metrics["ATTACK"]["support"]), 20)
        self.assertEqual(int(report.per_class_metrics["BENIGN"]["support"]), 20)
        self.assertIsNotNone(report.roc_auc)
        self.assertIsNotNone(report.pr_auc)

        with self.assertRaises(ValueError):
            evaluate_classifier(
                model,
                X.iloc[:0],
                [],
                model_version="synthetic-eval-check",
                dataset_name="synthetic-unit",
                dataset_version="0.0.0",
                split_strategy="unit",
            )
        with self.assertRaises(ValueError):
            evaluate_classifier(
                model,
                X,
                y[:-1],
                model_version="synthetic-eval-check",
                dataset_name="synthetic-unit",
                dataset_version="0.0.0",
                split_strategy="unit",
            )
        with self.assertRaises(ValueError):
            evaluate_classifier(
                model,
                X,
                y,
                model_version="synthetic-eval-check",
                dataset_name="synthetic-unit",
                dataset_version="0.0.0",
                split_strategy="unit",
                benign_labels=("NONEXISTENT",),
            )

    def test_held_out_corpus_independent_recomputation(self) -> None:
        corpus_path = _resolve_local_corpus()
        if corpus_path is None:
            self.skipTest(
                "Untracked corpus_v1_2_scan58_clean.csv not present locally; "
                "set WITNESS_V1_2_CORPUS_CSV to run full 28,823-flow recomputation."
            )

        predictor, preprocessor, contract, _ = load_approved_bundle(DEFAULT_ARTIFACT_DIR)
        consistency = verify_artifact_and_registry_consistency()
        reported = consistency["reported_test_metrics"]

        train_df, val_df, test_df, split_strategy = load_clean_corpus_splits(
            corpus_path, contract.feature_columns
        )
        self.assertEqual(split_strategy, "group_shuffle_split(group_id)")
        train_groups = set(train_df["group_id"].astype(str).unique())
        val_groups = set(val_df["group_id"].astype(str).unique())
        test_groups = set(test_df["group_id"].astype(str).unique())
        self.assertFalse(train_groups & test_groups)
        self.assertFalse(val_groups & test_groups)

        recomputed = recompute_partition_metrics(
            predictor, preprocessor, test_df, partition_name="test"
        )
        self.assertEqual(recomputed["rows"], reported["rows"])
        self.assertEqual(recomputed["confusion_matrix_labels"], ["ATTACK", "BENIGN"])
        self.assertEqual(recomputed["true_positive"], reported["true_positive"])
        self.assertEqual(recomputed["false_negative"], reported["false_negative"])
        self.assertEqual(recomputed["false_positive"], reported["false_positive"])
        self.assertEqual(recomputed["true_negative"], reported["true_negative"])
        for metric_key in (
            "accuracy",
            "precision",
            "recall",
            "f1_score",
            "macro_f1",
            "weighted_f1",
            "balanced_accuracy",
            "roc_auc",
            "pr_auc",
            "false_positive_rate",
            "false_negative_rate",
        ):
            self.assertAlmostEqual(
                recomputed[metric_key],
                reported[metric_key],
                places=12,
                msg=f"Held-out test metric mismatch for {metric_key}",
            )


class ShapReliabilityTests(unittest.TestCase):
    """SHAP reliability checks on synthetic WIT-57 fixtures and fixture-only test models."""

    def test_shap_wit57_fixtures_production_v1_2_additivity_and_orientation(self) -> None:
        predictor, preprocessor, contract, _ = load_approved_bundle(DEFAULT_ARTIFACT_DIR)
        shap_service = ShapTreeExplainerService.from_predictor(predictor)
        observations = load_wit57_observations(predictor, preprocessor, DEFAULT_XAI_FIXTURES_DIR)
        raw_classes = [str(c) for c in predictor.model.classes_]
        mapped_classes = [predictor.manifest.label_mapping.get(c, c) for c in raw_classes]

        self.assertEqual(len(observations), 4)
        for _, expected_label, obs in observations:
            pred = predictor.predict_observations(
                [obs], expected_model_version=APPROVED_MODEL_VERSION
            ).predictions[0]
            self.assertEqual(pred.canonical_label, expected_label)
            target_idx = mapped_classes.index(pred.predicted_class)

            exp_a = shap_service.explain_observation(
                predictor,
                obs,
                expected_model_version=APPROVED_MODEL_VERSION,
                explained_class=pred.predicted_class,
                target_class_index=target_idx,
                preprocessor=preprocessor,
            )
            exp_b = shap_service.explain_observation(
                predictor,
                obs,
                expected_model_version=APPROVED_MODEL_VERSION,
                explained_class=pred.predicted_class,
                target_class_index=target_idx,
                preprocessor=preprocessor,
            )
            self.assertEqual(exp_a.model_version, APPROVED_MODEL_VERSION)
            self.assertEqual(exp_a.output_space, "RAW")
            self.assertEqual(exp_a.feature_perturbation, "TREE_PATH_DEPENDENT")
            self.assertFalse(exp_a.approximate)
            self.assertTrue(exp_a.additivity_validated)
            self.assertEqual(tuple(exp_a.contributions.keys()), contract.feature_columns)

            tol = exp_a.absolute_tolerance + exp_a.relative_tolerance * abs(exp_a.model_output)
            self.assertLessEqual(abs(exp_a.additivity_residual), tol)
            self.assertEqual(exp_a.contributions, exp_b.contributions)

            with self.assertRaises(ClassificationError) as mismatch:
                shap_service.explain_observation(
                    predictor,
                    obs,
                    expected_model_version="WITNESS-CatBoost-WRONG-v0.0.0",
                    explained_class=pred.predicted_class,
                    target_class_index=target_idx,
                    preprocessor=preprocessor,
                )
            self.assertEqual(mismatch.exception.code, "MODEL_VERSION_MISMATCH")

    def test_shap_fixture_test_model_only(self) -> None:
        """SYNTHETIC_FIXTURE_ONLY test with isolated fixture-test-model (NOT production evidence)."""
        bg = pd.read_csv(DEFAULT_XAI_FIXTURES_DIR / "background_reference.csv")
        manifest_meta = json.loads(
            (DEFAULT_XAI_FIXTURES_DIR / "manifest.json").read_text(encoding="utf-8")
        )
        feature_cols = list(manifest_meta["feature_order"])
        X_bg = bg[feature_cols].astype(np.float64)
        y_bg = ["ATTACK" if lbl == "MALICIOUS" else "BENIGN" for lbl in bg["canonical_label"]]

        fixture_model = CatBoostClassifier(
            iterations=15,
            depth=3,
            learning_rate=0.3,
            random_seed=11,
            verbose=False,
            allow_writing_files=False,
        )
        fixture_model.fit(X_bg, y_bg)
        svc = ShapTreeExplainerService(
            fixture_model,
            feature_cols,
            benign_labels=("BENIGN",),
            label_mapping={"BENIGN": "BENIGN", "ATTACK": "MALICIOUS"},
            model_version="fixture-test-model",
        )
        res = svc.explain_row(X_bg, row_index=0, explained_label="MALICIOUS", class_index=0)
        self.assertEqual(res.model_version, "fixture-test-model")
        self.assertTrue(res.additivity_validated)
        self.assertEqual(tuple(res.contributions.keys()), tuple(feature_cols))


class LimeReliabilityTests(unittest.TestCase):
    """LIME reproducibility, fidelity, and error checks on approved v1.2.0 and WIT-57 fixtures."""

    def test_lime_wit57_fixtures_production_v1_2_reproducibility_fidelity_and_failures(self) -> None:
        predictor, preprocessor, contract, _ = load_approved_bundle(DEFAULT_ARTIFACT_DIR)
        synth_bg = preprocessor.prepare_dataframe(
            pd.read_csv(DEFAULT_XAI_FIXTURES_DIR / "background_reference.csv")[
                list(contract.feature_columns)
            ]
        ).features
        lime_svc = LimeExplanationService(
            predictor,
            synth_bg,
            reference_id="synthetic-wit57-8row",
            reference_model_version=APPROVED_MODEL_VERSION,
        )
        observations = load_wit57_observations(predictor, preprocessor, DEFAULT_XAI_FIXTURES_DIR)
        raw_classes = [str(c) for c in predictor.model.classes_]
        mapped_classes = [predictor.manifest.label_mapping.get(c, c) for c in raw_classes]

        for _, _, obs in observations:
            pred = predictor.predict_observations(
                [obs], expected_model_version=APPROVED_MODEL_VERSION
            ).predictions[0]
            target_idx = mapped_classes.index(pred.predicted_class)
            expected_prob = float(
                predictor.predict_prepared_probabilities(
                    pd.DataFrame([obs.features], columns=contract.feature_columns),
                    expected_model_version=APPROVED_MODEL_VERSION,
                )[0, target_idx]
            )

            res_42_a = lime_svc.explain_observation(
                obs,
                expected_model_version=APPROVED_MODEL_VERSION,
                explained_class=pred.predicted_class,
                random_seed=42,
                num_samples=500,
            )
            res_42_b = lime_svc.explain_observation(
                obs,
                expected_model_version=APPROVED_MODEL_VERSION,
                explained_class=pred.predicted_class,
                random_seed=42,
                num_samples=500,
            )
            self.assertEqual(res_42_a.output_space, "PROBABILITY")
            self.assertEqual(res_42_a.explained_class, pred.predicted_class)
            self.assertAlmostEqual(res_42_a.model_probability, expected_prob, places=12)
            self.assertIsNotNone(res_42_a.local_fidelity)
            self.assertTrue(math.isfinite(float(res_42_a.local_fidelity)))
            self.assertEqual(len(res_42_a.contributions), 58)
            self.assertEqual(res_42_a.contributions, res_42_b.contributions)

        first_obs = observations[0][2]
        wrong_class = "MALICIOUS" if observations[0][1] == "BENIGN" else "BENIGN"
        with self.assertRaises(ClassificationError) as cls_err:
            lime_svc.explain_observation(
                first_obs,
                expected_model_version=APPROVED_MODEL_VERSION,
                explained_class=wrong_class,
                random_seed=42,
                num_samples=500,
            )
        self.assertEqual(cls_err.exception.code, "EXPLAINED_CLASS_MISMATCH")

        with self.assertRaises(ClassificationError) as param_err:
            lime_svc.explain_observation(
                first_obs,
                expected_model_version=APPROVED_MODEL_VERSION,
                explained_class=observations[0][1],
                random_seed=-1,
                num_samples=500,
            )
        self.assertEqual(param_err.exception.code, "INVALID_EXPLANATION_PARAMETERS")


class ShapLimeComparisonTests(unittest.TestCase):
    """Common-observation SHAP vs LIME evaluation preserving separate scales and divergences."""

    def test_shap_lime_common_observations_protocol_preserves_scales(self) -> None:
        predictor, preprocessor, contract, _ = load_approved_bundle(DEFAULT_ARTIFACT_DIR)
        synth_bg = preprocessor.prepare_dataframe(
            pd.read_csv(DEFAULT_XAI_FIXTURES_DIR / "background_reference.csv")[
                list(contract.feature_columns)
            ]
        ).features
        lime_svc = LimeExplanationService(
            predictor,
            synth_bg,
            reference_id="synthetic-wit57-8row",
            reference_model_version=APPROVED_MODEL_VERSION,
        )
        observations = load_wit57_observations(predictor, preprocessor, DEFAULT_XAI_FIXTURES_DIR)
        common = evaluate_common_observations(
            predictor,
            preprocessor,
            observations,
            lime_services={"synthetic_wit57_8row": lime_svc},
            seeds=(42, 99),
            sample_counts=(500, 1000),
        )
        self.assertEqual(len(common), 4)
        for item in common:
            self.assertEqual(item["provenance"], "SYNTHETIC_FIXTURE")
            self.assertEqual(item["model_version"], APPROVED_MODEL_VERSION)
            self.assertEqual(item["shap"]["output_space"], "RAW")
            self.assertTrue(item["shap"]["additivity_validated"])
            lime_stats = item["lime"]["synthetic_wit57_8row"]
            self.assertEqual(lime_stats["output_space"], "PROBABILITY")
            self.assertTrue(lime_stats["same_seed_reproducible"])
            comp = item["comparison"]["synthetic_wit57_8row"]
            self.assertGreaterEqual(comp["top_5_jaccard"], 0.0)
            self.assertLessEqual(comp["top_5_jaccard"], 1.0)
            self.assertGreater(
                comp["nonzero_same_direction_count"] + comp["nonzero_opposite_direction_count"],
                0,
            )


if __name__ == "__main__":
    unittest.main()
