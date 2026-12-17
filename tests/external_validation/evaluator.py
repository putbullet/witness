"""Run full WITNESS external PCAP validation campaign (v1.0.0 vs v1.1.0) and stage benchmarks."""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import sys
import tempfile
import time
import tracemalloc
from typing import Any
import uuid

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    f1_score,
    precision_recall_fscore_support,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ENGINE_ROOT = REPO_ROOT / "engine"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.flow_extractor import EXTRACTOR_NAME, FlowExtractionError, extract_flows_from_capture
from app.services.predictor import CatBoostPredictor, ObservationInput
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor
from app.services.schemas import (
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    WITNESS_CAUSAL_WINDOW_FEATURES,
    WITNESS_STRUCTURAL_SCAN_FEATURES,
    WITNESS_TCP_TRANSPORT_FEATURES,
)
from tests.external_validation.ground_truth import align_capture_ground_truth, validate_manifest

try:
    import resource
except ImportError:  # Windows fallback
    resource = None


def compute_binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    p, r, f1, _ = precision_recall_fscore_support(y_true, y_pred, pos_label=1, average="binary", zero_division=0)
    macro_f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
    weighted_f1 = f1_score(y_true, y_pred, average="weighted", zero_division=0)
    return {
        "evaluated_flows": int(len(y_true)),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 5),
        "precision": round(float(p), 5),
        "recall": round(float(r), 5),
        "f1_score": round(float(f1), 5),
        "macro_f1": round(float(macro_f1), 5),
        "weighted_f1": round(float(weighted_f1), 5),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 5),
        "fpr": round(float(fp / max(1, fp + tn)), 5),
        "fnr": round(float(fn / max(1, fn + tp)), 5),
    }


def _load_predictor_and_preprocessor(manifest_path: Path, expected_version: str, expected_sha256: str):
    t0 = time.perf_counter()
    predictor = CatBoostPredictor()
    manifest = predictor.load_from_manifest(
        manifest_path,
        trusted_dir=manifest_path.parent,
        expected_model_version=expected_version,
        expected_manifest_sha256=expected_sha256,
    )
    feat_set = set(manifest.feature_schema)
    ordered_v1_2_known = (
        CIC_UNSW_NB15_FEATURE_COLUMNS
        + WITNESS_STRUCTURAL_SCAN_FEATURES
        + WITNESS_TCP_TRANSPORT_FEATURES
        + WITNESS_CAUSAL_WINDOW_FEATURES
    )
    if feat_set.issubset(set(CIC_UNSW_NB15_FEATURE_COLUMNS)):
        excluded = tuple(c for c in CIC_UNSW_NB15_FEATURE_COLUMNS if c not in feat_set)
    elif feat_set.issubset(set(ordered_v1_2_known)):
        excluded = tuple(c for c in ordered_v1_2_known if c not in feat_set)
    else:
        excluded = ()
    contract = FeatureSchemaContract(
        schema_version=manifest.feature_schema_version or manifest.model_version,
        feature_columns=manifest.feature_schema,
        excluded_columns=excluded,
        strict_column_order=bool(manifest.feature_schema_version),
        non_finite_policy=("IMPUTE_WITH_ARTIFACT" if manifest.preprocessing_artifact_path else "REJECT"),
        preprocessing_version=manifest.preprocessing_version or "schema-contract-v1",
    )
    preprocessor = (
        FlowPreprocessor.from_artifact_file(
            contract,
            manifest.preprocessing_artifact_path,
            expected_sha256=manifest.preprocessing_sha256,
        )
        if manifest.preprocessing_artifact_path
        else FlowPreprocessor(contract)
    )
    cold_load_ms = (time.perf_counter() - t0) * 1000.0
    return predictor, preprocessor, manifest, cold_load_ms


def run_http_smoke_check_via_fastapi(
    pcaps_root: Path,
    manifest_path: Path,
    expected_version: str,
    expected_sha256: str,
    sample_entries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Verify actual FastAPI endpoint pipeline (/validate -> /observations -> /classify) inside lifespan."""
    from fastapi import HTTPException
    from app import main as engine_app

    os.environ["WITNESS_MODEL_MANIFEST_PATH"] = str(manifest_path)
    os.environ["WITNESS_EXPECTED_MODEL_VERSION"] = expected_version
    os.environ["WITNESS_EXPECTED_MANIFEST_SHA256"] = expected_sha256
    os.environ["WITNESS_TRUSTED_MODEL_DIR"] = str(manifest_path.parent)
    token = os.environ.get("WITNESS_ENGINE_INTERNAL_TOKEN") or "external-validation-token"
    os.environ["WITNESS_ENGINE_INTERNAL_TOKEN"] = token

    http_results: list[dict[str, Any]] = []
    auth_header = f"Bearer {token}"

    async def _run() -> None:
        with tempfile.TemporaryDirectory() as tmp_cap_dir:
            tmp_root = Path(tmp_cap_dir)
            orig_root = engine_app.CAPTURES_PATH
            engine_app.CAPTURES_PATH = tmp_root
            try:
                async with engine_app.lifespan(engine_app.app):
                    readiness = engine_app.analysis_readiness(authorization=auth_header)
                    assert readiness.model_version == expected_version

                    for entry in sample_entries:
                        src = pcaps_root / entry["relative_path"]
                        flat_key = f"{uuid.uuid4()}.pcap"
                        shutil.copy2(src, tmp_root / flat_key)
                        t0 = time.perf_counter()
                        val_resp = engine_app.validate_capture(
                            flat_key,
                            expected_size_bytes=entry["file_size_bytes"],
                            expected_sha256=entry["sha256"],
                            authorization=auth_header,
                        )
                        try:
                            prep_req = engine_app.PrepareCaptureRequest(
                                expected_size_bytes=entry["file_size_bytes"],
                                expected_sha256=entry["sha256"],
                                expected_model_version=expected_version,
                            )
                            obs_resp = engine_app.prepare_capture_observations(
                                flat_key, request=prep_req, authorization=auth_header
                            )
                        except HTTPException as exc:
                            http_results.append({
                                "capture_id": entry["capture_id"],
                                "http_status": exc.status_code,
                                "valid": val_resp.valid,
                                "packet_count": val_resp.packet_count,
                                "detail": exc.detail,
                            })
                            continue

                        observations = obs_resp.observations
                        preds = []
                        for start in range(0, len(observations), 2000):
                            req = engine_app.ClassifyObservationsRequest(
                                model_version=expected_version,
                                observations=observations[start:start + 2000],
                            )
                            cls_resp = engine_app.classify_observations(req, authorization=auth_header)
                            preds.extend(cls_resp.predictions)
                        dt_ms = (time.perf_counter() - t0) * 1000.0
                        mal_cnt = sum(1 for p in preds if p.canonical_label == "MALICIOUS")
                        ben_cnt = sum(1 for p in preds if p.canonical_label == "BENIGN")
                        http_results.append({
                            "capture_id": entry["capture_id"],
                            "http_status": 200,
                            "valid": val_resp.valid,
                            "packet_count": val_resp.packet_count,
                            "model_version": expected_version,
                            "flow_count": len(preds),
                            "benign_predictions": ben_cnt,
                            "malicious_predictions": mal_cnt,
                            "roundtrip_endpoint_ms": round(dt_ms, 2),
                            "coverage": obs_resp.coverage.model_dump() if obs_resp.coverage else None,
                        })
            finally:
                engine_app.CAPTURES_PATH = orig_root

    asyncio.run(_run())
    return http_results


def _validate_via_engine(staged_dir: Path, storage_key: str, expected_size: int, expected_sha256: str) -> Any:
    from app import main as engine_app

    token = os.environ.get("WITNESS_ENGINE_INTERNAL_TOKEN") or "external-validation-token"
    os.environ["WITNESS_ENGINE_INTERNAL_TOKEN"] = token
    orig_root = engine_app.CAPTURES_PATH
    engine_app.CAPTURES_PATH = staged_dir
    try:
        return engine_app.validate_capture(
            storage_key,
            expected_size_bytes=expected_size,
            expected_sha256=expected_sha256,
            authorization=f"Bearer {token}",
        )
    finally:
        engine_app.CAPTURES_PATH = orig_root


def evaluate_model_on_external_corpus(
    manifest_json: dict[str, Any],
    pcaps_root: Path,
    model_manifest_path: Path,
    expected_version: str,
    expected_sha256: str,
    extracted_cache: dict[str, tuple[Any, float, float]] | None = None,
) -> dict[str, Any]:
    """Run validation -> extraction -> preprocessing -> CatBoost inference across all manifest captures."""
    predictor, preprocessor, model_manifest, cold_load_ms = _load_predictor_and_preprocessor(
        model_manifest_path, expected_version, expected_sha256
    )
    if extracted_cache is None:
        extracted_cache = {}
    v1_2_derived = set(
        WITNESS_STRUCTURAL_SCAN_FEATURES
        + WITNESS_TCP_TRANSPORT_FEATURES
        + WITNESS_CAUSAL_WINDOW_FEATURES
    )
    profile = (
        "witness_v1_2"
        if set(model_manifest.feature_schema) & v1_2_derived
        else "cic_unsw_nb15"
    )

    per_capture: list[dict[str, Any]] = []
    flow_level_y_true: list[np.ndarray] = []
    flow_level_y_pred: list[np.ndarray] = []
    flow_level_datasets: dict[str, tuple[list[np.ndarray], list[np.ndarray]]] = {}

    for entry in manifest_json["captures"]:
        pcap_path = pcaps_root / entry["relative_path"]
        cid = entry["capture_id"]
        cache_key = f"{cid}::{profile}"
        print(f"  [{expected_version} | {profile}] Processing {cid} ({entry['file_size_bytes'] / 1e6:.2f} MB)...", flush=True)

        if cache_key in extracted_cache:
            cached_obj, val_ms, ext_ms = extracted_cache[cache_key]
            if not hasattr(cached_obj, "flow_count"):
                per_capture.append({
                    "capture_id": cid,
                    "dataset": entry["dataset"],
                    "granularity": entry["ground_truth_granularity"],
                    "ground_truth_label": entry["ground_truth_label"],
                    "attack_category": entry["attack_category"],
                    "file_size_bytes": entry["file_size_bytes"],
                    "packet_count": cached_obj.packet_count,
                    "flow_count": 0,
                    "status": "VALIDATION_FAILED",
                    "warning": f"Capture rejected by engine validation ({cached_obj.error_code}).",
                    "error_code": cached_obj.error_code,
                    "stage_timings_ms": {"validation": round(val_ms, 2), "extraction": 0.0, "preprocessing": 0.0, "inference": 0.0},
                    "model_version": model_manifest.model_version,
                })
                continue
            ext_res = cached_obj
        else:
            # Stage 1: Validation
            with tempfile.TemporaryDirectory() as tmp_stage:
                stage_dir = Path(tmp_stage)
                storage_key = f"{uuid.uuid4()}.pcap"
                staged_pcap = stage_dir / storage_key
                shutil.copy2(pcap_path, staged_pcap)
                t_val0 = time.perf_counter()
                val_obj = _validate_via_engine(stage_dir, storage_key, int(entry["file_size_bytes"]), str(entry["sha256"]))
                val_ms = (time.perf_counter() - t_val0) * 1000.0
            if not val_obj.valid:
                per_capture.append({
                    "capture_id": cid,
                    "dataset": entry["dataset"],
                    "granularity": entry["ground_truth_granularity"],
                    "ground_truth_label": entry["ground_truth_label"],
                    "attack_category": entry["attack_category"],
                    "file_size_bytes": entry["file_size_bytes"],
                    "packet_count": val_obj.packet_count,
                    "flow_count": 0,
                    "status": "VALIDATION_FAILED",
                    "warning": f"Capture rejected by engine validation ({val_obj.error_code}).",
                    "error_code": val_obj.error_code,
                    "stage_timings_ms": {"validation": round(val_ms, 2), "extraction": 0.0, "preprocessing": 0.0, "inference": 0.0},
                    "model_version": model_manifest.model_version,
                })
                extracted_cache[cache_key] = (val_obj, val_ms, 0.0)
                continue

            # Stage 2: Flow extraction (allow 600s for benchmark telemetry and flag >120s default timeout)
            t_ext0 = time.perf_counter()
            try:
                ext_res = extract_flows_from_capture(
                    pcap_path,
                    timeout_seconds=600.0,
                    require_non_empty=False,
                    feature_profile=profile,
                )
            except FlowExtractionError as exc:
                ext_ms = (time.perf_counter() - t_ext0) * 1000.0
                per_capture.append({
                    "capture_id": cid,
                    "dataset": entry["dataset"],
                    "granularity": entry["ground_truth_granularity"],
                    "ground_truth_label": entry["ground_truth_label"],
                    "attack_category": entry["attack_category"],
                    "file_size_bytes": entry["file_size_bytes"],
                    "packet_count": None,
                    "flow_count": 0,
                    "status": "EXTRACTION_FAILED",
                    "warning": str(exc),
                    "stage_timings_ms": {"validation": round(val_ms, 2), "extraction": round(ext_ms, 2), "preprocessing": 0.0, "inference": 0.0},
                    "model_version": model_manifest.model_version,
                })
                continue
            ext_ms = (time.perf_counter() - t_ext0) * 1000.0
            extracted_cache[cache_key] = (ext_res, val_ms, ext_ms)

        raw_df = ext_res.dataframe if ext_res.dataframe is not None else pd.DataFrame()
        if ext_res.flow_count == 0 or raw_df.empty:
            per_capture.append({
                "capture_id": cid,
                "dataset": entry["dataset"],
                "granularity": entry["ground_truth_granularity"],
                "ground_truth_label": entry["ground_truth_label"],
                "attack_category": entry["attack_category"],
                "file_size_bytes": entry["file_size_bytes"],
                "packet_count": ext_res.packet_count,
                "flow_count": 0,
                "status": "NO_SUPPORTED_TCP_UDP_FLOWS",
                "warning": "Capture contains no TCP/UDP flows (e.g., ICMP-only flood or empty).",
                "stage_timings_ms": {"validation": round(val_ms, 2), "extraction": round(ext_ms, 2), "preprocessing": 0.0, "inference": 0.0},
                "model_version": model_manifest.model_version,
            })
            continue

        # Stage 3: Preprocessing
        t_pre0 = time.perf_counter()
        prepared = preprocessor.prepare_dataframe(raw_df)
        pre_ms = (time.perf_counter() - t_pre0) * 1000.0

        # Stage 4: Model inference (exact CatBoostPredictor logic)
        feature_dicts = prepared.features[list(model_manifest.feature_schema)].to_dict("records")
        observations = [
            ObservationInput(observation_id=f"{cid}:{idx}", flow_index=idx, features=row_feats)
            for idx, row_feats in enumerate(feature_dicts)
        ]
        t_inf0 = time.perf_counter()
        batch_res = predictor.predict_observations(observations, expected_model_version=model_manifest.model_version)
        inf_ms = (time.perf_counter() - t_inf0) * 1000.0

        pred_mal = np.array([1 if p.canonical_label == "MALICIOUS" else 0 for p in batch_res.predictions], dtype=int)
        mal_probs = np.array([p.malicious_probability for p in batch_res.predictions], dtype=np.float64)
        confs = np.array([p.confidence for p in batch_res.predictions], dtype=np.float64)

        # Ground-truth alignment
        aligned = align_capture_ground_truth(raw_df, entry, pcaps_root)
        gt_counts = aligned["gt_label"].value_counts().to_dict()

        rec: dict[str, Any] = {
            "capture_id": cid,
            "dataset": entry["dataset"],
            "granularity": entry["ground_truth_granularity"],
            "ground_truth_label": entry["ground_truth_label"],
            "attack_category": entry["attack_category"],
            "file_size_bytes": entry["file_size_bytes"],
            "packet_count": ext_res.packet_count,
            "flow_count": int(len(raw_df)),
            "status": "PROCESSED",
            "benign_predictions": int((pred_mal == 0).sum()),
            "malicious_predictions": int((pred_mal == 1).sum()),
            "malicious_prediction_rate": round(float(pred_mal.mean()), 5),
            "mean_malicious_prob": round(float(mal_probs.mean()), 5),
            "p95_malicious_prob": round(float(np.percentile(mal_probs, 95)), 5),
            "mean_confidence": round(float(confs.mean()), 5),
            "gt_flow_counts": {str(k): int(v) for k, v in gt_counts.items()},
            "stage_timings_ms": {
                "validation": round(val_ms, 2),
                "extraction": round(ext_ms, 2),
                "preprocessing": round(pre_ms, 2),
                "inference": round(inf_ms, 2),
                "total": round(val_ms + ext_ms + pre_ms + inf_ms, 2),
            },
            "exceeds_default_120s_timeout": bool(ext_ms > 120_000.0),
            "model_version": model_manifest.model_version,
        }

        if entry["ground_truth_granularity"] in ("flow_rules", "zeek_flow_log"):
            eval_mask = aligned["gt_label"].isin(["BENIGN", "MALICIOUS"]).to_numpy()
            if eval_mask.any():
                yt = (aligned.loc[eval_mask, "gt_label"] == "MALICIOUS").astype(int).to_numpy()
                yp = pred_mal[eval_mask]
                m = compute_binary_metrics(yt, yp)
                rec["flow_metrics"] = m
                flow_level_y_true.append(yt)
                flow_level_y_pred.append(yp)
                ds = entry["dataset"]
                if ds not in flow_level_datasets:
                    flow_level_datasets[ds] = ([], [])
                flow_level_datasets[ds][0].append(yt)
                flow_level_datasets[ds][1].append(yp)
        else:
            # Capture-level evaluation: benign capture FP rate vs malicious capture alarm/majority detection
            gt_is_mal = entry["ground_truth_label"] == "MALICIOUS"
            rec["capture_level_alert_triggered"] = bool(rec["malicious_predictions"] > 0)
            rec["capture_level_majority_malicious"] = bool(rec["malicious_prediction_rate"] >= 0.5)
            rec["capture_level_match_by_majority"] = bool(
                rec["capture_level_majority_malicious"] if gt_is_mal else not rec["capture_level_majority_malicious"]
            )

        per_capture.append(rec)

    overall_flow_metrics = (
        compute_binary_metrics(np.concatenate(flow_level_y_true), np.concatenate(flow_level_y_pred))
        if flow_level_y_true
        else None
    )
    per_dataset_flow_metrics = {
        ds: compute_binary_metrics(np.concatenate(yt_l), np.concatenate(yp_l))
        for ds, (yt_l, yp_l) in flow_level_datasets.items()
    }

    return {
        "model_version": model_manifest.model_version,
        "decision_threshold": model_manifest.decision_threshold,
        "cold_model_load_ms": round(cold_load_ms, 2),
        "captures_total": len(manifest_json["captures"]),
        "captures_processed": sum(1 for r in per_capture if r["status"] == "PROCESSED"),
        "captures_unprocessed": sum(1 for r in per_capture if r["status"] != "PROCESSED"),
        "overall_flow_level_metrics": overall_flow_metrics,
        "per_dataset_flow_level_metrics": per_dataset_flow_metrics,
        "per_capture": per_capture,
    }


def benchmark_pipeline_repeated(
    manifest_json: dict[str, Any],
    pcaps_root: Path,
    model_manifest_path: Path,
    expected_version: str,
    expected_sha256: str,
    capture_ids: list[str],
    repeats: int = 3,
) -> dict[str, Any]:
    """Run repeated warm timing + RSS/peak memory + CPU benchmarks on representative small/medium/large captures."""
    tracemalloc.start()
    predictor, preprocessor, model_manifest, cold_load_ms = _load_predictor_and_preprocessor(
        model_manifest_path, expected_version, expected_sha256
    )
    after_load_cur, after_load_peak = tracemalloc.get_traced_memory()

    by_id = {e["capture_id"]: e for e in manifest_json["captures"]}
    benches = []
    for cid in capture_ids:
        entry = by_id[cid]
        pcap_path = pcaps_root / entry["relative_path"]
        runs = []
        pkt_count = 0
        flow_count = 0
        for _ in range(repeats):
            with tempfile.TemporaryDirectory() as tmp_stage:
                stage_dir = Path(tmp_stage)
                skey = f"{uuid.uuid4()}.pcap"
                shutil.copy2(pcap_path, stage_dir / skey)

                t_cpu0 = time.process_time()
                t0 = time.perf_counter()
                _validate_via_engine(stage_dir, skey, int(entry["file_size_bytes"]), str(entry["sha256"]))
                val_ms = (time.perf_counter() - t0) * 1000.0

                t1 = time.perf_counter()
                bench_profile = (
                    "witness_v1_2"
                    if set(model_manifest.feature_schema)
                    & set(
                        WITNESS_STRUCTURAL_SCAN_FEATURES
                        + WITNESS_TCP_TRANSPORT_FEATURES
                        + WITNESS_CAUSAL_WINDOW_FEATURES
                    )
                    else "cic_unsw_nb15"
                )
                ext_res = extract_flows_from_capture(
                    pcap_path, timeout_seconds=600.0, require_non_empty=False, feature_profile=bench_profile
                )
                ext_ms = (time.perf_counter() - t1) * 1000.0
            pkt_count = ext_res.packet_count
            flow_count = ext_res.flow_count

            raw_df = ext_res.dataframe
            t2 = time.perf_counter()
            prepared = preprocessor.prepare_dataframe(raw_df)
            pre_ms = (time.perf_counter() - t2) * 1000.0

            feature_dicts = prepared.features[list(model_manifest.feature_schema)].to_dict("records")
            obs = [
                ObservationInput(observation_id=f"b:{i}", flow_index=i, features=row_feats)
                for i, row_feats in enumerate(feature_dicts)
            ]
            t3 = time.perf_counter()
            predictor.predict_observations(obs, expected_model_version=model_manifest.model_version)
            inf_ms = (time.perf_counter() - t3) * 1000.0

            # Also time pure vectorized predict_proba for model throughput ceiling
            t4 = time.perf_counter()
            predictor.model.predict_proba(prepared.features)
            vec_inf_ms = (time.perf_counter() - t4) * 1000.0

            tot_ms = val_ms + ext_ms + pre_ms + inf_ms
            cpu_ms = (time.process_time() - t_cpu0) * 1000.0
            runs.append({
                "val_ms": val_ms, "ext_ms": ext_ms, "pre_ms": pre_ms,
                "inf_ms": inf_ms, "vec_inf_ms": vec_inf_ms, "tot_ms": tot_ms, "cpu_ms": cpu_ms,
            })

        def _stat(k: str) -> dict[str, float]:
            vals = [r[k] for r in runs]
            return {"mean_ms": round(statistics.mean(vals), 2), "std_ms": round(statistics.stdev(vals) if len(vals) > 1 else 0.0, 2)}

        inf_mean = statistics.mean(r["inf_ms"] for r in runs)
        vec_mean = statistics.mean(r["vec_inf_ms"] for r in runs)
        tot_mean = statistics.mean(r["tot_ms"] for r in runs)
        benches.append({
            "capture_id": cid,
            "file_size_bytes": entry["file_size_bytes"],
            "packet_count": pkt_count,
            "flow_count": flow_count,
            "repeats": repeats,
            "validation": _stat("val_ms"),
            "extraction": _stat("ext_ms"),
            "preprocessing": _stat("pre_ms"),
            "inference_api": _stat("inf_ms"),
            "inference_vectorized": _stat("vec_inf_ms"),
            "total": _stat("tot_ms"),
            "cpu_time": _stat("cpu_ms"),
            "avg_api_inference_ms_per_flow": round(inf_mean / max(1, flow_count), 5),
            "avg_vec_inference_ms_per_flow": round(vec_mean / max(1, flow_count), 5),
            "api_inference_flows_per_sec": round(flow_count / (inf_mean / 1000.0), 1),
            "vec_inference_flows_per_sec": round(flow_count / (vec_mean / 1000.0), 1),
            "e2e_flows_per_sec": round(flow_count / (tot_mean / 1000.0), 1),
            "e2e_packets_per_sec": round(pkt_count / (tot_mean / 1000.0), 1),
        })

    cur_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    max_rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss if resource is not None else None
    return {
        "model_version": model_manifest.model_version,
        "cold_load_ms": round(cold_load_ms, 2),
        "python_heap_after_load_mb": round(after_load_peak / (1024 * 1024), 2),
        "python_heap_peak_mb": round(peak_mem / (1024 * 1024), 2),
        "process_max_rss_mb": round(max_rss_kb / 1024.0, 2) if max_rss_kb else None,
        "captures": benches,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Execute WITNESS external PCAP validation campaign")
    parser.add_argument("--pcaps-root", type=Path, default=REPO_ROOT / "tests" / "external-pcaps")
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--compare-baseline", action="store_true")
    parser.add_argument("--reuse-baselines-json", type=Path, default=None)
    parser.add_argument("--skip-http-smoke", action="store_true")
    parser.add_argument("--candidate-version", default="WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0")
    args = parser.parse_args()
    pcaps_root = args.pcaps_root.resolve()

    manifest_json = validate_manifest(pcaps_root / "manifest.json", pcaps_root)

    models_dir = Path(os.environ.get("WITNESS_MODELS_DIR", str(ENGINE_ROOT / "training" / "artifacts")))
    v1_1_manifest = models_dir / "WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0" / "manifest.json"
    v1_1_sha = "05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1"

    extracted_cache: dict[str, tuple[Any, float, float]] = {}
    cand_manifest_path = models_dir / args.candidate_version / "manifest.json"
    v1_2_eval = None
    cand_sha = None
    if cand_manifest_path.is_file():
        cand_sha = hashlib.sha256(cand_manifest_path.read_bytes()).hexdigest()
        print(f"=== Evaluating {args.candidate_version} across all external captures ===", flush=True)
        v1_2_eval = evaluate_model_on_external_corpus(
            manifest_json,
            pcaps_root,
            cand_manifest_path,
            args.candidate_version,
            cand_sha,
            extracted_cache=extracted_cache,
        )

    v1_1_eval = None
    v1_0_eval = None
    if args.reuse_baselines_json and args.reuse_baselines_json.is_file():
        prev_report = json.loads(args.reuse_baselines_json.read_text(encoding="utf-8"))
        v1_1_eval = prev_report.get("v1_1_0")
        v1_0_eval = prev_report.get("v1_0_0_baseline")
        print(f"=== Reusing frozen baseline evaluations from {args.reuse_baselines_json} ===", flush=True)

    if v1_1_eval is None:
        print("=== Evaluating v1.1.0 across all external captures ===", flush=True)
        v1_1_eval = evaluate_model_on_external_corpus(
            manifest_json,
            pcaps_root,
            v1_1_manifest,
            "WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0",
            v1_1_sha,
            extracted_cache=extracted_cache,
        )

    if args.compare_baseline and v1_0_eval is None:
        print("=== Evaluating v1.0.0 baseline across all external captures ===", flush=True)
        v1_0_manifest = models_dir / "WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0" / "manifest.json"
        v1_0_sha = "9beff0f761fc6bd009897c9164529ea2fb52dcac7f6d451ab3a007a3d53a40cc"
        v1_0_eval = evaluate_model_on_external_corpus(
            manifest_json,
            pcaps_root,
            v1_0_manifest,
            "WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0",
            v1_0_sha,
            extracted_cache=extracted_cache,
        )

    bench_captures = [
        "ctu-idseval-6/malicious-portscan-2",   # ~15 KB (200 flows)
        "iot-23/malware-8-1-hakai",             # ~2.1 MB (~10k flows)
        "ustc-tfc2016/benign-skype",            # ~4.4 MB
        "ctu-idseval-6/benign-user-traffic-1",  # ~16.8 MB (~2.5k flows, 75k pkts)
    ]
    active_bench_manifest = cand_manifest_path if v1_2_eval is not None else v1_1_manifest
    active_bench_version = args.candidate_version if v1_2_eval is not None else "WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0"
    active_bench_sha = cand_sha if v1_2_eval is not None else v1_1_sha
    assert active_bench_sha is not None
    print(f"=== Running repeated performance benchmarks ({active_bench_version}) ===", flush=True)
    perf_bench = benchmark_pipeline_repeated(
        manifest_json,
        pcaps_root,
        active_bench_manifest,
        active_bench_version,
        active_bench_sha,
        bench_captures,
        repeats=3,
    )

    http_smoke = []
    if not args.skip_http_smoke:
        smoke_specs = [e for e in manifest_json["captures"] if e["capture_id"] in {
            "ctu-idseval-6/benign-user-traffic-1",
            "ctu-idseval-6/malicious-malware-1",
            "iot-23/honeypot-4-1-benign",
            "iot-23/malware-8-1-hakai",
            "ctu-13/botnet-45-rbot-dos-icmp",
            "ustc-tfc2016/benign-facetime",
            "ustc-tfc2016/malware-tinba",
        }]
        print(f"=== Running FastAPI HTTP endpoint smoke verification on {len(smoke_specs)} captures ({active_bench_version}) ===", flush=True)
        http_smoke = run_http_smoke_check_via_fastapi(
            pcaps_root,
            active_bench_manifest,
            active_bench_version,
            active_bench_sha,
            smoke_specs,
        )

    report = {
        "v1_2_0": v1_2_eval,
        "v1_1_0": v1_1_eval,
        "v1_0_0_baseline": v1_0_eval,
        "performance_benchmark": perf_bench,
        "fastapi_http_smoke": http_smoke,
    }
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved validation report JSON -> {args.output_json}", flush=True)


if __name__ == "__main__":
    main()
