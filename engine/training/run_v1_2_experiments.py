"""Execute Experiments A-E, LODO generalization folds, model-family comparisons, and validation calibration."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
import time
from typing import Any

from catboost import CatBoostClassifier
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold

ENGINE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_ROOT.parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.calibration import ProbabilityCalibrator, calibration_metrics  # noqa: E402
from app.services.schemas import (  # noqa: E402
    CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS,
    WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS,
    WITNESS_UNIVERSAL_53_FEATURE_COLUMNS,
    WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS,
)

LODO_FOLDS: dict[str, set[str]] = {
    "fold_iot23": {"IoT-23-Honeypot", "IoT-23-Train"},
    "fold_ctu": {"CTU-Normal", "CTU-13-Train"},
    "fold_ustc": {"USTC-TFC2016-Train"},
    "fold_ws_nmap": {"Wireshark-Discovery", "NMap-Captures"},
}


def _to_binary(labels: pd.Series) -> np.ndarray:
    return (~labels.astype(str).isin({"BENIGN", "Benign", "0"})).astype(np.int32).to_numpy()


def compute_metrics(
    y_true_bin: np.ndarray,
    probs_mal: np.ndarray,
    *,
    threshold: float = 0.5,
) -> dict[str, Any]:
    y_true = np.asarray(y_true_bin, dtype=np.int32)
    probs = np.clip(np.asarray(probs_mal, dtype=np.float64), 0.0, 1.0)
    y_pred = (probs >= threshold).astype(np.int32)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    prec, rec, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, pos_label=1, average="binary", zero_division=0.0
    )
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0.0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0.0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else None
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else None
    has_both = len(np.unique(y_true)) == 2
    roc_auc = float(roc_auc_score(y_true, probs)) if has_both else None
    pr_auc = float(average_precision_score(y_true, probs)) if has_both else None
    cal = calibration_metrics(y_true, probs)
    return {
        "n": int(len(y_true)),
        "pos": int(np.sum(y_true == 1)),
        "neg": int(np.sum(y_true == 0)),
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(prec), 6),
        "recall": round(float(rec), 6),
        "f1": round(float(f1), 6),
        "macro_f1": round(macro_f1, 6),
        "weighted_f1": round(weighted_f1, 6),
        "fpr": round(fpr, 6) if fpr is not None else None,
        "fnr": round(fnr, 6) if fnr is not None else None,
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
        **cal,
    }


def _prepare_matrices(
    train_df: pd.DataFrame,
    eval_df: pd.DataFrame,
    features: list[str],
) -> tuple[np.ndarray, np.ndarray]:
    X_tr = train_df[features].replace([np.inf, -np.inf], np.nan)
    X_ev = eval_df[features].replace([np.inf, -np.inf], np.nan)
    imp = SimpleImputer(strategy="median")
    return imp.fit_transform(X_tr), imp.transform(X_ev)


def fit_predict_catboost(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    eval_df: pd.DataFrame,
    features: list[str],
    *,
    iterations: int = 500,
    learning_rate: float = 0.05,
    depth: int = 6,
    l2_leaf_reg: float = 5.0,
    auto_class_weights: str | None = "Balanced",
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray, float]:
    X_tr, X_val = _prepare_matrices(train_df, val_df, features)
    _, X_ev = _prepare_matrices(train_df, eval_df, features)
    y_tr = train_df["Label"].astype(str).tolist()
    y_val = val_df["Label"].astype(str).tolist()
    sw_tr = train_df["sample_weight"].to_numpy(dtype=np.float64) if "sample_weight" in train_df.columns else None

    kwargs: dict[str, Any] = {
        "iterations": iterations,
        "learning_rate": learning_rate,
        "depth": depth,
        "l2_leaf_reg": l2_leaf_reg,
        "random_seed": seed,
        "thread_count": -1,
        "verbose": False,
        "allow_writing_files": False,
    }
    if auto_class_weights and auto_class_weights.lower() != "none":
        kwargs["auto_class_weights"] = auto_class_weights

    t0 = time.perf_counter()
    model = CatBoostClassifier(**kwargs)
    model.fit(X_tr, y_tr, sample_weight=sw_tr, eval_set=(X_val, y_val), early_stopping_rounds=50)
    elapsed = round(time.perf_counter() - t0, 3)

    atk_idx = list(model.classes_).index("ATTACK")
    p_val = np.asarray(model.predict_proba(X_val)[:, atk_idx], dtype=np.float64)
    p_ev = np.asarray(model.predict_proba(X_ev)[:, atk_idx], dtype=np.float64)
    return p_val, p_ev, elapsed


def _stratified_group_split(
    df: pd.DataFrame, *, n_splits: int = 4, val_fold: int = 0, seed: int = 42
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Deterministically partition by ``group_id`` keeping both BENIGN and ATTACK classes in each side."""
    y_bin = _to_binary(df["Label"])
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    splits = list(sgkf.split(df, y_bin, df["group_id"]))
    tr_idx, te_idx = splits[val_fold % len(splits)]
    return df.iloc[tr_idx].reset_index(drop=True), df.iloc[te_idx].reset_index(drop=True)


def run_lodo_suite(
    df: pd.DataFrame,
    features: list[str],
    *,
    tag: str,
    depth: int = 6,
    l2_leaf_reg: float = 8.0,
    learning_rate: float = 0.05,
    auto_class_weights: str | None = "Balanced",
    calibration_method: str = "none",
    seed: int = 42,
) -> dict[str, Any]:
    """Run 4-fold Leave-One-Dataset-Out over PCAP dataset families (holding CSVs if present in train)."""
    fold_results: dict[str, Any] = {}
    oof_y: list[np.ndarray] = []
    oof_p: list[np.ndarray] = []

    for fold_name, held_datasets in LODO_FOLDS.items():
        test_mask = df["dataset_source"].isin(held_datasets)
        if int(test_mask.sum()) == 0:
            continue
        test_df = df.loc[test_mask].reset_index(drop=True)
        rem_df = df.loc[~test_mask].reset_index(drop=True)

        # Group-aware stratified internal validation split inside training folds (early stopping + calibration ONLY)
        tr_df, va_df = _stratified_group_split(rem_df, n_splits=5, val_fold=0, seed=seed)

        p_val, p_test, dur = fit_predict_catboost(
            tr_df,
            va_df,
            test_df,
            features,
            depth=depth,
            l2_leaf_reg=l2_leaf_reg,
            learning_rate=learning_rate,
            auto_class_weights=auto_class_weights,
            seed=seed,
        )
        y_val_bin = (va_df["Label"] == "ATTACK").astype(int).to_numpy()
        if calibration_method != "none" and len(np.unique(y_val_bin)) == 2:
            cal = ProbabilityCalibrator.fit(p_val, y_val_bin, method=calibration_method)
            p_test = cal.calibrate_malicious_probabilities(p_test)

        y_test_bin = (test_df["Label"] == "ATTACK").astype(int).to_numpy()
        fold_m = compute_metrics(y_test_bin, p_test, threshold=0.5)
        fold_m["train_seconds"] = dur
        fold_results[fold_name] = fold_m
        oof_y.append(y_test_bin)
        oof_p.append(p_test)
        print(
            f"[LODO {tag:22s} | {fold_name:12s}] n={fold_m['n']:6d} "
            f"macroF1={fold_m['macro_f1']:.4f} rec={fold_m['recall']:.4f} prec={fold_m['precision']:.4f} "
            f"fpr={fold_m['fpr']} ece={fold_m['ece']:.4f}",
            flush=True,
        )

    all_y = np.concatenate(oof_y)
    all_p = np.concatenate(oof_p)
    pooled = compute_metrics(all_y, all_p, threshold=0.5)
    print(
        f"[LODO {tag:22s} | POOLED_OOF  ] n={pooled['n']:6d} "
        f"macroF1={pooled['macro_f1']:.4f} rec={pooled['recall']:.4f} prec={pooled['precision']:.4f} "
        f"fpr={pooled['fpr']:.4f} brier={pooled['brier_score']:.4f} ece={pooled['ece']:.4f}",
        flush=True,
    )
    return {"folds": fold_results, "pooled_oof": pooled}


def run_internal_scenario_comparison(
    pcap_df: pd.DataFrame,
    features: list[str],
    *,
    seed: int = 42,
) -> dict[str, Any]:
    """Compare CatBoost, HistGradientBoosting, RandomForest, calibration, and thresholds strictly on internal PCAP group splits."""
    trv_df, te_df = _stratified_group_split(pcap_df, n_splits=4, val_fold=0, seed=seed)
    tr_df, va_df = _stratified_group_split(trv_df, n_splits=4, val_fold=1, seed=seed + 1)

    y_tr_bin = (tr_df["Label"] == "ATTACK").astype(int).to_numpy()
    y_va_bin = (va_df["Label"] == "ATTACK").astype(int).to_numpy()
    y_te_bin = (te_df["Label"] == "ATTACK").astype(int).to_numpy()
    sw_tr = tr_df["sample_weight"].to_numpy(dtype=np.float64)

    X_tr, X_va = _prepare_matrices(tr_df, va_df, features)
    _, X_te = _prepare_matrices(tr_df, te_df, features)

    out: dict[str, Any] = {
        "split_groups": {
            "train_groups": sorted(tr_df["group_id"].unique().tolist()),
            "val_groups": sorted(va_df["group_id"].unique().tolist()),
            "test_groups": sorted(te_df["group_id"].unique().tolist()),
        },
        "models": {},
        "calibration_and_thresholds": {},
    }

    # 1. CatBoost HP variants
    for label, kwargs in [
        ("CatBoost_d5_l2_5_Bal", {"depth": 5, "l2_leaf_reg": 5.0, "learning_rate": 0.05, "auto_class_weights": "Balanced"}),
        ("CatBoost_d6_l2_8_Bal", {"depth": 6, "l2_leaf_reg": 8.0, "learning_rate": 0.05, "auto_class_weights": "Balanced"}),
        ("CatBoost_d6_l2_12_SqrtBal", {"depth": 6, "l2_leaf_reg": 12.0, "learning_rate": 0.04, "auto_class_weights": "SqrtBalanced"}),
        ("CatBoost_d7_l2_15_None", {"depth": 7, "l2_leaf_reg": 15.0, "learning_rate": 0.04, "auto_class_weights": None}),
    ]:
        pv, pt, dur = fit_predict_catboost(tr_df, va_df, te_df, features, seed=seed, **kwargs)
        out["models"][label] = {
            "val": compute_metrics(y_va_bin, pv),
            "test": compute_metrics(y_te_bin, pt),
            "train_seconds": dur,
            "_raw_val_p": pv,
            "_raw_test_p": pt,
        }

    # 2. HistGradientBoosting baseline
    t0 = time.perf_counter()
    hgb = HistGradientBoostingClassifier(max_iter=300, max_depth=6, l2_regularization=5.0, random_state=seed)
    hgb.fit(X_tr, y_tr_bin, sample_weight=sw_tr)
    hgb_dur = round(time.perf_counter() - t0, 3)
    out["models"]["HistGradientBoosting"] = {
        "val": compute_metrics(y_va_bin, hgb.predict_proba(X_va)[:, 1]),
        "test": compute_metrics(y_te_bin, hgb.predict_proba(X_te)[:, 1]),
        "train_seconds": hgb_dur,
    }

    # 3. RandomForest baseline
    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=200, max_depth=16, min_samples_leaf=5, class_weight="balanced_subsample", n_jobs=-1, random_state=seed
    )
    rf.fit(X_tr, y_tr_bin, sample_weight=sw_tr)
    rf_dur = round(time.perf_counter() - t0, 3)
    out["models"]["RandomForest"] = {
        "val": compute_metrics(y_va_bin, rf.predict_proba(X_va)[:, 1]),
        "test": compute_metrics(y_te_bin, rf.predict_proba(X_te)[:, 1]),
        "train_seconds": rf_dur,
    }

    # Select best CatBoost by validation macro F1 for calibration & threshold sweep
    cb_keys = [k for k in out["models"] if k.startswith("CatBoost_")]
    best_cb = max(cb_keys, key=lambda k: out["models"][k]["val"]["macro_f1"])
    raw_pv = out["models"][best_cb].pop("_raw_val_p")
    raw_pt = out["models"][best_cb].pop("_raw_test_p")
    for k in cb_keys:
        out["models"][k].pop("_raw_val_p", None)
        out["models"][k].pop("_raw_test_p", None)

    for method in ("none", "platt", "isotonic"):
        cal = ProbabilityCalibrator.fit(raw_pv, y_va_bin, method=method)
        pv_cal = cal.calibrate_malicious_probabilities(raw_pv)
        pt_cal = cal.calibrate_malicious_probabilities(raw_pt)
        thresh_sweep = []
        for thr in (0.35, 0.40, 0.45, 0.50, 0.54, 0.60, 0.65):
            vm = compute_metrics(y_va_bin, pv_cal, threshold=thr)
            tm = compute_metrics(y_te_bin, pt_cal, threshold=thr)
            thresh_sweep.append({"threshold": thr, "val": vm, "test": tm})
        out["calibration_and_thresholds"][f"{best_cb}_{method}"] = {
            "val_cal_metrics": calibration_metrics(y_va_bin, pv_cal),
            "test_cal_metrics": calibration_metrics(y_te_bin, pt_cal),
            "sweep": thresh_sweep,
        }

    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run WITNESS v1.2.0 Experiments A-E and LODO validation.")
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=Path(r"C:\Users\soula\.gemini\antigravity\brain\1e27fd77-0615-48db-a7c6-6de3e36fd8d7\scratch\v1_2_corpus"),
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    pcap_df = pd.read_csv(args.corpus_dir / "corpus_pcap_63.csv", low_memory=False)
    uni_df = pd.read_csv(args.corpus_dir / "corpus_universal_53.csv", low_memory=False)
    pcap_df["Label"] = np.where(_to_binary(pcap_df["Label"]) == 1, "ATTACK", "BENIGN")
    uni_df["Label"] = np.where(_to_binary(uni_df["Label"]) == 1, "ATTACK", "BENIGN")

    inv49 = list(CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS)
    uni53 = list(WITNESS_UNIVERSAL_53_FEATURE_COLUMNS)
    scan58 = list(WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS)
    scan63 = list(WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS)

    results: dict[str, Any] = {}

    # Experiment A: Corrected baseline (INVARIANT_49 on CSV-only) evaluated on CSV test & OOD PCAPs
    csv_only = uni_df[uni_df["dataset_source"].isin(["CIC-UNSW-NB15", "CIC-IDS2017", "CSE-CIC-IDS2018"])].reset_index(drop=True)
    gss_csv = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=args.seed)
    c_trv, c_te = next(gss_csv.split(csv_only, csv_only["Label"], csv_only["group_id"]))
    csv_trv = csv_only.iloc[c_trv].reset_index(drop=True)
    csv_te = csv_only.iloc[c_te].reset_index(drop=True)
    gss_cv = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=args.seed + 1)
    c_tr, c_va = next(gss_cv.split(csv_trv, csv_trv["Label"], csv_trv["group_id"]))
    p_va_a, p_te_a, t_a = fit_predict_catboost(csv_trv.iloc[c_tr], csv_trv.iloc[c_va], csv_te, inv49, seed=args.seed)
    _, p_pcap_ood_a, _ = fit_predict_catboost(csv_trv.iloc[c_tr], csv_trv.iloc[c_va], pcap_df, inv49, seed=args.seed)
    results["exp_A_csv_only_inv49"] = {
        "in_dist_csv_test": compute_metrics((csv_te["Label"] == "ATTACK").astype(int).to_numpy(), p_te_a),
        "ood_all_train_pcaps": compute_metrics((pcap_df["Label"] == "ATTACK").astype(int).to_numpy(), p_pcap_ood_a),
        "train_seconds": t_a,
    }
    print("[EXP A CSV_ONLY_INV49]", results["exp_A_csv_only_inv49"], flush=True)

    # Experiments B & C & D: Leave-One-Dataset-Out Generalization across Feature Schemas & Corpora
    results["exp_B_D_lodo_universal53_csv_plus_pcap"] = run_lodo_suite(
        uni_df, uni53, tag="B2_UNI53_CSV+PCAP", seed=args.seed
    )
    results["exp_C1_lodo_inv49_pcap_only"] = run_lodo_suite(
        pcap_df, inv49, tag="C1_INV49_PCAP", seed=args.seed
    )
    results["exp_C2_lodo_uni53_pcap_only"] = run_lodo_suite(
        pcap_df, uni53, tag="C2_UNI53_PCAP", seed=args.seed
    )
    results["exp_C3_lodo_scan58_pcap_only"] = run_lodo_suite(
        pcap_df, scan58, tag="C3_SCAN58_PCAP", seed=args.seed
    )
    results["exp_C4_D_lodo_scan63_pcap_only"] = run_lodo_suite(
        pcap_df, scan63, tag="C4_SCAN63_PCAP", seed=args.seed
    )

    # Check UNSW in-distribution performance for UNIVERSAL_53 (CSV+PCAP)
    u_trv, u_te = next(gss_csv.split(csv_only, csv_only["Label"], csv_only["group_id"]))
    unsw_tr_all = pd.concat([csv_only.iloc[u_trv], uni_df[~uni_df["dataset_source"].isin(["CIC-UNSW-NB15", "CIC-IDS2017", "CSE-CIC-IDS2018"])]], ignore_index=True)
    _, p_unsw_test_b2, _ = fit_predict_catboost(unsw_tr_all, csv_trv.iloc[c_va], csv_te, uni53, seed=args.seed)
    results["exp_B2_in_dist_csv_test"] = compute_metrics((csv_te["Label"] == "ATTACK").astype(int).to_numpy(), p_unsw_test_b2)

    # Experiment E: Hyperparameters, Model Families (CatBoost/HistGBM/RF), Calibration & Threshold Sweep
    results["exp_E_pcap63_tuning_and_calibration"] = run_internal_scenario_comparison(
        pcap_df, scan63, seed=args.seed
    )
    results["exp_E_uni53_tuning_and_calibration"] = run_internal_scenario_comparison(
        pcap_df, uni53, seed=args.seed
    )

    out_path = args.corpus_dir / "experiments_summary.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"EXPERIMENTS_COMPLETE -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
