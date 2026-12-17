"""Prepare the cross-domain training corpus (CIC-UNSW-NB15 + CIC-IDS2017 + CSE-CIC-IDS2018) for WIT-46 v1.1.0."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile

import numpy as np
import pandas as pd

ENGINE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_ROOT.parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.schemas import (
    CIC_UNSW_NB15_CLASS_NAMES,
    CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS,
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS,
)

ALL_76 = list(CIC_UNSW_NB15_FEATURE_COLUMNS)
INVARIANT_53 = list(CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS)

MAP_IDS2017_TO_UNSW = {
    "Flow Duration": "Flow Duration",
    "Total Fwd Packets": "Total Fwd Packet",
    "Total Backward Packets": "Total Bwd packets",
    "Total Length of Fwd Packets": "Total Length of Fwd Packet",
    "Total Length of Bwd Packets": "Total Length of Bwd Packet",
    "Fwd Packet Length Max": "Fwd Packet Length Max",
    "Fwd Packet Length Min": "Fwd Packet Length Min",
    "Fwd Packet Length Mean": "Fwd Packet Length Mean",
    "Fwd Packet Length Std": "Fwd Packet Length Std",
    "Bwd Packet Length Max": "Bwd Packet Length Max",
    "Bwd Packet Length Min": "Bwd Packet Length Min",
    "Bwd Packet Length Mean": "Bwd Packet Length Mean",
    "Bwd Packet Length Std": "Bwd Packet Length Std",
    "Flow Bytes/s": "Flow Bytes/s",
    "Flow Packets/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Std": "Flow IAT Std",
    "Flow IAT Max": "Flow IAT Max",
    "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Total": "Fwd IAT Total",
    "Fwd IAT Mean": "Fwd IAT Mean",
    "Fwd IAT Std": "Fwd IAT Std",
    "Fwd IAT Max": "Fwd IAT Max",
    "Fwd IAT Min": "Fwd IAT Min",
    "Bwd IAT Total": "Bwd IAT Total",
    "Bwd IAT Mean": "Bwd IAT Mean",
    "Bwd IAT Std": "Bwd IAT Std",
    "Bwd IAT Max": "Bwd IAT Max",
    "Bwd IAT Min": "Bwd IAT Min",
    "Fwd PSH Flags": "Fwd PSH Flags",
    "Bwd PSH Flags": "Bwd PSH Flags",
    "Fwd URG Flags": "Fwd URG Flags",
    "Bwd URG Flags": "Bwd URG Flags",
    "Fwd Header Length": "Fwd Header Length",
    "Bwd Header Length": "Bwd Header Length",
    "Fwd Packets/s": "Fwd Packets/s",
    "Bwd Packets/s": "Bwd Packets/s",
    "Min Packet Length": "Packet Length Min",
    "Max Packet Length": "Packet Length Max",
    "Packet Length Mean": "Packet Length Mean",
    "Packet Length Std": "Packet Length Std",
    "Packet Length Variance": "Packet Length Variance",
    "FIN Flag Count": "FIN Flag Count",
    "SYN Flag Count": "SYN Flag Count",
    "RST Flag Count": "RST Flag Count",
    "PSH Flag Count": "PSH Flag Count",
    "ACK Flag Count": "ACK Flag Count",
    "URG Flag Count": "URG Flag Count",
    "CWE Flag Count": "CWR Flag Count",
    "ECE Flag Count": "ECE Flag Count",
    "Down/Up Ratio": "Down/Up Ratio",
    "Average Packet Size": "Average Packet Size",
    "Avg Fwd Segment Size": "Fwd Segment Size Avg",
    "Avg Bwd Segment Size": "Bwd Segment Size Avg",
    "Fwd Avg Bytes/Bulk": "Fwd Bytes/Bulk Avg",
    "Fwd Avg Packets/Bulk": "Fwd Packet/Bulk Avg",
    "Fwd Avg Bulk Rate": "Fwd Bulk Rate Avg",
    "Bwd Avg Bytes/Bulk": "Bwd Bytes/Bulk Avg",
    "Bwd Avg Packets/Bulk": "Bwd Packet/Bulk Avg",
    "Bwd Avg Bulk Rate": "Bwd Bulk Rate Avg",
    "Subflow Fwd Packets": "Subflow Fwd Packets",
    "Subflow Fwd Bytes": "Subflow Fwd Bytes",
    "Subflow Bwd Packets": "Subflow Bwd Packets",
    "Subflow Bwd Bytes": "Subflow Bwd Bytes",
    "Init_Win_bytes_forward": "FWD Init Win Bytes",
    "Init_Win_bytes_backward": "Bwd Init Win Bytes",
    "act_data_pkt_fwd": "Fwd Act Data Pkts",
    "min_seg_size_forward": "Fwd Seg Size Min",
    "Active Mean": "Active Mean",
    "Active Std": "Active Std",
    "Active Max": "Active Max",
    "Active Min": "Active Min",
    "Idle Mean": "Idle Mean",
    "Idle Std": "Idle Std",
    "Idle Max": "Idle Max",
    "Idle Min": "Idle Min",
}

MAP_IDS2018_TO_UNSW = {
    "Flow Duration": "Flow Duration",
    "Tot Fwd Pkts": "Total Fwd Packet",
    "Tot Bwd Pkts": "Total Bwd packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packet",
    "TotLen Bwd Pkts": "Total Length of Bwd Packet",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Std": "Flow IAT Std",
    "Flow IAT Max": "Flow IAT Max",
    "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Tot": "Fwd IAT Total",
    "Fwd IAT Mean": "Fwd IAT Mean",
    "Fwd IAT Std": "Fwd IAT Std",
    "Fwd IAT Max": "Fwd IAT Max",
    "Fwd IAT Min": "Fwd IAT Min",
    "Bwd IAT Tot": "Bwd IAT Total",
    "Bwd IAT Mean": "Bwd IAT Mean",
    "Bwd IAT Std": "Bwd IAT Std",
    "Bwd IAT Max": "Bwd IAT Max",
    "Bwd IAT Min": "Bwd IAT Min",
    "Fwd PSH Flags": "Fwd PSH Flags",
    "Bwd PSH Flags": "Bwd PSH Flags",
    "Fwd URG Flags": "Fwd URG Flags",
    "Bwd URG Flags": "Bwd URG Flags",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s",
    "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Packet Length Min",
    "Pkt Len Max": "Packet Length Max",
    "Pkt Len Mean": "Packet Length Mean",
    "Pkt Len Std": "Packet Length Std",
    "Pkt Len Var": "Packet Length Variance",
    "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count",
    "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
    "URG Flag Cnt": "URG Flag Count",
    "CWE Flag Count": "CWR Flag Count",
    "ECE Flag Cnt": "ECE Flag Count",
    "Down/Up Ratio": "Down/Up Ratio",
    "Pkt Size Avg": "Average Packet Size",
    "Fwd Seg Size Avg": "Fwd Segment Size Avg",
    "Bwd Seg Size Avg": "Bwd Segment Size Avg",
    "Fwd Byts/b Avg": "Fwd Bytes/Bulk Avg",
    "Fwd Pkts/b Avg": "Fwd Packet/Bulk Avg",
    "Fwd Blk Rate Avg": "Fwd Bulk Rate Avg",
    "Bwd Byts/b Avg": "Bwd Bytes/Bulk Avg",
    "Bwd Pkts/b Avg": "Bwd Packet/Bulk Avg",
    "Bwd Blk Rate Avg": "Bwd Bulk Rate Avg",
    "Subflow Fwd Pkts": "Subflow Fwd Packets",
    "Subflow Fwd Byts": "Subflow Fwd Bytes",
    "Subflow Bwd Pkts": "Subflow Bwd Packets",
    "Subflow Bwd Byts": "Subflow Bwd Bytes",
    "Init Fwd Win Byts": "FWD Init Win Bytes",
    "Init Bwd Win Byts": "Bwd Init Win Bytes",
    "Fwd Act Data Pkts": "Fwd Act Data Pkts",
    "Fwd Seg Size Min": "Fwd Seg Size Min",
    "Active Mean": "Active Mean",
    "Active Std": "Active Std",
    "Active Max": "Active Max",
    "Active Min": "Active Min",
    "Idle Mean": "Idle Mean",
    "Idle Std": "Idle Std",
    "Idle Max": "Idle Max",
    "Idle Min": "Idle Min",
}


SUBFLOW_COLUMNS: tuple[str, ...] = (
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
)

ZERO_DURATION_RATE_COLUMNS: tuple[str, ...] = (
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packets/s",
    "Bwd Packets/s",
)


def normalize_zero_duration_rates(df: pd.DataFrame) -> pd.DataFrame:
    """Align zero-duration infinite/NaN rates to 0.0 (matching cic_unsw_extractor.py)."""
    out = df.copy()
    if "Flow Duration" not in out.columns:
        return out
    zero_dur = pd.to_numeric(out["Flow Duration"], errors="coerce") == 0
    for col in ZERO_DURATION_RATE_COLUMNS:
        if col in out.columns:
            vals = pd.to_numeric(out[col], errors="coerce")
            mask = zero_dur & ~np.isfinite(vals)
            if mask.any():
                out.loc[mask, col] = 0.0
    return out


def harmonize_subflow_to_v4(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize Java-V3 sub-second Subflow counts/bytes (Total -> 0.0) to match Java-V4/Data.csv."""
    out = df.copy()
    if "Flow Duration" not in out.columns:
        return out
    dur = pd.to_numeric(out["Flow Duration"], errors="coerce")
    sub_1s = dur < 1_000_000
    if sub_1s.any():
        for col in SUBFLOW_COLUMNS:
            if col in out.columns:
                out.loc[sub_1s, col] = 0.0
    return out


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _dedup_conflicting_76(df: pd.DataFrame, prefix: str) -> tuple[pd.DataFrame, int]:
    hashes = pd.util.hash_pandas_object(df[ALL_76], index=False).astype(str)
    df = df.copy()
    df["group_id"] = prefix + hashes
    grp_n = df.groupby("group_id")["is_attack"].nunique()
    conflicting = set(grp_n[grp_n > 1].index)
    before = len(df)
    df = df[~df["group_id"].isin(conflicting)].reset_index(drop=True)
    return df, before - len(df)


def load_unsw(unsw_dir: Path) -> tuple[pd.DataFrame, dict]:
    data_path = unsw_dir / "Data.csv"
    label_path = unsw_dir / "Label.csv"
    data = pd.read_csv(data_path)
    labels = pd.read_csv(label_path)
    df = data[ALL_76].copy()
    df["label_raw"] = [CIC_UNSW_NB15_CLASS_NAMES[int(i)] for i in labels["Label"].to_numpy()]
    df["is_attack"] = (df["label_raw"] != "Benign").astype(int)
    df["dataset_source"] = "CIC-UNSW-NB15"
    df, dropped = _dedup_conflicting_76(df, "unsw_")
    meta = {
        "files": {data_path.name: sha256_file(data_path), label_path.name: sha256_file(label_path)},
        "rows_after_dedup": int(len(df)),
        "conflicting_rows_removed": int(dropped),
    }
    return df, meta


def load_ids2017(zpath: Path, seed: int = 42, *, harmonize: bool = False) -> tuple[pd.DataFrame, dict]:
    rng = np.random.default_rng(seed)
    parts: list[pd.DataFrame] = []
    per_file_stats: dict[str, int] = {}
    with zipfile.ZipFile(zpath) as zf:
        for fn in sorted(zf.namelist()):
            if not fn.endswith(".csv"):
                continue
            with zf.open(fn) as handle:
                raw = pd.read_csv(handle, encoding="latin1", low_memory=False)
            raw.columns = [c.strip() for c in raw.columns]
            raw = raw.dropna(subset=["Label"])
            raw["label_raw"] = raw["Label"].astype(str).str.strip()
            renamed = raw[list(MAP_IDS2017_TO_UNSW.keys())].rename(columns=MAP_IDS2017_TO_UNSW)
            for col in ALL_76:
                renamed[col] = pd.to_numeric(renamed[col], errors="coerce")
            renamed["label_raw"] = raw["label_raw"].values
            if harmonize:
                renamed = harmonize_subflow_to_v4(normalize_zero_duration_rates(renamed))
            valid = (
                np.isfinite(renamed[ALL_76].to_numpy()).all(axis=1)
                & (renamed["Flow Duration"].to_numpy() >= 0)
                & (renamed["Fwd Header Length"].to_numpy() >= 0)
                & (renamed["Bwd Header Length"].to_numpy() >= 0)
                & (renamed["Fwd Seg Size Min"].to_numpy() >= 0)
            )
            clean = renamed.loc[valid].reset_index(drop=True)
            keep_idx = []
            for lbl, sub in clean.groupby("label_raw"):
                cap = 35000 if lbl == "BENIGN" else 40000
                if len(sub) > cap:
                    keep_idx.append(rng.choice(sub.index.to_numpy(), size=cap, replace=False))
                else:
                    keep_idx.append(sub.index.to_numpy())
            sampled = clean.loc[np.concatenate(keep_idx)].copy()
            sampled["is_attack"] = (sampled["label_raw"] != "BENIGN").astype(int)
            sampled["dataset_source"] = "CIC-IDS2017"
            per_file_stats[fn.split("/")[-1]] = int(len(sampled))
            parts.append(sampled)

    out, dropped = _dedup_conflicting_76(pd.concat(parts, ignore_index=True), "ids17_")
    meta = {
        "files": {zpath.name: sha256_file(zpath)},
        "sampled_per_file": per_file_stats,
        "rows_after_dedup": int(len(out)),
        "conflicting_rows_removed": int(dropped),
    }
    return out, meta


def load_ids2018(ids18_dir: Path, seed: int = 42, *, harmonize: bool = False) -> tuple[pd.DataFrame, dict]:
    rng = np.random.default_rng(seed)
    parts: list[pd.DataFrame] = []
    file_hashes: dict[str, str] = {}
    sampled_per_file: dict[str, int] = {}
    for fn in sorted(ids18_dir.glob("*.csv")):
        file_hashes[fn.name] = sha256_file(fn)
        raw = pd.read_csv(fn, low_memory=False)
        raw = raw[raw["Label"] != "Label"].dropna(subset=["Label"]).reset_index(drop=True)
        raw["label_raw"] = raw["Label"].astype(str).str.strip()
        renamed = raw[list(MAP_IDS2018_TO_UNSW.keys())].rename(columns=MAP_IDS2018_TO_UNSW)
        for col in ALL_76:
            renamed[col] = pd.to_numeric(renamed[col], errors="coerce")
        renamed["label_raw"] = raw["label_raw"].values
        if harmonize:
            renamed = harmonize_subflow_to_v4(normalize_zero_duration_rates(renamed))
        valid = (
            np.isfinite(renamed[ALL_76].to_numpy()).all(axis=1)
            & (renamed["Flow Duration"].to_numpy() >= 0)
            & (renamed["Fwd Header Length"].to_numpy() >= 0)
            & (renamed["Bwd Header Length"].to_numpy() >= 0)
            & (renamed["Fwd Seg Size Min"].to_numpy() >= 0)
        )
        clean = renamed.loc[valid].reset_index(drop=True)
        keep_idx = []
        for _lbl, sub in clean.groupby("label_raw"):
            cap = 70000
            if len(sub) > cap:
                keep_idx.append(rng.choice(sub.index.to_numpy(), size=cap, replace=False))
            else:
                keep_idx.append(sub.index.to_numpy())
        sampled = clean.loc[np.concatenate(keep_idx)].copy()
        sampled["is_attack"] = (sampled["label_raw"] != "Benign").astype(int)
        sampled["dataset_source"] = "CSE-CIC-IDS2018"
        sampled_per_file[fn.name] = int(len(sampled))
        parts.append(sampled)

    out, dropped = _dedup_conflicting_76(pd.concat(parts, ignore_index=True), "ids18_")
    meta = {
        "files": file_hashes,
        "sampled_per_file": sampled_per_file,
        "rows_after_dedup": int(len(out)),
        "conflicting_rows_removed": int(dropped),
    }
    return out, meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Build cross-domain 53-feature training corpus for WITNESS v1.1.0")
    parser.add_argument("--unsw-dir", type=Path, default=REPO_ROOT / "Dataset/CIC-UNSW-NB15/raw")
    parser.add_argument("--ids2017-zip", type=Path, required=True)
    parser.add_argument("--ids2018-dir", type=Path, required=True)
    parser.add_argument("--output-csv", type=Path, required=True)
    parser.add_argument("--provenance-json", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--harmonize",
        action="store_true",
        help="Normalize Flow Duration==0 rates to 0.0 and sub-1s Subflow* columns to Java-V4 parity.",
    )
    args = parser.parse_args()

    unsw, unsw_meta = load_unsw(args.unsw_dir)
    ids17, ids17_meta = load_ids2017(args.ids2017_zip, seed=args.seed, harmonize=args.harmonize)
    ids18, ids18_meta = load_ids2018(args.ids2018_dir, seed=args.seed, harmonize=args.harmonize)

    combined = pd.concat([unsw, ids17, ids18], ignore_index=True)
    combined["Label"] = np.where(combined["is_attack"] == 1, "Attack", "Benign")

    strata = combined["dataset_source"] + "_" + combined["is_attack"].astype(str)
    counts = strata.value_counts().to_dict()
    max_c = max(counts.values())
    raw_w = strata.map(lambda s: (max_c / counts[s]) ** 0.5).to_numpy(dtype=np.float64)
    combined["sample_weight"] = raw_w / np.mean(raw_w)

    export_cols = INVARIANT_53 + ["Label", "group_id", "sample_weight", "dataset_source", "label_raw"]
    args.output_csv.parent.mkdir(parents=True, exist_ok=True)
    combined[export_cols].to_csv(args.output_csv, index=False)

    provenance = {
        "seed": args.seed,
        "total_rows": int(len(combined)),
        "feature_count": len(INVARIANT_53),
        "excluded_feature_count": len(CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS),
        "strata_counts": {str(k): int(v) for k, v in counts.items()},
        "datasets": {
            "CIC-UNSW-NB15": unsw_meta,
            "CIC-IDS2017": ids17_meta,
            "CSE-CIC-IDS2018": ids18_meta,
        },
        "output_csv_sha256": sha256_file(args.output_csv),
    }
    args.provenance_json.parent.mkdir(parents=True, exist_ok=True)
    args.provenance_json.write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    print(json.dumps(provenance, indent=2))


if __name__ == "__main__":
    main()
