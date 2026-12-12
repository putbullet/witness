"""Deterministic local sample generator for development and smoke tests.

Important:
    Samples produced here are strictly for development, debugging, and smoke
    tests. Never commit real dataset samples to Git or report sample-set metrics
    as final model performance.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Sequence

import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit


def generate_deterministic_sample(
    data_csv: Path,
    label_csv: Path,
    output_dir: Path,
    *,
    sample_size: int = 5000,
    seed: int = 42,
    label_column: str = "Label",
) -> Path:
    """Create a deterministic stratified local subset from aligned Data/Label CSVs."""
    if sample_size <= 0:
        raise ValueError("sample_size must be positive")
    if not data_csv.is_file() or not label_csv.is_file():
        raise FileNotFoundError("Both data_csv and label_csv must exist.")

    data_df = pd.read_csv(data_csv, low_memory=False)
    label_df = pd.read_csv(label_csv, low_memory=False)
    if len(data_df) != len(label_df):
        raise ValueError(
            f"Row count mismatch between {data_csv.name} ({len(data_df)}) and {label_csv.name} ({len(label_df)})."
        )
    if label_column not in label_df.columns:
        raise ValueError(f"Column '{label_column}' missing from {label_csv.name}.")

    effective_size = min(sample_size, len(data_df))
    if effective_size == len(data_df):
        sampled_indices = pd.RangeIndex(0, len(data_df)).to_numpy()
    else:
        splitter = StratifiedShuffleSplit(
            n_splits=1,
            train_size=effective_size,
            random_state=seed,
        )
        sampled_indices, _ = next(splitter.split(data_df, label_df[label_column]))
        sampled_indices.sort()

    output_dir.mkdir(parents=True, exist_ok=True)
    out_data = output_dir / "Data.sample.csv"
    out_labels = output_dir / "Label.sample.csv"
    manifest_path = output_dir / "sample-manifest.json"

    data_df.iloc[sampled_indices].to_csv(out_data, index=False)
    label_df.iloc[sampled_indices].to_csv(out_labels, index=False)

    manifest = {
        "purpose": "local_development_smoke_test_only",
        "seed": seed,
        "requested_sample_size": sample_size,
        "actual_rows": int(len(sampled_indices)),
        "source_data": data_csv.name,
        "source_label": label_csv.name,
        "data_sha256": hashlib.sha256(out_data.read_bytes()).hexdigest(),
        "label_sha256": hashlib.sha256(out_labels.read_bytes()).hexdigest(),
        "class_distribution": {
            str(k): int(v)
            for k, v in label_df.iloc[sampled_indices][label_column].value_counts().sort_index().items()
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a deterministic local dataset sample.")
    parser.add_argument("--data-csv", type=Path, required=True)
    parser.add_argument("--label-csv", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sample-size", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    manifest = generate_deterministic_sample(
        args.data_csv,
        args.label_csv,
        args.output_dir,
        sample_size=args.sample_size,
        seed=args.seed,
    )
    print(f"[SAMPLE] Wrote {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
