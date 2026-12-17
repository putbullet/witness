"""Prepare leakage-resistant multi-source training corpora for WITNESS v1.2.0.

Builds two strictly leak-checked, provenance-tracked corpora from disjoint PCAPs
and harmonized CICflow CSVs (never touching held-out ``tests/external-pcaps``):
1. ``corpus_pcap_63.csv``: 100% PCAP-extracted via ``witness_v1_2`` extractor
   containing all 63 ``WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS`` (INVARIANT_49 +
   4 structural + 5 TCP transport + 5 strictly causal 10s host-window features).
2. ``corpus_universal_53.csv``: Cross-domain fusion combining CIC-UNSW-NB15,
   CIC-IDS2017 (harmonized), CSE-CIC-IDS2018 (harmonized), and all PCAP-extracted
   flows over ``WITNESS_UNIVERSAL_53_FEATURE_COLUMNS`` (zero Subflow* mismatch).
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

import numpy as np
import pandas as pd

ENGINE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_ROOT.parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.cic_unsw_extractor import extract_cic_unsw_to_csv  # noqa: E402
from app.services.schemas import (  # noqa: E402
    CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS,
    WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS,
    WITNESS_UNIVERSAL_53_FEATURE_COLUMNS,
    compute_derived_structural_features,
)
from training.prepare_multidataset_corpus import (  # noqa: E402
    load_ids2017,
    load_ids2018,
    load_unsw,
    normalize_zero_duration_rates,
    sha256_file,
)


def load_held_out_guards(manifest_path: Path) -> tuple[set[str], set[str], set[str]]:
    """Load URLs, SHA-256 checksums, and capture IDs forbidden in training/validation."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    captures = data.get("captures", [])
    urls = {str(item.get("download_url", "")) for item in captures if item.get("download_url")}
    shas = {str(item.get("sha256", "")).lower() for item in captures if item.get("sha256")}
    names = {str(item.get("filename", "")).lower() for item in captures if item.get("filename")}
    return urls, shas, names


def assert_disjoint_capture(
    pcap_path: Path,
    *,
    source_url: str = "",
    held_out_urls: set[str],
    held_out_shas: set[str],
    held_out_names: set[str],
) -> str:
    """Verify capture file never overlaps held-out test captures or CTU-Normal-18."""
    lower_str = f"{pcap_path.name} {source_url}".lower()
    if "normal-18" in lower_str or "normal_18" in lower_str:
        raise ValueError(f"Leakage blocked: CTU-Normal-18 overlaps benign-user-traffic-1 ({pcap_path}).")
    if source_url and source_url in held_out_urls:
        raise ValueError(f"Leakage blocked: URL matches held-out test capture ({source_url}).")
    if pcap_path.name.lower() in held_out_names:
        raise ValueError(f"Leakage blocked: filename matches held-out test capture ({pcap_path.name}).")
    digest = sha256_file(pcap_path).lower()
    if digest in held_out_shas:
        raise ValueError(f"Leakage blocked: SHA-256 matches held-out test capture ({digest}).")
    return digest


def _canon_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: int) -> tuple:
    ep_a = (str(src_ip), int(src_port))
    ep_b = (str(dst_ip), int(dst_port))
    return (int(proto), ep_a, ep_b) if ep_a <= ep_b else (int(proto), ep_b, ep_a)


def parse_zeek_labeled_index(log_path: Path) -> dict[tuple, list[tuple[float, str, str]]]:
    """Parse Zeek conn.log.labeled into canonical 5-tuple timestamped label entries."""
    idx: dict[tuple, list[tuple[float, str, str]]] = defaultdict(list)
    proto_map = {"tcp": 6, "udp": 17}
    col_names: list[str] | None = None

    with log_path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            if line.startswith("#fields"):
                raw_fields = re.split(r"\t+|\s{2,}", line.rstrip("\r\n"))[1:]
                col_names = []
                for field in raw_fields:
                    col_names.extend(field.split())
                continue
            if not line.strip() or line.startswith("#"):
                continue
            if not col_names:
                continue
            tab_parts = line.rstrip("\r\n").split("\t")
            # Last tab field in IoT-23 holds "tunnel_parents   label   detailed-label" space-delimited
            if len(tab_parts) < len(col_names):
                tail = tab_parts[-1].split()
                tab_parts = tab_parts[:-1] + tail
            if len(tab_parts) < 10:
                continue
            ts_val = float(tab_parts[0])
            orig_h = tab_parts[2]
            orig_p = int(tab_parts[3])
            resp_h = tab_parts[4]
            resp_p = int(tab_parts[5])
            proto_num = proto_map.get(tab_parts[6].lower())
            if proto_num is None:
                continue
            raw_label = tab_parts[-2].strip()
            detailed = tab_parts[-1].strip()
            key = _canon_key(orig_h, orig_p, resp_h, resp_p, proto_num)
            idx[key].append((ts_val, raw_label, detailed))
    return idx


def assign_zeek_flow_labels(
    flow_df: pd.DataFrame,
    zeek_index: dict[tuple, list[tuple[float, str, str]]],
) -> tuple[pd.DataFrame, dict[str, int]]:
    """Assign verified BENIGN/ATTACK labels to extracted flows, dropping uncertain or ambiguous rows."""
    if flow_df.empty:
        return flow_df.copy(), {"total": 0, "kept": 0, "unmatched": 0, "conflicting": 0}

    epochs = (pd.to_datetime(flow_df["timestamp"], utc=True).astype("int64") // 10**9).to_numpy()
    src_ips = flow_df["src_ip"].astype(str).tolist()
    dst_ips = flow_df["dst_ip"].astype(str).tolist()
    src_ports = flow_df["src_port"].astype(int).tolist()
    dst_ports = flow_df["dst_port"].astype(int).tolist()
    protocols = flow_df["protocol"].astype(int).tolist()

    labels: list[str] = []
    raw_labels: list[str] = []
    keep_indices: list[int] = []
    unmatched = 0
    conflicting = 0

    for row_idx in range(len(flow_df)):
        key = _canon_key(
            src_ips[row_idx], src_ports[row_idx], dst_ips[row_idx], dst_ports[row_idx], protocols[row_idx]
        )
        candidates = zeek_index.get(key)
        if not candidates:
            unmatched += 1
            continue

        binary_set = {("BENIGN" if "benign" in item[1].lower() else "ATTACK") for item in candidates}
        if len(binary_set) == 1:
            chosen = candidates[0]
        else:
            f_ts = float(epochs[row_idx])
            nearby = [item for item in candidates if abs(item[0] - f_ts) <= 130.0]
            if not nearby:
                unmatched += 1
                continue
            nearby_bins = {("BENIGN" if "benign" in item[1].lower() else "ATTACK") for item in nearby}
            if len(nearby_bins) > 1:
                conflicting += 1
                continue
            chosen = min(nearby, key=lambda item: abs(item[0] - f_ts))

        norm_label = "BENIGN" if "benign" in chosen[1].lower() else "ATTACK"
        detail = chosen[2] if chosen[2] != "-" else chosen[1]
        keep_indices.append(row_idx)
        labels.append(norm_label)
        raw_labels.append(f"{chosen[1]}:{detail}")

    out = flow_df.iloc[keep_indices].copy().reset_index(drop=True)
    out["Label"] = labels
    out["label_raw"] = raw_labels
    stats = {
        "total": int(len(flow_df)),
        "kept": int(len(out)),
        "unmatched": unmatched,
        "conflicting": conflicting,
    }
    return out, stats


def stratified_scenario_cap(df: pd.DataFrame, max_per_label: int, *, seed: int = 42) -> pd.DataFrame:
    """Deterministically cap flows per label preserving protocol/single-packet/SYN diversity."""
    if df.empty or max_per_label <= 0:
        return df
    kept_parts: list[pd.DataFrame] = []
    for _, sub in df.groupby("Label", sort=True):
        if len(sub) <= max_per_label:
            kept_parts.append(sub)
            continue
        strata = (
            sub["protocol"].astype(int).astype(str)
            + "_"
            + sub["is_single_packet"].astype(int).astype(str)
            + "_"
            + sub["tcp_syn_only"].astype(int).astype(str)
            + "_"
            + sub["has_bwd_response"].astype(int).astype(str)
        )
        sub_indexed = sub.assign(_strata=strata)
        strata_parts: list[pd.DataFrame] = []
        for _, grp in sub_indexed.groupby("_strata", sort=True):
            target_n = max(1, int(round(max_per_label * len(grp) / len(sub))))
            strata_parts.append(grp.sample(n=min(target_n, len(grp)), random_state=seed))
        sampled = pd.concat(strata_parts, ignore_index=True).drop(columns=["_strata"])
        if len(sampled) > max_per_label:
            sampled = sampled.sample(n=max_per_label, random_state=seed)
        kept_parts.append(sampled.reset_index(drop=True))
    return pd.concat(kept_parts, ignore_index=True)


def extract_or_load_cached_pcap(pcap_path: Path, cache_dir: Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Extract all witness_v1_2 features cleanly once per capture SHA-256."""
    digest = sha256_file(pcap_path)
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached_csv = cache_dir / f"{pcap_path.stem}_{digest[:12]}_v1_2.csv"
    cached_meta = cache_dir / f"{pcap_path.stem}_{digest[:12]}_meta.json"
    if cached_csv.is_file() and cached_meta.is_file():
        return pd.read_csv(cached_csv, low_memory=False), json.loads(cached_meta.read_text(encoding="utf-8"))
    summary = extract_cic_unsw_to_csv(pcap_path, cached_csv, feature_profile="witness_v1_2")
    summary["pcap_sha256"] = digest
    cached_meta.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    df = pd.read_csv(cached_csv, low_memory=False) if summary["flow_count"] > 0 else pd.DataFrame()
    return df, summary


def _assign_scenario_weights(df: pd.DataFrame, *, target_per_group: float = 5000.0) -> pd.Series:
    counts = df.groupby("group_id")["Label"].transform("count").astype(np.float64)
    # Softly balance scenario representation [0.3, 10.0] without drowning majority data
    raw_weights = np.sqrt(target_per_group / np.maximum(counts, 1.0))
    return pd.Series(np.clip(raw_weights, 0.3, 10.0), index=df.index, dtype=np.float64)


def build_pcap_corpus(
    *,
    train_pcaps_root: Path,
    held_out_manifest_path: Path,
    cache_dir: Path,
    max_per_group_label: int = 25000,
    seed: int = 42,
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Extract, label, verify, and combine all disjoint training PCAP sources."""
    held_urls, held_shas, held_names = load_held_out_guards(held_out_manifest_path)
    src_manifest_path = train_pcaps_root / "train_sources_manifest.json"
    manifest_sources = json.loads(src_manifest_path.read_text(encoding="utf-8")).get("sources", [])

    # Add curated Wireshark benign LAN discovery and NMap scan captures
    ws = train_pcaps_root / "wireshark"
    local_specs: list[dict[str, Any]] = [
        {
            "group_id": "ws_discovery_public_nic",
            "dataset": "Wireshark-Discovery",
            "granularity": "capture",
            "capture_label": "BENIGN",
            "local_path": str(ws / "Public_nic.pcap"),
            "url": "https://wiki.wireshark.org/SampleCaptures#SSDP_mDNS",
        },
        {
            "group_id": "ws_discovery_dhcp_dyndns",
            "dataset": "Wireshark-Discovery",
            "granularity": "capture",
            "capture_label": "BENIGN",
            "local_path": str(ws / "dhcp-and-dyndns.pcap"),
            "url": "https://wiki.wireshark.org/SampleCaptures#DHCP_NBNS_DNS",
        },
        {
            "group_id": "ws_discovery_dhcp",
            "dataset": "Wireshark-Discovery",
            "granularity": "capture",
            "capture_label": "BENIGN",
            "local_path": str(ws / "dhcp.pcapng"),
            "url": "https://wiki.wireshark.org/SampleCaptures#DHCP",
        },
        {
            "group_id": "ws_discovery_mdns_npc",
            "dataset": "Wireshark-Discovery",
            "granularity": "capture",
            "capture_label": "BENIGN",
            "local_path": str(ws / "microsoft_npc_netbios.pcapng"),
            "url": "https://wiki.wireshark.org/SampleCaptures#mDNS_NetBIOS",
        },
        {
            "group_id": "nmap_standard_scan",
            "dataset": "NMap-Captures",
            "granularity": "nmap_scanner_only",
            "capture_label": "ATTACK",
            "local_path": str(ws / "NMap-Captures" / "nmap_standard_scan"),
            "url": "https://github.com/wireshark/wireshark/NMap-Captures",
        },
        {
            "group_id": "nmap_os_scan",
            "dataset": "NMap-Captures",
            "granularity": "nmap_scanner_only",
            "capture_label": "ATTACK",
            "local_path": str(ws / "NMap-Captures" / "nmap_OS_scan"),
            "url": "https://github.com/wireshark/wireshark/NMap-Captures",
        },
        {
            "group_id": "nmap_os_scan_successful",
            "dataset": "NMap-Captures",
            "granularity": "nmap_scanner_only",
            "capture_label": "ATTACK",
            "local_path": str(ws / "NMap-Captures" / "nmap_OS_scan_succesful"),
            "url": "https://github.com/wireshark/wireshark/NMap-Captures",
        },
    ]

    all_specs = manifest_sources + local_specs
    frames: list[pd.DataFrame] = []
    provenance: list[dict[str, Any]] = []

    for spec in all_specs:
        pcap_path = Path(spec["local_path"])
        if not pcap_path.is_file():
            raise FileNotFoundError(f"Missing disjoint training PCAP: {pcap_path}")
        digest = assert_disjoint_capture(
            pcap_path,
            source_url=str(spec.get("url", "")),
            held_out_urls=held_urls,
            held_out_shas=held_shas,
            held_out_names=held_names,
        )

        raw_df, extract_info = extract_or_load_cached_pcap(pcap_path, cache_dir)
        granularity = str(spec["granularity"])
        match_stats: dict[str, int] = {"total": len(raw_df), "kept": len(raw_df), "unmatched": 0, "conflicting": 0}

        if granularity == "flow_zeek_log":
            zeek_idx = parse_zeek_labeled_index(Path(spec["log_local_path"]))
            labeled_df, match_stats = assign_zeek_flow_labels(raw_df, zeek_idx)
        elif granularity == "nmap_scanner_only":
            # Keep strictly scanner host 192.168.100.103 TCP probes; discard stray background UDP/ARP hosts.
            mask = (raw_df["src_ip"].astype(str) == "192.168.100.103") & (raw_df["is_tcp"] == 1.0)
            labeled_df = raw_df.loc[mask].copy().reset_index(drop=True)
            labeled_df["Label"] = "ATTACK"
            labeled_df["label_raw"] = f"nmap:{spec['group_id']}"
            match_stats["kept"] = len(labeled_df)
            match_stats["unmatched"] = len(raw_df) - len(labeled_df)
        elif granularity == "capture":
            labeled_df = raw_df.copy()
            norm_capture_lbl = "BENIGN" if str(spec["capture_label"]).upper() == "BENIGN" else "ATTACK"
            # Filter out Windows multicast background in Botnet-43/46/48/49 so benign mDNS/SSDP/NBNS is never mislabeled ATTACK.
            if spec["dataset"] == "CTU-13-Train" and norm_capture_lbl == "ATTACK":
                lan_discovery_mask = (labeled_df["protocol"] == 17) & (
                    labeled_df["dst_port"].isin([67, 68, 137, 138, 1900, 5353, 5355])
                )
                labeled_df = labeled_df.loc[~lan_discovery_mask].copy().reset_index(drop=True)
                match_stats["unmatched"] = int(lan_discovery_mask.sum())
                match_stats["kept"] = len(labeled_df)
            labeled_df["Label"] = norm_capture_lbl
            labeled_df["label_raw"] = f"{spec['dataset']}:{spec['capture_label']}"
        else:
            raise ValueError(f"Unsupported granularity '{granularity}'")

        if labeled_df.empty:
            continue

        labeled_df["group_id"] = str(spec["group_id"])
        labeled_df["dataset_source"] = str(spec["dataset"])
        labeled_df["pcap_sha256"] = digest
        labeled_df = normalize_zero_duration_rates(labeled_df)

        # Remove exact feature conflicts across opposite labels inside same capture
        feat_cols = list(WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS)
        fhashes = pd.util.hash_pandas_object(labeled_df[feat_cols], index=False)
        n_labels = labeled_df.groupby(fhashes)["Label"].transform("nunique")
        labeled_df = labeled_df.loc[n_labels == 1].copy().reset_index(drop=True)
        labeled_df = labeled_df.loc[
            ~pd.util.hash_pandas_object(labeled_df[feat_cols + ["Label"]], index=False).duplicated()
        ].reset_index(drop=True)

        capped_df = stratified_scenario_cap(labeled_df, max_per_group_label, seed=seed)
        label_counts = capped_df["Label"].value_counts().to_dict()

        provenance.append(
            {
                "group_id": spec["group_id"],
                "dataset": spec["dataset"],
                "pcap_name": pcap_path.name,
                "pcap_sha256": digest,
                "url": spec.get("url", ""),
                "granularity": granularity,
                "packet_count": extract_info.get("packet_count"),
                "extracted_flow_count": extract_info.get("flow_count"),
                "coverage": extract_info.get("coverage"),
                "label_matching": match_stats,
                "dedup_kept_rows": int(len(labeled_df)),
                "final_rows_in_corpus": int(len(capped_df)),
                "final_label_counts": label_counts,
            }
        )
        print(
            f"[PCAP] {spec['group_id']:26s} | ext={len(raw_df):7d} matched={match_stats['kept']:7d} "
            f"dedup={len(labeled_df):6d} final={len(capped_df):6d} labels={label_counts}",
            flush=True,
        )
        frames.append(capped_df)

    combined = pd.concat(frames, ignore_index=True)
    # Exclude ambiguous unanswered TCP SYN-only rows labeled BENIGN inside actively scanning
    # infected captures (e.g., IoT-23 Malware-1-1 ephemeral P2P peer probes), keeping clean
    # benign hosts untouched.
    ambiguous_syn_mask = (
        (combined["dataset_source"] == "IoT-23-Train")
        & (combined["Label"] == "BENIGN")
        & (combined["tcp_syn_only"] == 1.0)
    )
    ambiguous_dropped = int(ambiguous_syn_mask.sum())
    if ambiguous_dropped > 0:
        combined = combined.loc[~ambiguous_syn_mask].copy().reset_index(drop=True)
        print(f"[CLEAN] Excluded {ambiguous_dropped} ambiguous tcp_syn_only=1 BENIGN flows from infected IoT-23 captures.", flush=True)
    combined["sample_weight"] = _assign_scenario_weights(combined, target_per_group=5000.0)
    return combined, provenance


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build leakage-free multi-source corpora for WITNESS v1.2.0.")
    parser.add_argument(
        "--train-pcaps-root",
        type=Path,
        default=Path(
            r"C:\Users\soula\.gemini\antigravity\brain\1e27fd77-0615-48db-a7c6-6de3e36fd8d7\scratch\train_pcaps"
        ),
    )
    parser.add_argument(
        "--scratch-root",
        type=Path,
        default=Path(r"C:\Users\soula\.gemini\antigravity\brain\1e27fd77-0615-48db-a7c6-6de3e36fd8d7\scratch"),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(
            r"C:\Users\soula\.gemini\antigravity\brain\1e27fd77-0615-48db-a7c6-6de3e36fd8d7\scratch\v1_2_corpus"
        ),
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = args.output_dir / "pcap_extract_cache"

    pcap_df, pcap_prov = build_pcap_corpus(
        train_pcaps_root=args.train_pcaps_root,
        held_out_manifest_path=REPO_ROOT / "tests" / "external-pcaps" / "manifest.json",
        cache_dir=cache_dir,
        max_per_group_label=25000,
        seed=args.seed,
    )

    pcap_export_cols = list(WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS) + [
        "Label",
        "group_id",
        "sample_weight",
        "dataset_source",
        "label_raw",
    ]
    pcap_out = args.output_dir / "corpus_pcap_63.csv"
    pcap_df[pcap_export_cols].to_csv(pcap_out, index=False)

    # Also build cross-domain UNIVERSAL_53 corpus: UNSW + IDS2017 (harmonized) + IDS2018 (harmonized) + Disjoint PCAPs
    unsw_df, unsw_info = load_unsw(REPO_ROOT / "Dataset" / "CIC-UNSW-NB15" / "raw")
    ids17_df, ids17_info = load_ids2017(
        args.scratch_root / "cic_ids2017" / "GeneratedLabelledFlows.zip", seed=args.seed, harmonize=True
    )
    ids18_df, ids18_info = load_ids2018(args.scratch_root / "cic_ids2018", seed=args.seed, harmonize=True)

    inv49 = list(CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS)
    uni53 = list(WITNESS_UNIVERSAL_53_FEATURE_COLUMNS)
    csv_frames = []
    for sub in (unsw_df, ids17_df, ids18_df):
        sub_work = sub[inv49 + ["is_attack", "group_id", "dataset_source", "label_raw"]].copy()
        sub_work["Label"] = np.where(sub_work["is_attack"].astype(int) == 1, "ATTACK", "BENIGN")
        norm = normalize_zero_duration_rates(sub_work)
        enriched = compute_derived_structural_features(norm)
        csv_frames.append(enriched[uni53 + ["Label", "group_id", "dataset_source", "label_raw"]])

    csv_combined = pd.concat(csv_frames, ignore_index=True)
    csv_strata = csv_combined["dataset_source"].astype(str) + "_" + csv_combined["Label"].astype(str)
    csv_counts = csv_strata.value_counts().to_dict()
    csv_combined["sample_weight"] = np.clip(
        np.sqrt(50000.0 / csv_strata.map(csv_counts).astype(np.float64)), 0.25, 4.0
    )

    pcap_uni = pcap_df[uni53 + ["Label", "group_id", "sample_weight", "dataset_source", "label_raw"]].copy()
    # Give PCAP discovery + scan scenarios strong normalized weight relative to large CSV splits
    pcap_uni["sample_weight"] = np.clip(pcap_uni["sample_weight"] * 2.5, 0.5, 8.0)
    universal_df = pd.concat(
        [csv_combined[uni53 + ["Label", "group_id", "sample_weight", "dataset_source", "label_raw"]], pcap_uni],
        ignore_index=True,
    )

    uni_out = args.output_dir / "corpus_universal_53.csv"
    universal_df.to_csv(uni_out, index=False)

    prov_payload = {
        "schema_pcap_63": list(WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS),
        "schema_universal_53": uni53,
        "schema_invariant_49": inv49,
        "pcap_corpus_path": str(pcap_out),
        "pcap_corpus_rows": int(len(pcap_df)),
        "pcap_label_counts": pcap_df["Label"].value_counts().to_dict(),
        "pcap_dataset_counts": pcap_df.groupby(["dataset_source", "Label"]).size().to_dict()
        if False
        else {f"{k[0]}|{k[1]}": int(v) for k, v in pcap_df.groupby(["dataset_source", "Label"]).size().items()},
        "pcap_sources": pcap_prov,
        "universal_corpus_path": str(uni_out),
        "universal_corpus_rows": int(len(universal_df)),
        "universal_label_counts": universal_df["Label"].value_counts().to_dict(),
        "csv_sources": {"unsw": unsw_info, "ids2017": ids17_info, "ids2018": ids18_info},
    }
    prov_path = args.output_dir / "corpus_provenance.json"
    prov_path.write_text(json.dumps(prov_payload, indent=2), encoding="utf-8")
    print(f"CORPORA_READY pcap_63={len(pcap_df)} rows, universal_53={len(universal_df)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
