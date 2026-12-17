"""Reference candidate feature schemas inspected during WIT-44 (T10).

Important:
    Neither candidate schema below is approved for production training or
    inference yet. Final schema selection requires collective WIT-44 team
    approval and formal WIT-45 validation, plus resolving unit and semantic
    differences between Java CICFlowMeter (CIC-UNSW-NB15) and Python
    cicflowmeter==0.5.0.
"""

from __future__ import annotations

CICFLOWMETER_0_5_0_METADATA_COLUMNS: tuple[str, ...] = (
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "timestamp",
)

# Exact 76 non-metadata flow feature columns emitted by cicflowmeter==0.5.0.
CICFLOWMETER_0_5_0_FEATURE_COLUMNS: tuple[str, ...] = (
    "flow_duration",
    "flow_byts_s",
    "flow_pkts_s",
    "fwd_pkts_s",
    "bwd_pkts_s",
    "tot_fwd_pkts",
    "tot_bwd_pkts",
    "totlen_fwd_pkts",
    "totlen_bwd_pkts",
    "fwd_pkt_len_max",
    "fwd_pkt_len_min",
    "fwd_pkt_len_mean",
    "fwd_pkt_len_std",
    "bwd_pkt_len_max",
    "bwd_pkt_len_min",
    "bwd_pkt_len_mean",
    "bwd_pkt_len_std",
    "pkt_len_max",
    "pkt_len_min",
    "pkt_len_mean",
    "pkt_len_std",
    "pkt_len_var",
    "fwd_header_len",
    "bwd_header_len",
    "fwd_seg_size_min",
    "fwd_act_data_pkts",
    "flow_iat_mean",
    "flow_iat_max",
    "flow_iat_min",
    "flow_iat_std",
    "fwd_iat_tot",
    "fwd_iat_max",
    "fwd_iat_min",
    "fwd_iat_mean",
    "fwd_iat_std",
    "bwd_iat_tot",
    "bwd_iat_max",
    "bwd_iat_min",
    "bwd_iat_mean",
    "bwd_iat_std",
    "fwd_psh_flags",
    "bwd_psh_flags",
    "fwd_urg_flags",
    "bwd_urg_flags",
    "fin_flag_cnt",
    "syn_flag_cnt",
    "rst_flag_cnt",
    "psh_flag_cnt",
    "ack_flag_cnt",
    "urg_flag_cnt",
    "ece_flag_cnt",
    "down_up_ratio",
    "pkt_size_avg",
    "init_fwd_win_byts",
    "init_bwd_win_byts",
    "active_max",
    "active_min",
    "active_mean",
    "active_std",
    "idle_max",
    "idle_min",
    "idle_mean",
    "idle_std",
    "fwd_byts_b_avg",
    "fwd_pkts_b_avg",
    "bwd_byts_b_avg",
    "bwd_pkts_b_avg",
    "fwd_blk_rate_avg",
    "bwd_blk_rate_avg",
    "fwd_seg_size_avg",
    "bwd_seg_size_avg",
    "cwr_flag_count",
    "subflow_fwd_pkts",
    "subflow_bwd_pkts",
    "subflow_fwd_byts",
    "subflow_bwd_byts",
)

# Exact 76 numeric columns observed in CIC-UNSW-NB15/Data.csv (Java CICFlowMeter).
CIC_UNSW_NB15_FEATURE_COLUMNS: tuple[str, ...] = (
    "Flow Duration",
    "Total Fwd Packet",
    "Total Bwd packets",
    "Total Length of Fwd Packet",
    "Total Length of Bwd Packet",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Min",
    "Packet Length Max",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWR Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Fwd Segment Size Avg",
    "Bwd Segment Size Avg",
    "Fwd Bytes/Bulk Avg",
    "Fwd Packet/Bulk Avg",
    "Fwd Bulk Rate Avg",
    "Bwd Bytes/Bulk Avg",
    "Bwd Packet/Bulk Avg",
    "Bwd Bulk Rate Avg",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "FWD Init Win Bytes",
    "Bwd Init Win Bytes",
    "Fwd Act Data Pkts",
    "Fwd Seg Size Min",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)

CIC_UNSW_NB15_CONSTANT_ZERO_COLUMNS: tuple[str, ...] = (
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "URG Flag Count",
    "CWR Flag Count",
    "ECE Flag Count",
    "Fwd Bytes/Bulk Avg",
    "Fwd Packet/Bulk Avg",
    "Fwd Bulk Rate Avg",
)

# Columns excluded by the cross-domain debiasing audit:
# - 5 TCP-stack / OS-fingerprint columns (Fwd Seg Size Min, Init Win Bytes, Header Lengths)
# - 12 TCP flag count columns mismatched between CICFlowMeter-V3 (CIC-IDS2017) and V4 (UNSW/IDS2018)
# - 6 Bulk average columns (always 0 or extractor-specific)
CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS: tuple[str, ...] = (
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWR Flag Count",
    "ECE Flag Count",
    "Fwd Bytes/Bulk Avg",
    "Fwd Packet/Bulk Avg",
    "Fwd Bulk Rate Avg",
    "Bwd Bytes/Bulk Avg",
    "Bwd Packet/Bulk Avg",
    "Bwd Bulk Rate Avg",
    "FWD Init Win Bytes",
    "Bwd Init Win Bytes",
    "Fwd Seg Size Min",
)

from dataclasses import dataclass

CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS: tuple[str, ...] = tuple(
    col for col in CIC_UNSW_NB15_FEATURE_COLUMNS if col not in set(CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS)
)

# Four Subflow columns removed in v1.2.0 due to inconsistent sub-second semantics between
# Java-CICFlowMeter-V3 (CIC-IDS2017) and Java-CICFlowMeter-V4 / Scapy runtime extraction.
CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS: tuple[str, ...] = (
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
)

CIC_UNSW_NB15_INVARIANT_49_EXCLUDED_COLUMNS: tuple[str, ...] = (
    CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS + CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS
)

CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS: tuple[str, ...] = tuple(
    col
    for col in CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS
    if col not in set(CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS)
)

# Domain-invariant structural/response features derivable identically in CSVs and PCAPs.
WITNESS_STRUCTURAL_SCAN_FEATURES: tuple[str, ...] = (
    "is_single_packet",
    "has_bwd_response",
    "bwd_fwd_pkt_ratio",
    "zero_payload_flow",
)

# Clean TCP/transport flag semantics available consistently in Scapy PCAP extraction and V4 flows.
WITNESS_TCP_TRANSPORT_FEATURES: tuple[str, ...] = (
    "is_tcp",
    "tcp_syn_only",
    "tcp_has_rst",
    "tcp_has_fin",
    "tcp_syn_ack_ratio",
)

# Strictly causal 10-second per-source-IP host-window scan features computed over chronologically
# observed flows up to and including the current flow (zero future-flow or label leakage).
WITNESS_CAUSAL_WINDOW_FEATURES: tuple[str, ...] = (
    "src_win_flow_count_10s",
    "src_win_uniq_dst_ports_10s",
    "src_win_uniq_dst_ips_10s",
    "src_win_failed_ratio_10s",
    "src_win_syn_only_count_10s",
)

WITNESS_UNIVERSAL_53_FEATURE_COLUMNS: tuple[str, ...] = (
    CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS + WITNESS_STRUCTURAL_SCAN_FEATURES
)

WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS: tuple[str, ...] = (
    WITNESS_UNIVERSAL_53_FEATURE_COLUMNS + WITNESS_TCP_TRANSPORT_FEATURES
)

WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS: tuple[str, ...] = (
    WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS + WITNESS_CAUSAL_WINDOW_FEATURES
)

CAUSAL_HOST_WINDOW_US: float = 10_000_000.0

FEATURE_SCHEMA_VERSION_INVARIANT_49 = "witness-invariant-49-v1"
FEATURE_SCHEMA_VERSION_UNIVERSAL_53 = "witness-universal-53-v1"
FEATURE_SCHEMA_VERSION_SCAN_NO_WIN_58 = "witness-scan-no-win-58-v1"
FEATURE_SCHEMA_VERSION_V1_2 = "witness-v1.2-scan-aware-63"


@dataclass(frozen=True)
class FeatureDefinition:
    """Authoritative contract specification for a single numeric flow feature."""

    name: str
    dtype: str
    group: str
    unit: str
    definition: str
    calculation_method: str
    missing_value_behavior: str
    training_implementation: str
    runtime_implementation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "dtype": self.dtype,
            "group": self.group,
            "unit": self.unit,
            "definition": self.definition,
            "calculation_method": self.calculation_method,
            "missing_value_behavior": self.missing_value_behavior,
            "training_implementation": self.training_implementation,
            "runtime_implementation": self.runtime_implementation,
        }


_DERIVED_FEATURE_SPECS: dict[str, tuple[str, str, str, str]] = {
    "is_single_packet": (
        "structural_scan",
        "binary {0,1}",
        "Indicator equal to 1.0 when total bidirectional packets in the flow == 1.",
        "1.0 if (Total Fwd Packet + Total Bwd packets) == 1 else 0.0",
    ),
    "has_bwd_response": (
        "structural_scan",
        "binary {0,1}",
        "Indicator equal to 1.0 when at least one backward packet was observed.",
        "1.0 if Total Bwd packets > 0 else 0.0",
    ),
    "bwd_fwd_pkt_ratio": (
        "structural_scan",
        "ratio",
        "Continuous backward-to-forward packet ratio preserving sub-unity asymmetry.",
        "Total Bwd packets / Total Fwd Packet if Total Fwd Packet > 0 else 0.0",
    ),
    "zero_payload_flow": (
        "structural_scan",
        "binary {0,1}",
        "Indicator equal to 1.0 when both forward and backward L4 payload sums equal 0.",
        "1.0 if (Total Length of Fwd Packet + Total Length of Bwd Packet) == 0 else 0.0",
    ),
    "is_tcp": (
        "tcp_transport",
        "binary {0,1}",
        "Indicator equal to 1.0 when IPv4 protocol number equals 6 (TCP).",
        "1.0 if protocol == 6 else 0.0",
    ),
    "tcp_syn_only": (
        "tcp_transport",
        "binary {0,1}",
        "Unanswered TCP SYN probe indicator (SYN>0, ACK=RST=FIN=0, Total Bwd packets=0).",
        "1.0 if is_tcp and syn_cnt > 0 and ack_cnt == 0 and rst_cnt == 0 and fin_cnt == 0 and tot_bwd == 0 else 0.0",
    ),
    "tcp_has_rst": (
        "tcp_transport",
        "binary {0,1}",
        "Indicator equal to 1.0 when at least one TCP RST flag occurred (e.g., closed port response).",
        "1.0 if is_tcp and RST Flag Count > 0 else 0.0",
    ),
    "tcp_has_fin": (
        "tcp_transport",
        "binary {0,1}",
        "Indicator equal to 1.0 when at least one TCP FIN flag occurred.",
        "1.0 if is_tcp and FIN Flag Count > 0 else 0.0",
    ),
    "tcp_syn_ack_ratio": (
        "tcp_transport",
        "ratio",
        "Ratio of TCP SYN flags to max(ACK flags, 1) within the flow.",
        "SYN Flag Count / max(ACK Flag Count, 1.0) if is_tcp else 0.0",
    ),
    "src_win_flow_count_10s": (
        "causal_host_window",
        "count",
        "Causal number of flows emitted by the same source IP in the trailing 10s window [t-10s, t].",
        "len(src_ip sliding 10s deque ordered by flow latest_us)",
    ),
    "src_win_uniq_dst_ports_10s": (
        "causal_host_window",
        "count",
        "Causal count of distinct destination ports contacted by src_ip in [t-10s, t].",
        "len(distinct dst_port in src_ip sliding 10s deque)",
    ),
    "src_win_uniq_dst_ips_10s": (
        "causal_host_window",
        "count",
        "Causal count of distinct destination IPs contacted by src_ip in [t-10s, t].",
        "len(distinct dst_ip in src_ip sliding 10s deque)",
    ),
    "src_win_failed_ratio_10s": (
        "causal_host_window",
        "ratio [0,1]",
        "Causal fraction of flows in src_ip 10s window with zero backward response or zero-payload RST teardown.",
        "failed_count_in_10s / src_win_flow_count_10s",
    ),
    "src_win_syn_only_count_10s": (
        "causal_host_window",
        "count",
        "Causal number of unanswered TCP SYN-only flows emitted by src_ip in [t-10s, t].",
        "sum(tcp_syn_only in src_ip sliding 10s deque)",
    ),
}


def _infer_base_unit_and_calc(col: str) -> tuple[str, str]:
    lower = col.lower()
    if "duration" in lower or "iat" in lower or "active" in lower or "idle" in lower:
        return "microseconds", "Scapy timestamps converted to microseconds; Flow Duration == 0 produces 0.0 IAT/active/idle."
    if "/s" in lower:
        return "units/sec", "Count or payload bytes divided by Flow Duration (seconds); explicitly 0.0 when Flow Duration == 0."
    if "packet" in lower and ("length" in lower or "size" in lower or "segment" in lower):
        return "bytes", "L4 TCP/UDP payload byte statistics (IP.len - ip_hdr_len - l4_hdr_len; sample std ddof=1)."
    if "ratio" in lower:
        return "ratio", "Non-negative flow ratio (0.0 when denominator is 0)."
    if "variance" in lower:
        return "bytes^2", "Sample variance (ddof=1 when n > 1, else 0.0) of L4 payload sizes."
    return "count", "Cumulative flow packet or L4 payload byte counter."


def build_feature_catalog(
    feature_columns: tuple[str, ...] = WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS,
) -> list[FeatureDefinition]:
    """Return authoritative metadata definitions for every feature in ``feature_columns``."""
    catalog: list[FeatureDefinition] = []
    for name in feature_columns:
        if name in _DERIVED_FEATURE_SPECS:
            group, unit, definition, calc = _DERIVED_FEATURE_SPECS[name]
            training_impl = "engine.app.services.cic_unsw_extractor (PCAP extraction) + schemas.compute_derived_structural_features"
            runtime_impl = "engine.app.services.cic_unsw_extractor (witness_v1_2 profile)"
            missing_policy = "Explicit deterministic 0.0 fallback for undefined denominators; NaN/Inf rejected or imputed only via verified artifact."
        else:
            group = "invariant_49"
            unit, calc = _infer_base_unit_and_calc(name)
            definition = f"Java-CICFlowMeter-V4 aligned base flow statistic '{name}' retained in INVARIANT_49."
            training_impl = "engine.app.services.cic_unsw_extractor + normalize_zero_duration_rates + SimpleImputer(median)"
            runtime_impl = "engine.app.services.cic_unsw_extractor + FlowPreprocessor.prepare_dataframe"
            missing_policy = "Zero-duration infinite rates normalized to 0.0; unexpected NaN/Inf imputed with training-median SimpleImputer."
        catalog.append(
            FeatureDefinition(
                name=name,
                dtype="float64",
                group=group,
                unit=unit,
                definition=definition,
                calculation_method=calc,
                missing_value_behavior=missing_policy,
                training_implementation=training_impl,
                runtime_implementation=runtime_impl,
            )
        )
    return catalog


def compute_derived_structural_features(frame: object) -> object:
    """Compute the 4 domain-invariant structural scan features identically for CSV or PCAP DataFrames."""
    import numpy as np
    import pandas as pd

    df = frame if isinstance(frame, pd.DataFrame) else pd.DataFrame(frame)
    fwd_pkts = pd.to_numeric(df["Total Fwd Packet"], errors="coerce").fillna(0.0).to_numpy(dtype=np.float64)
    bwd_pkts = pd.to_numeric(df["Total Bwd packets"], errors="coerce").fillna(0.0).to_numpy(dtype=np.float64)
    fwd_bytes = pd.to_numeric(df["Total Length of Fwd Packet"], errors="coerce").fillna(0.0).to_numpy(dtype=np.float64)
    bwd_bytes = pd.to_numeric(df["Total Length of Bwd Packet"], errors="coerce").fillna(0.0).to_numpy(dtype=np.float64)

    out = df.copy()
    out["is_single_packet"] = ((fwd_pkts + bwd_pkts) == 1.0).astype(np.float64)
    out["has_bwd_response"] = (bwd_pkts > 0.0).astype(np.float64)
    out["bwd_fwd_pkt_ratio"] = np.where(fwd_pkts > 0.0, bwd_pkts / np.maximum(fwd_pkts, 1.0), 0.0)
    out["zero_payload_flow"] = ((fwd_bytes + bwd_bytes) == 0.0).astype(np.float64)
    return out


CIC_UNSW_NB15_CLASS_NAMES: tuple[str, ...] = (
    "Benign",
    "Analysis",
    "Backdoor",
    "DoS",
    "Exploits",
    "Fuzzers",
    "Generic",
    "Reconnaissance",
    "Shellcode",
    "Worms",
)
