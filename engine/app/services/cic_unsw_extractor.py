"""Java-CICFlowMeter-V4-aligned flow extraction for the CIC-UNSW-NB15 schema.

Produces the exact 76 numeric flow features of ``CIC_UNSW_NB15_FEATURE_COLUMNS``
plus the 6 ``CICFLOWMETER_METADATA_COLUMNS`` from PCAP/PCAPNG captures using
Scapy's ``PcapReader`` and ``cicflowmeter`` 5-tuple bidirectional flow keys.

Semantic alignment with CIC-UNSW-NB15/Data.csv:
- Timing features (duration, IAT, active, idle) are in microseconds.
- Packet lengths measure L4 TCP/UDP payload bytes (excluding IP/L4 headers and
  Ethernet trailer padding via ``IP.len - ip_hdr_len - l4_hdr_len``).
- Header lengths measure L4 transport header bytes (``TCP.dataofs * 4`` or ``8``
  for UDP).
- TCP flags are read from the actual TCP flag bits, including ``CWR`` and ``ECE``.
- Statistics use sample variance/standard deviation (``ddof=1`` when ``n > 1``).
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
import csv
from datetime import datetime, timezone
import math
from pathlib import Path
from typing import Any, Iterable

from cicflowmeter.features.context import PacketDirection, get_packet_flow_key
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet
from scapy.utils import PcapReader

from app.services.schemas import (
    CAUSAL_HOST_WINDOW_US,
    CICFLOWMETER_0_5_0_METADATA_COLUMNS,
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    WITNESS_CAUSAL_WINDOW_FEATURES,
    WITNESS_STRUCTURAL_SCAN_FEATURES,
    WITNESS_TCP_TRANSPORT_FEATURES,
)

FLOW_TIMEOUT_US = 120_000_000.0
ACTIVITY_TIMEOUT_US = 5_000_000.0
SUBFLOW_TIMEOUT_US = 1_000_000.0
CLUMP_TIMEOUT_US = 1_000_000.0
BULK_BOUND = 4

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80


def _sample_stats(values: list[float]) -> dict[str, float]:
    n = len(values)
    if n == 0:
        return {"sum": 0.0, "min": 0.0, "max": 0.0, "mean": 0.0, "std": 0.0, "var": 0.0}
    total = float(sum(values))
    vmin = float(min(values))
    vmax = float(max(values))
    mean = total / n
    if n > 1:
        sq = sum((x - mean) ** 2 for x in values)
        var = sq / (n - 1)
        std = math.sqrt(var)
    else:
        var = 0.0
        std = 0.0
    return {"sum": total, "min": vmin, "max": vmax, "mean": mean, "std": std, "var": var}


def _iat_stats(timestamps_us: list[float]) -> dict[str, float]:
    if len(timestamps_us) < 2:
        return {"sum": 0.0, "min": 0.0, "max": 0.0, "mean": 0.0, "std": 0.0}
    iats = [max(0.0, timestamps_us[i] - timestamps_us[i - 1]) for i in range(1, len(timestamps_us))]
    return _sample_stats(iats)


def _packet_l4_info(packet: Packet) -> tuple[int, int, int]:
    """Return ``(l4_payload_bytes, l4_header_bytes, tcp_flags_int)``."""
    ip = packet[IP]
    ip_hdr_len = int(ip.ihl) * 4 if getattr(ip, "ihl", None) else 20
    ip_total_len = int(ip.len) if getattr(ip, "len", None) is not None else len(ip)

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        l4_hdr_len = int(tcp.dataofs) * 4 if getattr(tcp, "dataofs", None) else 20
        flags = int(tcp.flags)
    elif packet.haslayer(UDP):
        l4_hdr_len = 8
        flags = 0
    else:
        l4_hdr_len = 0
        flags = 0

    payload_bytes = max(0, ip_total_len - ip_hdr_len - l4_hdr_len)
    return payload_bytes, l4_hdr_len, flags


class CicUnswFlow:
    """Bidirectional flow accumulator matching Java CICFlowMeter-V4 semantics."""

    def __init__(self, packet: Packet, direction: PacketDirection) -> None:
        (
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
        ) = get_packet_flow_key(packet, direction)
        self.protocol = int(packet[IP].proto)
        ts_us = float(packet.time) * 1_000_000.0
        self.start_epoch_s = float(packet.time)
        self.start_us = ts_us
        self.latest_us = ts_us

        self.all_timestamps_us: list[float] = []
        self.fwd_timestamps_us: list[float] = []
        self.bwd_timestamps_us: list[float] = []

        # Java CICFlowMeter seeds flowLengthStats with first packet in BasicFlow()
        # and then records packets in addPacket().
        first_payload, _, _ = _packet_l4_info(packet)
        self.flow_length_stats_samples: list[float] = [float(first_payload)]
        self.fwd_lengths: list[float] = []
        self.bwd_lengths: list[float] = []

        self.fwd_header_bytes = 0
        self.bwd_header_bytes = 0
        self.fwd_seg_size_min: int | None = None
        self.fwd_act_data_pkts = 0

        self.init_win_fwd = 0
        self.init_win_bwd = 0

        self.fwd_psh_flags = 0
        self.bwd_psh_flags = 0
        self.fwd_urg_flags = 0
        self.bwd_urg_flags = 0
        self.fin_cnt = 0
        self.syn_cnt = 0
        self.rst_cnt = 0
        self.psh_cnt = 0
        self.ack_cnt = 0
        self.urg_cnt = 0
        self.cwr_cnt = 0
        self.ece_cnt = 0

        self.start_active_us = ts_us
        self.end_active_us = ts_us
        self.active_durations_us: list[float] = []
        self.idle_durations_us: list[float] = []

        self.sf_count = 0
        self.sf_last_packet_us = -1.0

        # Bulk state (matching Java CICFlowMeter-V4 where bwd bulk tracks clumps)
        self.bwd_bulk_start_tmp = 0.0
        self.bwd_bulk_last_ts = 0.0
        self.bwd_bulk_cnt_tmp = 0
        self.bwd_bulk_size_tmp = 0
        self.bwd_bulk_count = 0
        self.bwd_bulk_pkt_count = 0
        self.bwd_bulk_size = 0
        self.bwd_bulk_duration_us = 0.0
        self.fwd_bulk_last_ts = 0.0

        self.fwd_fin_seen = False
        self.bwd_fin_seen = False
        self.add_packet(packet, direction)

    @property
    def duration_us(self) -> float:
        return max(0.0, self.latest_us - self.start_us)

    def add_packet(self, packet: Packet, direction: PacketDirection) -> None:
        ts_us = float(packet.time) * 1_000_000.0
        payload_bytes, l4_hdr_len, flags = _packet_l4_info(packet)

        if self.all_timestamps_us:
            if ts_us - self.end_active_us > ACTIVITY_TIMEOUT_US:
                active_dur = self.end_active_us - self.start_active_us
                if active_dur > 0:
                    self.active_durations_us.append(active_dur)
                self.idle_durations_us.append(ts_us - self.end_active_us)
                self.start_active_us = ts_us
                self.end_active_us = ts_us
            else:
                self.end_active_us = ts_us

        if self.sf_last_packet_us < 0:
            self.sf_last_packet_us = ts_us
        elif ts_us - self.sf_last_packet_us > SUBFLOW_TIMEOUT_US:
            self.sf_count += 1
            self.sf_last_packet_us = ts_us
        else:
            self.sf_last_packet_us = ts_us

        self.all_timestamps_us.append(ts_us)
        self.latest_us = max(self.latest_us, ts_us)
        self.flow_length_stats_samples.append(float(payload_bytes))

        if direction == PacketDirection.FORWARD:
            self.fwd_timestamps_us.append(ts_us)
            self.fwd_lengths.append(float(payload_bytes))
            self.fwd_header_bytes += l4_hdr_len
            if self.fwd_seg_size_min is None or l4_hdr_len < self.fwd_seg_size_min:
                self.fwd_seg_size_min = l4_hdr_len
            if payload_bytes > 0:
                self.fwd_act_data_pkts += 1
            if packet.haslayer(TCP) and self.init_win_fwd == 0:
                self.init_win_fwd = int(packet[TCP].window)
            if flags & TCP_PSH:
                self.fwd_psh_flags += 1
            if flags & TCP_URG:
                self.fwd_urg_flags += 1
        else:
            self.bwd_timestamps_us.append(ts_us)
            self.bwd_lengths.append(float(payload_bytes))
            self.bwd_header_bytes += l4_hdr_len
            if packet.haslayer(TCP) and self.init_win_bwd == 0:
                self.init_win_bwd = int(packet[TCP].window)
            if flags & TCP_PSH:
                self.bwd_psh_flags += 1
            if flags & TCP_URG:
                self.bwd_urg_flags += 1

        if flags & TCP_FIN:
            self.fin_cnt += 1
            if direction == PacketDirection.FORWARD:
                self.fwd_fin_seen = True
            else:
                self.bwd_fin_seen = True
        if flags & TCP_SYN:
            self.syn_cnt += 1
        if flags & TCP_RST:
            self.rst_cnt += 1
        if flags & TCP_PSH:
            self.psh_cnt += 1
        if flags & TCP_ACK:
            self.ack_cnt += 1
        if flags & TCP_URG:
            self.urg_cnt += 1
        if flags & TCP_CWR:
            self.cwr_cnt += 1
        if flags & TCP_ECE:
            self.ece_cnt += 1

        if payload_bytes > 0:
            if direction == PacketDirection.FORWARD:
                self.fwd_bulk_last_ts = ts_us
            else:
                self._update_bwd_bulk(ts_us, payload_bytes)

    def _update_bwd_bulk(self, ts_us: float, payload_bytes: int) -> None:
        if self.fwd_bulk_last_ts > self.bwd_bulk_start_tmp:
            self.bwd_bulk_start_tmp = 0.0
        if self.bwd_bulk_start_tmp == 0.0 or (ts_us - self.bwd_bulk_last_ts) > CLUMP_TIMEOUT_US:
            self.bwd_bulk_start_tmp = ts_us
            self.bwd_bulk_last_ts = ts_us
            self.bwd_bulk_cnt_tmp = 1
            self.bwd_bulk_size_tmp = payload_bytes
            return

        self.bwd_bulk_cnt_tmp += 1
        self.bwd_bulk_size_tmp += payload_bytes
        if self.bwd_bulk_cnt_tmp == BULK_BOUND:
            self.bwd_bulk_count += 1
            self.bwd_bulk_pkt_count += self.bwd_bulk_cnt_tmp
            self.bwd_bulk_size += self.bwd_bulk_size_tmp
            self.bwd_bulk_duration_us += ts_us - self.bwd_bulk_start_tmp
        elif self.bwd_bulk_cnt_tmp > BULK_BOUND:
            self.bwd_bulk_pkt_count += 1
            self.bwd_bulk_size += payload_bytes
            self.bwd_bulk_duration_us += ts_us - self.bwd_bulk_last_ts
        self.bwd_bulk_last_ts = ts_us

    def to_record(self) -> dict[str, object]:
        dur_us = self.duration_us
        dur_s = dur_us / 1_000_000.0
        tot_fwd = len(self.fwd_lengths)
        tot_bwd = len(self.bwd_lengths)
        tot_pkts = tot_fwd + tot_bwd

        fwd_stats = _sample_stats(self.fwd_lengths)
        bwd_stats = _sample_stats(self.bwd_lengths)
        pkt_stats = _sample_stats(self.flow_length_stats_samples)
        tot_len_fwd = fwd_stats["sum"]
        tot_len_bwd = bwd_stats["sum"]
        tot_len = tot_len_fwd + tot_len_bwd

        flow_iat = _iat_stats(self.all_timestamps_us)
        fwd_iat = _iat_stats(self.fwd_timestamps_us)
        bwd_iat = _iat_stats(self.bwd_timestamps_us)
        active_stats = _sample_stats(self.active_durations_us)
        idle_stats = _sample_stats(self.idle_durations_us)

        bwd_bytes_bulk_avg = int(self.bwd_bulk_size // self.bwd_bulk_count) if self.bwd_bulk_count > 0 else 0
        bwd_pkts_bulk_avg = int(self.bwd_bulk_pkt_count // self.bwd_bulk_count) if self.bwd_bulk_count > 0 else 0
        bwd_bulk_rate_avg = (
            int(self.bwd_bulk_size / (self.bwd_bulk_duration_us / 1_000_000.0))
            if self.bwd_bulk_duration_us > 0
            else 0
        )

        subflow_fwd_pkts = (tot_fwd // self.sf_count) if self.sf_count > 0 else 0
        subflow_fwd_byts = int(tot_len_fwd // self.sf_count) if self.sf_count > 0 else 0
        subflow_bwd_pkts = (tot_bwd // self.sf_count) if self.sf_count > 0 else 0
        subflow_bwd_byts = int(tot_len_bwd // self.sf_count) if self.sf_count > 0 else 0

        timestamp_str = datetime.fromtimestamp(self.start_epoch_s, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "timestamp": timestamp_str,
            "Flow Duration": int(round(dur_us)),
            "Total Fwd Packet": tot_fwd,
            "Total Bwd packets": tot_bwd,
            "Total Length of Fwd Packet": tot_len_fwd,
            "Total Length of Bwd Packet": tot_len_bwd,
            "Fwd Packet Length Max": fwd_stats["max"],
            "Fwd Packet Length Min": fwd_stats["min"],
            "Fwd Packet Length Mean": fwd_stats["mean"],
            "Fwd Packet Length Std": fwd_stats["std"],
            "Bwd Packet Length Max": bwd_stats["max"],
            "Bwd Packet Length Min": bwd_stats["min"],
            "Bwd Packet Length Mean": bwd_stats["mean"],
            "Bwd Packet Length Std": bwd_stats["std"],
            "Flow Bytes/s": (tot_len / dur_s) if dur_s > 0 else 0.0,
            "Flow Packets/s": (tot_pkts / dur_s) if dur_s > 0 else 0.0,
            "Flow IAT Mean": flow_iat["mean"],
            "Flow IAT Std": flow_iat["std"],
            "Flow IAT Max": flow_iat["max"],
            "Flow IAT Min": flow_iat["min"],
            "Fwd IAT Total": fwd_iat["sum"],
            "Fwd IAT Mean": fwd_iat["mean"],
            "Fwd IAT Std": fwd_iat["std"],
            "Fwd IAT Max": fwd_iat["max"],
            "Fwd IAT Min": fwd_iat["min"],
            "Bwd IAT Total": bwd_iat["sum"],
            "Bwd IAT Mean": bwd_iat["mean"],
            "Bwd IAT Std": bwd_iat["std"],
            "Bwd IAT Max": bwd_iat["max"],
            "Bwd IAT Min": bwd_iat["min"],
            "Fwd PSH Flags": self.fwd_psh_flags,
            "Bwd PSH Flags": self.bwd_psh_flags,
            "Fwd URG Flags": self.fwd_urg_flags,
            "Bwd URG Flags": self.bwd_urg_flags,
            "Fwd Header Length": self.fwd_header_bytes,
            "Bwd Header Length": self.bwd_header_bytes,
            "Fwd Packets/s": (tot_fwd / dur_s) if dur_s > 0 else 0.0,
            "Bwd Packets/s": (tot_bwd / dur_s) if dur_s > 0 else 0.0,
            "Packet Length Min": pkt_stats["min"],
            "Packet Length Max": pkt_stats["max"],
            "Packet Length Mean": pkt_stats["mean"],
            "Packet Length Std": pkt_stats["std"],
            "Packet Length Variance": pkt_stats["var"],
            "FIN Flag Count": self.fin_cnt,
            "SYN Flag Count": self.syn_cnt,
            "RST Flag Count": self.rst_cnt,
            "PSH Flag Count": self.psh_cnt,
            "ACK Flag Count": self.ack_cnt,
            "URG Flag Count": self.urg_cnt,
            "CWR Flag Count": self.cwr_cnt,
            "ECE Flag Count": self.ece_cnt,
            "Down/Up Ratio": float(tot_bwd // tot_fwd) if tot_fwd > 0 else 0.0,
            "Average Packet Size": (pkt_stats["sum"] / tot_pkts) if tot_pkts > 0 else 0.0,
            "Fwd Segment Size Avg": fwd_stats["mean"],
            "Bwd Segment Size Avg": bwd_stats["mean"],
            "Fwd Bytes/Bulk Avg": 0,
            "Fwd Packet/Bulk Avg": 0,
            "Fwd Bulk Rate Avg": 0,
            "Bwd Bytes/Bulk Avg": bwd_bytes_bulk_avg,
            "Bwd Packet/Bulk Avg": bwd_pkts_bulk_avg,
            "Bwd Bulk Rate Avg": bwd_bulk_rate_avg,
            "Subflow Fwd Packets": subflow_fwd_pkts,
            "Subflow Fwd Bytes": subflow_fwd_byts,
            "Subflow Bwd Packets": subflow_bwd_pkts,
            "Subflow Bwd Bytes": subflow_bwd_byts,
            "FWD Init Win Bytes": self.init_win_fwd,
            "Bwd Init Win Bytes": self.init_win_bwd,
            "Fwd Act Data Pkts": self.fwd_act_data_pkts,
            "Fwd Seg Size Min": self.fwd_seg_size_min if self.fwd_seg_size_min is not None else 0,
            "Active Mean": active_stats["mean"],
            "Active Std": active_stats["std"],
            "Active Max": active_stats["max"],
            "Active Min": active_stats["min"],
            "Idle Mean": idle_stats["mean"],
            "Idle Std": idle_stats["std"],
            "Idle Max": idle_stats["max"],
            "Idle Min": idle_stats["min"],
        }


def _attach_v1_2_features(
    records: list[dict[str, object]],
    flow_times_us: list[tuple[float, float]],
) -> None:
    """Enrich flow records with structural, TCP transport, and causal 10s host-window scan features.

    Causal ordering uses ``(latest_us, start_us, original_index)`` so a flow's host-window
    aggregates only ever observe flows completed/emitted up to and including its own ``latest_us``.
    """
    n = len(records)
    if n == 0:
        return

    per_flow_state: list[tuple[str, str, int, int, int]] = []
    for rec in records:
        tot_fwd = int(rec["Total Fwd Packet"])
        tot_bwd = int(rec["Total Bwd packets"])
        tot_pkts = tot_fwd + tot_bwd
        tot_len = float(rec["Total Length of Fwd Packet"]) + float(rec["Total Length of Bwd Packet"])
        proto = int(rec["protocol"])
        syn_cnt = int(rec["SYN Flag Count"])
        ack_cnt = int(rec["ACK Flag Count"])
        rst_cnt = int(rec["RST Flag Count"])
        fin_cnt = int(rec["FIN Flag Count"])

        is_single_packet = 1.0 if tot_pkts == 1 else 0.0
        has_bwd_response = 1.0 if tot_bwd > 0 else 0.0
        bwd_fwd_pkt_ratio = float(tot_bwd / tot_fwd) if tot_fwd > 0 else 0.0
        zero_payload_flow = 1.0 if tot_len == 0.0 else 0.0

        is_tcp = 1.0 if proto == 6 else 0.0
        tcp_syn_only = (
            1.0
            if (is_tcp == 1.0 and syn_cnt > 0 and ack_cnt == 0 and rst_cnt == 0 and fin_cnt == 0 and tot_bwd == 0)
            else 0.0
        )
        tcp_has_rst = 1.0 if (is_tcp == 1.0 and rst_cnt > 0) else 0.0
        tcp_has_fin = 1.0 if (is_tcp == 1.0 and fin_cnt > 0) else 0.0
        tcp_syn_ack_ratio = float(syn_cnt / max(ack_cnt, 1)) if is_tcp == 1.0 else 0.0

        rec["is_single_packet"] = is_single_packet
        rec["has_bwd_response"] = has_bwd_response
        rec["bwd_fwd_pkt_ratio"] = bwd_fwd_pkt_ratio
        rec["zero_payload_flow"] = zero_payload_flow
        rec["is_tcp"] = is_tcp
        rec["tcp_syn_only"] = tcp_syn_only
        rec["tcp_has_rst"] = tcp_has_rst
        rec["tcp_has_fin"] = tcp_has_fin
        rec["tcp_syn_ack_ratio"] = tcp_syn_ack_ratio

        is_failed = 1 if (tot_bwd == 0 or (is_tcp == 1.0 and rst_cnt > 0 and tot_len == 0.0)) else 0
        per_flow_state.append(
            (
                str(rec["src_ip"]),
                str(rec["dst_ip"]),
                int(rec["dst_port"]),
                is_failed,
                1 if tcp_syn_only == 1.0 else 0,
            )
        )

    chronological_indices = sorted(
        range(n),
        key=lambda idx: (flow_times_us[idx][1], flow_times_us[idx][0], idx),
    )

    deques: dict[str, deque[tuple[float, int, str, int, int]]] = defaultdict(deque)
    dport_counters: dict[str, Counter[int]] = defaultdict(Counter)
    dip_counters: dict[str, Counter[str]] = defaultdict(Counter)
    failed_sums: dict[str, int] = defaultdict(int)
    syn_only_sums: dict[str, int] = defaultdict(int)

    for orig_idx in chronological_indices:
        _, cur_latest_us = flow_times_us[orig_idx]
        src_ip, dst_ip, dst_port, is_failed, is_syn_only = per_flow_state[orig_idx]
        dq = deques[src_ip]
        dports = dport_counters[src_ip]
        dips = dip_counters[src_ip]
        cutoff_us = cur_latest_us - CAUSAL_HOST_WINDOW_US

        while dq and dq[0][0] < cutoff_us:
            _, old_dport, old_dip, old_fail, old_syn = dq.popleft()
            dports[old_dport] -= 1
            if dports[old_dport] <= 0:
                del dports[old_dport]
            dips[old_dip] -= 1
            if dips[old_dip] <= 0:
                del dips[old_dip]
            failed_sums[src_ip] -= old_fail
            syn_only_sums[src_ip] -= old_syn

        dq.append((cur_latest_us, dst_port, dst_ip, is_failed, is_syn_only))
        dports[dst_port] += 1
        dips[dst_ip] += 1
        failed_sums[src_ip] += is_failed
        syn_only_sums[src_ip] += is_syn_only

        win_flows = len(dq)
        rec = records[orig_idx]
        rec["src_win_flow_count_10s"] = float(win_flows)
        rec["src_win_uniq_dst_ports_10s"] = float(len(dports))
        rec["src_win_uniq_dst_ips_10s"] = float(len(dips))
        rec["src_win_failed_ratio_10s"] = float(failed_sums[src_ip] / win_flows)
        rec["src_win_syn_only_count_10s"] = float(syn_only_sums[src_ip])


def extract_cic_unsw_to_csv(
    capture_path: Path,
    output_csv_path: Path,
    *,
    feature_profile: str = "cic_unsw_nb15",
    max_packets: int | None = None,
) -> dict[str, Any]:
    """Extract Java-CICFlowMeter-V4-compatible flows (plus optional v1.2 scan features) to CSV.

    The worker supplies its runtime packet cap; existing direct callers can omit it.
    """
    if max_packets is not None and max_packets < 1:
        raise ValueError("max_packets must be positive")
    include_v1_2 = feature_profile == "witness_v1_2"
    if feature_profile not in ("cic_unsw_nb15", "witness_v1_2"):
        raise ValueError(f"Unsupported feature_profile '{feature_profile}' for CIC-UNSW extractor.")

    active_flows: dict[tuple, CicUnswFlow] = {}
    finished_records: list[dict[str, object]] = []
    finished_times_us: list[tuple[float, float]] = []
    total_packets = 0
    ip_transport_packets = 0
    ipv6_packets = 0
    arp_packets = 0
    icmp_packets = 0
    igmp_packets = 0
    other_unsupported_packets = 0

    with PcapReader(str(capture_path)) as reader:
        for packet in reader:
            total_packets += 1
            if max_packets is not None and total_packets > max_packets:
                raise ValueError("Capture exceeds the packet processing limit")
            if not (packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP))):
                if packet.haslayer(IPv6):
                    ipv6_packets += 1
                elif packet.haslayer(ARP):
                    arp_packets += 1
                elif packet.haslayer(IP):
                    proto_num = int(packet[IP].proto)
                    if proto_num == 1:
                        icmp_packets += 1
                    elif proto_num == 2:
                        igmp_packets += 1
                    else:
                        other_unsupported_packets += 1
                else:
                    other_unsupported_packets += 1
                continue

            ip_transport_packets += 1
            ts_us = float(packet.time) * 1_000_000.0
            proto = int(packet[IP].proto)
            fwd_key = (proto, *get_packet_flow_key(packet, PacketDirection.FORWARD))
            rev_key = (proto, *get_packet_flow_key(packet, PacketDirection.REVERSE))

            if fwd_key in active_flows:
                key, direction = fwd_key, PacketDirection.FORWARD
            elif rev_key in active_flows:
                key, direction = rev_key, PacketDirection.REVERSE
            else:
                key, direction = fwd_key, PacketDirection.FORWARD
                active_flows[key] = CicUnswFlow(packet, direction)
                continue

            flow = active_flows[key]
            # Java CICFlowMeter expires active flows by elapsed time since flow creation (120s).
            if (ts_us - flow.start_us) > FLOW_TIMEOUT_US:
                finished_records.append(flow.to_record())
                finished_times_us.append((flow.start_us, flow.latest_us))
                del active_flows[key]
                active_flows[fwd_key] = CicUnswFlow(packet, PacketDirection.FORWARD)
                continue

            was_both_fin = flow.fwd_fin_seen and flow.bwd_fin_seen
            flow.add_packet(packet, direction)
            if packet.haslayer(TCP) and (
                (int(packet[TCP].flags) & TCP_RST)
                or (was_both_fin and (int(packet[TCP].flags) & TCP_ACK))
            ):
                finished_records.append(flow.to_record())
                finished_times_us.append((flow.start_us, flow.latest_us))
                del active_flows[key]

    for flow in active_flows.values():
        finished_records.append(flow.to_record())
        finished_times_us.append((flow.start_us, flow.latest_us))

    if include_v1_2 and finished_records:
        _attach_v1_2_features(finished_records, finished_times_us)

    if finished_records:
        columns = list(CICFLOWMETER_0_5_0_METADATA_COLUMNS) + list(CIC_UNSW_NB15_FEATURE_COLUMNS)
        if include_v1_2:
            columns.extend(WITNESS_STRUCTURAL_SCAN_FEATURES)
            columns.extend(WITNESS_TCP_TRANSPORT_FEATURES)
            columns.extend(WITNESS_CAUSAL_WINDOW_FEATURES)
        with output_csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            writer.writerows(finished_records)
    else:
        output_csv_path.write_text("", encoding="utf-8")

    skipped_packets = (
        ipv6_packets + arp_packets + icmp_packets + igmp_packets + other_unsupported_packets
    )
    return {
        "packet_count": total_packets,
        "ip_transport_packet_count": ip_transport_packets,
        "flow_count": len(finished_records),
        "coverage": {
            "total_packets": total_packets,
            "supported_ipv4_transport_packets": ip_transport_packets,
            "skipped_packets": skipped_packets,
            "supported_ratio": round(ip_transport_packets / total_packets, 6) if total_packets > 0 else 0.0,
            "unsupported_traffic_present": skipped_packets > 0,
            "skipped_by_protocol": {
                "IPv6": ipv6_packets,
                "ARP": arp_packets,
                "ICMP": icmp_packets,
                "IGMP": igmp_packets,
                "OTHER": other_unsupported_packets,
            },
        },
    }
