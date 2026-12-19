"""Isolated subprocess worker for extracting network flows with CICFlowMeter 0.5.0.

Uses Scapy's PcapReader (supporting both PCAP and PCAPNG without requiring
tcpdump) paired with ``cicflowmeter.flow_session.FlowSession`` to avoid the
broken CLI entrypoint in cicflowmeter 0.5.0.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from cicflowmeter.flow_session import FlowSession
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader
from app.services.limits import max_capture_packets

MAX_CAPTURE_PACKETS = max_capture_packets()


def extract_to_csv(capture_path: Path, output_csv_path: Path) -> dict[str, int]:
    """Read packets from ``capture_path`` and write extracted flows to ``output_csv_path``."""
    session = FlowSession(output_mode="csv", output=str(output_csv_path))
    total_packets = 0
    ip_transport_packets = 0

    try:
        with PcapReader(str(capture_path)) as reader:
            for packet in reader:
                total_packets += 1
                if total_packets > MAX_CAPTURE_PACKETS:
                    raise ValueError("Capture exceeds the packet processing limit")
                # cicflowmeter 0.5.0 only supports IPv4 TCP/UDP packets; skip others safely.
                if packet.haslayer(IP) and (packet.haslayer("TCP") or packet.haslayer("UDP")):
                    ip_transport_packets += 1
                    session.process(packet)
                elif packet.haslayer(IPv6) or packet.haslayer(ARP):
                    continue
        session.flush_flows()
    finally:
        writer = getattr(session, "output_writer", None)
        file_handle = getattr(writer, "file", None) if writer is not None else None
        if file_handle is not None and not file_handle.closed:
            file_handle.close()

    flow_count = 0
    if output_csv_path.is_file() and output_csv_path.stat().st_size > 0:
        with output_csv_path.open("r", encoding="utf-8", newline="") as handle:
            nonempty_rows = sum(1 for row in csv.reader(handle) if row)
        flow_count = max(0, nonempty_rows - 1)

    return {
        "packet_count": total_packets,
        "ip_transport_packet_count": ip_transport_packets,
        "flow_count": flow_count,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    profile = "cicflowmeter_0_5_0"
    if len(args) == 4 and args[2] == "--profile":
        profile = args[3]
        args = args[:2]
    if len(args) != 2:
        sys.stderr.write(
            "Usage: python -m app.services.flow_extractor_worker <capture_path> <output_csv_path> [--profile <name>]\n"
        )
        return 2

    capture_path = Path(args[0])
    output_csv_path = Path(args[1])
    if not capture_path.is_file():
        sys.stderr.write(f"Capture file not found: {capture_path}\n")
        return 3

    if profile in ("cic_unsw_nb15", "witness_v1_2"):
        from app.services.cic_unsw_extractor import extract_cic_unsw_to_csv

        summary = extract_cic_unsw_to_csv(
            capture_path, output_csv_path, feature_profile=profile,
            max_packets=MAX_CAPTURE_PACKETS,
        )
    elif profile == "cicflowmeter_0_5_0":
        summary = extract_to_csv(capture_path, output_csv_path)
    else:
        sys.stderr.write(f"Unsupported extractor profile: {profile}\n")
        return 4

    sys.stdout.write(json.dumps(summary) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
