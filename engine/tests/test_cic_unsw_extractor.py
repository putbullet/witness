"""Tests for Java-CICFlowMeter-V4-aligned CIC-UNSW-NB15 PCAP flow extraction."""

from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, PcapWriter

from app.services.flow_extractor import FlowExtractionError, extract_flows_from_capture
from app.services.preprocessing import (
    CICFLOWMETER_METADATA_COLUMNS,
    FeatureSchemaContract,
    FlowPreprocessor,
    prepare_capture_flows,
)
from app.services.schemas import CIC_UNSW_NB15_FEATURE_COLUMNS


class CicUnswExtractorTests(unittest.TestCase):
    capture_key = "12345678-1234-1234-1234-123456789abc.pcap"

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write_mixed_capture(self, target: Path, *, pcapng: bool = False) -> None:
        packets = [
            (0.000000, IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=51000, dport=443, flags="S", window=16383)),
            (0.010000, IP(src="198.51.100.20", dst="192.0.2.10") / TCP(sport=443, dport=51000, flags="SA", window=16383)),
            (0.020000, IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=51000, dport=443, flags="PA", window=16383) / Raw(load=b"hello-world")),
            (0.214392, IP(src="198.51.100.20", dst="192.0.2.10") / TCP(sport=443, dport=51000, flags="FA", window=16383) / Raw(load=b"ok")),
            (0.500000, IP(src="192.0.2.11", dst="203.0.113.9") / UDP(sport=5353, dport=53) / Raw(load=b"dns-query")),
        ]
        writer_cls = PcapNgWriter if pcapng else PcapWriter
        kwargs = {} if pcapng else {"sync": True}
        with writer_cls(str(target), **kwargs) as writer:
            for offset, ip_pkt in packets:
                pkt = Ether() / ip_pkt
                pkt.time = 1700000000.0 + offset
                writer.write(pkt)

    def test_extracts_exact_76_cic_unsw_features_in_microseconds_and_l4_bytes(self) -> None:
        for ext, is_ng in ((".pcap", False), (".pcapng", True)):
            with self.subTest(ext=ext):
                capture_path = self.root / self.capture_key.replace(".pcap", ext)
                self._write_mixed_capture(capture_path, pcapng=is_ng)

                result = extract_flows_from_capture(
                    capture_path, timeout_seconds=30.0, feature_profile="cic_unsw_nb15"
                )
                self.assertEqual(result.flow_count, 2)
                self.assertEqual(result.packet_count, 5)
                expected_cols = list(CICFLOWMETER_METADATA_COLUMNS) + list(CIC_UNSW_NB15_FEATURE_COLUMNS)
                self.assertEqual(list(result.dataframe.columns), expected_cols)

                tcp_row = result.dataframe[result.dataframe["protocol"] == 6].iloc[0]
                self.assertEqual(int(tcp_row["Flow Duration"]), 214392)
                self.assertEqual(float(tcp_row["Total Length of Fwd Packet"]), 11.0)
                self.assertEqual(float(tcp_row["Total Length of Bwd Packet"]), 2.0)
                self.assertEqual(int(tcp_row["Fwd Header Length"]), 40)
                self.assertEqual(int(tcp_row["Bwd Header Length"]), 40)
                self.assertEqual(int(tcp_row["Fwd Seg Size Min"]), 20)
                self.assertEqual(float(tcp_row["Packet Length Min"]), 0.0)
                self.assertEqual(int(tcp_row["SYN Flag Count"]), 2)
                self.assertEqual(int(tcp_row["FIN Flag Count"]), 1)
                self.assertEqual(int(tcp_row["CWR Flag Count"]), 0)

                udp_row = result.dataframe[result.dataframe["protocol"] == 17].iloc[0]
                self.assertEqual(int(udp_row["Fwd Header Length"]), 8)
                self.assertEqual(int(udp_row["Fwd Seg Size Min"]), 8)
                self.assertEqual(float(udp_row["Total Length of Fwd Packet"]), 9.0)

    def test_prepare_capture_flows_auto_selects_cic_unsw_profile(self) -> None:
        capture_path = self.root / self.capture_key
        self._write_mixed_capture(capture_path)
        digest = hashlib.sha256(capture_path.read_bytes()).hexdigest()

        contract = FeatureSchemaContract(
            schema_version="WITNESS-CatBoost-CIC-UNSW-NB15-v1.0.0",
            feature_columns=CIC_UNSW_NB15_FEATURE_COLUMNS,
        )
        prepared = prepare_capture_flows(
            self.root,
            self.capture_key,
            capture_path.stat().st_size,
            digest,
            FlowPreprocessor(contract),
            timeout_seconds=30.0,
        )
        self.assertEqual(prepared.output_observation_count, 2)
        self.assertEqual(list(prepared.features.columns), list(CIC_UNSW_NB15_FEATURE_COLUMNS))
        self.assertEqual(prepared.observations[0].source_ip, "192.0.2.10")

    def test_rejects_empty_non_ip_transport_capture(self) -> None:
        capture_path = self.root / self.capture_key
        with PcapWriter(str(capture_path), sync=True) as writer:
            writer.write(Ether() / ARP())

        with self.assertRaises(FlowExtractionError) as exc:
            extract_flows_from_capture(
                capture_path, require_non_empty=True, feature_profile="cic_unsw_nb15"
            )
        self.assertEqual(exc.exception.code, "NO_FLOWS_EXTRACTED")


if __name__ == "__main__":
    unittest.main()
