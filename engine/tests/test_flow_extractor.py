"""Tests for isolated CICFlowMeter flow extraction (WIT-9)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, PcapWriter

from app.services.flow_extractor import (
    FlowExtractionError,
    extract_flows_from_capture,
    resolve_validated_capture_path,
)


class FlowExtractorTests(unittest.TestCase):
    capture_key = "12345678-1234-1234-1234-123456789abc.pcap"

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write_sample_packets(self, target: Path, *, pcapng: bool = False) -> None:
        packets = []
        for idx, ts in enumerate([1700000000.0, 1700000000.1, 1700000000.2]):
            pkt = (
                Ether()
                / IP(src="192.0.2.10", dst="198.51.100.20")
                / TCP(sport=50000 + idx, dport=443, flags="PA")
                / Raw(load=b"payload")
            )
            pkt.time = ts
            packets.append(pkt)
        udp_pkt = (
            Ether()
            / IP(src="192.0.2.11", dst="203.0.113.9")
            / UDP(sport=5353, dport=53)
            / Raw(load=b"dns")
        )
        udp_pkt.time = 1700000001.0
        packets.append(udp_pkt)

        writer_cls = PcapNgWriter if pcapng else PcapWriter
        kwargs = {} if pcapng else {"sync": True}
        with writer_cls(str(target), **kwargs) as writer:
            for pkt in packets:
                writer.write(pkt)

    def test_extracts_flows_from_pcap_and_pcapng_safely(self) -> None:
        for ext, is_ng in [(".pcap", False), (".pcapng", True)]:
            key = self.capture_key.replace(".pcap", ext)
            capture_path = self.root / key
            self._write_sample_packets(capture_path, pcapng=is_ng)

            digest = hashlib.sha256(capture_path.read_bytes()).hexdigest()
            resolved = resolve_validated_capture_path(
                self.root, key, capture_path.stat().st_size, digest
            )
            result = extract_flows_from_capture(resolved, timeout_seconds=30.0)

            self.assertEqual(result.extractor_name, "cicflowmeter")
            self.assertEqual(result.extractor_version, "0.5.0")
            self.assertEqual(result.packet_count, 4)
            self.assertEqual(result.ip_transport_packet_count, 4)
            self.assertEqual(result.flow_count, len(result.dataframe))
            self.assertGreaterEqual(result.flow_count, 2)
            self.assertIn("src_ip", result.dataframe.columns)
            self.assertIn("flow_duration", result.dataframe.columns)

    def test_handles_zero_ip_transport_flows_cleanly(self) -> None:
        capture_path = self.root / self.capture_key
        with PcapWriter(str(capture_path), sync=True) as writer:
            writer.write(Ether() / ARP())

        result = extract_flows_from_capture(capture_path, require_non_empty=False)
        self.assertEqual(result.packet_count, 1)
        self.assertEqual(result.ip_transport_packet_count, 0)
        self.assertEqual(result.flow_count, 0)
        self.assertTrue(result.dataframe.empty)

        with self.assertRaises(FlowExtractionError) as exc:
            extract_flows_from_capture(capture_path, require_non_empty=True)
        self.assertEqual(exc.exception.code, "NO_FLOWS_EXTRACTED")

    def test_rejects_path_traversal_and_integrity_mismatches(self) -> None:
        capture_path = self.root / self.capture_key
        self._write_sample_packets(capture_path)

        with self.assertRaises(FlowExtractionError) as traversal:
            resolve_validated_capture_path(self.root, "../outside.pcap", 10)
        self.assertEqual(traversal.exception.code, "INVALID_STORAGE_KEY")

        with self.assertRaises(FlowExtractionError) as bad_size:
            resolve_validated_capture_path(
                self.root, self.capture_key, capture_path.stat().st_size + 1
            )
        self.assertEqual(bad_size.exception.code, "FILE_SIZE_MISMATCH")

        with self.assertRaises(FlowExtractionError) as bad_sha:
            resolve_validated_capture_path(
                self.root, self.capture_key, capture_path.stat().st_size, "0" * 64
            )
        self.assertEqual(bad_sha.exception.code, "SHA256_MISMATCH")

    def test_timeout_produces_structured_error(self) -> None:
        import subprocess

        capture_path = self.root / self.capture_key
        self._write_sample_packets(capture_path)

        with patch(
            "app.services.flow_extractor.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["python"], timeout=1.0),
        ):
            with self.assertRaises(FlowExtractionError) as exc:
                extract_flows_from_capture(capture_path, timeout_seconds=1.0)
        self.assertEqual(exc.exception.code, "FLOW_EXTRACTION_TIMEOUT")

    def test_worker_rejects_capture_over_packet_limit(self) -> None:
        from app.services.flow_extractor_worker import extract_to_csv

        capture_path = self.root / self.capture_key
        self._write_sample_packets(capture_path)
        with patch("app.services.flow_extractor_worker.MAX_CAPTURE_PACKETS", 2):
            with self.assertRaisesRegex(ValueError, "packet processing limit"):
                extract_to_csv(capture_path, self.root / "flows.csv")

    def test_all_profiles_enforce_packet_limit_including_unsupported_packets(self) -> None:
        for ext, is_ng in ((".pcap", False), (".pcapng", True)):
            capture_path = self.root / ("limited" + ext)
            writer_cls = PcapNgWriter if is_ng else PcapWriter
            kwargs = {} if is_ng else {"sync": True}
            with writer_cls(str(capture_path), **kwargs) as writer:
                writer.write(Ether() / IP(src="192.0.2.10", dst="198.51.100.20")
                             / TCP(sport=50000, dport=443, flags="S"))
                writer.write(Ether() / ARP())
                writer.write(Ether() / ARP())
            for profile in ("cicflowmeter_0_5_0", "cic_unsw_nb15", "witness_v1_2"):
                with self.subTest(ext=ext, profile=profile):
                    with patch.dict(os.environ, {"WITNESS_MAX_CAPTURE_PACKETS": "2"}):
                        with self.assertRaises(FlowExtractionError) as exc:
                            extract_flows_from_capture(capture_path, feature_profile=profile)
                        self.assertEqual(exc.exception.code, "FLOW_EXTRACTION_FAILED")
                    with patch.dict(os.environ, {"WITNESS_MAX_CAPTURE_PACKETS": "3"}):
                        result = extract_flows_from_capture(capture_path, feature_profile=profile)
                    self.assertEqual(result.packet_count, 3)
                    self.assertEqual(result.ip_transport_packet_count, 1)
                    if profile != "cicflowmeter_0_5_0":
                        self.assertEqual(result.flow_count, 1)
                        self.assertEqual(result.coverage["skipped_packets"], 2)


if __name__ == "__main__":
    unittest.main()
