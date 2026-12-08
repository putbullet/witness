"""Tests for bounded, packet-oriented capture previews."""

from pathlib import Path
import math
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, PcapWriter

from app.main import PREVIEW_LIMIT, capture_preview


class CapturePreviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.capture_directory = Path(self.temporary_directory.name)
        self.capture_key = "12345678-1234-1234-1234-123456789abc.pcap"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_preview_is_limited_but_statistics_cover_the_full_capture(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        packets = [
            Ether() / IP(src="192.0.2.1", dst="198.51.100.2") / UDP() / Raw(load=b"x" * index)
            for index in range(PREVIEW_LIMIT + 1)
        ]
        with PcapWriter(str(capture_path), sync=True) as writer:
            for packet_number, packet in enumerate(packets):
                packet.time = 1_700_000_000 + packet_number
                writer.write(packet)

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            preview = capture_preview(self.capture_key, capture_path.stat().st_size)

        self.assertEqual(preview.summary.total_observations, PREVIEW_LIMIT + 1)
        self.assertEqual(preview.summary.total_columns, 6)
        self.assertEqual(len(preview.rows), PREVIEW_LIMIT)
        self.assertEqual(preview.rows[0].packet_number, 1)
        self.assertEqual(preview.rows[-1].packet_number, PREVIEW_LIMIT)
        self.assertEqual(preview.rows[0].source_ip, "192.0.2.1")
        self.assertEqual(preview.rows[0].protocol, "UDP")
        self.assertEqual(preview.summary.protocol_distribution, {"UDP": PREVIEW_LIMIT + 1})
        self.assertEqual(preview.summary.packet_length.minimum, 42)
        self.assertEqual(preview.summary.packet_length.maximum, 42 + PREVIEW_LIMIT)
        self.assertAlmostEqual(preview.summary.packet_length.mean, 67.0)
        self.assertAlmostEqual(
            preview.summary.packet_length.standard_deviation,
            math.sqrt(((PREVIEW_LIMIT + 1) ** 2 - 1) / 12),
        )
        self.assertEqual(preview.summary.missing_values, 0)

    def test_pcapng_and_missing_packet_fields_are_supported(self) -> None:
        capture_path = self.capture_directory / self.capture_key.replace(".pcap", ".pcapng")
        with PcapNgWriter(str(capture_path)) as writer:
            writer.write(Ether() / ARP())

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            preview = capture_preview(
                capture_path.name,
                capture_path.stat().st_size,
            )

        self.assertEqual(preview.summary.total_observations, 1)
        self.assertEqual(preview.summary.missing_values, 2)
        self.assertEqual(preview.summary.protocol_distribution, {"ARP": 1})
        self.assertIsNone(preview.rows[0].source_ip)
        self.assertIsNone(preview.rows[0].destination_ip)
        self.assertEqual(preview.summary.packet_length.standard_deviation, 0)
        self.assertEqual(preview.columns[0], "Packet")
        self.assertEqual(preview.columns[-1], "Length")

    def test_empty_capture_returns_empty_numeric_statistics(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        with PcapWriter(str(capture_path), linktype=1):
            pass

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            preview = capture_preview(self.capture_key, capture_path.stat().st_size)

        self.assertEqual(preview.summary.total_observations, 0)
        self.assertEqual(preview.summary.missing_values, 0)
        self.assertEqual(preview.rows, [])
        self.assertIsNone(preview.summary.packet_length.minimum)
        self.assertIsNone(preview.summary.packet_length.maximum)
        self.assertIsNone(preview.summary.packet_length.mean)
        self.assertIsNone(preview.summary.packet_length.standard_deviation)

    def test_rejects_non_server_generated_storage_keys(self) -> None:
        with self.assertRaises(HTTPException) as failure:
            capture_preview("../outside.pcap", 1)

        self.assertEqual(failure.exception.status_code, 404)

    def test_rejects_changed_file_size(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        with PcapWriter(str(capture_path), sync=True) as writer:
            writer.write(Ether() / IP() / UDP())

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            with self.assertRaises(HTTPException) as failure:
                capture_preview(self.capture_key, capture_path.stat().st_size + 1)

        self.assertEqual(failure.exception.status_code, 422)

    def test_rejects_unparseable_capture_bytes(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        capture_path.write_bytes(b"not a packet capture")

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            with self.assertRaises(HTTPException) as failure:
                capture_preview(self.capture_key, capture_path.stat().st_size)

        self.assertEqual(failure.exception.status_code, 422)

    def test_preview_serialization_uses_the_frontend_contract(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        with PcapWriter(str(capture_path), linktype=1, sync=True) as writer:
            writer.write(Ether() / IP() / UDP())

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            preview = capture_preview(
                self.capture_key,
                capture_path.stat().st_size,
            )

        payload = preview.model_dump(by_alias=True)
        self.assertEqual(payload["summary"]["totalObservations"], 1)
        self.assertIn("packetLength", payload["summary"])
        self.assertEqual(payload["rows"][0]["packetNumber"], 1)
        self.assertEqual(payload["rows"][0]["sourceIp"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
