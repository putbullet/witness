"""Tests for bounded, packet-oriented capture previews."""

from pathlib import Path
import hashlib
import math
import os
import struct
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, PcapWriter

from app.main import PREVIEW_LIMIT, capture_preview, validate_capture


class CapturePreviewTests(unittest.TestCase):
    internal_token = "test-engine-token"

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.capture_directory = Path(self.temporary_directory.name)
        self.capture_key = "12345678-1234-1234-1234-123456789abc.pcap"
        self.environment = patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": self.internal_token})
        self.environment.start()

    def tearDown(self) -> None:
        self.environment.stop()
        self.temporary_directory.cleanup()

    def preview(self, storage_key: str, expected_size_bytes: int):
        return capture_preview(storage_key, expected_size_bytes, f"Bearer {self.internal_token}")

    def validate(self, path: Path, storage_key: str | None = None, expected_size: int | None = None,
                 expected_digest: str | None = None):
        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            return validate_capture(
                storage_key or path.name,
                path.stat().st_size if expected_size is None else expected_size,
                expected_digest or hashlib.sha256(path.read_bytes()).hexdigest(),
                f"Bearer {self.internal_token}",
            )

    def test_packet_limit_rejects_large_capture_and_preview(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        with PcapWriter(str(capture_path), sync=True) as writer:
            for _ in range(3):
                writer.write(Ether() / IP() / UDP())
        with patch('app.main.MAX_CAPTURE_PACKETS', 2):
            result = self.validate(capture_path)
            self.assertFalse(result.valid)
            self.assertEqual(result.error_code, 'PACKET_LIMIT_EXCEEDED')
            with patch('app.main.CAPTURES_PATH', self.capture_directory):
                with self.assertRaises(HTTPException) as error:
                    self.preview(self.capture_key, capture_path.stat().st_size)
            self.assertEqual(error.exception.status_code, 413)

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
            preview = self.preview(self.capture_key, capture_path.stat().st_size)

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
            preview = self.preview(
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
            preview = self.preview(self.capture_key, capture_path.stat().st_size)

        self.assertEqual(preview.summary.total_observations, 0)
        self.assertEqual(preview.summary.missing_values, 0)
        self.assertEqual(preview.rows, [])
        self.assertIsNone(preview.summary.packet_length.minimum)
        self.assertIsNone(preview.summary.packet_length.maximum)
        self.assertIsNone(preview.summary.packet_length.mean)
        self.assertIsNone(preview.summary.packet_length.standard_deviation)

    def test_rejects_non_server_generated_storage_keys(self) -> None:
        with self.assertRaises(HTTPException) as failure:
            self.preview("../outside.pcap", 1)

        self.assertEqual(failure.exception.status_code, 404)

    def test_rejects_changed_file_size(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        with PcapWriter(str(capture_path), sync=True) as writer:
            writer.write(Ether() / IP() / UDP())

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            with self.assertRaises(HTTPException) as failure:
                self.preview(self.capture_key, capture_path.stat().st_size + 1)

        self.assertEqual(failure.exception.status_code, 422)

    def test_rejects_unparseable_capture_bytes(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        capture_path.write_bytes(b"not a packet capture")

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            with self.assertRaises(HTTPException) as failure:
                self.preview(self.capture_key, capture_path.stat().st_size)

        self.assertEqual(failure.exception.status_code, 422)

    def test_preview_serialization_uses_the_frontend_contract(self) -> None:
        capture_path = self.capture_directory / self.capture_key
        with PcapWriter(str(capture_path), linktype=1, sync=True) as writer:
            writer.write(Ether() / IP() / UDP())

        with patch("app.main.CAPTURES_PATH", self.capture_directory):
            preview = self.preview(
                self.capture_key,
                capture_path.stat().st_size,
            )

        payload = preview.model_dump(by_alias=True)
        self.assertEqual(payload["summary"]["totalObservations"], 1)
        self.assertIn("packetLength", payload["summary"])
        self.assertEqual(payload["rows"][0]["packetNumber"], 1)
        self.assertEqual(payload["rows"][0]["sourceIp"], "127.0.0.1")

    def test_validation_accepts_pcap_pcapng_and_supported_pcap_variants(self) -> None:
        packet = Ether() / IP(src="192.0.2.1", dst="198.51.100.2") / UDP()
        variants = [
            ("12345678-1234-1234-1234-123456789ab0.pcap", "<", False),
            ("12345678-1234-1234-1234-123456789ab1.pcap", ">", False),
            ("12345678-1234-1234-1234-123456789ab2.pcap", "<", True),
            ("12345678-1234-1234-1234-123456789ab3.pcap", ">", True),
        ]
        for filename, endianness, nano in variants:
            path = self.capture_directory / filename
            with PcapWriter(str(path), endianness=endianness, nano=nano, sync=True) as writer:
                writer.write(packet)
            result = self.validate(path)
            self.assertTrue(result.valid, filename)
            self.assertEqual(result.packet_count, 1, filename)

        pcapng_path = self.capture_directory / self.capture_key.replace(".pcap", ".pcapng")
        with PcapNgWriter(str(pcapng_path)) as writer:
            writer.write(packet)
        pcapng_result = self.validate(pcapng_path)
        self.assertTrue(pcapng_result.valid)
        self.assertEqual(pcapng_result.packet_count, 1)

    def test_validation_rejects_empty_zero_packet_malformed_and_truncated_files(self) -> None:
        empty_path = self.capture_directory / self.capture_key
        empty_path.write_bytes(b"")
        empty = self.validate(empty_path)
        self.assertEqual(empty.error_code, "EMPTY_CAPTURE")
        self.assertEqual(empty.packet_count, 0)

        zero_packet_path = self.capture_directory / "12345678-1234-1234-1234-123456789abd.pcap"
        with PcapWriter(str(zero_packet_path), sync=True):
            pass
        zero_packet = self.validate(zero_packet_path)
        self.assertEqual(zero_packet.error_code, "EMPTY_CAPTURE")

        malformed_path = self.capture_directory / "12345678-1234-1234-1234-123456789abe.pcap"
        malformed_path.write_bytes(b"not a capture")
        malformed = self.validate(malformed_path)
        self.assertEqual(malformed.error_code, "MALFORMED_CAPTURE")

        truncated_path = self.capture_directory / "12345678-1234-1234-1234-123456789abf.pcap"
        with PcapWriter(str(truncated_path), sync=True) as writer:
            writer.write(Ether() / IP() / UDP())
        truncated_path.write_bytes(truncated_path.read_bytes()[:-3])
        truncated = self.validate(truncated_path)
        self.assertEqual(truncated.error_code, "MALFORMED_CAPTURE")

        pcapng_path = self.capture_directory / "12345678-1234-1234-1234-123456789ac0.pcapng"
        with PcapNgWriter(str(pcapng_path)) as writer:
            writer.write(Ether() / IP() / UDP())
        pcapng_path.write_bytes(pcapng_path.read_bytes()[:-3])
        truncated_pcapng = self.validate(pcapng_path)
        self.assertEqual(truncated_pcapng.error_code, "MALFORMED_CAPTURE")

    def test_validation_checks_size_digest_and_safe_capture_key(self) -> None:
        path = self.capture_directory / self.capture_key
        with PcapWriter(str(path), sync=True) as writer:
            writer.write(Ether() / IP() / UDP())

        size_mismatch = self.validate(path, expected_size=path.stat().st_size + 1)
        self.assertEqual(size_mismatch.error_code, "FILE_SIZE_MISMATCH")
        digest_mismatch = self.validate(path, expected_digest="0" * 64)
        self.assertEqual(digest_mismatch.error_code, "SHA256_MISMATCH")
        invalid_key = self.validate(path, storage_key="../outside.pcap")
        self.assertEqual(invalid_key.error_code, "INVALID_STORAGE_KEY")

    def test_validation_accepts_non_ip_and_snaplen_truncated_packets(self) -> None:
        non_ip_path = self.capture_directory / self.capture_key
        with PcapWriter(str(non_ip_path), sync=True) as writer:
            writer.write(Ether() / ARP())
        non_ip = self.validate(non_ip_path)
        self.assertTrue(non_ip.valid)
        self.assertEqual(non_ip.packet_count, 1)

        snaplen_path = self.capture_directory / "12345678-1234-1234-1234-123456789abd.pcap"
        packet = Ether() / IP() / UDP()
        with PcapWriter(str(snaplen_path), endianness="<", sync=True) as writer:
            writer.write(packet)
        snaplen_bytes = bytearray(snaplen_path.read_bytes())
        struct.pack_into("<I", snaplen_bytes, 36, len(packet) + 32)
        snaplen_path.write_bytes(snaplen_bytes)
        snaplen = self.validate(snaplen_path)
        self.assertTrue(snaplen.valid)
        self.assertEqual(snaplen.packet_count, 1)

    def test_internal_preview_and_validation_require_service_authentication(self) -> None:
        with self.assertRaises(HTTPException) as preview_failure:
            capture_preview(self.capture_key, 1, None)
        self.assertEqual(preview_failure.exception.status_code, 401)

        with self.assertRaises(HTTPException) as validation_failure:
            validate_capture(self.capture_key, 1, "0" * 64, None)
        self.assertEqual(validation_failure.exception.status_code, 401)

        with self.assertRaises(HTTPException) as invalid_token_failure:
            validate_capture(self.capture_key, 1, "0" * 64, "Bearer incorrect-token")
        self.assertEqual(invalid_token_failure.exception.status_code, 401)

        with patch.dict(os.environ, {"WITNESS_ENGINE_INTERNAL_TOKEN": ""}):
            with self.assertRaises(HTTPException) as configuration_failure:
                validate_capture(
                    self.capture_key,
                    1,
                    "0" * 64,
                    f"Bearer {self.internal_token}",
                )
        self.assertEqual(configuration_failure.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
