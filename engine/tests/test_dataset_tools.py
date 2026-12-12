"""Unit tests for the CIC-UNSW-NB15 dataset acquisition and verification script."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

DOWNLOADER_PATH = Path(__file__).resolve().parents[2] / "dataset" / "download_cic_unsw_nb15.py"
_SPEC = importlib.util.spec_from_file_location("download_cic_unsw_nb15", DOWNLOADER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
downloader = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = downloader
_SPEC.loader.exec_module(downloader)


class DatasetToolsTests(unittest.TestCase):
    def test_rejects_html_registration_error_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "Data.csv"
            bad.write_text("<html><body>Registration required.</body></html>", encoding="utf-8")
            with self.assertRaises(downloader.DatasetDownloadError):
                downloader.ensure_not_html_error_page(bad)

            reg = Path(tmp) / "Readme.txt"
            reg.write_text("Registration required.", encoding="utf-8")
            with self.assertRaises(downloader.DatasetDownloadError):
                downloader.ensure_not_html_error_page(reg)

    def test_verify_only_skips_download_and_writes_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "CIC-UNSW-NB15"
            raw = root / "raw"
            raw.mkdir(parents=True)

            samples = {
                "Data.csv": b"Flow Duration,Total Fwd Packet\n100,2\n",
                "Label.csv": b"Label\n0\n",
                "Readme.txt": b"Benign\t\t0\n",
            }
            specs = []
            for name, payload in samples.items():
                path = raw / name
                path.write_bytes(payload)
                specs.append(
                    downloader.DatasetFileSpec(
                        local_name=name,
                        official_url=f"https://example.invalid/{name}",
                        mirror_url=f"https://example.invalid/mirror/{name}",
                        expected_bytes=len(payload),
                        expected_sha256=hashlib.sha256(payload).hexdigest(),
                    )
                )

            with patch.object(downloader, "DATASET_FILES", tuple(specs)):
                manifest_path = downloader.run_acquisition(
                    root, source="mirror", cookie=None, verify_only=True
                )

            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["dataset"], "CIC-UNSW-NB15")
            self.assertEqual(len(manifest["files"]), 3)
            self.assertEqual(
                manifest["files"][0]["sha256"],
                hashlib.sha256(samples["Data.csv"]).hexdigest(),
            )

    def test_verify_file_detects_checksum_and_size_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Label.csv"
            target.write_bytes(b"Label\n0\n")
            spec = downloader.DatasetFileSpec(
                local_name="Label.csv",
                official_url="https://example.invalid/Label.csv",
                mirror_url="https://example.invalid/mirror/Label.csv",
                expected_bytes=len(b"Label\n0\n"),
                expected_sha256="0" * 64,
            )
            with self.assertRaises(downloader.DatasetDownloadError):
                downloader.verify_file(spec, target)


if __name__ == "__main__":
    unittest.main()
