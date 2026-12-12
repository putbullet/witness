"""Unit tests for dataset setup, archive extraction, integrity, and structure checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[2]
SETUP_PATH = REPO_ROOT / "scripts" / "setup_dataset.py"
_SPEC = importlib.util.spec_from_file_location("setup_dataset", SETUP_PATH)
assert _SPEC is not None and _SPEC.loader is not None
setup_ds = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = setup_ds
_SPEC.loader.exec_module(setup_ds)


def _synthetic_payloads() -> dict[str, bytes]:
    return {
        "Data.csv": b"Flow Duration,Total Fwd Packet\n100,2\n200,4\n",
        "Label.csv": b"Label\n0\n1\n",
        "Readme.txt": b"Benign\t\t0\nAnalysis\t1\n",
    }


def _synthetic_specs(payloads: dict[str, bytes]) -> tuple[setup_ds.DatasetFileSpec, ...]:
    return tuple(
        setup_ds.DatasetFileSpec(
            local_name=name,
            official_url=f"https://example.invalid/{name}",
            mirror_url=f"https://example.invalid/mirror/{name}",
            expected_bytes=len(data),
            expected_sha256=hashlib.sha256(data).hexdigest(),
        )
        for name, data in payloads.items()
    )


def _write_archive(archive_path: Path, payloads: dict[str, bytes]) -> tuple[int, str]:
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in payloads.items():
            zf.writestr(name, data)
    return archive_path.stat().st_size, hashlib.sha256(archive_path.read_bytes()).hexdigest()


class DatasetSetupTests(unittest.TestCase):
    def test_rejects_html_registration_error_page_and_insufficient_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "Data.csv"
            bad.write_text("<html><body>Registration required.</body></html>", encoding="utf-8")
            with self.assertRaises(setup_ds.DatasetSetupError):
                setup_ds.ensure_not_html_error_page(bad)

            reg = Path(tmp) / "Readme.txt"
            reg.write_text("Registration required.", encoding="utf-8")
            with self.assertRaises(setup_ds.DatasetSetupError):
                setup_ds.ensure_not_html_error_page(reg)

            from types import SimpleNamespace

            with patch.object(
                setup_ds.shutil,
                "disk_usage",
                return_value=SimpleNamespace(total=1000, used=500, free=100),
            ):
                with self.assertRaises(setup_ds.DatasetSetupError):
                    setup_ds.check_disk_space(Path(tmp), min_free_bytes=1024)

    def test_release_download_extracts_verifies_and_skips_repeat_execution(self) -> None:
        payloads = _synthetic_payloads()
        specs = _synthetic_specs(payloads)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive_src = tmp_path / "source.zip"
            archive_bytes, archive_sha = _write_archive(archive_src, payloads)
            dataset_root = tmp_path / "CIC-UNSW-NB15"

            def fake_download(_url: str, destination: Path, **_kwargs: object) -> None:
                destination.write_bytes(archive_src.read_bytes())

            with (
                patch.object(setup_ds, "DATASET_FILES", specs),
                patch.object(setup_ds, "RELEASE_ARCHIVE_BYTES", archive_bytes),
                patch.object(setup_ds, "RELEASE_ARCHIVE_SHA256", archive_sha),
                patch.object(setup_ds, "download_file", side_effect=fake_download) as dl_mock,
            ):
                manifest_path = setup_ds.run_setup(
                    dataset_root,
                    source="release",
                    min_free_bytes=1,
                )
                self.assertEqual(dl_mock.call_count, 1)
                self.assertTrue(manifest_path.is_file())
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(manifest["structure"]["row_count"], 2)
                self.assertEqual(manifest["structure"]["feature_count"], 2)

                # Second execution must skip downloading when files exist and verify cleanly.
                setup_ds.run_setup(dataset_root, source="release", min_free_bytes=1)
                self.assertEqual(dl_mock.call_count, 1)

    def test_rejects_corrupted_archive_zip_slip_and_bad_checksum(self) -> None:
        payloads = _synthetic_payloads()
        specs = _synthetic_specs(payloads)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            raw_dir = tmp_path / "raw"

            # Corrupt / non-zip file
            bad_zip = tmp_path / "corrupt.zip"
            bad_zip.write_bytes(b"not a zip archive")
            with self.assertRaises(setup_ds.DatasetSetupError):
                setup_ds.extract_verified_archive(
                    bad_zip,
                    raw_dir,
                    expected_archive_bytes=bad_zip.stat().st_size,
                    expected_archive_sha256=hashlib.sha256(bad_zip.read_bytes()).hexdigest(),
                    file_specs=specs,
                )

            # Archive checksum mismatch
            good_zip = tmp_path / "good.zip"
            good_size, _ = _write_archive(good_zip, payloads)
            with self.assertRaises(setup_ds.DatasetSetupError):
                setup_ds.extract_verified_archive(
                    good_zip,
                    raw_dir,
                    expected_archive_bytes=good_size,
                    expected_archive_sha256="0" * 64,
                    file_specs=specs,
                )

            # Zip Slip traversal member rejected
            slip_zip = tmp_path / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../Data.csv", payloads["Data.csv"])
                zf.writestr("Label.csv", payloads["Label.csv"])
                zf.writestr("Readme.txt", payloads["Readme.txt"])
            with self.assertRaises(setup_ds.DatasetSetupError):
                setup_ds.extract_verified_archive(
                    slip_zip,
                    raw_dir,
                    expected_archive_bytes=slip_zip.stat().st_size,
                    expected_archive_sha256=hashlib.sha256(slip_zip.read_bytes()).hexdigest(),
                    file_specs=specs,
                )

    def test_verify_only_detects_missing_corrupted_and_misaligned_files(self) -> None:
        payloads = _synthetic_payloads()
        specs = _synthetic_specs(payloads)

        with tempfile.TemporaryDirectory() as tmp:
            dataset_root = Path(tmp) / "CIC-UNSW-NB15"
            with patch.object(setup_ds, "DATASET_FILES", specs):
                with self.assertRaises(setup_ds.DatasetSetupError):
                    setup_ds.run_setup(dataset_root, verify_only=True)

            raw_dir = dataset_root / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            for name, data in payloads.items():
                (raw_dir / name).write_bytes(data)

            # Corrupt Label.csv row count vs Data.csv
            bad_label = b"Label\n0\n"
            (raw_dir / "Label.csv").write_bytes(bad_label)
            misaligned_specs = _synthetic_specs({**payloads, "Label.csv": bad_label})
            with patch.object(setup_ds, "DATASET_FILES", misaligned_specs):
                with self.assertRaises(setup_ds.DatasetSetupError):
                    setup_ds.run_setup(dataset_root, verify_only=True)


if __name__ == "__main__":
    unittest.main()
