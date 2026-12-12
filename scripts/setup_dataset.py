"""Reproducible CIC-UNSW-NB15 dataset setup and integrity verification workflow.

Default teammate workflow from repository root:
    python scripts/setup_dataset.py

Primary distribution uses the compressed GitHub Release archive
(``dataset-cic-unsw-nb15-v1/cic-unsw-nb15-v1.zip``, ~43.75 MiB), verified by
SHA-256 before and after extraction. Official UNB (``--source official`` with
``--cookie``) and Hugging Face mirror (``--source mirror``) modes are also
supported.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile


MIN_REQUIRED_FREE_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB free for archive + extraction
RELEASE_TAG = "dataset-cic-unsw-nb15-v1"
RELEASE_ARCHIVE_NAME = "cic-unsw-nb15-v1.zip"
RELEASE_ARCHIVE_URL = (
    f"https://github.com/putbullet/witness/releases/download/{RELEASE_TAG}/{RELEASE_ARCHIVE_NAME}"
)
RELEASE_ARCHIVE_BYTES = 45875625
RELEASE_ARCHIVE_SHA256 = "72bb4c21ae40664acd221f6af99254f99375c74752fee624e005f03eb995c91b"


@dataclass(frozen=True)
class DatasetFileSpec:
    local_name: str
    official_url: str
    mirror_url: str
    expected_bytes: int
    expected_sha256: str


DATASET_FILES: tuple[DatasetFileSpec, ...] = (
    DatasetFileSpec(
        local_name="Data.csv",
        official_url="https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=Data.csv",
        mirror_url="https://huggingface.co/datasets/bencorn/CIC-UNSW-NB15/resolve/main/Data.csv",
        expected_bytes=196247534,
        expected_sha256="60d55f4f8f1e72bdfa2e0c1c74c03ac301bd880af321fdad1ba453950a7aa16a",
    ),
    DatasetFileSpec(
        local_name="Label.csv",
        official_url="https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=Label.csv",
        # Upstream mirror spells this file "Lable.csv".
        mirror_url="https://huggingface.co/datasets/bencorn/CIC-UNSW-NB15/resolve/main/Lable.csv",
        expected_bytes=895836,
        expected_sha256="5b2fcf31dc2d03ac6a07f8791858e55d86306f05442c3a4528bcc67301956a56",
    ),
    DatasetFileSpec(
        local_name="Readme.txt",
        official_url="https://cicresearch.ca/CICDataset/CIC-UNSW/download.php?file=Readme.txt",
        mirror_url="https://huggingface.co/datasets/bencorn/CIC-UNSW-NB15/resolve/main/Readme.txt",
        expected_bytes=111,
        expected_sha256="5850f5b8e82f5a2980030f10819dd25b8ddff9c66f753ae27e818becbeb0df31",
    ),
)


class DatasetSetupError(Exception):
    """Raised when disk space, download, extraction, integrity, or structure fails."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_not_html_error_page(path: Path) -> None:
    head = path.read_bytes()[:512].lstrip().lower()
    if (
        head.startswith(b"<!doctype")
        or head.startswith(b"<html")
        or b"registration required" in head
        or b"<title>" in head
    ):
        raise DatasetSetupError(
            f"Downloaded file '{path.name}' appears to be an HTML/registration error page, not dataset content."
        )


def check_disk_space(target_dir: Path, min_free_bytes: int = MIN_REQUIRED_FREE_BYTES) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    free_bytes = shutil.disk_usage(target_dir).free
    if free_bytes < min_free_bytes:
        raise DatasetSetupError(
            f"Insufficient free disk space in '{target_dir}': {free_bytes:,} bytes free, "
            f"need at least {min_free_bytes:,} bytes."
        )
    return free_bytes


def download_file(url: str, destination: Path, *, cookie: str | None = None) -> None:
    """Download ``url`` to ``destination`` with redirects, retries, and resume support."""
    part_path = destination.with_name(destination.name + ".part")
    curl_exe = shutil.which("curl") or shutil.which("curl.exe")

    if curl_exe:
        cmd = [
            curl_exe,
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "--continue-at",
            "-",
            "--output",
            str(part_path),
        ]
        if cookie:
            cmd.extend(["--cookie", cookie])
        cmd.append(url)

        completed = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            hint = ""
            if "403" in detail and "cicresearch.ca" in url:
                hint = (
                    " (UNB cicresearch.ca requires web registration and a Token cookie; "
                    "use default '--source release' or pass '--cookie \"Token=...\"'.)"
                )
            raise DatasetSetupError(
                f"Download failed for '{url}' (curl exit {completed.returncode}): {detail}{hint}"
            )
    else:
        headers = {"User-Agent": "witness-dataset-setup/1.0"}
        if cookie:
            headers["Cookie"] = cookie
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=60) as response, part_path.open("wb") as out:
                shutil.copyfileobj(response, out, length=1024 * 1024)
        except urllib.error.HTTPError as exc:
            raise DatasetSetupError(f"HTTP {exc.code} downloading '{url}': {exc.reason}") from exc
        except urllib.error.URLError as exc:
            raise DatasetSetupError(f"Network error downloading '{url}': {exc.reason}") from exc

    if not part_path.is_file() or part_path.stat().st_size == 0:
        raise DatasetSetupError(f"Downloaded file from '{url}' is empty.")

    part_path.replace(destination)


def verify_raw_file(spec: DatasetFileSpec, path: Path) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise DatasetSetupError(f"Expected dataset file missing or invalid: {path}")
    ensure_not_html_error_page(path)
    actual_bytes = path.stat().st_size
    if actual_bytes == 0:
        raise DatasetSetupError(f"Dataset file is empty: {path}")
    if actual_bytes != spec.expected_bytes:
        raise DatasetSetupError(
            f"Size mismatch for {path.name}: expected {spec.expected_bytes} bytes, got {actual_bytes}."
        )
    actual_sha256 = sha256_file(path)
    if not hmac.compare_digest(actual_sha256, spec.expected_sha256.lower()):
        raise DatasetSetupError(
            f"SHA-256 mismatch for {path.name}: expected {spec.expected_sha256}, got {actual_sha256}."
        )
    return {
        "filename": spec.local_name,
        "size_bytes": actual_bytes,
        "sha256": actual_sha256,
        "official_url": spec.official_url,
        "mirror_url": spec.mirror_url,
    }


def validate_raw_structure(raw_dir: Path) -> dict[str, int]:
    """Check headers, basic structure, and row-count alignment of extracted files."""
    data_path = raw_dir / "Data.csv"
    label_path = raw_dir / "Label.csv"
    readme_path = raw_dir / "Readme.txt"

    with data_path.open("r", encoding="utf-8", errors="strict") as handle:
        data_header = handle.readline().strip()
        if not data_header:
            raise DatasetSetupError("Data.csv is missing its header line.")
        data_columns = data_header.split(",")
        if len(data_columns) < 2 or data_columns[0] != "Flow Duration":
            raise DatasetSetupError(
                f"Unexpected Data.csv header structure (columns={len(data_columns)}, first={data_columns[0]!r})."
            )
        data_rows = sum(1 for line in handle if line.strip())

    with label_path.open("r", encoding="utf-8", errors="strict") as handle:
        label_header = handle.readline().strip()
        if label_header != "Label":
            raise DatasetSetupError(f"Unexpected Label.csv header: expected 'Label', got {label_header!r}.")
        label_rows = sum(1 for line in handle if line.strip())

    if data_rows == 0 or data_rows != label_rows:
        raise DatasetSetupError(
            f"Data.csv ({data_rows} rows) and Label.csv ({label_rows} rows) are empty or misaligned."
        )

    readme_text = readme_path.read_text(encoding="utf-8", errors="strict")
    if "Benign" not in readme_text:
        raise DatasetSetupError("Readme.txt does not contain expected label mapping ('Benign').")

    return {
        "row_count": data_rows,
        "feature_count": len(data_columns),
    }


def extract_verified_archive(
    archive_path: Path,
    raw_dir: Path,
    *,
    expected_archive_bytes: int | None = None,
    expected_archive_sha256: str | None = None,
    file_specs: tuple[DatasetFileSpec, ...] | None = None,
) -> list[dict[str, object]]:
    """Verify archive SHA-256 and integrity, safely extract, and verify all member files."""
    if expected_archive_bytes is None:
        expected_archive_bytes = RELEASE_ARCHIVE_BYTES
    if expected_archive_sha256 is None:
        expected_archive_sha256 = RELEASE_ARCHIVE_SHA256
    if file_specs is None:
        file_specs = DATASET_FILES
    if not archive_path.is_file():
        raise DatasetSetupError(f"Archive file not found: {archive_path}")
    ensure_not_html_error_page(archive_path)

    actual_size = archive_path.stat().st_size
    if actual_size != expected_archive_bytes:
        raise DatasetSetupError(
            f"Archive size mismatch for {archive_path.name}: expected {expected_archive_bytes} bytes, got {actual_size}."
        )
    actual_sha = sha256_file(archive_path)
    if not hmac.compare_digest(actual_sha, expected_archive_sha256.lower()):
        raise DatasetSetupError(
            f"Archive SHA-256 mismatch for {archive_path.name}: expected {expected_archive_sha256}, got {actual_sha}."
        )

    expected_names = {spec.local_name for spec in file_specs}
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            corrupt = zf.testzip()
            if corrupt is not None:
                raise DatasetSetupError(f"Corrupt ZIP member detected: {corrupt}")
            members = [info for info in zf.infolist() if not info.is_dir()]
            member_names = set()
            for info in members:
                member_path = Path(info.filename)
                if member_path.is_absolute() or ".." in member_path.parts or len(member_path.parts) != 1:
                    raise DatasetSetupError(f"Unsafe archive entry path rejected: {info.filename!r}")
                member_names.add(info.filename)
            if member_names != expected_names:
                raise DatasetSetupError(
                    f"Archive contents mismatch: expected {sorted(expected_names)}, got {sorted(member_names)}."
                )

            with tempfile.TemporaryDirectory(prefix="witness_ds_extract_") as staging_dir:
                staging = Path(staging_dir)
                zf.extractall(staging)
                records = [verify_raw_file(spec, staging / spec.local_name) for spec in file_specs]
                raw_dir.mkdir(parents=True, exist_ok=True)
                for spec in file_specs:
                    (staging / spec.local_name).replace(raw_dir / spec.local_name)
                return records
    except zipfile.BadZipFile as exc:
        raise DatasetSetupError(f"Invalid or incomplete ZIP archive '{archive_path.name}': {exc}") from exc


def run_setup(
    dataset_root: Path,
    *,
    source: str = "release",
    release_url: str = RELEASE_ARCHIVE_URL,
    archive_path: Path | None = None,
    cookie: str | None = None,
    verify_only: bool = False,
    keep_archive: bool = False,
    min_free_bytes: int = MIN_REQUIRED_FREE_BYTES,
) -> Path:
    """Ensure CIC-UNSW-NB15 raw files exist, are SHA-256 verified, and match expected structure."""
    raw_dir = dataset_root / "raw"
    manifests_dir = dataset_root / "manifests"
    processed_dir = dataset_root / "processed"
    samples_dir = dataset_root / "samples"
    for folder in (raw_dir, manifests_dir, processed_dir, samples_dir):
        folder.mkdir(parents=True, exist_ok=True)

    existing_records: list[dict[str, object]] = []
    all_present_and_valid = True
    for spec in DATASET_FILES:
        target = raw_dir / spec.local_name
        if not target.is_file():
            all_present_and_valid = False
            break
        try:
            existing_records.append(verify_raw_file(spec, target))
        except DatasetSetupError as exc:
            if verify_only:
                raise
            print(f"[WARN] Existing {spec.local_name} failed verification ({exc}); re-acquiring.")
            all_present_and_valid = False
            break

    if all_present_and_valid and len(existing_records) == len(DATASET_FILES):
        structure = validate_raw_structure(raw_dir)
        for rec in existing_records:
            print(f"[SKIP] {rec['filename']} already present and verified ({rec['size_bytes']} bytes).")
        records = existing_records
    elif verify_only:
        raise DatasetSetupError(
            f"Verification failed: one or more required files in '{raw_dir}' are missing or corrupted."
        )
    else:
        check_disk_space(raw_dir, min_free_bytes=min_free_bytes)

        if source == "release":
            if archive_path is not None:
                records = extract_verified_archive(archive_path, raw_dir)
            else:
                with tempfile.TemporaryDirectory(prefix="witness_ds_dl_") as dl_dir:
                    target_zip = (
                        (dataset_root / RELEASE_ARCHIVE_NAME)
                        if keep_archive
                        else (Path(dl_dir) / RELEASE_ARCHIVE_NAME)
                    )
                    print(f"[DOWNLOAD] {RELEASE_ARCHIVE_NAME} <- {release_url}")
                    download_file(release_url, target_zip)
                    records = extract_verified_archive(target_zip, raw_dir)
        else:
            records = []
            for spec in DATASET_FILES:
                target = raw_dir / spec.local_name
                if target.is_file():
                    try:
                        records.append(verify_raw_file(spec, target))
                        print(f"[SKIP] {spec.local_name} already verified.")
                        continue
                    except DatasetSetupError:
                        pass
                url = spec.official_url if source == "official" else spec.mirror_url
                print(f"[DOWNLOAD] {spec.local_name} <- {url}")
                download_file(url, target, cookie=cookie)
                ensure_not_html_error_page(target)
                rec = verify_raw_file(spec, target)
                records.append(rec)
                print(f"[OK] {spec.local_name}: {rec['size_bytes']} bytes, sha256={rec['sha256']}")

        structure = validate_raw_structure(raw_dir)

    manifest_path = manifests_dir / "raw-manifest.json"
    manifest = {
        "dataset": "CIC-UNSW-NB15",
        "release_tag": RELEASE_TAG,
        "release_asset": RELEASE_ARCHIVE_NAME,
        "release_asset_url": release_url,
        "release_asset_bytes": RELEASE_ARCHIVE_BYTES,
        "release_asset_sha256": RELEASE_ARCHIVE_SHA256,
        "source_used": source,
        "official_documentation": "https://www.unb.ca/cic/datasets/cic-unsw-nb15.html",
        "mirror_documentation": "https://huggingface.co/datasets/bencorn/CIC-UNSW-NB15",
        "structure": structure,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": records,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Download, verify, and validate the local CIC-UNSW-NB15 dataset for WITNESS."
    )
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "dataset" / "CIC-UNSW-NB15",
        help="Target dataset/CIC-UNSW-NB15 directory.",
    )
    parser.add_argument(
        "--source",
        choices=("release", "official", "mirror"),
        default="release",
        help="Distribution source: 'release' (GitHub Release ZIP, default), 'official' (UNB cookie), or 'mirror' (Hugging Face).",
    )
    parser.add_argument(
        "--release-url",
        default=RELEASE_ARCHIVE_URL,
        help="Override GitHub Release ZIP download URL.",
    )
    parser.add_argument(
        "--archive",
        type=Path,
        default=None,
        help="Optional pre-downloaded cic-unsw-nb15-v1.zip path (used with --source release).",
    )
    parser.add_argument(
        "--cookie",
        default=None,
        help="Optional UNB registration cookie (e.g. 'Token=...') for --source official.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify existing dataset files and structure without downloading.",
    )
    parser.add_argument(
        "--keep-archive",
        action="store_true",
        help="Retain the downloaded ZIP archive under dataset/CIC-UNSW-NB15/ after extraction.",
    )
    args = parser.parse_args(argv)

    try:
        manifest_path = run_setup(
            args.dataset_root,
            source=args.source,
            release_url=args.release_url,
            archive_path=args.archive,
            cookie=args.cookie,
            verify_only=args.verify_only,
            keep_archive=args.keep_archive,
        )
    except DatasetSetupError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    print(f"[SUCCESS] CIC-UNSW-NB15 ready. Manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
