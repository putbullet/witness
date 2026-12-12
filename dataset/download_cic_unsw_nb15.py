"""Reproducible downloader and integrity verifier for CIC-UNSW-NB15 (WIT-44).

Tries the official UNB CIC endpoint when authorized/registered, or uses the
documented Hugging Face mirror (``bencorn/CIC-UNSW-NB15``) when ``--source mirror``
is specified after official registration-required (HTTP 403) verification.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


MIN_REQUIRED_FREE_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB safety margin


@dataclass(frozen=True)
class DatasetFileSpec:
    local_name: str
    official_url: str
    mirror_url: str
    expected_bytes: int | None = None
    expected_sha256: str | None = None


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


class DatasetDownloadError(Exception):
    """Raised when download, disk-space, content, or checksum verification fails."""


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
        raise DatasetDownloadError(
            f"Downloaded file '{path.name}' appears to be an HTML/registration error page, not dataset content."
        )


def check_disk_space(target_dir: Path, min_free_bytes: int = MIN_REQUIRED_FREE_BYTES) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    free_bytes = shutil.disk_usage(target_dir).free
    if free_bytes < min_free_bytes:
        raise DatasetDownloadError(
            f"Insufficient free disk space in '{target_dir}': {free_bytes} bytes free, "
            f"need at least {min_free_bytes} bytes."
        )
    return free_bytes


def download_with_curl(url: str, destination: Path, *, cookie: str | None = None) -> None:
    curl_exe = shutil.which("curl") or shutil.which("curl.exe")
    if not curl_exe:
        raise DatasetDownloadError("curl CLI is required to download dataset files.")

    part_path = destination.with_name(destination.name + ".part")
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
        raise DatasetDownloadError(
            f"curl failed for '{url}' with exit code {completed.returncode}: {detail}"
        )

    if not part_path.is_file() or part_path.stat().st_size == 0:
        raise DatasetDownloadError(f"Downloaded file from '{url}' is empty.")

    ensure_not_html_error_page(part_path)
    part_path.replace(destination)


def verify_file(spec: DatasetFileSpec, path: Path) -> dict[str, object]:
    if not path.is_file():
        raise DatasetDownloadError(f"Expected dataset file missing: {path}")
    ensure_not_html_error_page(path)
    actual_bytes = path.stat().st_size
    if actual_bytes == 0:
        raise DatasetDownloadError(f"Dataset file is empty: {path}")
    if spec.expected_bytes is not None and actual_bytes != spec.expected_bytes:
        raise DatasetDownloadError(
            f"Size mismatch for {path.name}: expected {spec.expected_bytes} bytes, got {actual_bytes}."
        )
    actual_sha256 = sha256_file(path)
    if spec.expected_sha256 is not None and actual_sha256 != spec.expected_sha256:
        raise DatasetDownloadError(
            f"SHA-256 mismatch for {path.name}: expected {spec.expected_sha256}, got {actual_sha256}."
        )
    return {
        "filename": spec.local_name,
        "size_bytes": actual_bytes,
        "sha256": actual_sha256,
        "official_url": spec.official_url,
        "mirror_url": spec.mirror_url,
    }


def run_acquisition(
    dataset_root: Path,
    *,
    source: str,
    cookie: str | None,
    verify_only: bool,
) -> Path:
    raw_dir = dataset_root / "raw"
    manifests_dir = dataset_root / "manifests"
    processed_dir = dataset_root / "processed"
    samples_dir = dataset_root / "samples"
    for folder in (raw_dir, manifests_dir, processed_dir, samples_dir):
        folder.mkdir(parents=True, exist_ok=True)

    if not verify_only:
        check_disk_space(raw_dir)

    records: list[dict[str, object]] = []
    for spec in DATASET_FILES:
        target = raw_dir / spec.local_name
        already_valid = False
        if target.is_file():
            try:
                record = verify_file(spec, target)
                records.append(record)
                already_valid = True
                print(f"[SKIP] {spec.local_name} already present and verified ({record['size_bytes']} bytes).")
            except DatasetDownloadError:
                already_valid = False

        if already_valid:
            continue
        if verify_only:
            raise DatasetDownloadError(f"Verification failed: {target} is missing or invalid.")

        url = spec.official_url if source == "official" else spec.mirror_url
        print(f"[DOWNLOAD] {spec.local_name} <- {url}")
        download_with_curl(url, target, cookie=cookie)
        record = verify_file(spec, target)
        records.append(record)
        print(f"[OK] {spec.local_name}: {record['size_bytes']} bytes, sha256={record['sha256']}")

    manifest_path = manifests_dir / "raw-manifest.json"
    manifest = {
        "dataset": "CIC-UNSW-NB15",
        "source_used": source,
        "official_documentation": "https://www.unb.ca/cic/datasets/cic-unsw-nb15.html",
        "mirror_documentation": (
            "https://huggingface.co/datasets/bencorn/CIC-UNSW-NB15"
            if source == "mirror"
            else None
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": records,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Download and verify CIC-UNSW-NB15 raw files.")
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=Path(__file__).resolve().parent / "CIC-UNSW-NB15",
        help="Target CIC-UNSW-NB15 root directory.",
    )
    parser.add_argument(
        "--source",
        choices=("official", "mirror"),
        default="official",
        help="Download source ('official' requires UNB registration cookie; 'mirror' uses documented Hugging Face mirror).",
    )
    parser.add_argument(
        "--cookie",
        default=None,
        help="Optional session cookie (e.g. 'Token=...') obtained after official UNB registration.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify existing local raw files without downloading.",
    )
    args = parser.parse_args(argv)

    try:
        manifest_path = run_acquisition(
            args.dataset_root,
            source=args.source,
            cookie=args.cookie,
            verify_only=args.verify_only,
        )
    except DatasetDownloadError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    print(f"[MANIFEST] Wrote {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
