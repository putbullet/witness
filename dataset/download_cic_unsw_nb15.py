"""Compatibility entrypoint delegating CIC-UNSW-NB15 setup to scripts/setup_dataset.py."""

from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.setup_dataset import (  # noqa: E402
    DATASET_FILES,
    DatasetFileSpec,
    DatasetSetupError as DatasetDownloadError,
    check_disk_space,
    download_file,
    ensure_not_html_error_page,
    main,
    run_setup,
    sha256_file,
    verify_raw_file as verify_file,
)


def run_acquisition(
    dataset_root: Path,
    *,
    source: str = "release",
    cookie: str | None = None,
    verify_only: bool = False,
) -> Path:
    return run_setup(dataset_root, source=source, cookie=cookie, verify_only=verify_only)


if __name__ == "__main__":
    raise SystemExit(main())
