"""Safe CICFlowMeter flow extraction service for validated PCAP/PCAPNG captures."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from typing import Any

import pandas as pd

CAPTURE_KEY_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(pcap|pcapng)$"
)
EXTRACTOR_NAME = "cicflowmeter"
DEFAULT_TIMEOUT_SECONDS = 120.0
SUPPORTED_EXTRACTOR_PROFILES = frozenset({"cicflowmeter_0_5_0", "cic_unsw_nb15", "witness_v1_2"})


def _installed_extractor_version() -> str:
    try:
        return version(EXTRACTOR_NAME)
    except PackageNotFoundError:
        return "unknown"


class FlowExtractionError(Exception):
    """Raised when flow extraction fails or produces an invalid output."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class FlowExtractionResult:
    """Validated flow extraction output and reconciliation counters."""

    dataframe: pd.DataFrame
    flow_count: int
    packet_count: int
    ip_transport_packet_count: int
    extractor_name: str
    extractor_version: str
    coverage: dict[str, Any] | None = None


def resolve_validated_capture_path(
    captures_root: Path,
    storage_key: str,
    expected_size_bytes: int,
    expected_sha256: str | None = None,
) -> Path:
    """Safely resolve a server-generated capture key inside ``captures_root``."""
    if not CAPTURE_KEY_PATTERN.fullmatch(storage_key):
        raise FlowExtractionError("INVALID_STORAGE_KEY", "Invalid capture storage key format.")

    try:
        root = captures_root.resolve(strict=True)
        candidate = root / storage_key
        if candidate.is_symlink():
            raise FlowExtractionError("INVALID_STORAGE_KEY", "Symlink capture paths are rejected.")
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise FlowExtractionError("CAPTURE_FILE_UNAVAILABLE", "Capture file was not found.") from exc
    except OSError as exc:
        raise FlowExtractionError("CAPTURE_FILE_UNAVAILABLE", "Capture file could not be accessed.") from exc

    if resolved.parent != root or not resolved.is_file():
        raise FlowExtractionError("INVALID_STORAGE_KEY", "Capture path escapes the configured root.")

    actual_size = resolved.stat().st_size
    if actual_size <= 0 or actual_size != expected_size_bytes:
        raise FlowExtractionError(
            "FILE_SIZE_MISMATCH",
            f"Capture file size mismatch (expected {expected_size_bytes}, got {actual_size}).",
        )

    if expected_sha256 is not None:
        digest = hashlib.sha256()
        with resolved.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        if not hmac.compare_digest(digest.hexdigest(), expected_sha256.lower()):
            raise FlowExtractionError("SHA256_MISMATCH", "Capture SHA-256 integrity check failed.")

    return resolved


def extract_flows_from_capture(
    capture_path: Path,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    require_non_empty: bool = False,
    feature_profile: str = "cicflowmeter_0_5_0",
) -> FlowExtractionResult:
    """Execute CICFlowMeter in an isolated subprocess and return extracted flows.

    No shell interpolation is used, temporary files are isolated in a private
    ``TemporaryDirectory`` and always cleaned up, and extracted CSV row counts
    are reconciled against the worker summary.
    """
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if feature_profile not in SUPPORTED_EXTRACTOR_PROFILES:
        raise ValueError(f"Unsupported feature_profile '{feature_profile}'.")
    if not capture_path.is_file() or capture_path.is_symlink():
        raise FlowExtractionError("CAPTURE_FILE_UNAVAILABLE", "Validated capture file is unavailable.")

    resolved_capture_path = capture_path.resolve()
    engine_root = Path(__file__).resolve().parents[2]
    extractor_ver = _installed_extractor_version()

    with tempfile.TemporaryDirectory(prefix="witness_cfm_") as temp_dir:
        output_csv = Path(temp_dir) / "flows.csv"
        command = [
            sys.executable,
            "-m",
            "app.services.flow_extractor_worker",
            str(resolved_capture_path),
            str(output_csv),
        ]
        if feature_profile != "cicflowmeter_0_5_0":
            command.extend(["--profile", feature_profile])
        try:
            completed = subprocess.run(
                command,
                cwd=str(engine_root),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise FlowExtractionError(
                "FLOW_EXTRACTION_TIMEOUT",
                f"Flow extraction exceeded the {timeout_seconds:.1f}s timeout.",
            ) from exc
        except OSError as exc:
            raise FlowExtractionError(
                "FLOW_EXTRACTION_FAILED",
                f"Failed to launch flow extraction worker: {exc}",
            ) from exc

        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            raise FlowExtractionError(
                "FLOW_EXTRACTION_FAILED",
                f"Flow extraction failed with exit code {completed.returncode}: {detail[:300]}",
            )

        try:
            summary = json.loads(completed.stdout.strip().splitlines()[-1])
            packet_count = int(summary["packet_count"])
            ip_transport_packet_count = int(summary["ip_transport_packet_count"])
            reported_flows = int(summary["flow_count"])
            coverage = summary.get("coverage") if isinstance(summary.get("coverage"), dict) else None
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise FlowExtractionError(
                "FLOW_EXTRACTION_INVALID_SUMMARY",
                "Flow extraction worker returned an unreadable summary.",
            ) from exc

        if not output_csv.is_file():
            raise FlowExtractionError("FLOW_CSV_MISSING", "Flow extractor did not create the output CSV.")

        if output_csv.stat().st_size == 0 or reported_flows == 0:
            if require_non_empty:
                skipped_detail = ""
                if coverage and coverage.get("skipped_packets", 0) > 0:
                    skipped_detail = f" Skipped unsupported packets: {coverage.get('skipped_by_protocol')}."
                raise FlowExtractionError(
                    "NO_FLOWS_EXTRACTED",
                    f"No IPv4 TCP/UDP flows could be extracted from the capture.{skipped_detail}",
                )
            return FlowExtractionResult(
                dataframe=pd.DataFrame(),
                flow_count=0,
                packet_count=packet_count,
                ip_transport_packet_count=ip_transport_packet_count,
                extractor_name=EXTRACTOR_NAME,
                extractor_version=extractor_ver,
                coverage=coverage,
            )

        try:
            dataframe = pd.read_csv(output_csv, low_memory=False)
        except Exception as exc:
            raise FlowExtractionError(
                "FLOW_CSV_UNREADABLE",
                f"Generated flow CSV could not be parsed: {exc}",
            ) from exc

        if len(dataframe) != reported_flows:
            raise FlowExtractionError(
                "FLOW_COUNT_MISMATCH",
                f"Extracted CSV row count ({len(dataframe)}) does not match worker count ({reported_flows}).",
            )

        return FlowExtractionResult(
            dataframe=dataframe,
            flow_count=len(dataframe),
            packet_count=packet_count,
            ip_transport_packet_count=ip_transport_packet_count,
            extractor_name=EXTRACTOR_NAME,
            extractor_version=extractor_ver,
            coverage=coverage,
        )
