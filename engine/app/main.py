"""FastAPI service for WITNESS packet previews and AI engine health."""

import math
import os
import re
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from struct import error as StructError
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel
from scapy.error import Scapy_Exception
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader

APP_VERSION = "0.1.0"
CAPTURES_PATH = Path("/data/captures")
RESULTS_PATH = Path("/data/results")
PREVIEW_LIMIT = 50
CAPTURE_KEY_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(pcap|pcapng)$"
)
PREVIEW_COLUMNS = [
    "Packet",
    "Timestamp (UTC)",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Length",
]
PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    132: "SCTP",
}

EXPECTED_DEPENDENCIES = {
    "fastapi": "0.165.1",
    "uvicorn": "0.55.0",
    "cicflowmeter": "0.5.0",
    "catboost": "1.2.10",
    "shap": "0.54.1",
    "pandas": "2.2.3",
    "numpy": "2.3.4",
    "scikit-learn": "1.9.1",
    "pydantic": "2.12.5",
    "scapy": "2.6.1",
}

app = FastAPI(
    title="WITNESS AI Engine",
    description="Validated capture previews and infrastructure health; analysis is not implemented.",
    version=APP_VERSION,
)


class ApiModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class PacketRow(ApiModel):
    packet_number: int
    timestamp: str | None
    source_ip: str | None
    destination_ip: str | None
    protocol: str | None
    length: int


class NumericStatistics(ApiModel):
    minimum: int | None
    maximum: int | None
    mean: float | None
    standard_deviation: float | None


class PreviewSummary(ApiModel):
    total_observations: int
    total_columns: int
    missing_values: int
    total_captured_bytes: int
    protocol_distribution: dict[str, int]
    packet_length: NumericStatistics


class CapturePreview(ApiModel):
    summary: PreviewSummary
    columns: list[str]
    rows: list[PacketRow]


def _dependency_status() -> dict[str, dict[str, str | bool]]:
    checks: dict[str, dict[str, str | bool]] = {}
    for package, expected in EXPECTED_DEPENDENCIES.items():
        try:
            installed = version(package)
        except PackageNotFoundError:
            installed = "missing"
        checks[package] = {
            "expected": expected,
            "installed": installed,
            "ok": installed == expected,
        }
    return checks


@app.get("/health", tags=["Health"], summary="Engine infrastructure health")
def health_check() -> JSONResponse:
    dependencies = _dependency_status()
    captures_readable = CAPTURES_PATH.is_dir() and os.access(CAPTURES_PATH, os.R_OK | os.X_OK)
    results_readable = RESULTS_PATH.is_dir() and os.access(RESULTS_PATH, os.R_OK | os.X_OK)
    results_writable = RESULTS_PATH.is_dir() and os.access(
        RESULTS_PATH, os.R_OK | os.W_OK | os.X_OK
    )
    healthy = (
        all(item["ok"] for item in dependencies.values())
        and captures_readable
        and results_readable
        and results_writable
    )

    payload: dict[str, Any] = {
        "status": "ok" if healthy else "unhealthy",
        "service": "witness-engine",
        "model_ready": False,
        "analysis_pipeline_ready": False,
        "dependencies": dependencies,
        "storage": {
            "captures": {"path": str(CAPTURES_PATH), "readable": captures_readable},
            "results": {
                "path": str(RESULTS_PATH),
                "readable": results_readable,
                "writable": results_writable,
            },
        },
    }
    return JSONResponse(payload, status_code=200 if healthy else 503)


@app.get(
    "/internal/captures/{storage_key}/preview",
    response_model=CapturePreview,
    tags=["Captures"],
    summary="Preview a validated capture",
)
def capture_preview(
    storage_key: str,
    expected_size_bytes: int = Query(gt=0),
) -> CapturePreview:
    if not CAPTURE_KEY_PATTERN.fullmatch(storage_key):
        raise HTTPException(status_code=404, detail="Capture not found.")

    try:
        root = CAPTURES_PATH.resolve(strict=True)
        path = root / storage_key
        if path.is_symlink():
            raise HTTPException(status_code=404, detail="Capture not found.")
        resolved_path = path.resolve(strict=True)
        if resolved_path.parent != root or not resolved_path.is_file():
            raise HTTPException(status_code=404, detail="Capture not found.")
        if resolved_path.stat().st_size != expected_size_bytes:
            raise HTTPException(status_code=422, detail="Capture data is unavailable.")
    except FileNotFoundError as exception:
        raise HTTPException(status_code=404, detail="Capture not found.") from exception
    except OSError as exception:
        raise HTTPException(status_code=422, detail="Capture data is unavailable.") from exception

    rows: list[PacketRow] = []
    protocols: Counter[str] = Counter()
    packet_count = 0
    missing_values = 0
    captured_bytes = 0
    minimum_length: int | None = None
    maximum_length: int | None = None
    mean_length = 0.0
    squared_differences = 0.0

    try:
        with resolved_path.open("rb") as capture_stream:
            with PcapReader(capture_stream) as reader:
                for packet in reader:
                    packet_count += 1
                    timestamp = _packet_timestamp(packet)
                    ipv4 = packet.getlayer(IP)
                    ipv6 = packet.getlayer(IPv6)
                    network = ipv4 if ipv4 is not None else ipv6
                    source_ip = str(network.src) if network is not None else None
                    destination_ip = str(network.dst) if network is not None else None
                    protocol = _packet_protocol(packet, ipv4, ipv6)
                    packet_length = len(packet)

                    missing_values += sum(
                        value is None
                        for value in (timestamp, source_ip, destination_ip, protocol)
                    )
                    if protocol is not None:
                        protocols[protocol] += 1

                    captured_bytes += packet_length
                    minimum_length = (
                        packet_length if minimum_length is None
                        else min(minimum_length, packet_length)
                    )
                    maximum_length = (
                        packet_length if maximum_length is None
                        else max(maximum_length, packet_length)
                    )
                    delta = packet_length - mean_length
                    mean_length += delta / packet_count
                    squared_differences += delta * (packet_length - mean_length)

                    if len(rows) < PREVIEW_LIMIT:
                        rows.append(PacketRow(
                            packet_number=packet_count,
                            timestamp=timestamp,
                            source_ip=source_ip,
                            destination_ip=destination_ip,
                            protocol=protocol,
                            length=packet_length,
                        ))
    except (OSError, EOFError, ValueError, StructError, Scapy_Exception) as exception:
        raise HTTPException(status_code=422, detail="Capture data is unavailable.") from exception

    statistics = NumericStatistics(
        minimum=minimum_length,
        maximum=maximum_length,
        mean=mean_length if packet_count else None,
        standard_deviation=math.sqrt(squared_differences / packet_count) if packet_count else None,
    )
    return CapturePreview(
        summary=PreviewSummary(
            total_observations=packet_count,
            total_columns=len(PREVIEW_COLUMNS),
            missing_values=missing_values,
            total_captured_bytes=captured_bytes,
            protocol_distribution=dict(sorted(protocols.items())),
            packet_length=statistics,
        ),
        columns=PREVIEW_COLUMNS,
        rows=rows,
    )


def _packet_timestamp(packet: Any) -> str | None:
    packet_time = getattr(packet, "time", None)
    if packet_time is None:
        return None
    try:
        return datetime.fromtimestamp(float(packet_time), timezone.utc).isoformat(
            timespec="milliseconds"
        )
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _packet_protocol(packet: Any, ipv4: Any, ipv6: Any) -> str | None:
    network = ipv4 if ipv4 is not None else ipv6
    if network is None:
        return "ARP" if packet.haslayer(ARP) else None

    protocol_number = int(network.proto if ipv4 is not None else network.nh)
    return PROTOCOL_NAMES.get(protocol_number, f"Other ({protocol_number})")
