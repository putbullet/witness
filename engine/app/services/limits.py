"""Shared, configurable bounds for capture processing."""

import os


def max_capture_packets() -> int:
    value = int(os.environ.get("WITNESS_MAX_CAPTURE_PACKETS", "250000"))
    if value < 1:
        raise ValueError("WITNESS_MAX_CAPTURE_PACKETS must be positive")
    return value
