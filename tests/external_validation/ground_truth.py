"""Independent flow-level and capture-level ground-truth parsers for external PCAP datasets."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any

import pandas as pd


PROTO_NAME_TO_NUM = {
    "tcp": 6,
    "udp": 17,
    "icmp": 1,
}


def validate_manifest(manifest_path: Path, pcaps_root: Path) -> dict[str, Any]:
    """Load and validate an external PCAP manifest and verify required metadata fields."""
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("captures"), list):
        raise ValueError(f"Invalid external PCAP manifest structure at {manifest_path}")
    required = {
        "capture_id",
        "dataset",
        "scenario",
        "filename",
        "relative_path",
        "download_url",
        "file_size_bytes",
        "sha256",
        "ground_truth_granularity",
        "ground_truth_label",
        "attack_category",
    }
    for entry in payload["captures"]:
        missing = required - set(entry.keys())
        if missing:
            raise ValueError(f"Manifest entry {entry.get('capture_id')} missing fields: {sorted(missing)}")
        target = pcaps_root / entry["relative_path"]
        if not target.exists():
            raise FileNotFoundError(f"Referenced external PCAP missing: {target}")
        if int(entry["file_size_bytes"]) != target.stat().st_size:
            raise ValueError(f"Size mismatch for {entry['capture_id']}")
    return payload


def _compile_ip_matcher(pattern: str):
    if pattern.lower() == "all":
        return lambda _addr, _raw: True
    try:
        if "/" in pattern:
            net = ipaddress.ip_network(pattern, strict=False)
            return lambda addr, _raw: addr is not None and addr.version == net.version and addr in net
        target = ipaddress.ip_address(pattern)
        return lambda addr, _raw: addr == target
    except ValueError:
        return lambda _addr, raw: raw == pattern


def parse_ctu_labels_config(config_path: Path) -> list[tuple[str, str, list[tuple[tuple[str, object], ...]]]]:
    """Parse netflowlabeler .labels.config rules in top-to-bottom order."""
    rules: list[tuple[str, str, list[tuple[tuple[str, object], ...]]]] = []
    current_major = ""
    current_detail = ""
    current_clauses: list[tuple[tuple[str, object], ...]] = []

    def _compile_clause(expr: str) -> tuple[tuple[str, object], ...] | None:
        items: list[tuple[str, object]] = []
        for cond in expr.split("&"):
            cond = cond.strip()
            if "=" not in cond:
                continue
            k, v = [p.strip() for p in cond.split("=", 1)]
            if k in ("srcIP", "dstIP"):
                items.append((k, _compile_ip_matcher(v)))
            elif k in ("srcPort", "dstPort"):
                items.append((k, int(v)))
            elif k == "Proto":
                p = v.upper()
                pnum = 6 if p == "TCP" else (17 if p == "UDP" else (1 if p == "ICMP" else int(v) if v.isdigit() else -1))
                items.append((k, pnum))
            else:
                items.append((k, v))
        return tuple(items) if items else None

    for raw_line in config_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("-") and line.endswith(":"):
            if current_major:
                rules.append((current_major, current_detail, current_clauses))
            header = line[:-1].strip()
            if "," in header:
                current_major, current_detail = [p.strip() for p in header.split(",", 1)]
            else:
                current_major, current_detail = header, ""
            current_clauses = []
        elif line.startswith("-") or "=" in line:
            expr = line[1:].strip() if line.startswith("-") else line
            compiled = _compile_clause(expr)
            if compiled:
                current_clauses.append(compiled)

    if current_major:
        rules.append((current_major, current_detail, current_clauses))
    return rules


def align_ctu_idseval6_labels(flows_df: pd.DataFrame, config_path: Path) -> pd.DataFrame:
    """Annotate extracted flow rows using CTU-IDSEVAL-6 last-match netflowlabeler rules."""
    rules = parse_ctu_labels_config(config_path)
    majors: list[str] = []
    details: list[str] = []
    for row in flows_df.itertuples(index=False):
        src_raw = str(getattr(row, "src_ip"))
        dst_raw = str(getattr(row, "dst_ip"))
        try:
            src_addr = ipaddress.ip_address(src_raw)
        except ValueError:
            src_addr = None
        try:
            dst_addr = ipaddress.ip_address(dst_raw)
        except ValueError:
            dst_addr = None
        src_port = int(getattr(row, "src_port"))
        dst_port = int(getattr(row, "dst_port"))
        proto = int(getattr(row, "protocol"))

        assigned_major = "Background"
        assigned_detail = ""
        for major, detail, clauses in rules:
            for clause in clauses:
                ok = True
                for key, val in clause:
                    if key == "srcIP" and not val(src_addr, src_raw):
                        ok = False
                        break
                    if key == "dstIP" and not val(dst_addr, dst_raw):
                        ok = False
                        break
                    if key == "srcPort" and src_port != val:
                        ok = False
                        break
                    if key == "dstPort" and dst_port != val:
                        ok = False
                        break
                    if key == "Proto" and proto != val:
                        ok = False
                        break
                if ok:
                    assigned_major = major
                    assigned_detail = detail
        majors.append("BENIGN" if assigned_major.lower() == "benign" else ("MALICIOUS" if assigned_major.lower() == "malicious" else "BACKGROUND"))
        details.append(assigned_detail)

    out = flows_df.copy()
    out["gt_label"] = majors
    out["gt_detail"] = details
    return out


def _canon_flow_key(ip_a: str, port_a: int, ip_b: str, port_b: int, proto: int) -> tuple[str, int, str, int, int]:
    ep1 = (str(ip_a), int(port_a))
    ep2 = (str(ip_b), int(port_b))
    if ep1 <= ep2:
        return (ep1[0], ep1[1], ep2[0], ep2[1], int(proto))
    return (ep2[0], ep2[1], ep1[0], ep1[1], int(proto))


def align_iot23_zeek_labels(flows_df: pd.DataFrame, conn_log_path: Path) -> pd.DataFrame:
    """Align extracted flows against IoT-23 Zeek conn.log.labeled by canonical 5-tuple & timestamp proximity."""
    index: dict[tuple[str, int, str, int, int], list[tuple[float, str, str]]] = defaultdict(list)
    for line in conn_log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 10:
            continue
        try:
            ts = float(parts[0])
            orig_h = parts[2]
            orig_p = int(parts[3])
            resp_h = parts[4]
            resp_p = int(parts[5])
            proto_num = PROTO_NAME_TO_NUM.get(parts[6].lower(), -1)
        except ValueError:
            continue
        if proto_num not in (6, 17):
            continue
        tail = parts[-1].split()
        raw_lbl = (tail[-2] if len(tail) >= 3 else (parts[-2] if len(parts) >= 2 else "")).strip().lower()
        detail = (tail[-1] if len(tail) >= 3 else parts[-1]).strip()
        if raw_lbl == "benign":
            norm_lbl = "BENIGN"
        elif raw_lbl == "malicious":
            norm_lbl = "MALICIOUS"
        else:
            norm_lbl = "UNLABELLED"
        key = _canon_flow_key(orig_h, orig_p, resp_h, resp_p, proto_num)
        index[key].append((ts, norm_lbl, detail))

    labels: list[str] = []
    details: list[str] = []
    for row in flows_df.itertuples(index=False):
        key = _canon_flow_key(
            str(getattr(row, "src_ip")),
            int(getattr(row, "src_port")),
            str(getattr(row, "dst_ip")),
            int(getattr(row, "dst_port")),
            int(getattr(row, "protocol")),
        )
        candidates = index.get(key)
        if not candidates:
            labels.append("UNLABELLED")
            details.append("")
            continue
        uniq_lbls = {c[1] for c in candidates}
        if len(uniq_lbls) == 1:
            labels.append(candidates[0][1])
            details.append(candidates[0][2])
            continue
        ts_str = str(getattr(row, "timestamp"))
        try:
            flow_ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            flow_ts = candidates[0][0]
        best = min(candidates, key=lambda c: abs(c[0] - flow_ts))
        if abs(best[0] - flow_ts) <= 180.0:
            labels.append(best[1])
            details.append(best[2])
        else:
            labels.append("AMBIGUOUS")
            details.append("")

    out = flows_df.copy()
    out["gt_label"] = labels
    out["gt_detail"] = details
    return out


def align_capture_ground_truth(
    flows_df: pd.DataFrame,
    capture_meta: dict[str, Any],
    pcaps_root: Path,
) -> pd.DataFrame:
    """Attach flow-level or capture-level ground truth cleanly based on manifest metadata."""
    granularity = capture_meta["ground_truth_granularity"]
    if granularity == "flow_rules":
        return align_ctu_idseval6_labels(flows_df, pcaps_root / capture_meta["label_file"])
    if granularity == "zeek_flow_log":
        return align_iot23_zeek_labels(flows_df, pcaps_root / capture_meta["label_file"])
    if granularity == "capture_level":
        out = flows_df.copy()
        out["gt_label"] = str(capture_meta["ground_truth_label"]).upper()
        out["gt_detail"] = str(capture_meta["attack_category"])
        return out
    raise ValueError(f"Unsupported ground_truth_granularity: {granularity}")
