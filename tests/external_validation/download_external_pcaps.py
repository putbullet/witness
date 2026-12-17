"""Download and manifest external validation PCAP captures across CTU-IDSEVAL-6, IoT-23, CTU-13/Normal, and USTC-TFC2016."""

from __future__ import annotations

import hashlib
import json
import lzma
from pathlib import Path
import shutil
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
EXTERNAL_ROOT = REPO_ROOT / "tests" / "external-pcaps"
LOCAL_CTU_PCAP_DIR = Path(r"C:\Users\soula\Downloads\pcap\pcap")
LOCAL_CTU_LABEL_DIR = Path(r"C:\Users\soula\Downloads\labels\labels")


CAPTURES_SPEC = [
    # 1. CTU-IDSEVAL-6 (Zenodo 18497825) - flow-level labels via .labels.config
    {
        "capture_id": "ctu-idseval-6/benign-user-traffic-1",
        "dataset": "CTU-IDSEVAL-6",
        "scenario": "benign-user-traffic-1",
        "rel_pcap": "ctu-idseval-6/ctu-idseval-6-benign-user-traffic-1.pcap",
        "local_copy_src": str(LOCAL_CTU_PCAP_DIR / "ctu-idseval-6-benign-user-traffic-1.pcap"),
        "download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-benign-user-traffic-1.pcap?download=1",
        "label_file_rel": "ctu-idseval-6/ctu-idseval-6-benign-user-traffic-1.labels.config",
        "label_local_src": str(LOCAL_CTU_LABEL_DIR / "ctu-idseval-6-benign-user-traffic-1.labels.config"),
        "label_download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-benign-user-traffic-1.labels.config?download=1",
        "ground_truth_granularity": "flow_rules",
        "ground_truth_label": "MIXED_BENIGN_BACKGROUND",
        "attack_category": "None (WAN Benign User Traffic + Background)",
        "license": "CC BY 4.0 (Zenodo 18497825, Stratosphere Lab)",
    },
    {
        "capture_id": "ctu-idseval-6/malicious-malware-1",
        "dataset": "CTU-IDSEVAL-6",
        "scenario": "malicious-malware-1",
        "rel_pcap": "ctu-idseval-6/ctu-idseval-6-malicious-malware-1.pcap",
        "local_copy_src": str(LOCAL_CTU_PCAP_DIR / "ctu-idseval-6-malicious-malware-1.pcap"),
        "download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-malware-1.pcap?download=1",
        "label_file_rel": "ctu-idseval-6/ctu-idseval-6-malicious-malware-1.labels.config",
        "label_local_src": str(LOCAL_CTU_LABEL_DIR / "ctu-idseval-6-malicious-malware-1.labels.config"),
        "label_download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-malware-1.labels.config?download=1",
        "ground_truth_granularity": "flow_rules",
        "ground_truth_label": "MIXED_MALICIOUS",
        "attack_category": "Malware C2",
        "license": "CC BY 4.0 (Zenodo 18497825, Stratosphere Lab)",
    },
    {
        "capture_id": "ctu-idseval-6/malicious-malware-2",
        "dataset": "CTU-IDSEVAL-6",
        "scenario": "malicious-malware-2",
        "rel_pcap": "ctu-idseval-6/ctu-idseval-6-malicious-malware-2.pcap",
        "local_copy_src": str(LOCAL_CTU_PCAP_DIR / "ctu-idseval-6-malicious-malware-2.pcap"),
        "download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-malware-2.pcap?download=1",
        "label_file_rel": "ctu-idseval-6/ctu-idseval-6-malicious-malware-2.labels.config",
        "label_local_src": str(LOCAL_CTU_LABEL_DIR / "ctu-idseval-6-malicious-malware-2.labels.config"),
        "label_download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-malware-2.labels.config?download=1",
        "ground_truth_granularity": "flow_rules",
        "ground_truth_label": "MIXED_MALICIOUS",
        "attack_category": "Malware C2",
        "license": "CC BY 4.0 (Zenodo 18497825, Stratosphere Lab)",
    },
    {
        "capture_id": "ctu-idseval-6/malicious-portscan-1",
        "dataset": "CTU-IDSEVAL-6",
        "scenario": "malicious-portscan-1",
        "rel_pcap": "ctu-idseval-6/ctu-idseval-6-malicious-portscan-1.pcap",
        "local_copy_src": str(LOCAL_CTU_PCAP_DIR / "ctu-idseval-6-malicious-portscan-1.pcap"),
        "download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-portscan-1.pcap?download=1",
        "label_file_rel": "ctu-idseval-6/ctu-idseval-6-malicious-portscan-1.labels.config",
        "label_local_src": str(LOCAL_CTU_LABEL_DIR / "ctu-idseval-6-malicious-portscan-1.labels.config"),
        "label_download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-portscan-1.labels.config?download=1",
        "ground_truth_granularity": "flow_rules",
        "ground_truth_label": "MALICIOUS",
        "attack_category": "PortScan",
        "license": "CC BY 4.0 (Zenodo 18497825, Stratosphere Lab)",
    },
    {
        "capture_id": "ctu-idseval-6/malicious-portscan-2",
        "dataset": "CTU-IDSEVAL-6",
        "scenario": "malicious-portscan-2",
        "rel_pcap": "ctu-idseval-6/ctu-idseval-6-malicious-portscan-2.pcap",
        "local_copy_src": str(LOCAL_CTU_PCAP_DIR / "ctu-idseval-6-malicious-portscan-2.pcap"),
        "download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-portscan-2.pcap?download=1",
        "label_file_rel": "ctu-idseval-6/ctu-idseval-6-malicious-portscan-2.labels.config",
        "label_local_src": str(LOCAL_CTU_LABEL_DIR / "ctu-idseval-6-malicious-portscan-2.labels.config"),
        "label_download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-portscan-2.labels.config?download=1",
        "ground_truth_granularity": "flow_rules",
        "ground_truth_label": "MALICIOUS",
        "attack_category": "PortScan",
        "license": "CC BY 4.0 (Zenodo 18497825, Stratosphere Lab)",
    },
    {
        "capture_id": "ctu-idseval-6/malicious-portscan-3",
        "dataset": "CTU-IDSEVAL-6",
        "scenario": "malicious-portscan-3",
        "rel_pcap": "ctu-idseval-6/ctu-idseval-6-malicious-portscan-3.pcap",
        "local_copy_src": str(LOCAL_CTU_PCAP_DIR / "ctu-idseval-6-malicious-portscan-3.pcap"),
        "download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-portscan-3.pcap?download=1",
        "label_file_rel": "ctu-idseval-6/ctu-idseval-6-malicious-portscan-3.labels.config",
        "label_local_src": str(LOCAL_CTU_LABEL_DIR / "ctu-idseval-6-malicious-portscan-3.labels.config"),
        "label_download_url": "https://zenodo.org/records/18497825/files/ctu-idseval-6-malicious-portscan-3.labels.config?download=1",
        "ground_truth_granularity": "flow_rules",
        "ground_truth_label": "MALICIOUS",
        "attack_category": "PortScan",
        "license": "CC BY 4.0 (Zenodo 18497825, Stratosphere Lab)",
    },

    # 2. IoT-23 (Stratosphere Lab) - flow-level Zeek conn.log.labeled
    {
        "capture_id": "iot-23/honeypot-4-1-benign",
        "dataset": "IoT-23",
        "scenario": "CTU-Honeypot-Capture-4-1",
        "rel_pcap": "iot-23/CTU-Honeypot-Capture-4-1.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-4-1/2018-10-25-14-06-32-192.168.1.132.pcap.xz",
        "compressed_xz": True,
        "label_file_rel": "iot-23/CTU-Honeypot-Capture-4-1.conn.log.labeled",
        "label_download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-4-1/bro/conn.log.labeled",
        "ground_truth_granularity": "zeek_flow_log",
        "ground_truth_label": "BENIGN",
        "attack_category": "None (Benign Philips Hue Bridge IoT)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },
    {
        "capture_id": "iot-23/malware-8-1-hakai",
        "dataset": "IoT-23",
        "scenario": "CTU-IoT-Malware-Capture-8-1",
        "rel_pcap": "iot-23/CTU-IoT-Malware-Capture-8-1.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-8-1/2018-07-31-15-15-09-192.168.100.113.pcap",
        "label_file_rel": "iot-23/CTU-IoT-Malware-Capture-8-1.conn.log.labeled",
        "label_download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-8-1/bro/conn.log.labeled",
        "ground_truth_granularity": "zeek_flow_log",
        "ground_truth_label": "MIXED_MALICIOUS",
        "attack_category": "Hakai IoT Botnet (C&C + PartOfAHorizontalPortScan + Benign)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },
    {
        "capture_id": "iot-23/malware-20-1-torii",
        "dataset": "IoT-23",
        "scenario": "CTU-IoT-Malware-Capture-20-1",
        "rel_pcap": "iot-23/CTU-IoT-Malware-Capture-20-1.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-20-1/2018-10-02-13-12-30-192.168.100.103.pcap",
        "label_file_rel": "iot-23/CTU-IoT-Malware-Capture-20-1.conn.log.labeled",
        "label_download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-20-1/bro/conn.log.labeled",
        "ground_truth_granularity": "zeek_flow_log",
        "ground_truth_label": "MIXED_MALICIOUS",
        "attack_category": "Torii IoT Botnet (C&C + Benign)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },
    {
        "capture_id": "iot-23/malware-42-1-trojan",
        "dataset": "IoT-23",
        "scenario": "CTU-IoT-Malware-Capture-42-1",
        "rel_pcap": "iot-23/CTU-IoT-Malware-Capture-42-1.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-42-1/2019-01-10-14-34-38-192.168.1.197.pcap",
        "label_file_rel": "iot-23/CTU-IoT-Malware-Capture-42-1.conn.log.labeled",
        "label_download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-42-1/bro/conn.log.labeled",
        "ground_truth_granularity": "zeek_flow_log",
        "ground_truth_label": "MIXED_MALICIOUS",
        "attack_category": "IoT Trojan (C&C + FileDownload + PartOfAHorizontalPortScan + Benign)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },
    {
        "capture_id": "iot-23/malware-3-1-muhstik",
        "dataset": "IoT-23",
        "scenario": "CTU-IoT-Malware-Capture-3-1",
        "rel_pcap": "iot-23/CTU-IoT-Malware-Capture-3-1.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-3-1/2018-05-21_capture.pcap",
        "label_file_rel": "iot-23/CTU-IoT-Malware-Capture-3-1.conn.log.labeled",
        "label_download_url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-3-1/bro/conn.log.labeled",
        "ground_truth_granularity": "zeek_flow_log",
        "ground_truth_label": "MIXED_MALICIOUS",
        "attack_category": "Muhstik IoT Botnet (DDoS + PortScan + SSH Attack + Benign)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },

    # 3. CTU-13 / CTU-Normal (Stratosphere Lab)
    {
        "capture_id": "ctu-13/normal-13-win-https",
        "dataset": "CTU-13-Normal",
        "scenario": "CTU-Normal-13",
        "rel_pcap": "ctu-13/CTU-Normal-13-win2.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-13/2017-07-03_capture-win2.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "BENIGN",
        "attack_category": "None (Normal Windows HTTPS Web Browsing)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },
    {
        "capture_id": "ctu-13/normal-4-dns",
        "dataset": "CTU-13-Normal",
        "scenario": "CTU-Normal-4-only-DNS",
        "rel_pcap": "ctu-13/CTU-Normal-4-dns.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-4-only-DNS/2015-03-24_capture1-only-dns.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "BENIGN",
        "attack_category": "None (Normal Home Network DNS Traffic)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },
    {
        "capture_id": "ctu-13/botnet-47-donbot",
        "dataset": "CTU-13",
        "scenario": "Scenario-6-DonBot",
        "rel_pcap": "ctu-13/CTU-13-Botnet-47-donbot.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-47/botnet-capture-20110816-donbot.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "MALICIOUS",
        "attack_category": "DonBot Botnet (Isolated Infected Bot Traffic)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },
    {
        "capture_id": "ctu-13/botnet-45-rbot-dos-icmp",
        "dataset": "CTU-13",
        "scenario": "Scenario-4-Rbot-DoS-ICMP",
        "rel_pcap": "ctu-13/CTU-13-Botnet-45-rbot-dos-icmp.pcap",
        "download_url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-45/botnet-capture-20110815-rbot-dos-icmp.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "MALICIOUS",
        "attack_category": "Rbot ICMP DoS Flood (Non-TCP/UDP Transport Compatibility Check)",
        "license": "CC BY 4.0 (Stratosphere IPS Lab, CTU Prague)",
    },

    # 4. USTC-TFC2016 (GitHub davidyslu/USTC-TFC2016, MPL-2.0) - capture-level labels
    {
        "capture_id": "ustc-tfc2016/benign-facetime",
        "dataset": "USTC-TFC2016",
        "scenario": "Benign-Facetime",
        "rel_pcap": "ustc-tfc2016/Benign-Facetime.pcap",
        "download_url": "https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Benign/Facetime.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "BENIGN",
        "attack_category": "None (Benign Facetime Encrypted App Traffic)",
        "license": "Mozilla Public License Version 2.0",
    },
    {
        "capture_id": "ustc-tfc2016/benign-skype",
        "dataset": "USTC-TFC2016",
        "scenario": "Benign-Skype",
        "rel_pcap": "ustc-tfc2016/Benign-Skype.pcap",
        "download_url": "https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Benign/Skype.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "BENIGN",
        "attack_category": "None (Benign Skype App Traffic)",
        "license": "Mozilla Public License Version 2.0",
    },
    {
        "capture_id": "ustc-tfc2016/benign-gmail",
        "dataset": "USTC-TFC2016",
        "scenario": "Benign-Gmail",
        "rel_pcap": "ustc-tfc2016/Benign-Gmail.pcap",
        "download_url": "https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Benign/Gmail.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "BENIGN",
        "attack_category": "None (Benign Gmail TLS Traffic)",
        "license": "Mozilla Public License Version 2.0",
    },
    {
        "capture_id": "ustc-tfc2016/malware-tinba",
        "dataset": "USTC-TFC2016",
        "scenario": "Malware-Tinba",
        "rel_pcap": "ustc-tfc2016/Malware-Tinba.pcap",
        "download_url": "https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Malware/Tinba.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "MALICIOUS",
        "attack_category": "Tinba Banking Trojan",
        "license": "Mozilla Public License Version 2.0",
    },
    {
        "capture_id": "ustc-tfc2016/malware-zeus",
        "dataset": "USTC-TFC2016",
        "scenario": "Malware-Zeus",
        "rel_pcap": "ustc-tfc2016/Malware-Zeus.pcap",
        "download_url": "https://raw.githubusercontent.com/davidyslu/USTC-TFC2016/master/Malware/Zeus.pcap",
        "ground_truth_granularity": "capture_level",
        "ground_truth_label": "MALICIOUS",
        "attack_category": "Zeus Botnet Malware",
        "license": "Mozilla Public License Version 2.0",
    },
]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_file(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "WITNESS-External-Validation/1.0"})
    with urllib.request.urlopen(req, timeout=180) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)


def ensure_file(local_src: str | None, url: str, dest: Path, compressed_xz: bool = False) -> None:
    if dest.exists() and dest.stat().st_size > 0:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    if local_src and Path(local_src).exists():
        shutil.copy2(local_src, dest)
        return
    if compressed_xz:
        tmp_xz = dest.with_suffix(dest.suffix + ".xz")
        download_file(url, tmp_xz)
        with lzma.open(tmp_xz, "rb") as src, dest.open("wb") as dst:
            shutil.copyfileobj(src, dst)
        tmp_xz.unlink(missing_ok=True)
    else:
        download_file(url, dest)


def count_labelled_flows_in_file(granularity: str, label_path: Path | None) -> int | None:
    if label_path is None or not label_path.exists():
        return None
    if granularity == "zeek_flow_log":
        return sum(1 for line in label_path.read_text(encoding="utf-8", errors="ignore").splitlines() if line and not line.startswith("#"))
    return None


def main() -> None:
    EXTERNAL_ROOT.mkdir(parents=True, exist_ok=True)
    entries = []
    for spec in CAPTURES_SPEC:
        pcap_dest = EXTERNAL_ROOT / spec["rel_pcap"]
        print(f"[PREP] {spec['capture_id']} -> {pcap_dest.name}", flush=True)
        ensure_file(spec.get("local_copy_src"), spec["download_url"], pcap_dest, bool(spec.get("compressed_xz")))
        label_dest = None
        if "label_file_rel" in spec:
            label_dest = EXTERNAL_ROOT / spec["label_file_rel"]
            ensure_file(spec.get("label_local_src"), spec["label_download_url"], label_dest, False)

        entries.append({
            "capture_id": spec["capture_id"],
            "dataset": spec["dataset"],
            "scenario": spec["scenario"],
            "filename": pcap_dest.name,
            "relative_path": spec["rel_pcap"],
            "download_url": spec["download_url"],
            "file_size_bytes": pcap_dest.stat().st_size,
            "sha256": sha256_file(pcap_dest),
            "ground_truth_granularity": spec["ground_truth_granularity"],
            "ground_truth_label": spec["ground_truth_label"],
            "attack_category": spec["attack_category"],
            "label_file": spec.get("label_file_rel"),
            "label_file_sha256": sha256_file(label_dest) if label_dest else None,
            "labelled_flow_records_in_source_log": count_labelled_flows_in_file(spec["ground_truth_granularity"], label_dest),
            "license": spec["license"],
        })

    manifest = {
        "schema_version": "witness-external-pcap-manifest-v1",
        "capture_count": len(entries),
        "datasets": sorted({e["dataset"] for e in entries}),
        "captures": entries,
    }
    manifest_path = EXTERNAL_ROOT / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote manifest with {len(entries)} captures to {manifest_path}", flush=True)


if __name__ == "__main__":
    main()
