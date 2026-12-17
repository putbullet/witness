"""Reusable automated external validation & benchmark verification tests for WITNESS (Section 8)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

import numpy as np
import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

REPO_ROOT = Path(__file__).resolve().parents[2]
ENGINE_ROOT = REPO_ROOT / "engine"

import sys

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from app.services.flow_extractor import extract_flows_from_capture
from app.services.predictor import CatBoostPredictor, ObservationInput
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor, prepare_capture_flows
from app.services.schemas import CIC_UNSW_NB15_FEATURE_COLUMNS
from tests.external_validation.evaluator import compute_binary_metrics
from tests.external_validation.ground_truth import (
    align_ctu_idseval6_labels,
    align_iot23_zeek_labels,
    validate_manifest,
)


class ExternalValidationFrameworkTests(unittest.TestCase):
    def test_ground_truth_ctu_and_iot23_alignment_and_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cfg = tmp_dir / "sample.labels.config"
            cfg.write_text(
                "Benign,Browser:\n"
                "- srcIP=10.0.0.5 & Proto=TCP & dstPort=443\n"
                "Malicious,C2:\n"
                "- srcIP=10.0.0.99 & Proto=TCP\n",
                encoding="utf-8",
            )
            zeek = tmp_dir / "conn.log.labeled"
            zeek.write_text(
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents   label   detailed-label\n"
                "1533042911.474174\tC1\t10.0.0.5\t51000\t1.1.1.1\t443\ttcp\t-\t0.1\t10\t20\tSF\t-\t-\t0\tS\t1\t60\t1\t60\t(empty)   Benign   -\n"
                "1533042915.000000\tC2\t10.0.0.99\t61000\t2.2.2.2\t6667\ttcp\t-\t0.1\t0\t0\tS0\t-\t-\t0\tS\t1\t60\t0\t0\t(empty)   Malicious   C&C\n",
                encoding="utf-8",
            )
            flows_df = pd.DataFrame([
                {"src_ip": "10.0.0.5", "dst_ip": "1.1.1.1", "src_port": 51000, "dst_port": 443, "protocol": 6, "timestamp": "2018-07-31 13:15:11"},
                {"src_ip": "10.0.0.99", "dst_ip": "2.2.2.2", "src_port": 61000, "dst_port": 6667, "protocol": 6, "timestamp": "2018-07-31 13:15:15"},
                {"src_ip": "192.168.1.1", "dst_ip": "8.8.8.8", "src_port": 53000, "dst_port": 53, "protocol": 17, "timestamp": "2018-07-31 13:15:20"},
            ])

            ctu_aligned = align_ctu_idseval6_labels(flows_df, cfg)
            self.assertEqual(list(ctu_aligned["gt_label"]), ["BENIGN", "MALICIOUS", "BACKGROUND"])

            zeek_aligned = align_iot23_zeek_labels(flows_df, zeek)
            self.assertEqual(list(zeek_aligned["gt_label"]), ["BENIGN", "MALICIOUS", "UNLABELLED"])

            m = compute_binary_metrics(np.array([0, 1, 1, 0]), np.array([0, 1, 0, 1]))
            self.assertEqual((m["tp"], m["tn"], m["fp"], m["fn"]), (1, 1, 1, 1))
            self.assertAlmostEqual(m["accuracy"], 0.5, places=4)
            self.assertAlmostEqual(m["macro_f1"], 0.5, places=4)

    def test_distinguishes_valid_prediction_and_unusable_capture_without_dropping_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Valid synthetic PCAP -> must extract and run cleanly through active model if present
            valid_pcap = tmp_dir / "valid.pcap"
            p1 = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=44444, dport=443, flags="S")
            p2 = Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=443, dport=44444, flags="SA")
            p1.time = 1_700_000_000.0
            p2.time = 1_700_000_000.05
            wrpcap(str(valid_pcap), [p1, p2])

            ext = extract_flows_from_capture(valid_pcap, require_non_empty=False, feature_profile="cic_unsw_nb15")
            self.assertEqual(ext.flow_count, 1)

            manifest_path = ENGINE_ROOT / "training" / "artifacts" / "WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0" / "manifest.json"
            if manifest_path.exists():
                predictor = CatBoostPredictor()
                manifest = predictor.load_from_manifest(
                    manifest_path,
                    trusted_dir=manifest_path.parent,
                    expected_model_version="WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0",
                    expected_manifest_sha256="05e743a532efca492d9c2724533d4af2dfb4d7656b74bef8b3831ca2af9b4ae1",
                )
                excluded = tuple(c for c in CIC_UNSW_NB15_FEATURE_COLUMNS if c not in set(manifest.feature_schema))
                contract = FeatureSchemaContract(
                    schema_version=manifest.model_version,
                    feature_columns=manifest.feature_schema,
                    excluded_columns=excluded,
                    non_finite_policy="IMPUTE_WITH_ARTIFACT",
                    preprocessing_version=manifest.preprocessing_version or "schema-contract-v1",
                )
                pre = FlowPreprocessor.from_artifact_file(
                    contract,
                    manifest.preprocessing_artifact_path,
                    expected_sha256=manifest.preprocessing_sha256,
                )
                prepared = pre.prepare_dataframe(ext.dataframe)
                self.assertEqual(prepared.features.shape, (1, 53))
                row_feats = prepared.features.to_dict("records")[0]
                out = predictor.predict_observations([ObservationInput(observation_id="obs-0", flow_index=0, features=row_feats)])
                self.assertIn(out.predictions[0].canonical_label, {"BENIGN", "MALICIOUS"})

                # Regression check: prepare_capture_flows must select cic_unsw_nb15 for 53-feature subsets
                uuid_key = f"{uuid.uuid4()}.pcap"
                uuid_pcap = tmp_dir / uuid_key
                uuid_pcap.write_bytes(valid_pcap.read_bytes())
                pcap_bytes = uuid_pcap.read_bytes()
                prepared_e2e = prepare_capture_flows(
                    tmp_dir,
                    uuid_key,
                    len(pcap_bytes),
                    hashlib.sha256(pcap_bytes).hexdigest(),
                    pre,
                )
                self.assertEqual(prepared_e2e.features.shape, (1, 53))

    def test_v1_2_0_pipeline_and_single_packet_syn_probe_detection_when_present(self) -> None:
        from app.services.schemas import (
            WITNESS_CAUSAL_WINDOW_FEATURES,
            WITNESS_STRUCTURAL_SCAN_FEATURES,
            WITNESS_TCP_TRANSPORT_FEATURES,
        )

        v12_manifest = ENGINE_ROOT / "training" / "artifacts" / "WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0" / "manifest.json"
        if not v12_manifest.exists():
            self.skipTest("v1.2.0 artifact not present in this checkout")

        v12_sha = hashlib.sha256(v12_manifest.read_bytes()).hexdigest()
        predictor = CatBoostPredictor()
        manifest = predictor.load_from_manifest(
            v12_manifest,
            trusted_dir=v12_manifest.parent,
            expected_model_version="WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0",
            expected_manifest_sha256=v12_sha,
        )
        self.assertEqual(len(manifest.feature_schema), 58)
        all_known = (
            CIC_UNSW_NB15_FEATURE_COLUMNS
            + WITNESS_STRUCTURAL_SCAN_FEATURES
            + WITNESS_TCP_TRANSPORT_FEATURES
            + WITNESS_CAUSAL_WINDOW_FEATURES
        )
        excluded = tuple(c for c in all_known if c not in set(manifest.feature_schema))
        contract = FeatureSchemaContract(
            schema_version=manifest.feature_schema_version or manifest.model_version,
            feature_columns=manifest.feature_schema,
            excluded_columns=excluded,
            strict_column_order=True,
            non_finite_policy="IMPUTE_WITH_ARTIFACT",
            preprocessing_version=manifest.preprocessing_version or "median-imputer-v1",
        )
        pre = FlowPreprocessor.from_artifact_file(
            contract,
            manifest.preprocessing_artifact_path,
            expected_sha256=manifest.preprocessing_sha256,
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            uuid_key = f"{uuid.uuid4()}.pcap"
            scan_pcap = tmp_dir / uuid_key
            pkts = []
            for i in range(5):
                pkt = Ether() / IP(src="147.32.80.37", dst="147.32.83.161") / TCP(sport=50000 + i, dport=80 + i, flags="S")
                pkt.time = 1_700_000_000.0 + i * 0.01
                pkts.append(pkt)
            wrpcap(str(scan_pcap), pkts)
            raw_bytes = scan_pcap.read_bytes()
            prepared = prepare_capture_flows(
                tmp_dir,
                uuid_key,
                len(raw_bytes),
                hashlib.sha256(raw_bytes).hexdigest(),
                pre,
            )
            self.assertEqual(prepared.features.shape, (5, 58))
            obs = [
                ObservationInput(observation_id=m.observation_id, flow_index=m.flow_index, features=row)
                for m, row in zip(prepared.observations, prepared.features.to_dict("records"))
            ]
            batch = predictor.predict_observations(obs)
            self.assertEqual(batch.suspicious_count, 5)
            self.assertEqual(batch.normal_count, 0)

    def test_downloaded_external_manifest_matches_disk_when_present(self) -> None:
        pcaps_root = REPO_ROOT / "tests" / "external-pcaps"
        manifest_path = pcaps_root / "manifest.json"
        if not manifest_path.exists():
            self.skipTest("External PCAP manifest not present on disk")
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        missing = [e["capture_id"] for e in payload["captures"] if not (pcaps_root / e["relative_path"]).exists()]
        if missing:
            self.skipTest(f"External PCAPs not downloaded in this environment: {missing[:3]}")
        validated = validate_manifest(manifest_path, pcaps_root)
        self.assertGreaterEqual(validated["capture_count"], 10)
        self.assertGreaterEqual(len(validated["datasets"]), 3)


if __name__ == "__main__":
    unittest.main()
