"""Unit and integration regression tests for WITNESS v1.2.0 schema, causal scan features, calibration, and coverage."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from catboost import CatBoostClassifier
import joblib
import numpy as np
import pandas as pd
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from app.main import PrepareCaptureRequest, app, lifespan, prepare_capture_observations
from app.services.calibration import ProbabilityCalibrator
from app.services.cic_unsw_extractor import extract_cic_unsw_to_csv
from app.services.flow_extractor import FlowExtractionError, extract_flows_from_capture
from app.services.lime_explainer import LimeExplanationService
from app.services.predictor import CatBoostPredictor, ClassificationError, ObservationInput
from app.services.preprocessing import (
    FeatureSchemaContract,
    FlowPreprocessor,
    PreprocessingError,
    prepare_capture_flows,
)
from app.services.schemas import (
    CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS,
    CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS,
    FEATURE_SCHEMA_VERSION_V1_2,
    WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS,
    WITNESS_UNIVERSAL_53_FEATURE_COLUMNS,
    WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS,
    build_feature_catalog,
)


class WitnessV12SchemaAndExtractionTests(unittest.TestCase):
    def test_invariant_49_and_v1_2_schemas_exclude_subflows_and_document_all_features(self) -> None:
        self.assertEqual(len(CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS), 49)
        self.assertEqual(len(WITNESS_UNIVERSAL_53_FEATURE_COLUMNS), 53)
        self.assertEqual(len(WITNESS_SCAN_NO_WINDOW_58_FEATURE_COLUMNS), 58)
        self.assertEqual(len(WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS), 63)

        for col in CIC_UNSW_NB15_SUBFLOW_MISMATCH_COLUMNS:
            self.assertNotIn(col, CIC_UNSW_NB15_INVARIANT_49_FEATURE_COLUMNS)
            self.assertNotIn(col, WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS)

        catalog = build_feature_catalog()
        self.assertEqual(len(catalog), 63)
        self.assertEqual(tuple(item.name for item in catalog), WITNESS_V1_2_SCAN_AWARE_FEATURE_COLUMNS)
        for item in catalog:
            d = item.to_dict()
            for required_key in (
                "name",
                "dtype",
                "group",
                "unit",
                "definition",
                "calculation_method",
                "missing_value_behavior",
                "training_implementation",
                "runtime_implementation",
            ):
                self.assertTrue(d[required_key], f"Missing {required_key} for {item.name}")

    def test_strict_schema_contract_rejects_missing_unexpected_order_bool_and_nonfinite(self) -> None:
        cols = ("Flow Duration", "Total Fwd Packet", "Total Bwd packets")
        contract = FeatureSchemaContract(
            schema_version=FEATURE_SCHEMA_VERSION_V1_2,
            feature_columns=cols,
            strict_column_order=True,
            non_finite_policy="REJECT",
        )
        preprocessor = FlowPreprocessor(contract)

        valid_df = pd.DataFrame([[100.0, 2.0, 1.0]], columns=cols)
        self.assertEqual(preprocessor.prepare_dataframe(valid_df).features.shape, (1, 3))

        # Reordered columns rejected when strict_column_order=True
        reordered = valid_df[["Total Fwd Packet", "Flow Duration", "Total Bwd packets"]]
        with self.assertRaises(PreprocessingError) as ctx_order:
            preprocessor.prepare_dataframe(reordered)
        self.assertEqual(ctx_order.exception.code, "SCHEMA_INVALID_ORDER")

        # Missing column rejected
        with self.assertRaises(PreprocessingError) as ctx_miss:
            preprocessor.prepare_dataframe(valid_df[["Flow Duration", "Total Fwd Packet"]])
        self.assertEqual(ctx_miss.exception.code, "SCHEMA_MISSING_COLUMNS")

        # Unexpected column rejected
        bad_extra = valid_df.copy()
        bad_extra["Subflow Fwd Packets"] = 1.0
        with self.assertRaises(PreprocessingError) as ctx_extra:
            preprocessor.prepare_dataframe(bad_extra)
        self.assertEqual(ctx_extra.exception.code, "SCHEMA_UNEXPECTED_COLUMNS")

        # Boolean dtype rejected
        bad_bool = valid_df.copy()
        bad_bool["Flow Duration"] = True
        with self.assertRaises(PreprocessingError) as ctx_bool:
            preprocessor.prepare_dataframe(bad_bool)
        self.assertEqual(ctx_bool.exception.code, "SCHEMA_TYPE_ERROR")

        # NaN and Inf rejected under REJECT
        bad_nan = valid_df.copy()
        bad_nan.loc[0, "Flow Duration"] = np.nan
        with self.assertRaises(PreprocessingError) as ctx_nan:
            preprocessor.prepare_dataframe(bad_nan)
        self.assertEqual(ctx_nan.exception.code, "MISSING_VALUES")

        bad_inf = valid_df.copy()
        bad_inf.loc[0, "Flow Duration"] = np.inf
        with self.assertRaises(PreprocessingError) as ctx_inf:
            preprocessor.prepare_dataframe(bad_inf)
        self.assertEqual(ctx_inf.exception.code, "NON_FINITE_VALUES")

    def test_causal_host_window_features_preserve_single_packet_scans_and_prevent_future_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "causal_scan.pcap"
            base_ts = 1_700_000_000.0
            packets = []

            # t=1.0s: Benign answered UDP DNS query from 10.0.0.5 (single packet req + resp)
            p_dns_req = Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=51001, dport=53) / Raw(load=b"q")
            p_dns_req.time = base_ts + 1.0
            p_dns_rsp = Ether() / IP(src="8.8.8.8", dst="10.0.0.5") / UDP(sport=53, dport=51001) / Raw(load=b"rsp")
            p_dns_rsp.time = base_ts + 1.02
            packets.extend([p_dns_req, p_dns_rsp])

            # t=3.0..3.1s: 15 unanswered single-packet TCP SYN probes from SAME src 10.0.0.5
            for idx in range(15):
                p_syn = (
                    Ether()
                    / IP(src="10.0.0.5", dst="192.168.1.50")
                    / TCP(sport=40000 + idx, dport=100 + idx, flags="S")
                )
                p_syn.time = base_ts + 3.0 + idx * 0.005
                packets.append(p_syn)

            # t=20.0s (>10s after t=3.1s): 1 unanswered UDP mDNS from SAME 10.0.0.5
            p_mdns = (
                Ether()
                / IP(src="10.0.0.5", dst="224.0.0.251")
                / UDP(sport=5353, dport=5353)
                / Raw(load=b"mdns-announce")
            )
            p_mdns.time = base_ts + 20.0
            packets.append(p_mdns)

            wrpcap(str(pcap_path), packets)
            csv_path = Path(tmp) / "flows_v1_2.csv"
            extract_cic_unsw_to_csv(pcap_path, csv_path, feature_profile="witness_v1_2")
            df = pd.read_csv(csv_path)
            self.assertEqual(len(df), 17)

            # Check DNS flow at t=1.0s saw ZERO future SYN probes!
            dns_row = df[df["dst_port"] == 53].iloc[0]
            self.assertEqual(float(dns_row["is_single_packet"]), 0.0)
            self.assertEqual(float(dns_row["has_bwd_response"]), 1.0)
            self.assertEqual(float(dns_row["tcp_syn_only"]), 0.0)
            self.assertEqual(float(dns_row["src_win_flow_count_10s"]), 1.0)
            self.assertEqual(float(dns_row["src_win_syn_only_count_10s"]), 0.0)

            # Check last SYN probe (dport=114) sees DNS + 15 SYN probes in its 10s causal window
            last_syn = df[df["dst_port"] == 114].iloc[0]
            self.assertEqual(float(last_syn["is_single_packet"]), 1.0)
            self.assertEqual(float(last_syn["has_bwd_response"]), 0.0)
            self.assertEqual(float(last_syn["zero_payload_flow"]), 1.0)
            self.assertEqual(float(last_syn["tcp_syn_only"]), 1.0)
            self.assertEqual(float(last_syn["Flow Duration"]), 0.0)
            self.assertEqual(float(last_syn["src_win_flow_count_10s"]), 16.0)
            self.assertEqual(float(last_syn["src_win_uniq_dst_ports_10s"]), 16.0)
            self.assertEqual(float(last_syn["src_win_syn_only_count_10s"]), 15.0)

            # Check mDNS flow at t=20.0s has aged out t=1s and t=3.1s flows (>10s old)
            mdns_row = df[df["dst_port"] == 5353].iloc[0]
            self.assertEqual(float(mdns_row["is_single_packet"]), 1.0)
            self.assertEqual(float(mdns_row["is_tcp"]), 0.0)
            self.assertEqual(float(mdns_row["tcp_syn_only"]), 0.0)
            self.assertEqual(float(mdns_row["zero_payload_flow"]), 0.0)
            self.assertEqual(float(mdns_row["src_win_flow_count_10s"]), 1.0)
            self.assertEqual(float(mdns_row["src_win_syn_only_count_10s"]), 0.0)

    def test_unsupported_protocol_coverage_reported_cleanly_in_extractor_and_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = "11111111-2222-3333-4444-555555555555.pcap"
            capture_path = root / key
            pkts = [
                Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S"),
                Ether() / IP(src="10.0.0.1", dst="224.0.0.251") / UDP(sport=5353, dport=5353) / Raw(load=b"m"),
                Ether() / ARP(psrc="10.0.0.1", pdst="10.0.0.2"),
                Ether() / IPv6(src="::1", dst="::1") / TCP(sport=1234, dport=80, flags="S"),
                Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(),
            ]
            for i, pkt in enumerate(pkts):
                pkt.time = 1_700_000_000.0 + i * 0.01
            wrpcap(str(capture_path), pkts)

            res = extract_flows_from_capture(capture_path, feature_profile="witness_v1_2")
            self.assertEqual(res.packet_count, 5)
            self.assertEqual(res.ip_transport_packet_count, 2)
            self.assertEqual(res.flow_count, 2)
            self.assertIsNotNone(res.coverage)
            assert res.coverage is not None
            self.assertTrue(res.coverage["unsupported_traffic_present"])
            self.assertEqual(res.coverage["skipped_packets"], 3)
            self.assertEqual(
                res.coverage["skipped_by_protocol"],
                {"IPv6": 1, "ARP": 1, "ICMP": 1, "IGMP": 0, "OTHER": 0},
            )

            # Capture with ONLY unsupported frames fails gracefully with skipped summary detail
            only_arp = root / "only_arp.pcap"
            wrpcap(str(only_arp), [Ether() / ARP(psrc="10.0.0.1", pdst="10.0.0.2")])
            with self.assertRaises(FlowExtractionError) as ctx_empty:
                extract_flows_from_capture(only_arp, require_non_empty=True, feature_profile="witness_v1_2")
            self.assertEqual(ctx_empty.exception.code, "NO_FLOWS_EXTRACTED")
            self.assertIn("ARP", ctx_empty.exception.message)

    def test_calibrator_integrity_verified_and_applied_consistently_in_predictor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            feats = ("Flow Duration", "Total Fwd Packet", "tcp_syn_only")
            X = pd.DataFrame(
                [
                    [10000.0, 10.0, 0.0],
                    [12000.0, 8.0, 0.0],
                    [15000.0, 12.0, 0.0],
                    [0.0, 1.0, 1.0],
                    [0.0, 1.0, 1.0],
                    [10.0, 1.0, 1.0],
                ],
                columns=feats,
            )
            y = ["BENIGN", "BENIGN", "BENIGN", "ATTACK", "ATTACK", "ATTACK"]
            model = CatBoostClassifier(iterations=25, depth=3, verbose=False, random_seed=42, allow_writing_files=False)
            model.fit(X, y)
            model_path = directory / "v1_2_test.cbm"
            model.save_model(str(model_path))

            raw_probs = np.asarray(model.predict_proba(X), dtype=np.float64)
            classes = [str(c) for c in model.classes_]
            atk_idx = classes.index("ATTACK")
            y_bin = np.asarray([0, 0, 0, 1, 1, 1], dtype=np.int32)
            calibrator = ProbabilityCalibrator.fit(raw_probs[:, atk_idx], y_bin, method="platt")
            cal_path = directory / "v1_2_test-calibrator.joblib"
            joblib.dump(calibrator, cal_path)

            manifest = {
                "model_version": "WITNESS-Test-v1.2.0",
                "algorithm": "CATBOOST",
                "artifact_path": model_path.name,
                "artifact_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
                "feature_schema": list(feats),
                "feature_schema_version": FEATURE_SCHEMA_VERSION_V1_2,
                "benign_labels": ["BENIGN"],
                "label_mapping": {"BENIGN": "BENIGN", "ATTACK": "MALICIOUS"},
                "decision_threshold": 0.5,
                "target_mode": "binary",
                "calibration_method": "platt",
                "calibration_artifact_path": cal_path.name,
                "calibration_sha256": hashlib.sha256(cal_path.read_bytes()).hexdigest(),
            }
            manifest_path = directory / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

            predictor = CatBoostPredictor()
            predictor.load_from_manifest(
                manifest_path,
                trusted_dir=directory,
                expected_model_version="WITNESS-Test-v1.2.0",
                expected_manifest_sha256=manifest_sha,
            )
            obs = [
                ObservationInput("o0", 0, dict(zip(feats, X.iloc[0].tolist()))),
                ObservationInput("o1", 1, dict(zip(feats, X.iloc[3].tolist()))),
            ]
            batch = predictor.predict_observations(obs)
            expected_cal = calibrator.calibrate_proba_matrix(raw_probs[[0, 3]], classes)
            self.assertAlmostEqual(batch.predictions[0].malicious_probability, float(expected_cal[0, atk_idx]), places=6)
            self.assertAlmostEqual(batch.predictions[1].malicious_probability, float(expected_cal[1, atk_idx]), places=6)
            self.assertEqual(batch.predictions[0].canonical_label, "BENIGN")
            self.assertEqual(batch.predictions[1].canonical_label, "MALICIOUS")

            lime_service = LimeExplanationService(
                predictor,
                X,
                reference_id="synthetic-calibration-reference",
                reference_model_version="WITNESS-Test-v1.2.0",
            )
            for observation, prediction in zip(obs, batch.predictions, strict=True):
                explanation = lime_service.explain_observation(
                    observation,
                    expected_model_version=batch.model_version,
                    explained_class=prediction.predicted_class,
                    num_samples=256,
                )
                self.assertAlmostEqual(explanation.model_probability, prediction.confidence, places=6)

            # Tampering with calibrator bytes must fail SHA-256 verification before loading
            cal_path.write_bytes(b"corrupted-bytes")
            with self.assertRaises(ClassificationError) as ctx_tamper:
                predictor.load_from_manifest(
                    manifest_path,
                    trusted_dir=directory,
                    expected_model_version="WITNESS-Test-v1.2.0",
                    expected_manifest_sha256=manifest_sha,
                )
            self.assertEqual(ctx_tamper.exception.code, "ARTIFACT_INTEGRITY_ERROR")


if __name__ == "__main__":
    unittest.main()
