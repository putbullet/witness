import csv
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from app.services.cic_unsw_extractor import extract_cic_unsw_to_csv
from app.services.predictor import CatBoostPredictor, ModelManifest, ObservationInput
from app.services.preprocessing import FeatureSchemaContract, FlowPreprocessor, PreprocessingError
from app.services.schemas import (
    CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS,
    CIC_UNSW_NB15_FEATURE_COLUMNS,
    CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS,
)


class FakeMulticlassCatBoost:
    def __init__(self, probs: np.ndarray, classes: list[str]) -> None:
        self._probs = probs
        self.classes_ = classes

    def predict_proba(self, matrix: np.ndarray) -> np.ndarray:
        return self._probs[: len(matrix)]


class ExternalGeneralizationRegressionTests(unittest.TestCase):
    def test_flow_expires_120s_from_start_time_even_with_active_packets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "long_flow.pcap"
            base_ts = 1_700_000_000.0
            packets = []
            for offset_sec in (0.0, 50.0, 100.0, 130.0):
                pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=443, flags="A")
                pkt.time = base_ts + offset_sec
                packets.append(pkt)
            wrpcap(str(pcap_path), packets)

            csv_path = Path(tmp) / "flows.csv"
            extract_cic_unsw_to_csv(pcap_path, csv_path)
            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                records = list(csv.DictReader(handle))

            self.assertEqual(len(records), 2)
            self.assertAlmostEqual(float(records[0]["Flow Duration"]), 100_000_000.0, places=1)
            self.assertEqual(float(records[0]["Total Fwd Packet"]), 3.0)
            self.assertAlmostEqual(float(records[1]["Flow Duration"]), 0.0, places=1)
            self.assertEqual(float(records[1]["Total Fwd Packet"]), 1.0)

    def test_multiclass_threshold_override_assigns_top_attack_class_never_benign(self) -> None:
        feature_order = tuple(CIC_UNSW_NB15_FEATURE_COLUMNS)

        def make_predictor(threshold: float, probs: np.ndarray) -> CatBoostPredictor:
            classes = ["Benign", "DoS", "Reconnaissance"]
            predictor = CatBoostPredictor()
            predictor._manifest = ModelManifest(
                model_version="WITNESS-Test-v1.0.0",
                algorithm="CATBOOST",
                artifact_path=Path("model.cbm"),
                artifact_sha256="0" * 64,
                feature_schema=feature_order,
                benign_labels=("Benign",),
                label_mapping={"Benign": "BENIGN", "DoS": "DoS", "Reconnaissance": "Reconnaissance"},
                decision_threshold=threshold,
            )
            predictor._model = FakeMulticlassCatBoost(probs=probs, classes=classes)
            predictor._classes = classes
            return predictor

        obs = [
            ObservationInput(
                observation_id="obs-1",
                flow_index=0,
                features={col: 0.0 for col in feature_order},
            )
        ]

        # Benign wins argmax (0.45), but combined malicious mass (0.55) exceeds threshold 0.50
        pred_low_thresh = make_predictor(0.50, np.array([[0.45, 0.20, 0.35]], dtype=np.float64))
        res = pred_low_thresh.predict_observations(obs)
        self.assertEqual(res.predictions[0].canonical_label, "MALICIOUS")
        self.assertEqual(res.predictions[0].predicted_class, "Reconnaissance")
        self.assertAlmostEqual(res.predictions[0].confidence, 0.55, places=6)

        # DoS wins argmax (0.40), but malicious mass (0.65) stays below raised threshold 0.75
        pred_high_thresh = make_predictor(0.75, np.array([[0.35, 0.40, 0.25]], dtype=np.float64))
        res2 = pred_high_thresh.predict_observations(obs)
        self.assertEqual(res2.predictions[0].canonical_label, "BENIGN")
        self.assertEqual(res2.predictions[0].predicted_class, "BENIGN")
        self.assertAlmostEqual(res2.predictions[0].confidence, 0.35, places=6)

    def test_53_feature_contract_ignores_explicitly_excluded_columns_and_rejects_unknowns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "sample.pcap"
            pkt1 = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="S")
            pkt1.time = 1_700_000_000.0
            wrpcap(str(pcap_path), [pkt1])
            csv_path = Path(tmp) / "flows.csv"
            extract_cic_unsw_to_csv(pcap_path, csv_path)

            contract = FeatureSchemaContract(
                schema_version="WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0",
                feature_columns=CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS,
                excluded_columns=CIC_UNSW_NB15_DEBIAS_EXCLUDED_COLUMNS,
            )
            preprocessor = FlowPreprocessor(contract)
            prepared = preprocessor.prepare_from_csv(csv_path)
            self.assertEqual(prepared.features.shape, (1, 53))
            self.assertEqual(tuple(prepared.features.columns), CIC_UNSW_NB15_INVARIANT_53_FEATURE_COLUMNS)

            # Arbitrary unmapped column must still fail schema validation
            bad_df = pd.read_csv(csv_path)
            bad_df["unexpected_col"] = 1.0
            with self.assertRaises(PreprocessingError) as ctx:
                preprocessor.prepare_dataframe(bad_df)
            self.assertEqual(ctx.exception.code, "SCHEMA_UNEXPECTED_COLUMNS")

    def test_shap_explainer_orients_binary_attack_benign_polarity_correctly(self) -> None:
        from catboost import CatBoostClassifier
        from app.services.explainer import ShapTreeExplainerService

        X = pd.DataFrame(
            [
                [10.0, 2.0, 0.0],
                [12.0, 3.0, 0.0],
                [11.0, 2.0, 1.0],
                [0.1, 50.0, 900.0],
                [0.2, 55.0, 950.0],
                [0.15, 52.0, 920.0],
            ],
            columns=["dur", "pkts", "rate"],
        )
        # Lexicographical order produces classes_ == ['ATTACK', 'BENIGN']
        y = ["BENIGN", "BENIGN", "BENIGN", "ATTACK", "ATTACK", "ATTACK"]
        model = CatBoostClassifier(
            iterations=30, depth=3, verbose=0, random_seed=42, allow_writing_files=False
        )
        model.fit(X, y)
        self.assertEqual(list(model.classes_), ["ATTACK", "BENIGN"])

        explainer = ShapTreeExplainerService(model, ("dur", "pkts", "rate"))
        atk_sample = pd.DataFrame([[0.12, 53.0, 930.0]], columns=["dur", "pkts", "rate"])
        p_atk = float(model.predict_proba(atk_sample)[0, 0])
        p_ben = float(model.predict_proba(atk_sample)[0, 1])

        mal_exp = explainer.explain_row(atk_sample, row_index=0, explained_label="MALICIOUS")
        sig_mal = 1.0 / (1.0 + np.exp(-mal_exp.model_output))
        self.assertAlmostEqual(sig_mal, p_atk, places=5)
        self.assertAlmostEqual(mal_exp.base_value + sum(mal_exp.contributions.values()), mal_exp.model_output, places=5)

        ben_exp = explainer.explain_row(atk_sample, row_index=0, explained_label="BENIGN")
        sig_ben = 1.0 / (1.0 + np.exp(-ben_exp.model_output))
        self.assertAlmostEqual(sig_ben, p_ben, places=5)
        self.assertAlmostEqual(mal_exp.model_output, -ben_exp.model_output, places=5)

    def test_single_packet_syn_probes_produce_exact_1to1_finite_flows_and_threshold_confidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "syn_scan.pcap"
            base_ts = 1_700_000_000.0
            packets = []
            for idx, dport in enumerate((22, 80, 443, 8080)):
                pkt = Ether() / IP(src="147.32.80.37", dst="147.32.83.161") / TCP(sport=58777, dport=dport, flags="S")
                pkt.time = base_ts + idx * 0.01
                packets.append(pkt)
            wrpcap(str(pcap_path), packets)

            csv_path = Path(tmp) / "flows.csv"
            summary = extract_cic_unsw_to_csv(pcap_path, csv_path)
            self.assertEqual(summary["packet_count"], 4)
            self.assertEqual(summary["flow_count"], 4)
            df = pd.read_csv(csv_path)
            self.assertEqual(len(df), 4)
            self.assertTrue((df["Flow Duration"] == 0).all())
            self.assertTrue((df["Total Fwd Packet"] == 1).all())
            self.assertTrue((df["Total Bwd packets"] == 0).all())
            self.assertTrue((df["Flow Bytes/s"] == 0.0).all())
            self.assertTrue((df["Flow Packets/s"] == 0.0).all())

            # Relative capture path must also work cleanly despite worker subprocess cwd
            from app.services.flow_extractor import extract_flows_from_capture
            import os

            old_cwd = Path.cwd()
            try:
                os.chdir(tmp)
                rel_res = extract_flows_from_capture(Path("syn_scan.pcap"), feature_profile="cic_unsw_nb15")
                self.assertEqual(rel_res.flow_count, 4)
            finally:
                os.chdir(old_cwd)

    def test_corpus_harmonization_normalizes_zero_duration_rates_and_subsecond_subflows(self) -> None:
        from training.prepare_multidataset_corpus import harmonize_subflow_to_v4, normalize_zero_duration_rates

        df = pd.DataFrame([
            {
                "Flow Duration": 0.0,
                "Flow Bytes/s": np.inf,
                "Flow Packets/s": np.nan,
                "Fwd Packets/s": np.inf,
                "Bwd Packets/s": 0.0,
                "Subflow Fwd Packets": 1.0,
                "Subflow Fwd Bytes": 60.0,
                "Subflow Bwd Packets": 0.0,
                "Subflow Bwd Bytes": 0.0,
            },
            {
                "Flow Duration": 2_500_000.0,
                "Flow Bytes/s": 100.0,
                "Flow Packets/s": 2.0,
                "Fwd Packets/s": 1.0,
                "Bwd Packets/s": 1.0,
                "Subflow Fwd Packets": 3.0,
                "Subflow Fwd Bytes": 150.0,
                "Subflow Bwd Packets": 2.0,
                "Subflow Bwd Bytes": 120.0,
            },
        ])
        out = harmonize_subflow_to_v4(normalize_zero_duration_rates(df))
        self.assertEqual(out.loc[0, "Flow Bytes/s"], 0.0)
        self.assertEqual(out.loc[0, "Flow Packets/s"], 0.0)
        self.assertEqual(out.loc[0, "Fwd Packets/s"], 0.0)
        self.assertEqual(out.loc[0, "Subflow Fwd Packets"], 0.0)
        self.assertEqual(out.loc[0, "Subflow Fwd Bytes"], 0.0)
        # Flows >= 1s remain untouched by sub-second Subflow normalization
        self.assertEqual(out.loc[1, "Subflow Fwd Packets"], 3.0)
        self.assertEqual(out.loc[1, "Subflow Fwd Bytes"], 150.0)


if __name__ == "__main__":
    unittest.main()
