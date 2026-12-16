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


if __name__ == "__main__":
    unittest.main()
