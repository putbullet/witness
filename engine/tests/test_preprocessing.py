"""Unit tests for schema-validated flow preprocessing (WIT-9)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import joblib
import numpy as np
import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter
from sklearn.impute import SimpleImputer

from app.services.preprocessing import (
    FeatureSchemaContract,
    FlowPreprocessor,
    PreprocessingError,
    prepare_capture_flows,
)
from app.services.schemas import (
    CICFLOWMETER_0_5_0_FEATURE_COLUMNS,
    CIC_UNSW_NB15_FEATURE_COLUMNS,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
FIXTURE_CSV = FIXTURES_DIR / "synthetic_flows_valid.csv"
MISSING_VALUES_FIXTURE_CSV = FIXTURES_DIR / "synthetic_flows_missing_values.csv"
INCOMPATIBLE_COLUMNS_FIXTURE_CSV = FIXTURES_DIR / "synthetic_flows_incompatible_columns.csv"
FEATURE_COLUMNS = (
    "flow_duration",
    "tot_fwd_pkts",
    "tot_bwd_pkts",
    "flow_byts_s",
    "flow_pkts_s",
)


class PreprocessingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = FeatureSchemaContract(
            schema_version="synthetic-test-v1",
            feature_columns=FEATURE_COLUMNS,
        )
        self.preprocessor = FlowPreprocessor(self.contract)

    def test_reference_fixture_produces_reproducible_output_and_metadata(self) -> None:
        first = self.preprocessor.prepare_from_csv(FIXTURE_CSV, expected_flow_count=3)
        second = self.preprocessor.prepare_from_csv(FIXTURE_CSV, expected_flow_count=3)

        pd.testing.assert_frame_equal(first.features, second.features)
        self.assertEqual(list(first.features.columns), list(FEATURE_COLUMNS))
        self.assertEqual(first.input_observation_count, 3)
        self.assertEqual(first.output_observation_count, 3)
        self.assertEqual([o.observation_id for o in first.observations], ["flow-000000", "flow-000001", "flow-000002"])
        self.assertEqual(first.observations[0].source_ip, "192.0.2.10")
        self.assertEqual(first.observations[0].destination_port, 443)
        self.assertEqual(first.observations[2].protocol_number, 17)
        self.assertEqual(first.applied_operations, ())

    def test_missing_values_fixture_is_rejected(self) -> None:
        with self.assertRaises(PreprocessingError) as exc:
            self.preprocessor.prepare_from_csv(MISSING_VALUES_FIXTURE_CSV)
        self.assertEqual(exc.exception.code, "MISSING_VALUES")

    def test_incompatible_columns_fixture_is_rejected(self) -> None:
        with self.assertRaises(PreprocessingError) as exc:
            self.preprocessor.prepare_from_csv(INCOMPATIBLE_COLUMNS_FIXTURE_CSV)
        self.assertEqual(exc.exception.code, "SCHEMA_MISSING_COLUMNS")

    def test_reordering_is_recorded_or_rejected_under_strict_mode(self) -> None:
        df = pd.read_csv(FIXTURE_CSV)
        reversed_cols = list(df.columns[:6]) + list(reversed(FEATURE_COLUMNS))
        reordered_df = df[reversed_cols]

        prepared = self.preprocessor.prepare_dataframe(reordered_df)
        self.assertEqual(list(prepared.features.columns), list(FEATURE_COLUMNS))
        self.assertIn("explicit_column_reorder", prepared.applied_operations)

        strict_contract = FeatureSchemaContract(
            schema_version="strict-v1",
            feature_columns=FEATURE_COLUMNS,
            strict_column_order=True,
        )
        with self.assertRaises(PreprocessingError) as exc:
            FlowPreprocessor(strict_contract).prepare_dataframe(reordered_df)
        self.assertEqual(exc.exception.code, "SCHEMA_INVALID_ORDER")

    def test_rejects_missing_and_unexpected_columns(self) -> None:
        df = pd.read_csv(FIXTURE_CSV)

        with self.assertRaises(PreprocessingError) as missing_exc:
            self.preprocessor.prepare_dataframe(df.drop(columns=["flow_pkts_s"]))
        self.assertEqual(missing_exc.exception.code, "SCHEMA_MISSING_COLUMNS")

        extra_df = df.copy()
        extra_df["unexpected_extra"] = 1.0
        with self.assertRaises(PreprocessingError) as extra_exc:
            self.preprocessor.prepare_dataframe(extra_df)
        self.assertEqual(extra_exc.exception.code, "SCHEMA_UNEXPECTED_COLUMNS")

    def test_rejects_wrong_types_nan_inf_and_count_mismatch(self) -> None:
        df = pd.read_csv(FIXTURE_CSV)

        bad_type_df = df.copy()
        bad_type_df["flow_duration"] = ["bad", "1.0", "2.0"]
        with self.assertRaises(PreprocessingError) as type_exc:
            self.preprocessor.prepare_dataframe(bad_type_df)
        self.assertEqual(type_exc.exception.code, "SCHEMA_TYPE_ERROR")

        nan_df = df.copy()
        nan_df.loc[1, "flow_byts_s"] = np.nan
        with self.assertRaises(PreprocessingError) as nan_exc:
            self.preprocessor.prepare_dataframe(nan_df)
        self.assertEqual(nan_exc.exception.code, "MISSING_VALUES")

        inf_df = df.copy()
        inf_df.loc[0, "flow_pkts_s"] = np.inf
        with self.assertRaises(PreprocessingError) as inf_exc:
            self.preprocessor.prepare_dataframe(inf_df)
        self.assertEqual(inf_exc.exception.code, "NON_FINITE_VALUES")

        with self.assertRaises(PreprocessingError) as count_exc:
            self.preprocessor.prepare_dataframe(df, expected_flow_count=4)
        self.assertEqual(count_exc.exception.code, "COUNT_MISMATCH")

    def test_fitted_artifact_is_verified_by_sha256_and_never_fit_during_inference(self) -> None:
        df = pd.read_csv(FIXTURE_CSV)
        imputer = SimpleImputer(strategy="median").fit(df[list(FEATURE_COLUMNS)])

        with tempfile.TemporaryDirectory() as tmp:
            artifact_path = Path(tmp) / "imputer.joblib"
            joblib.dump(imputer, artifact_path)
            digest = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

            impute_contract = FeatureSchemaContract(
                schema_version="impute-v1",
                feature_columns=FEATURE_COLUMNS,
                non_finite_policy="IMPUTE_WITH_ARTIFACT",
            )

            with self.assertRaises(PreprocessingError) as bad_hash:
                FlowPreprocessor.from_artifact_file(
                    impute_contract, artifact_path, expected_sha256="0" * 64
                )
            self.assertEqual(bad_hash.exception.code, "ARTIFACT_INTEGRITY_ERROR")

            loaded = FlowPreprocessor.from_artifact_file(
                impute_contract, artifact_path, expected_sha256=digest
            )
            dirty_df = df.copy()
            dirty_df.loc[0, "flow_byts_s"] = np.inf
            prepared = loaded.prepare_dataframe(dirty_df)

            self.assertEqual(prepared.output_observation_count, 3)
            self.assertTrue(np.isfinite(prepared.features.to_numpy()).all())
            self.assertIn("replace_inf_with_nan_for_fitted_imputer", prepared.applied_operations)
            self.assertIn("apply_fitted_transformer_artifact", prepared.applied_operations)

    def test_schema_contract_json_roundtrip_and_custom_observation_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            contract = FeatureSchemaContract(
                schema_version="roundtrip-v1",
                feature_columns=FEATURE_COLUMNS,
                observation_id_column="obs_key",
                strict_column_order=True,
            )
            contract_path = Path(tmp) / "contract.json"
            contract_path.write_text(json.dumps(contract.to_dict()), encoding="utf-8")
            reloaded = FeatureSchemaContract.from_json_file(contract_path)
            self.assertEqual(reloaded, contract)
            self.assertEqual(reloaded.contract_sha256(), contract.contract_sha256())

            df = pd.read_csv(FIXTURE_CSV)
            df["obs_key"] = ["custom-a", "custom-b", "custom-c"]
            prepared = FlowPreprocessor(reloaded).prepare_dataframe(df)
            self.assertEqual([o.observation_id for o in prepared.observations], ["custom-a", "custom-b", "custom-c"])
            self.assertEqual([o.flow_index for o in prepared.observations], [0, 1, 2])

    def test_rejects_cross_schema_cic_unsw_vs_cicflowmeter_without_silent_mapping(self) -> None:
        unsw_contract = FeatureSchemaContract(
            schema_version="candidate-cic-unsw-nb15",
            feature_columns=CIC_UNSW_NB15_FEATURE_COLUMNS,
        )
        cfm_row = {col: 1.0 for col in CICFLOWMETER_0_5_0_FEATURE_COLUMNS}
        cfm_df = pd.DataFrame([cfm_row])
        with self.assertRaises(PreprocessingError) as exc:
            FlowPreprocessor(unsw_contract).prepare_dataframe(cfm_df)
        self.assertEqual(exc.exception.code, "SCHEMA_MISSING_COLUMNS")

    def test_prepare_capture_flows_end_to_end_with_cicflowmeter_0_5_0_schema(self) -> None:
        key = "12345678-1234-1234-1234-123456789abc.pcap"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_path = root / key
            with PcapWriter(str(pcap_path), sync=True) as writer:
                for idx, ts in enumerate([1700000000.0, 1700000000.2]):
                    pkt = (
                        Ether()
                        / IP(src="192.0.2.10", dst="198.51.100.20")
                        / TCP(sport=51000, dport=443, flags="PA")
                        / Raw(load=b"abc")
                    )
                    pkt.time = ts
                    writer.write(pkt)

            digest = hashlib.sha256(pcap_path.read_bytes()).hexdigest()
            contract = FeatureSchemaContract(
                schema_version="candidate-cfm-0.5.0",
                feature_columns=CICFLOWMETER_0_5_0_FEATURE_COLUMNS,
            )
            prepared = prepare_capture_flows(
                root,
                key,
                pcap_path.stat().st_size,
                digest,
                FlowPreprocessor(contract),
                timeout_seconds=30.0,
            )
            self.assertEqual(prepared.input_observation_count, 1)
            self.assertEqual(prepared.output_observation_count, 1)
            self.assertEqual(list(prepared.features.columns), list(CICFLOWMETER_0_5_0_FEATURE_COLUMNS))
            self.assertEqual(prepared.observations[0].source_ip, "192.0.2.10")
            self.assertEqual(prepared.observations[0].destination_port, 443)


if __name__ == "__main__":
    unittest.main()
