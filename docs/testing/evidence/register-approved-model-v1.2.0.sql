-- Additive approved v1.2.0 registration; preserves existing records.
BEGIN;

INSERT INTO model_versions (
    id, version, algorithm, artifact_key, artifact_sha256,
    extractor_name, extractor_version, extractor_config, feature_schema,
    preprocessing_version, preprocessing_sha256,
    training_dataset, training_dataset_version,
    decision_threshold, active, created_at
) VALUES (
    '1b1ba02e-a508-5a93-a034-035c9e9e0956'::uuid,
    'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
    'CATBOOST',
    'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm',
    '12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221',
    'cicflowmeter',
    '0.5.0',
    '{"profile": "witness_v1_2", "timing_units": "microseconds", "packet_length": "l4_payload_bytes", "header_length": "l4_transport_bytes", "target_mode": "binary", "feature_schema_version": "witness-scan-no-win-58-v1", "calibration_method": "none"}'::jsonb,
    '{"fields": ["Flow Duration", "Total Fwd Packet", "Total Bwd packets", "Total Length of Fwd Packet", "Total Length of Bwd Packet", "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd Packets/s", "Bwd Packets/s", "Packet Length Min", "Packet Length Max", "Packet Length Mean", "Packet Length Std", "Packet Length Variance", "Down/Up Ratio", "Average Packet Size", "Fwd Segment Size Avg", "Bwd Segment Size Avg", "Fwd Act Data Pkts", "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min", "is_single_packet", "has_bwd_response", "bwd_fwd_pkt_ratio", "zero_payload_flow", "is_tcp", "tcp_syn_only", "tcp_has_rst", "tcp_has_fin", "tcp_syn_ack_ratio"], "benign_labels": ["BENIGN"], "label_mapping": {"BENIGN": "BENIGN", "ATTACK": "MALICIOUS"}}'::jsonb,
    'median-imputer-v1',
    '29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a',
    'WITNESS Multi-Source Disjoint PCAP Corpus (IoT-23, CTU-13, CTU-Normal, USTC-TFC2016, Wireshark Discovery, NMap Captures)',
    '1.2.0',
    0.54,
    true,
    NOW()
)
ON CONFLICT (version) DO NOTHING;


INSERT INTO model_evaluations (
    id, model_version_id, dataset_name, dataset_version, split_strategy,
    protocol, decision_threshold,
    true_positive, true_negative, false_positive, false_negative,
    roc_auc, pr_auc, evaluated_at
) VALUES (
    '58e73b7c-7ed6-5dd4-acee-fc7d79d3158d'::uuid,
    (SELECT id FROM model_versions WHERE version = 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0'),
    'WITNESS Multi-Source Disjoint PCAP Corpus (IoT-23, CTU-13, CTU-Normal, USTC-TFC2016, Wireshark Discovery, NMap Captures)',
    '1.2.0',
    'group_shuffle_split(group_id)',
    '{"random_seed": 30, "train_rows": 87042, "validation_rows": 40338, "test_rows": 28823, "excluded_conflicting_groups": 0, "excluded_conflicting_rows": 0, "group_column": "group_id", "preprocessing_sha256": "29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a", "calibration_method": "none", "calibration_sha256": null, "calibration_metrics": {"method": "none", "validation_uncalibrated": {"brier_score": 0.161394, "ece": 0.205081}, "validation_calibrated": {"brier_score": 0.161394, "ece": 0.205081}, "test_uncalibrated": {"brier_score": 0.149246, "ece": 0.199209}, "test_calibrated": {"brier_score": 0.149246, "ece": 0.199209}}, "training_duration_seconds": 7.84, "best_iteration": 400, "artifact_size_bytes": 457104, "partition": "test"}'::jsonb,
    0.54,
    21314,
    3096,
    15,
    4398,
    0.9232242212379663,
    0.9905989444512383,
    '2026-12-17T04:07:00.072506+00:00'::timestamptz
) ON CONFLICT (id) DO NOTHING;
COMMIT;
