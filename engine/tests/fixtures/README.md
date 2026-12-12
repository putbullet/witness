# Synthetic CSV fixtures

These small fixtures use only invented flow values and documentation-range IP addresses. They contain no captured traffic or personal data. Keep them deterministic and suitable for tests only.

- `synthetic_flows_valid.csv` contains three nominal rows matching the current feature schema.
- `synthetic_flows_missing_values.csv` has one intentionally blank `flow_duration` value.
- `synthetic_flows_incompatible_columns.csv` uses `flow_bytes_per_second` where the current schema expects `flow_byts_s`, to exercise schema mismatch handling.

The current preprocessing contract is defined in `engine/tests/test_preprocessing.py`. These fixtures do not establish or imply approval of a training dataset or production feature schema.
