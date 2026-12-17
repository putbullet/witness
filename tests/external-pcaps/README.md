# External PCAP Validation Corpus (`tests/external-pcaps/`)

Raw external `.pcap` and raw label log files in this directory are excluded from Git via `.gitignore` (see [manifest.json](./manifest.json) for full inventory, exact download URLs, SHA-256 checksums, sizes, licenses, and ground-truth granularity).

## Reproduction

To re-download and verify all 20 external PCAP captures across all 4 independent datasets (`CTU-IDSEVAL-6`, `IoT-23`, `CTU-13 / CTU-Normal`, `USTC-TFC2016`):

```bash
python tests/external_validation/download_external_pcaps.py
```

To run the automated external validation tests:

```bash
PYTHONPATH=.;engine python -m unittest tests.external_validation.test_external_validation_suite -v
```
