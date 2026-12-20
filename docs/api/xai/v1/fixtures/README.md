# Synthetic XAI contract fixtures — version 1.0.0

**SYNTHETIC_FIXTURE_ONLY — NOT PRODUCTION MODEL OUTPUTS.** Every JSON file in this
directory belongs to the synthetic suite described by [index.json](index.json).
IDs, versions, digests, classes, feature values, timings and explanations are
invented. The two-feature toy schema is separate from the WIT-57 58-feature
reference suite and the delivered CatBoost artifact.

`shap-success.json` and `lime-success.json` are method-specific individual
examples; `global-importance.json` is an aggregate data contract with no endpoint.
`public-request.json` and `internal-request.json` show the browser and trusted
backend boundaries. Remaining files show public/internal errors, including
internal detail-array validation and detail-string authentication/configuration.

`inconsistent-engine-payload.json` is valid JSON and structurally valid SHAP but
deliberately fails additivity. It must be rejected as an invalid upstream response.
Do not show its numbers as an explanation. Use these exact shared files in future
Java, Python and React integration tests rather than independently copied values.

Run `node scripts/validate_xai_contract.cjs` from the repository root with existing
frontend dependencies installed. Do not register the toy model in PostgreSQL,
send these vectors to the live model, or treat a successful fixture check as
an evaluated model's scientific validation.

WIT-59's [shared contract cases](../contract-test-cases.json) apply deterministic
mutations to these fixtures. The Node validator, Spring `ExplanationContractTests`,
React `explanationService.test.js`, and Python `test_xai_contract_cases.py` run
the same structural cases in CI without a model. Spring also compares its generated
public OpenAPI operation with the versioned contract. Python uses the pinned
`jsonschema` dependency already included in the engine lockfile.
