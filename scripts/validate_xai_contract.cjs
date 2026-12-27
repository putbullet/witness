/* Contract-only validation using the already installed frontend Ajv. */
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const Ajv = require('../frontend/node_modules/ajv');
const root = path.resolve(__dirname, '../docs/api/xai/v1');
const read = (name) => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'));
const schemas = read('schemas.json');
const ajv = new Ajv({ allErrors: true, strictNumbers: true, schemaId: 'auto' });
assert(ajv.validateSchema(schemas), JSON.stringify(ajv.errors));
const validators = Object.fromEntries(Object.keys(schemas.definitions).map((name) =>
  [name, ajv.compile({ ...schemas, $ref: `#/definitions/${name}` })]));
function walk(value, visit) {
  if (!value || typeof value !== 'object') return;
  visit(value);
  Object.values(value).forEach((child) => walk(child, visit));
}
let operations = 0;
const documents = {};
for (const name of ['public.openapi.json', 'internal.openapi.json']) {
  const doc = read(name);
  documents[name] = doc;
  assert.equal(doc.openapi, '3.1.0');
  assert.equal(doc.info.version, '1.0.0');
  walk(doc, (item) => {
    if (item.$ref) {
      assert(item.$ref.startsWith('./schemas.json#/definitions/'));
      assert(validators[item.$ref.split('/').at(-1)]);
    }
  });
  for (const [route, methods] of Object.entries(doc.paths)) {
    assert(route.startsWith('/'));
    for (const [method, operation] of Object.entries(methods)) {
      operations++;
      assert(operation.operationId && operation.security && operation.responses['200']);
      if (method === 'post') assert(operation.requestBody.required);
      else assert.equal(method, 'get');
      for (const requirement of operation.security) {
        for (const scheme of Object.keys(requirement)) assert(doc.components.securitySchemes[scheme]);
      }
      for (const parameter of (operation.parameters || []).filter((v) => v.in === 'path')) {
        assert(parameter.required && route.includes(`{${parameter.name}}`));
      }
      for (const response of Object.values(operation.responses)) assert(response.description);
    }
  }
}
const internalDocument = documents['internal.openapi.json'];
assert(!/PROPOSED|NOT IMPLEMENTED/.test(internalDocument.info.title + internalDocument.info.description));
const featuresOperation = internalDocument.paths['/internal/explanations/features-artifact'].post;
assert.equal(featuresOperation.security[0].InternalBearer.length, 0);
assert.equal(featuresOperation.requestBody.content['application/json'].schema.$ref,
  './schemas.json#/definitions/FeaturesArtifactRequest');
assert.equal(featuresOperation.responses['200'].content['application/json'].schema.$ref,
  './schemas.json#/definitions/FeaturesArtifactResponse');
const globalInternalOperation = internalDocument.paths['/internal/explanations/global'].post;
assert.equal(globalInternalOperation.security[0].InternalBearer.length, 0);
assert.equal(globalInternalOperation.requestBody.content['application/json'].schema.$ref,
  './schemas.json#/definitions/GlobalInternalRequest');
assert.equal(globalInternalOperation.responses['200'].content['application/json'].schema.$ref,
  './schemas.json#/definitions/GlobalImportance');
const featuresRequest = {
  analysisId: '11111111-1111-4111-8111-111111111111',
  modelVersionId: '22222222-2222-4222-8222-222222222222',
  modelVersion: 'approved-model-v1',
  observations: [{
    observationId: 'flow-000001',
    flowIndex: 1,
    predictionId: '42',
    predictedClass: 'ATTACK',
    canonicalLabel: 'MALICIOUS',
    maliciousProbability: 0.9,
    confidence: null,
    features: { duration: 1.25 },
  }],
};
assert(validators.FeaturesArtifactRequest(featuresRequest));
assert.equal(validators.FeaturesArtifactRequest({
  ...featuresRequest,
  observations: [{ ...featuresRequest.observations[0], predictionId: '0' }],
}), false);
assert(validators.FeaturesArtifactResponse({
  retained: false, storageKey: null, sizeBytes: null, sha256: null, reason: 'XAI_UNCONFIGURED',
}));
assert(validators.FeaturesArtifactResponse({
  retained: true, storageKey: 'analysis/features.json', sizeBytes: 12, sha256: 'a'.repeat(64), reason: null,
}));
const globalRequest = {
  contractVersion: '1.0.0',
  analysisId: '11111111-1111-4111-8111-111111111111',
  modelVersionId: '22222222-2222-4222-8222-222222222222',
  modelVersion: 'approved-model-v1',
  featureSchemaVersion: 'schema-v1',
  method: 'SHAP',
  scope: 'ALL_FLOWS',
  populationSize: 20,
  targetClass: 'ATTACK',
  targetClassIndex: 0,
  requestedSampleSize: 5,
  samplingStrategy: 'EVENLY_SPACED_DETERMINISTIC',
  seed: null,
  timeoutMs: 10000,
  featureCatalog: [{ name: 'duration', unit: 'microseconds' }],
  provenance: read('fixtures/internal-request.json').provenance,
  observations: [{
    observationId: 'flow-000001',
    flowIndex: 1,
    values: [1.25],
    expectedPrediction: {
      predictedClass: 'ATTACK', canonicalLabel: 'MALICIOUS',
      maliciousProbability: 0.9, confidence: 0.9,
    },
  }],
};
assert(validators.GlobalInternalRequest(globalRequest));
assert(globalRequest.observations.length <= globalRequest.requestedSampleSize);
assert(globalRequest.observations.length <= globalRequest.populationSize);
assert.equal(validators.GlobalInternalRequest({ ...globalRequest, requestedSampleSize: 501 }), false);
function semantic(v) {
  walk(v, (item) => {
    for (const value of Object.values(item)) if (typeof value === 'number') assert(Number.isFinite(value));
  });
  if (v.identity) {
    assert(BigInt(v.identity.predictionId) <= 9223372036854775807n);
    assert.equal(v.identity.targetClass, v.identity.predictedClass);
    const names = v.features.map((f) => f.name);
    assert.equal(new Set(names).size, names.length);
    if (v.shap) {
      if (v.shap.featurePerturbation === 'INTERVENTIONAL') assert(v.calculation.referenceData);
      assert.deepEqual(v.shap.contributions.map((f) => f.featureName), names);
      const residual = v.shap.modelOutput - v.shap.baseline - v.shap.contributions.reduce((n, f) => n + f.value, 0);
      const tolerance = v.shap.absoluteTolerance + v.shap.relativeTolerance * Math.abs(v.shap.modelOutput);
      assert(Math.abs(residual) <= tolerance);
      assert(Math.abs(residual - v.shap.additivityResidual) <= tolerance);
    }
    if (v.lime) {
      assert(v.calculation.referenceData);
      assert(v.lime.conditions.every((f) => names.includes(f.featureName)));
      assert.equal(new Set(v.lime.conditions.map((f) => f.featureName)).size, v.lime.conditions.length);
      assert(v.lime.conditions.length <= v.lime.numFeatures);
      assert(v.lime.numFeatures <= names.length);
    }
  }
  if (v.aggregation) {
    assert(v.sampleSize <= v.samplingDetails.populationSize);
    assert.equal(new Set(v.importance.map((f) => f.featureName)).size, v.importance.length);
  }
}
const index = read('fixtures/index.json');
assert.equal(index.provenance, 'SYNTHETIC_FIXTURE_ONLY');
assert.equal(index.isProductionModelData, false);
assert.deepEqual(fs.readdirSync(path.join(root, 'fixtures')).filter((name) => name.endsWith('.json') && name !== 'index.json').sort(), Object.keys(index.fixtures).sort());
const publicStatuses = {
  INVALID_EXPLANATION_REQUEST: 400, UNSUPPORTED_EXPLANATION_METHOD: 400,
  AUTHENTICATION_REQUIRED: 401, ACCESS_DENIED: 403, ACCOUNT_INACTIVE: 403,
  ANALYSIS_NOT_FOUND: 404, PREDICTION_NOT_FOUND: 404, RESULTS_NOT_READY: 409,
  STORED_EXPLANATION_INVALID: 409, EXPLANATION_STORAGE_UNAVAILABLE: 503,
  MODEL_VERSION_MISMATCH: 409, FEATURE_SCHEMA_INCOMPATIBLE: 409, FEATURES_UNAVAILABLE: 409,
  HISTORICAL_MODEL_UNAVAILABLE: 503, EXPLANATION_UNAVAILABLE: 503, ENGINE_UNAVAILABLE: 503,
  EXPLANATION_TIMEOUT: 504, ENGINE_INVALID_RESPONSE: 502,
  EXPLANATION_BUSY: 429, EXPLANATION_LIMIT_EXCEEDED: 413,
};
assert.deepEqual(Object.keys(publicStatuses).sort(), schemas.definitions.Error.properties.code.enum.slice().sort());
let checked = 0;
for (const [name, meta] of Object.entries(index.fixtures)) {
  const value = read(`fixtures/${name}`);
  const valid = validators[meta.schema](value);
  assert.equal(valid, meta.valid, `${name}: ${JSON.stringify(validators[meta.schema].errors)}`);
  if (meta.semanticValid === false) assert.throws(() => semantic(value));
  else semantic(value);
  assert(Buffer.byteLength(JSON.stringify(value), 'utf8') <= (meta.schema === 'PublicRequest' ? 2048 : 262144));
  if (meta.schema === 'Error') assert.equal(meta.httpStatus, publicStatuses[value.code]);
  if (meta.schema !== 'GlobalImportance') {
    const internal = name.startsWith('internal-');
    const doc = documents[internal ? 'internal.openapi.json' : 'public.openapi.json'];
    const operation = Object.values(doc.paths)[0].post;
    const content = name.endsWith('request.json') && !name.includes('invalid')
      ? operation.requestBody.content
      : operation.responses[meta.httpStatus].content;
    const specSchema = content['application/json'].schema;
    const localSchema = JSON.parse(JSON.stringify(specSchema).replaceAll('./schemas.json#', '#'));
    assert(ajv.validate({ ...schemas, ...localSchema }, value), `${name} disagrees with OpenAPI: ${JSON.stringify(ajv.errors)}`);
  }
  checked++;
}
let examples = 0;
Object.values(documents).forEach((doc) => walk(doc, (item) => {
  if (item.externalValue) {
    assert(item.externalValue.startsWith('./fixtures/'));
    assert(index.fixtures[item.externalValue.slice('./fixtures/'.length)]);
    examples++;
  }
}));
const request = read('fixtures/internal-request.json');
const success = read('fixtures/shap-success.json');
assert.deepEqual(request.identity, success.identity);
assert.deepEqual(request.features, success.features);
assert.deepEqual(request.provenance, success.provenance);
const lime = read('fixtures/lime-success.json');
assert.deepEqual(lime.identity, success.identity);
assert.deepEqual(lime.features, success.features);
assert.deepEqual(lime.provenance, success.provenance);
// Negative controls exercise actual contract boundaries, not endpoint implementations.
const copy = (v) => JSON.parse(JSON.stringify(v));
const negative = [];
let v = copy(success); v.method = 'LIME'; negative.push(v);
v = copy(success); v.shap.baseline = null; negative.push(v);
v = copy(success); v.features[0].value = Infinity; negative.push(v);
v = copy(success); v.identity.predictionId = 42; negative.push(v);
v = copy(success); v.extra = true; negative.push(v);
v = copy(success); v.calculation.referenceData = null; negative.push(v);
negative.forEach((value) => assert.equal(validators.ExplanationResponse(value), false));
assert.equal(validators.PublicRequest({ observationId: 'flow-000000', method: 'SHAP', features: [] }), false);
v = copy(success); v.shap.contributions[1].featureName = v.shap.contributions[0].featureName;
assert.throws(() => semantic(v));
v = read('fixtures/lime-success.json'); v.calculation.referenceData = null;
assert.throws(() => semantic(v));
v = copy(success); v.identity.predictionId = '9223372036854775808';
assert.throws(() => semantic(v));
v = copy(success); v.identity.targetClass = 'OTHER';
assert.throws(() => semantic(v));
v = copy(success); v.calculation.computedAt = '2026-12-19T01:00:00+01:00';
assert.equal(validators.ExplanationResponse(v), false);
assert(validators.PublicRequest({ observationId: 'x'.repeat(255), method: 'SHAP' }));
assert.equal(validators.PublicRequest({ observationId: 'x'.repeat(256), method: 'SHAP' }), false);
assert.equal(validators.PublicRequest({ observationId: ' ', method: 'SHAP' }), false);
v = copy(success); v.shap.featurePerturbation = 'TREE_PATH_DEPENDENT'; v.calculation.referenceData = null;
assert(validators.ExplanationResponse(v));
semantic(v);
const contractCases = read('contract-test-cases.json').cases;
for (const testCase of contractCases) {
  const sample = read(`fixtures/${testCase.fixture}`);
  if (testCase.path) {
    const parent = testCase.path.slice(0, -1).reduce((node, key) => node[key], sample);
    const key = testCase.path.at(-1);
    if (testCase.remove) delete parent[key];
    else parent[key] = testCase.value;
  }
  assert.equal(validators[testCase.schema](sample), testCase.valid,
    `${testCase.name}: ${JSON.stringify(validators[testCase.schema].errors)}`);
}
// Validate the real integrated model's metadata separately from invented explanation fixtures.
const profile = read('integrated-model-profile.json');
assert.equal(profile.kind, 'MODEL_COMPATIBILITY_METADATA_ONLY');
assert.equal(profile.explanationsComputed, false);
const engineRoot = path.resolve(root, '../../../../engine');
const modelRoot = path.join(engineRoot, 'training/artifacts', profile.modelVersion);
const modelFile = (name) => fs.readFileSync(path.join(modelRoot, name));
const digest = (name) => createHash('sha256').update(modelFile(name)).digest('hex');
// Git may check out JSON metadata with CRLF on Windows; the pinned values use LF.
const metadataDigest = (name) => createHash('sha256')
  .update(modelFile(name).toString('utf8').replace(/\r\n/g, '\n'))
  .digest('hex');
const manifest = JSON.parse(modelFile('manifest.json'));
const catalog = JSON.parse(modelFile('feature_catalog.json'));
const reference = JSON.parse(fs.readFileSync(path.join(engineRoot, 'tests/fixtures/xai/manifest.json'), 'utf8'));
assert.equal(metadataDigest('manifest.json'), profile.manifestSha256);
assert.equal(digest(manifest.artifact_path), manifest.artifact_sha256);
assert.equal(digest(manifest.preprocessing_artifact_path), manifest.preprocessing_sha256);
assert.equal(metadataDigest('feature_catalog.json'), profile.featureCatalogSha256);
assert.equal(profile.modelVersion, manifest.model_version);
assert.equal(profile.artifactSha256, manifest.artifact_sha256);
assert.equal(profile.preprocessingSha256, manifest.preprocessing_sha256);
assert.equal(profile.preprocessingVersion, manifest.preprocessing_version);
assert.equal(profile.featureSchemaVersion, manifest.feature_schema_version);
assert.deepEqual(profile.featureOrder, manifest.feature_schema);
assert.deepEqual(catalog.map((feature) => feature.name), manifest.feature_schema);
assert.deepEqual(reference.feature_order, manifest.feature_schema);
assert.equal(reference.feature_schema_version, manifest.feature_schema_version);
assert.equal(reference.target_model_version, manifest.model_version);
assert.equal(reference.is_production_model_data, false);
assert.deepEqual(profile.rawClassToIndex, manifest.class_to_index);
assert.deepEqual(profile.labelMapping, manifest.label_mapping);
assert.equal(profile.rawClassToIndex.ATTACK, 0);
assert.equal(profile.rawClassToIndex.BENIGN, 1);
assert.equal(profile.labelMapping.ATTACK, 'MALICIOUS');
assert.equal(profile.strictColumnOrder, true);
assert.equal(new Set(profile.featureOrder).size, 58);
assert(profile.featureOrder.length <= schemas.definitions.InternalRequest.properties.features.maxItems);
assert(profile.modelVersion.length <= schemas.definitions.Identity.properties.modelVersion.maxLength);
console.log(`Validated ${Object.keys(validators).length} schemas, ${operations} contract operations, ${checked} fixtures, ${examples} OpenAPI example links, 14 semantic controls and ${contractCases.length} shared cross-layer cases.`);
console.log('Verified integrated v1.2.0 artifact/preprocessor/catalog hashes, 58-feature ordering, reference fixtures and class mapping; no explanation outputs generated.');
