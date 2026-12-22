import { describe, expect, it, vi, afterEach } from 'vitest';
import { requestExplanation, retrieveExplanation } from './explanationService.js';
import { validContractShape, validExplanation, validGlobalImportance } from './explanationContract.js';
import request from '../../../docs/api/xai/v1/fixtures/internal-request.json';
import shap from '../../../docs/api/xai/v1/fixtures/shap-success.json';
import lime from '../../../docs/api/xai/v1/fixtures/lime-success.json';
import contractCases from '../../../docs/api/xai/v1/contract-test-cases.json';
import globalImportance from '../../../docs/api/xai/v1/fixtures/global-importance.json';
import publicRequest from '../../../docs/api/xai/v1/fixtures/public-request.json';
import modelMismatch from '../../../docs/api/xai/v1/fixtures/model-mismatch.json';
import internalMismatch from '../../../docs/api/xai/v1/fixtures/internal-model-mismatch.json';

const samples = {
  'shap-success.json': shap, 'lime-success.json': lime,
  'internal-request.json': request, 'public-request.json': publicRequest,
  'global-importance.json': globalImportance, 'model-mismatch.json': modelMismatch,
  'internal-model-mismatch.json': internalMismatch,
};

const expected = { ...request.identity, method: 'SHAP', confidence: request.expectedPrediction.confidence };
const csrf = () => new Response(JSON.stringify({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-csrf' }), { status: 200 });
const success = (body) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
afterEach(() => vi.unstubAllGlobals());

describe('secure explanation service', () => {
  it('retrieves saved values with a read-only request and no CSRF or calculation request', async () => {
    const fetch = vi.fn().mockResolvedValue(success(shap)); vi.stubGlobal('fetch', fetch);
    await expect(retrieveExplanation(expected)).resolves.toEqual(shap);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith(`/api/analyses/${expected.analysisId}/explanations?observationId=flow-000000&method=SHAP`,
      expect.objectContaining({ method: 'GET', cache: 'no-store', credentials: 'include' }));
  });

  it('returns an empty state on 204 without calculating', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 204 })); vi.stubGlobal('fetch', fetch);
    await expect(retrieveExplanation(expected)).resolves.toBeNull(); expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('rejects invalid stored values and reports incomplete persistence separately', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(success({})));
    await expect(retrieveExplanation(expected)).rejects.toMatchObject({ status: 502 });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ code: 'STORED_EXPLANATION_INVALID' }), { status: 409 })));
    await expect(retrieveExplanation(expected)).rejects.toThrow('invalid or incomplete');
  });

  it.each(contractCases.cases)('matches shared contract case: $name', (testCase) => {
    const sample = structuredClone(samples[testCase.fixture]);
    if (testCase.path) {
      const parent = testCase.path.slice(0, -1).reduce((node, key) => node[key], sample);
      const key = testCase.path.at(-1);
      if (testCase.remove) delete parent[key]; else parent[key] = testCase.value;
    }
    expect(validContractShape(testCase.schema, sample)).toBe(testCase.valid);
    if (testCase.schema === 'ExplanationResponse') {
      expect(validExplanation(sample, { ...expected, method: testCase.fixture === 'lime-success.json' ? 'LIME' : 'SHAP' }))
        .toBe(testCase.valid);
    }
  });
  it('sends only observation and method with current CSRF, cookies and cancellation', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(csrf()).mockResolvedValueOnce(success(shap));
    vi.stubGlobal('fetch', fetch);
    const controller = new AbortController();
    await expect(requestExplanation(expected, { signal: controller.signal })).resolves.toEqual(shap);
    expect(fetch).toHaveBeenLastCalledWith(`/api/analyses/${expected.analysisId}/explanations`, expect.objectContaining({
      method: 'POST', credentials: 'include', signal: controller.signal,
      headers: expect.objectContaining({ 'X-CSRF-TOKEN': 'synthetic-csrf' }),
      body: JSON.stringify({ observationId: expected.observationId, method: 'SHAP' }),
    }));
  });

  it('accepts the shared LIME fixture independently of SHAP additivity', () => {
    const response = structuredClone(lime); response.lime.surrogateOutput = -2;
    expect(validExplanation(response, { ...expected, method: 'LIME' })).toBe(true);
  });

  it.each([401, 403, 404, 409, 413, 429, 502, 503, 504])('sanitizes a non-JSON %i response without retry', async (status) => {
    const fetch = vi.fn().mockResolvedValueOnce(csrf()).mockResolvedValueOnce(new Response('private path/token', { status }));
    vi.stubGlobal('fetch', fetch);
    await expect(requestExplanation(expected)).rejects.toMatchObject({ status });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('does not equate multiclass aggregate confidence with detailed LIME target probability', () => {
    const response = structuredClone(lime); response.lime.modelOutput = 0.2;
    expect(validExplanation(response, { ...expected, method: 'LIME' })).toBe(true);
  });

  it('rejects large, empty and mismatched engine results', async () => {
    const wrong = structuredClone(shap); wrong.identity.observationId = 'different';
    for (const response of [success(wrong), success(null), success({}), new Response(' '.repeat(256 * 1024 + 1), { headers: { 'Content-Type': 'application/json' } })]) {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(csrf()).mockResolvedValueOnce(response));
      await expect(requestExplanation(expected)).rejects.toMatchObject({ status: 502 });
    }
  });

  it('rejects changed provenance types, nonfinite values, unknown fields and broken additivity', () => {
    const mutations = [
      (v) => { v.provenance.pipelineRevision = 'invalid'; },
      (v) => { v.features[0].value = Infinity; },
      (v) => { v.shap.baseline = 2; },
      (v) => { v.identity.predictionId = '9223372036854775808'; },
      (v) => { v.lime = {}; },
    ];
    for (const mutate of mutations) { const v = structuredClone(shap); mutate(v); expect(validExplanation(v, expected)).toBe(false); }
  });

  it('propagates abort and never submits after an aborted CSRF request', async () => {
    const controller = new AbortController(); controller.abort();
    const fetch = vi.fn().mockResolvedValueOnce(csrf()); vi.stubGlobal('fetch', fetch);
    await expect(requestExplanation(expected, { signal: controller.signal })).rejects.toMatchObject({ name: 'AbortError' });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('validates WIT-58 GlobalImportance payloads and rejects negative or invalid counts', () => {
    expect(validGlobalImportance(globalImportance)).toBe(true);
    const badSample = structuredClone(globalImportance);
    badSample.sampleSize = badSample.samplingDetails.populationSize + 1;
    expect(validGlobalImportance(badSample)).toBe(false);
    const badNegative = structuredClone(globalImportance);
    badNegative.importance[0].value = -0.1;
    expect(validGlobalImportance(badNegative)).toBe(false);
  });
});
