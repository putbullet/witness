import { describe, expect, it, vi, afterEach } from 'vitest';
import { requestExplanation } from './explanationService.js';
import { validExplanation } from './explanationContract.js';
import request from '../../../docs/api/xai/v1/fixtures/internal-request.json';
import shap from '../../../docs/api/xai/v1/fixtures/shap-success.json';
import lime from '../../../docs/api/xai/v1/fixtures/lime-success.json';

const expected = { ...request.identity, method: 'SHAP', confidence: request.expectedPrediction.confidence };
const csrf = () => new Response(JSON.stringify({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-csrf' }), { status: 200 });
const success = (body) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
afterEach(() => vi.unstubAllGlobals());

describe('secure explanation service', () => {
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
});
