import { beforeEach, expect, it, vi } from 'vitest';
import { apiRequest } from './sessionService.js';
import { getAnalysisResults } from './analysisResultsService.js';

vi.mock('./sessionService.js', () => ({ apiRequest: vi.fn() }));

const analysisId = '11111111-1111-4111-8111-111111111111';
const captureId = '22222222-2222-4222-8222-222222222222';
const valid = () => ({ analysisId, captureId, page: 0, totalPages: 1,
  totalFlows: 2, benignFlows: 1, maliciousFlows: 1, totalElements: 2,
  predictions: [
    { flowIndex: 0, canonicalLabel: 'BENIGN' },
    { flowIndex: 1, canonicalLabel: 'MALICIOUS' },
  ] });
const respond = (body, status = 200) => apiRequest.mockResolvedValue({
  ok: status === 200, status, json: async () => body,
});

beforeEach(() => { apiRequest.mockReset(); });

it('accepts consistent global counters and the requested analysis', async () => {
  // A complete result with matching totals can be shown to the user.
  respond(valid());
  await expect(getAnalysisResults({ analysisId, page: 0 })).resolves.toEqual(valid());
  expect(apiRequest).toHaveBeenCalledWith(`/analyses/${analysisId}/results?page=0`,
    { signal: undefined });
});

// These small mutations check separate response fields without duplicating setup.
it.each([
  ['missing counter', (value) => { delete value.benignFlows; }],
  ['negative count', (value) => { value.maliciousFlows = -1; }],
  ['fractional count', (value) => { value.totalFlows = 1.5; }],
  ['unsafe count', (value) => { value.totalFlows = Number.MAX_SAFE_INTEGER + 1; }],
  ['inconsistent sum', (value) => { value.benignFlows = 2; }],
  ['missing row', (value) => { value.totalElements = 1; }],
  ['missing page prediction', (value) => { value.predictions.pop(); }],
  ['wrong analysis', (value) => { value.analysisId = captureId; }],
  ['invalid label', (value) => { value.predictions[0].canonicalLabel = 'UNKNOWN'; }],
])('rejects %s', async (_, change) => {
  const body = valid();
  change(body);
  respond(body);
  await expect(getAnalysisResults({ analysisId, page: 0 })).rejects.toThrow(
    'The server returned unexpected analysis results.');
});

it('identifies the completed analysis selected for a capture', async () => {
  // A capture lookup must return the analysis identifier chosen by the server.
  respond(valid());
  await expect(getAnalysisResults({ captureId, page: 0 })).resolves.toHaveProperty(
    'analysisId', analysisId);
});

it('rejects results belonging to another capture', async () => {
  // A mismatched capture ID must not be displayed as the requested capture's result.
  const wrong = valid();
  wrong.captureId = analysisId;
  respond(wrong);
  await expect(getAnalysisResults({ captureId, page: 0 })).rejects.toThrow(
    'The server returned unexpected analysis results.');
});

it('preserves the unavailable-result status', async () => {
  // The page needs the 409 status to show a result-specific error.
  respond({}, 409);
  await expect(getAnalysisResults({ analysisId, page: 0 })).rejects.toMatchObject({ status: 409 });
});

it('preserves the authentication-failure status', async () => {
  // The caller needs the 401 status to trigger its session handling.
  respond({}, 401);
  await expect(getAnalysisResults({ analysisId, page: 0 })).rejects.toMatchObject({ status: 401 });
});
