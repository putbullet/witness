import { beforeEach, expect, it, vi } from 'vitest';
import { apiRequest } from './sessionService.js';
import { getAnalysisResults, getAnalysisResultsCsv } from './analysisResultsService.js';

vi.mock('./sessionService.js', () => ({ apiRequest: vi.fn() }));

const analysisId = '11111111-1111-4111-8111-111111111111';
const captureId = '22222222-2222-4222-8222-222222222222';
const valid = () => ({ analysisId, captureId, page: 0, totalPages: 1, filter: 'all',
  totalFlows: 2, benignFlows: 1, maliciousFlows: 1, totalElements: 2,
  predictions: [
    { flowIndex: 0, observationId: 'obs-0', canonicalLabel: 'BENIGN' },
    { flowIndex: 1, observationId: 'obs-1', canonicalLabel: 'MALICIOUS' },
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

it('requests only the selected class and checks the filtered count', async () => {
  const filtered = { ...valid(), filter: 'normal', totalElements: 1,
    predictions: [valid().predictions[0]] };
  respond(filtered);
  await expect(getAnalysisResults({ analysisId, page: 0, filter: 'normal' })).resolves.toEqual(filtered);
  expect(apiRequest).toHaveBeenCalledWith(`/analyses/${analysisId}/results?page=0&filter=normal`,
    { signal: undefined });
});

it('accepts an empty filter while retaining global summary counts', async () => {
  const filtered = { ...valid(), filter: 'suspicious', benignFlows: 2, maliciousFlows: 0,
    totalElements: 0, totalPages: 0, predictions: [] };
  respond(filtered);
  await expect(getAnalysisResults({ analysisId, page: 0, filter: 'suspicious' }))
    .resolves.toEqual(filtered);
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
  ['missing observation ID', (value) => { delete value.predictions[0].observationId; }],
  ['wrong filter', (value) => { value.filter = 'normal'; }],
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

it('requests the CSV for the active filter with session cookies', async () => {
  const file = new Blob(['observation_id,classification,predicted_class,score\r\n'],
    { type: 'text/csv' });
  apiRequest.mockResolvedValue({ ok: true, status: 200, blob: async () => file,
    headers: { get: () => 'text/csv;charset=UTF-8' } });
  await expect(getAnalysisResultsCsv({ analysisId, filter: 'suspicious' })).resolves.toBe(file);
  expect(apiRequest).toHaveBeenCalledWith(
    `/analyses/${analysisId}/results/export.csv?filter=suspicious`,
    { signal: undefined, headers: { Accept: 'text/csv' } },
  );
});

it('rejects unavailable exports and unexpected response types', async () => {
  respond({}, 409);
  await expect(getAnalysisResultsCsv({ analysisId, filter: 'all' }))
    .rejects.toMatchObject({ status: 409 });
  apiRequest.mockResolvedValue({ ok: true, status: 200,
    headers: { get: () => 'text/html' } });
  await expect(getAnalysisResultsCsv({ analysisId, filter: 'all' }))
    .rejects.toThrow('unexpected CSV');
});

it('explains when a filtered export exceeds the server limit', async () => {
  respond({}, 413);
  await expect(getAnalysisResultsCsv({ analysisId, filter: 'all' }))
    .rejects.toThrow('Too many results to export. Apply a narrower filter.');
});

it('accepts optional WIT-14 network metadata and rejects out-of-range maliciousProbability', async () => {
  const rich = {
    ...valid(),
    modelVersion: 'cic-unsw-v1',
    predictions: [
      {
        flowIndex: 0,
        observationId: 'obs-0',
        canonicalLabel: 'BENIGN',
        maliciousProbability: 0.12,
        sourceIp: '192.0.2.1',
        destinationIp: '198.51.100.2',
        sourcePort: 443,
        destinationPort: 50000,
        protocolNumber: 6,
        flowStartedAt: '2026-12-15T10:00:00Z',
      },
      {
        flowIndex: 1,
        observationId: 'obs-1',
        canonicalLabel: 'MALICIOUS',
        maliciousProbability: 0.89,
      },
    ],
  };
  respond(rich);
  await expect(getAnalysisResults({ analysisId, page: 0 })).resolves.toEqual(rich);

  const invalidProb = valid();
  invalidProb.predictions[0].maliciousProbability = 1.5;
  respond(invalidProb);
  await expect(getAnalysisResults({ analysisId, page: 0 })).rejects.toThrow(
    'The server returned unexpected analysis results.',
  );
});

it('keeps observation searches out of URLs and checks server support', async () => {
  const data = valid();
  data.predictions.pop();
  data.totalElements = 1;
  apiRequest.mockResolvedValue({ ok: true, headers: new Headers({ 'X-Witness-Search-Applied': 'true' }), json: async () => data });
  await expect(getAnalysisResults({ analysisId, page: 0, term: 'obs-0' })).resolves.toEqual(data);
  expect(apiRequest).toHaveBeenCalledWith(`/analyses/${analysisId}/results?page=0`,
    expect.objectContaining({ headers: { 'X-Witness-Search': 'obs-0' } }));
  apiRequest.mockResolvedValue({ ok: true, headers: new Headers() });
  await expect(getAnalysisResults({ analysisId, page: 0, term: 'obs-0' })).rejects.toThrow(/unavailable/);
});
