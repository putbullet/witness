import { beforeEach, describe, expect, it, vi } from 'vitest';
import { apiRequest, getCsrfHeaders } from './sessionService.js';
import { AnalysisApiError, submitAnalysis } from './analysisService.js';

vi.mock('./sessionService.js', () => ({
  apiRequest: vi.fn(),
  getCsrfHeaders: vi.fn(),
}));

const captureId = '22222222-2222-4222-8222-222222222222';
const analysisId = '11111111-1111-4111-8111-111111111111';

describe('analysisService', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    getCsrfHeaders.mockResolvedValue({ 'X-CSRF-TOKEN': 'csrf-token' });
  });

  it('submits an analysis request with CSRF headers and returns the 202 response', async () => {
    const queued = {
      id: analysisId,
      captureId,
      status: 'PENDING',
      createdAt: '2026-12-15T12:00:00Z',
    };
    apiRequest.mockResolvedValue({
      status: 202,
      json: async () => queued,
    });

    await expect(submitAnalysis({ captureId })).resolves.toEqual(queued);
    expect(apiRequest).toHaveBeenCalledWith('/analyses', {
      method: 'POST',
      headers: {
        'X-CSRF-TOKEN': 'csrf-token',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ captureId }),
    });
  });

  it('rejects invalid capture identifiers before calling the API', async () => {
    await expect(submitAnalysis({ captureId: 'not-a-uuid' }))
      .rejects.toThrow('A valid capture identifier is required.');
    expect(getCsrfHeaders).not.toHaveBeenCalled();
    expect(apiRequest).not.toHaveBeenCalled();
  });

  it('maps 503 MODEL_UNAVAILABLE to an honest unavailable message', async () => {
    apiRequest.mockResolvedValue({
      status: 503,
      json: async () => ({
        code: 'MODEL_UNAVAILABLE',
        message: 'No validated model is available right now.',
      }),
    });

    await expect(submitAnalysis({ captureId })).rejects.toMatchObject({
      name: 'AnalysisApiError',
      status: 503,
      code: 'MODEL_UNAVAILABLE',
      message: expect.stringMatching(/No validated ML model is active/i),
    });
  });

  it('maps 409 DUPLICATE_ANALYSIS and preserves the status code', async () => {
    apiRequest.mockResolvedValue({
      status: 409,
      json: async () => ({
        code: 'DUPLICATE_ANALYSIS',
        message: 'An analysis is already open for this capture.',
      }),
    });

    const promise = submitAnalysis({ captureId });
    await expect(promise).rejects.toBeInstanceOf(AnalysisApiError);
    await expect(promise).rejects.toMatchObject({
      status: 409,
      code: 'DUPLICATE_ANALYSIS',
    });
  });

  it('explains a full analysis queue', async () => {
    apiRequest.mockResolvedValue({ status: 429, json: async () => ({ code: 'QUEUE_FULL' }) });
    await expect(submitAnalysis({ captureId })).rejects.toMatchObject({
      status: 429,
      code: 'QUEUE_FULL',
      message: 'The analysis queue is full. Try again later.',
    });
  });

  it('preserves 401 session expiration errors', async () => {
    apiRequest.mockResolvedValue({
      status: 401,
      json: async () => ({}),
    });

    await expect(submitAnalysis({ captureId })).rejects.toMatchObject({
      status: 401,
    });
  });
});
