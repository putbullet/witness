import { afterEach, describe, expect, it, vi } from 'vitest';
import { getModelEvaluations } from './modelEvaluationService.js';
import { apiRequest } from './sessionService.js';

vi.mock('./sessionService.js', () => ({ apiRequest: vi.fn() }));

afterEach(() => vi.resetAllMocks());

describe('modelEvaluationService', () => {
  it('requests active model evaluations and forwards optional version query parameter', async () => {
    const payload = { hasRegisteredModels: true, selectedVersion: { id: 'v1' }, availableVersions: [], evaluations: [] };
    apiRequest.mockResolvedValueOnce(Response.json(payload));

    await expect(getModelEvaluations()).resolves.toEqual(payload);
    expect(apiRequest).toHaveBeenCalledWith('/admin/models/evaluations', { signal: undefined });

    apiRequest.mockResolvedValueOnce(Response.json(payload));
    await getModelEvaluations({ modelVersionId: '22222222-2222-4222-8222-222222222222' });
    expect(apiRequest).toHaveBeenLastCalledWith(
      '/admin/models/evaluations?modelVersionId=22222222-2222-4222-8222-222222222222',
      { signal: undefined },
    );
  });

  it.each([
    [401, 'Your session has expired'],
    [403, 'Administrator access is required'],
    [404, 'could not be found'],
    [500, 'Unable to load model evaluation metrics'],
  ])('throws meaningful error on HTTP %i', async (status, expectedText) => {
    apiRequest.mockResolvedValueOnce(new Response(null, { status }));
    await expect(getModelEvaluations()).rejects.toMatchObject({
      status,
      message: expect.stringContaining(expectedText),
    });
  });

  it('rejects malformed responses cleanly', async () => {
    apiRequest.mockResolvedValueOnce(Response.json({ unexpected: true }));
    await expect(getModelEvaluations()).rejects.toThrow('Model evaluation data is unavailable.');
  });
});
