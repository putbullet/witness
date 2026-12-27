import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getCurrentModelInfo } from './modelInfoService.js';

describe('modelInfoService', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('requests GET /api/admin/models/current with same-origin credentials', async () => {
    const payload = { consistencyStatus: 'CONSISTENT', activeModel: { version: 'v1.2.0' } };
    fetch.mockResolvedValueOnce({ ok: true, json: async () => payload });

    const result = await getCurrentModelInfo();
    expect(result).toEqual(payload);
    expect(fetch).toHaveBeenCalledWith(
      '/api/admin/models/current',
      expect.objectContaining({ method: 'GET', credentials: 'same-origin' }),
    );
  });

  it('throws typed 401 and 403 errors when unauthorized or forbidden', async () => {
    fetch.mockResolvedValueOnce({ ok: false, status: 401 });
    await expect(getCurrentModelInfo()).rejects.toMatchObject({ status: 401 });

    fetch.mockResolvedValueOnce({ ok: false, status: 403 });
    await expect(getCurrentModelInfo()).rejects.toMatchObject({ status: 403 });
  });

  it('wraps network errors without swallowing AbortError', async () => {
    fetch.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await expect(getCurrentModelInfo()).rejects.toThrow('Unable to reach the server to check model information.');

    const abortErr = Object.assign(new Error('Aborted'), { name: 'AbortError' });
    fetch.mockRejectedValueOnce(abortErr);
    await expect(getCurrentModelInfo()).rejects.toThrow('Aborted');
  });
});
