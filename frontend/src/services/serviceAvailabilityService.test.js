import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { getServiceAvailability } from './serviceAvailabilityService.js';

let fetchMock;
beforeEach(() => { fetchMock = vi.fn(); vi.stubGlobal('fetch', fetchMock); });
afterEach(() => vi.unstubAllGlobals());

const checks = [
  { service: 'application', state: 'UP', reason: 'HEALTHY', checkedAt: '2026-12-24T12:00:00Z' },
  { service: 'engine', state: 'UNKNOWN', reason: 'TIMEOUT', checkedAt: '2026-12-24T12:00:02Z' },
];

it('loads the administrator endpoint with session credentials', async () => {
  fetchMock.mockResolvedValue({ ok: true, status: 200, json: async () => ({ services: checks }) });
  await expect(getServiceAvailability()).resolves.toEqual(checks);
  expect(fetchMock).toHaveBeenCalledWith('/api/admin/services/health', expect.objectContaining({ credentials: 'include', cache: 'no-store' }));
});

it('rejects a USER response and malformed service data', async () => {
  fetchMock.mockResolvedValueOnce({ ok: false, status: 403 })
    .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ services: [{ ...checks[0], state: 'SECRET' }, checks[1]] }) });
  await expect(getServiceAvailability()).rejects.toMatchObject({ status: 403 });
  await expect(getServiceAvailability()).rejects.toThrow('Service status is unavailable.');
});
