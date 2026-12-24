import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { updateOwnProfile } from './profileService.js';

const fields = { email: 'mina@example.org', firstName: 'Mina', lastName: 'Ali' };
const csrf = { ok: true, status: 200, json: async () => ({ headerName: 'X-CSRF-TOKEN', token: 'test-token' }) };
let fetchMock;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

it('sends the current profile with the session cookie and a fresh CSRF token', async () => {
  const account = { ...fields, id: 'account-1', role: 'USER' };
  fetchMock.mockResolvedValueOnce(csrf).mockResolvedValueOnce({ ok: true, status: 200, json: async () => account });
  await expect(updateOwnProfile(fields)).resolves.toEqual(account);
  expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/auth/me', expect.objectContaining({
    method: 'PUT',
    credentials: 'include',
    body: JSON.stringify(fields),
    headers: expect.objectContaining({ 'X-CSRF-TOKEN': 'test-token', 'Content-Type': 'application/json' }),
  }));
});

it('reports a duplicate email without returning a successful profile', async () => {
  fetchMock.mockResolvedValueOnce(csrf).mockResolvedValueOnce({ ok: false, status: 409, json: async () => ({ message: 'This email address is already in use.' }) });
  await expect(updateOwnProfile(fields)).rejects.toThrow('This email address is already in use.');
});
