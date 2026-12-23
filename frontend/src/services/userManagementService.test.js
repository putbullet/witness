import { beforeEach, expect, it, vi } from 'vitest';
import { apiRequest, getCsrfHeaders } from './sessionService.js';
import { activateUser, deactivateUser, deleteUser, listUsers, updateUser } from './userManagementService.js';

vi.mock('./sessionService.js', () => ({ apiRequest: vi.fn(), getCsrfHeaders: vi.fn() }));
beforeEach(() => { vi.resetAllMocks(); getCsrfHeaders.mockResolvedValue({ 'X-CSRF-TOKEN': 'token' }); });

it('sends profile updates with the session CSRF header', async () => {
  apiRequest.mockResolvedValue({ ok: true, json: async () => ({ id: '1' }) });
  await updateUser('1', { email: 'user@example.org', firstName: 'Alex', lastName: 'Smith' });
  expect(apiRequest).toHaveBeenCalledWith('/admin/users/1', expect.objectContaining({ method: 'PUT', headers: { 'X-CSRF-TOKEN': 'token', 'Content-Type': 'application/json' } }));
});

it('uses the deactivate endpoint and reports denied access', async () => {
  apiRequest.mockResolvedValue({ ok: false, status: 403, json: async () => ({}) });
  await expect(deactivateUser('1')).rejects.toMatchObject({ status: 403 });
  expect(apiRequest).toHaveBeenCalledWith('/admin/users/1/deactivate', expect.objectContaining({ method: 'PATCH', headers: { 'X-CSRF-TOKEN': 'token' } }));
});

it('activates an account with the session CSRF header', async () => {
  apiRequest.mockResolvedValue({ ok: true, json: async () => ({ id: '1', active: true }) });
  await expect(activateUser('1')).resolves.toMatchObject({ active: true });
  expect(apiRequest).toHaveBeenCalledWith('/admin/users/1/activate', expect.objectContaining({
    method: 'PATCH', headers: { 'X-CSRF-TOKEN': 'token' },
  }));
});

it('reports expired sessions when loading accounts', async () => {
  apiRequest.mockResolvedValue({ ok: false, status: 401, json: async () => ({}) });
  await expect(listUsers()).rejects.toMatchObject({ status: 401 });
});

it('deletes with CSRF, accepts no content and handles retained records', async () => {
  apiRequest.mockResolvedValueOnce({ ok: true, status: 204 })
    .mockResolvedValueOnce({ ok: false, status: 409, json: async () => ({}) });
  await deleteUser('1');
  expect(apiRequest).toHaveBeenCalledWith('/admin/users/1', {
    method: 'DELETE', headers: { 'X-CSRF-TOKEN': 'token' },
  });
  await expect(deleteUser('2')).rejects.toThrow(/Deactivate/);
});
