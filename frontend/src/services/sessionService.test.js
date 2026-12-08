import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logout } from './sessionService.js';

describe('logout service', () => {
  let fetchMock;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('retrieves CSRF and sends a credentialed POST to the logout endpoint', async () => {
    const csrfResponse = {
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({
        headerName: 'X-CSRF-TOKEN',
        token: 'csrf-value',
      }),
    };
    const logoutResponse = {
      ok: true,
      status: 204,
      json: vi.fn(),
    };
    fetchMock
      .mockResolvedValueOnce(csrfResponse)
      .mockResolvedValueOnce(logoutResponse);

    await expect(logout()).resolves.toBeUndefined();

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      '/api/auth/csrf',
      expect.objectContaining({
        credentials: 'include',
        cache: 'no-store',
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/auth/logout',
      expect.objectContaining({
        method: 'POST',
        credentials: 'include',
        cache: 'no-store',
        headers: {
          Accept: 'application/json',
          'X-CSRF-TOKEN': 'csrf-value',
        },
      }),
    );
    expect(logoutResponse.json).not.toHaveBeenCalled();
  });

  it('does not report success when the server rejects logout', async () => {
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: vi.fn().mockResolvedValue({
          headerName: 'X-CSRF-TOKEN',
          token: 'csrf-value',
        }),
      })
      .mockResolvedValueOnce({ ok: false, status: 500 });

    await expect(logout()).rejects.toThrow(
      'La déconnexion a échoué. Veuillez réessayer.',
    );
  });

  it('does not send logout when CSRF preparation fails', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('offline'));

    await expect(logout()).rejects.toThrow(
      'Impossible de joindre le serveur. Veuillez réessayer.',
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
