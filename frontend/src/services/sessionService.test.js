import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createUser, login, logout } from './sessionService.js';

it('shows a generic message when login attempts are throttled', async () => {
  const fetchMock = vi.fn().mockResolvedValueOnce({ ok: true, json: async () => ({ headerName: 'X-CSRF-TOKEN', token: 'test-token' }) })
    .mockResolvedValueOnce({ status: 429 });
  vi.stubGlobal('fetch', fetchMock);
  try {
    await expect(login({ email: 'user@example.test', password: 'example' })).rejects.toThrow('Too many sign-in attempts. Please wait and try again.');
  } finally { vi.unstubAllGlobals(); }
});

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
      'Sign-out failed. Please try again.',
    );
  });

  it('does not send logout when CSRF preparation fails', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('offline'));

    await expect(logout()).rejects.toThrow(
      'Unable to connect to the server. Please try again.',
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('createUser service', () => {
  let fetchMock;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('retrieves CSRF and sends a credentialed JSON request', async () => {
    const account = {
      id: 'account-02',
      email: 'new.user@witness.test',
      firstName: 'New',
      lastName: 'User',
      role: 'USER',
    };
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: vi.fn().mockResolvedValue({
          headerName: 'X-CSRF-TOKEN',
          token: 'csrf-value',
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 201,
        json: vi.fn().mockResolvedValue(account),
      });

    await expect(
      createUser({
        email: account.email,
        firstName: account.firstName,
        lastName: account.lastName,
        password: 'NewUserPass123!',
      }),
    ).resolves.toEqual(account);

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      '/api/auth/csrf',
      expect.objectContaining({ credentials: 'include', cache: 'no-store' }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/admin/users',
      expect.objectContaining({
        method: 'POST',
        credentials: 'include',
        cache: 'no-store',
        headers: {
          Accept: 'application/json',
          'X-CSRF-TOKEN': 'csrf-value',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          email: account.email,
          firstName: account.firstName,
          lastName: account.lastName,
          password: 'NewUserPass123!',
        }),
      }),
    );
  });
});
