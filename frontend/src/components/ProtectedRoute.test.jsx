import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import ProtectedRoute from './ProtectedRoute.jsx';
import { getCurrentUser } from '../services/sessionService.js';

vi.mock('../services/sessionService.js', () => ({
  getCurrentUser: vi.fn(),
}));

function renderProtectedRoute() {
  return render(
    <MemoryRouter initialEntries={['/espace']}>
      <Routes>
        <Route path="/login" element={<h1>Connexion</h1>} />
        <Route
          path="/espace"
          element={<ProtectedRoute allowedRole="USER" />}
        >
          <Route
            index
            element={<h1>Privé: member@witness.test</h1>}
          />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
}

describe('ProtectedRoute', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('redirects to login when the session has expired or been invalidated', async () => {
    getCurrentUser.mockResolvedValue(null);
    renderProtectedRoute();

    expect(
      await screen.findByRole('heading', { name: 'Connexion' }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/member@witness.test/)).not.toBeInTheDocument();
  });

  it('revalidates before showing private data after a persisted page restore', async () => {
    getCurrentUser
      .mockResolvedValueOnce({
        id: 'account-01',
        email: 'member@witness.test',
        firstName: 'Mina',
        lastName: 'El Amrani',
        role: 'USER',
      })
      .mockResolvedValueOnce(null);
    renderProtectedRoute();

    expect(
      await screen.findByRole('heading', {
        name: 'Privé: member@witness.test',
      }),
    ).toBeInTheDocument();

    const pageShow = new Event('pageshow');
    Object.defineProperty(pageShow, 'persisted', { value: true });
    fireEvent(window, pageShow);

    expect(
      await screen.findByRole('heading', { name: 'Connexion' }),
    ).toBeInTheDocument();
    expect(screen.queryByText(/member@witness.test/)).not.toBeInTheDocument();
    expect(getCurrentUser).toHaveBeenCalledTimes(2);
  });
});
