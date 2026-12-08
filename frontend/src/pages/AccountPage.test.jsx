import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MemoryRouter,
  Outlet,
  Route,
  Routes,
  useNavigationType,
} from 'react-router';
import AccountPage from './AccountPage.jsx';
import { createUser, logout } from '../services/sessionService.js';

vi.mock('../services/sessionService.js', () => ({
  createUser: vi.fn(),
  logout: vi.fn(),
}));

const account = {
  id: 'account-01',
  email: 'member@witness.test',
  firstName: 'Mina',
  lastName: 'El Amrani',
  role: 'USER',
};

function AccountOutlet({ role }) {
  return (
    <Outlet
      context={{
        ...account,
        role,
      }}
    />
  );
}

function LoginDestination() {
  const navigationType = useNavigationType();
  return <h1>Connexion {navigationType}</h1>;
}

function renderAccount(role = 'USER') {
  const path = role === 'ADMIN' ? '/admin' : '/espace';

  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path={path} element={<AccountOutlet role={role} />}>
          <Route index element={<AccountPage />} />
        </Route>
        <Route path="/login" element={<LoginDestination />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('AccountPage logout', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it.each(['USER', 'ADMIN'])(
    'shows logout for %s accounts',
    (role) => {
      renderAccount(role);

      expect(
        screen.getByRole('button', { name: 'Se déconnecter' }),
      ).toBeInTheDocument();
    },
  );

  it('shows account creation only for ADMIN accounts', () => {
    const adminView = renderAccount('ADMIN');

    expect(
      screen.getByRole('heading', { name: 'Créer un compte utilisateur' }),
    ).toBeInTheDocument();
    adminView.unmount();

    renderAccount('USER');

    expect(
      screen.queryByRole('heading', { name: 'Créer un compte utilisateur' }),
    ).not.toBeInTheDocument();
    expect(createUser).not.toHaveBeenCalled();
  });

  it('logs out and replaces the current route with login', async () => {
    logout.mockResolvedValue(undefined);
    renderAccount();

    fireEvent.click(screen.getByRole('button', { name: 'Se déconnecter' }));

    expect(
      await screen.findByRole('heading', { name: 'Connexion REPLACE' }),
    ).toBeInTheDocument();
    expect(logout).toHaveBeenCalledTimes(1);
  });

  it('prevents duplicate submissions while logout is pending', async () => {
    let completeLogout;
    logout.mockReturnValue(
      new Promise((resolve) => {
        completeLogout = resolve;
      }),
    );
    renderAccount();

    const button = screen.getByRole('button', { name: 'Se déconnecter' });
    fireEvent.click(button);

    const pendingButton = screen.getByRole('button', {
      name: 'Déconnexion en cours…',
    });
    expect(pendingButton).toBeDisabled();
    fireEvent.click(pendingButton);
    expect(logout).toHaveBeenCalledTimes(1);

    completeLogout();
    expect(
      await screen.findByRole('heading', { name: 'Connexion REPLACE' }),
    ).toBeInTheDocument();
  });

  it('shows a French error and stays on the account when logout fails', async () => {
    logout.mockRejectedValue(
      new Error('La déconnexion a échoué. Veuillez réessayer.'),
    );
    renderAccount();

    fireEvent.click(screen.getByRole('button', { name: 'Se déconnecter' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'La déconnexion a échoué. Veuillez réessayer.',
    );
    expect(
      screen.getByRole('heading', { name: 'Espace utilisateur' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Se déconnecter' }),
    ).toBeEnabled();
  });
});
