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

vi.mock('../components/captures/CaptureWorkspace.jsx', () => ({
  default: () => (
    <section aria-label="Capture workspace">Capture import</section>
  ),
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
  return <h1>Sign in {navigationType}</h1>;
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
        screen.getByRole('button', { name: 'Sign out' }),
      ).toBeInTheDocument();
    },
  );

  it('shows account creation only for ADMIN accounts', () => {
    const adminView = renderAccount('ADMIN');

    expect(
      screen.getByRole('heading', { name: 'Create a user account' }),
    ).toBeInTheDocument();
    adminView.unmount();

    renderAccount('USER');

    expect(
      screen.queryByRole('heading', { name: 'Create a user account' }),
    ).not.toBeInTheDocument();
    expect(createUser).not.toHaveBeenCalled();
  });

  it('shows the capture workspace only for USER accounts', () => {
    const userView = renderAccount('USER');
    expect(
      screen.getByRole('region', { name: 'Capture workspace' }),
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Analysis history' })).toHaveAttribute('href', '/espace/analyses');
    userView.unmount();

    renderAccount('ADMIN');

    expect(
      screen.queryByRole('region', { name: 'Capture workspace' }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Create a user account' }),
    ).toBeInTheDocument();
  });

  it('logs out and replaces the current route with login', async () => {
    logout.mockResolvedValue(undefined);
    renderAccount();

    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));

    expect(
      await screen.findByRole('heading', { name: 'Sign in REPLACE' }),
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

    const button = screen.getByRole('button', { name: 'Sign out' });
    fireEvent.click(button);

    const pendingButton = screen.getByRole('button', {
      name: 'Signing out…',
    });
    expect(pendingButton).toBeDisabled();
    fireEvent.click(pendingButton);
    expect(logout).toHaveBeenCalledTimes(1);

    completeLogout();
    expect(
      await screen.findByRole('heading', { name: 'Sign in REPLACE' }),
    ).toBeInTheDocument();
  });

  it('shows an error and stays on the account when logout fails', async () => {
    logout.mockRejectedValue(
      new Error('Sign-out failed. Please try again.'),
    );
    renderAccount();

    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Sign-out failed. Please try again.',
    );
    expect(
      screen.getByRole('heading', { name: 'User dashboard' }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Sign out' }),
    ).toBeEnabled();
  });
});
