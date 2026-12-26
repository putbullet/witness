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
import { logout } from '../services/sessionService.js';

vi.mock('../services/sessionService.js', () => ({
  createUser: vi.fn(),
  logout: vi.fn(),
}));

vi.mock('../services/userManagementService.js', () => ({ listUsers: () => Promise.resolve([]) }));
vi.mock('../services/accountStatisticsService.js', () => ({
  getAccountStatistics: async () => ({ period: 'All time', total: 0, active: 0, inactive: 0, snapshot: '0-0' }),
}));
vi.mock('../services/statisticsService.js', () => ({ getStatistics: async () => ({ active: 1, inactive: 0 }) }));
vi.mock('../services/captureService.js', () => ({ listCaptures: () => Promise.resolve([]) }));
vi.mock('../services/analysisHistoryService.js', () => ({ getAnalysisHistory: () => Promise.resolve({ analyses: [], hasNext: false }) }));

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
    async (role) => {
      renderAccount(role);
      await screen.findByText(role === 'ADMIN' ? 'Accounts' : 'Personal captures');
      fireEvent.click(screen.getByRole('button', { name: 'Account menu for Mina El Amrani' }));

      expect(
        screen.getByRole('button', { name: 'Sign out' }),
      ).toBeInTheDocument();
    },
  );

  it.each([['USER', '/espace/profile'], ['ADMIN', '/admin/profile']])(
    'links the %s account menu to its profile',
    async (role, path) => {
      renderAccount(role);
      await screen.findByText(role === 'ADMIN' ? 'Total users' : 'Personal captures');
      fireEvent.click(screen.getByRole('button', { name: 'Account menu for Mina El Amrani' }));
      expect(screen.getByRole('link', { name: 'My profile' })).toHaveAttribute('href', path);
    },
  );

  it('shows user management only for ADMIN accounts', async () => {
    const adminView = renderAccount('ADMIN');
    await screen.findByText('Accounts');

    expect(
      screen.getByRole('link', { name: 'User accounts' }),
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Service availability' })).toHaveAttribute('href', '/admin/services');
    expect(screen.getByRole('link', { name: 'Action history' })).toHaveAttribute('href', '/admin/audit');
    adminView.unmount();

    renderAccount('USER');
    await screen.findByText('Personal captures');

    expect(
      screen.queryByRole('link', { name: 'User accounts' }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Service availability' })).not.toBeInTheDocument();
  });

  it('shows capture navigation only for USER accounts', async () => {
    const userView = renderAccount('USER');
    await screen.findByText('Personal captures');
    expect(
      screen.getAllByRole('link', { name: 'My captures' }).length,
    ).toBeGreaterThan(0);
    expect(screen.getByRole('link', { name: 'Analysis history' })).toHaveAttribute('href', '/espace/analyses');
    userView.unmount();

    renderAccount('ADMIN');
    await screen.findByText('Accounts');

    expect(
      screen.queryByRole('link', { name: 'My captures' }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole('link', { name: 'User accounts' }),
    ).toBeInTheDocument();
  });

  it('logs out and replaces the current route with login', async () => {
    logout.mockResolvedValue(undefined);
    renderAccount();

    fireEvent.click(screen.getByRole('button', { name: 'Account menu for Mina El Amrani' }));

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

    fireEvent.click(screen.getByRole('button', { name: 'Account menu for Mina El Amrani' }));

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

    fireEvent.click(screen.getByRole('button', { name: 'Account menu for Mina El Amrani' }));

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

  it('closes the account menu on Escape and restores focus', async () => {
    renderAccount();
    await screen.findByText('Personal captures');
    const trigger = screen.getByRole('button', { name: 'Account menu for Mina El Amrani' });
    fireEvent.click(trigger);
    expect(trigger).toHaveAttribute('aria-expanded', 'true');
    screen.getByRole('button', { name: 'Sign out' }).focus();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(trigger).toHaveFocus();
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('button', { name: 'Sign out' })).not.toBeInTheDocument();
  });

  it('closes the account menu on an outside click', async () => {
    renderAccount();
    await screen.findByText('Personal captures');
    const trigger = screen.getByRole('button', { name: 'Account menu for Mina El Amrani' });
    fireEvent.click(trigger);
    fireEvent.pointerDown(document.body);
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
  });
});
