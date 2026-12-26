import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import AdminDashboard from './AdminDashboard.jsx';
import AccountPage from './AccountPage.jsx';

vi.mock('../components/layout/DashboardLayout.jsx', () => ({
  default: ({ children }) => <main>{children}</main>,
}));

afterEach(() => vi.unstubAllGlobals());

const emptyStatistics = {
  active: 0, inactive: 0, waiting: 0, validating: 0, available: 0, rejected: 0,
  validationFailed: 0, deleted: 0, pending: 0, running: 0, completed: 0, failed: 0,
  normal: 0, suspicious: 0,
};

const emptyAccountStatistics = {
  period: 'All time', total: 0, active: 0, inactive: 0, snapshot: '0-0',
};

function stubApi({ platformResponses = [Response.json(emptyStatistics)], exportResponse = new Response(null, { status: 409 }) } = {}) {
  const results = [...platformResponses];
  const fetch = vi.fn((input) => {
    const { pathname } = new URL(input, 'http://witness.test');
    if (pathname === '/api/admin/users') return Promise.resolve(Response.json([]));
    if (pathname === '/api/admin/statistics/accounts') {
      return Promise.resolve(Response.json(emptyAccountStatistics));
    }
    if (pathname === '/api/admin/statistics') {
      return Promise.resolve(results.shift() || Response.json(emptyStatistics));
    }
    if (pathname === '/api/admin/statistics/accounts/export.csv') return Promise.resolve(exportResponse);
    return Promise.resolve(new Response(null, { status: 404 }));
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function renderAccountPage() {
  const admin = { role: 'ADMIN', firstName: 'Test', lastName: 'Admin' };
  render(<MemoryRouter><Routes>
    <Route element={<Outlet context={admin} />}><Route index element={<AccountPage />} /></Route>
    <Route path="/login" element={<h1>Sign in</h1>} />
  </Routes></MemoryRouter>);
}

it('shows the report period and uses the displayed snapshot when requesting an export', async () => {
  const fetch = stubApi();

  render(<MemoryRouter><AdminDashboard /></MemoryRouter>);
  expect(await screen.findByText('Account statistics period: All time')).toBeInTheDocument();
  expect(screen.getByText(/The export contains zero counts/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Export account statistics CSV' }));

  expect(await screen.findByRole('alert')).toHaveTextContent('Refresh the dashboard before exporting.');
  expect(fetch).toHaveBeenLastCalledWith('/api/admin/statistics/accounts/export.csv?snapshot=0-0',
    expect.objectContaining({ credentials: 'include', headers: { Accept: 'text/csv' } }));
});

it('loads one platform aggregate and displays account, capture, analysis and prediction totals', async () => {
  const fetch = stubApi({ platformResponses: [Response.json({ ...emptyStatistics,
    active: 8, inactive: 3, available: 4, deleted: 2, completed: 2, failed: 1, normal: 25, suspicious: 5 })] });
  renderAccountPage();

  for (const [name, total] of [['Accounts', '11'], ['Captures', '6'], ['Analyses', '3'], ['Model predictions', '30']]) {
    expect(within(await screen.findByRole('region', { name })).getByText(total)).toBeVisible();
  }
  expect(screen.getByText(/not confirmed attacks/)).toBeVisible();
  expect(screen.getByRole('link', { name: 'Manage users' })).toHaveAttribute('href', '/admin/users');
  expect(fetch.mock.calls.filter(([url]) => url === '/api/admin/statistics')).toHaveLength(1);
});

it('recovers from a platform statistics failure without exposing server details or inventing counts', async () => {
  stubApi({ platformResponses: [
    Response.json({ message: 'internal detail' }, { status: 500 }),
    Response.json(emptyStatistics),
  ] });
  renderAccountPage();

  const alert = await screen.findByRole('alert');
  expect(alert).toHaveTextContent('Unable to load platform statistics.');
  expect(alert).not.toHaveTextContent('internal detail');
  expect(screen.queryByRole('region', { name: 'Analyses' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByText('No analyses recorded.')).toBeVisible();
  expect(screen.queryByRole('alert')).toBeNull();
});

it('keeps valid platform statistics visible when one group is incomplete', async () => {
  stubApi({ platformResponses: [Response.json({ ...emptyStatistics, active: 5, suspicious: null })] });
  renderAccountPage();

  expect(await screen.findByRole('alert')).toHaveTextContent('Some statistics are unavailable.');
  expect(screen.getByRole('region', { name: 'Accounts' })).toHaveTextContent('5');
  expect(screen.getByText('Data unavailable')).toBeVisible();
});

it('redirects expired platform statistics sessions to sign in', async () => {
  stubApi({ platformResponses: [new Response(null, { status: 401 })] });
  renderAccountPage();

  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeVisible();
});
