import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import App from '../App.jsx';

const account = {
  id: 'account-01',
  email: 'operator@witness.test',
  firstName: 'Test',
  lastName: 'Operator',
  role: 'ADMIN',
};

function openHistory() {
  render(<MemoryRouter initialEntries={['/admin/analyses']}><App /></MemoryRouter>);
}

afterEach(() => vi.unstubAllGlobals());

it('uses the administrator endpoint and shows job metadata across pages', async () => {
  const jobs = Array.from({ length: 11 }, (_, index) => ({
    id: `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
    createdAt: '2026-12-26T09:00:00Z',
    status: index === 10 ? 'FAILED' : 'COMPLETED',
  }));
  const fetch = vi.fn((path) => Promise.resolve(path === '/api/auth/me'
    ? Response.json(account)
    : Response.json({ page: 0, hasNext: false, analyses: jobs })));
  vi.stubGlobal('fetch', fetch);
  openHistory();

  const table = await screen.findByRole('table');
  expect(screen.getByRole('heading', { name: 'Platform analysis history' })).toBeInTheDocument();
  expect(within(table).getByRole('rowheader', { name: jobs[0].id })).toBeInTheDocument();
  expect(within(table).queryByRole('link')).not.toBeInTheDocument();
  expect(screen.queryByRole('searchbox')).not.toBeInTheDocument();
  expect(fetch).toHaveBeenCalledWith('/api/admin/analyses?page=0',
    expect.objectContaining({ credentials: 'include' }));

  fireEvent.click(screen.getByRole('link', { name: 'Older analyses' }));
  expect(await screen.findByRole('rowheader', { name: jobs[10].id })).toBeInTheDocument();
  expect(within(screen.getByRole('table')).getByText('Failed')).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Newer analyses' })).toHaveAttribute('href', '/admin/analyses?page=0');
});

it('redirects a USER away from the admin route before requesting platform history', async () => {
  const fetch = vi.fn((path) => {
    if (path === '/api/auth/me') return Promise.resolve(Response.json({ ...account, role: 'USER' }));
    if (path.startsWith('/api/analyses')) {
      return Promise.resolve(Response.json({ page: 0, hasNext: false, analyses: [] }));
    }
    return Promise.resolve(Response.json([]));
  });
  vi.stubGlobal('fetch', fetch);
  openHistory();

  expect(await screen.findByText('Personal captures')).toBeInTheDocument();
  expect(fetch.mock.calls.some(([path]) => path.startsWith('/api/admin/analyses'))).toBe(false);
});
