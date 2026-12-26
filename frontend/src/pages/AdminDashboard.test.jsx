import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, it, vi } from 'vitest';
import AdminDashboard from './AdminDashboard.jsx';

vi.mock('../components/layout/DashboardLayout.jsx', () => ({
  default: ({ children }) => <main>{children}</main>,
}));

afterEach(() => vi.unstubAllGlobals());

it('shows the report period and uses the displayed snapshot when requesting an export', async () => {
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json([]))
    .mockResolvedValueOnce(Response.json({
      period: 'All time', total: 0, active: 0, inactive: 0, snapshot: '0-0',
    }))
    .mockResolvedValueOnce(new Response(null, { status: 409 }));
  vi.stubGlobal('fetch', fetch);

  render(<MemoryRouter><AdminDashboard /></MemoryRouter>);
  expect(await screen.findByText('Account statistics period: All time')).toBeInTheDocument();
  expect(screen.getByText(/The export contains zero counts/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Export account statistics CSV' }));

  expect(await screen.findByRole('alert')).toHaveTextContent('Refresh the dashboard before exporting.');
  expect(fetch).toHaveBeenLastCalledWith('/api/admin/statistics/accounts/export.csv?snapshot=0-0',
    expect.objectContaining({ credentials: 'include', headers: { Accept: 'text/csv' } }));
});
