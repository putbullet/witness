import { render, screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import AdminServicesPage from './AdminServicesPage.jsx';
import { getServiceAvailability } from '../services/serviceAvailabilityService.js';

vi.mock('../services/serviceAvailabilityService.js', () => ({ getServiceAvailability: vi.fn() }));
vi.mock('../components/layout/UserPageShell.jsx', () => ({ default: ({ title, children }) => <main><h1>{title}</h1>{children}</main> }));

function renderPage() {
  return render(<MemoryRouter initialEntries={['/admin/services']}><Routes>
    <Route path="/admin" element={<Outlet context={{ role: 'ADMIN' }} />}>
      <Route path="services" element={<AdminServicesPage />} />
    </Route>
    <Route path="/login" element={<h1>Sign in</h1>} />
  </Routes></MemoryRouter>);
}

beforeEach(() => vi.resetAllMocks());

it('shows real check states and their recorded times', async () => {
  getServiceAvailability.mockResolvedValue([
    { service: 'application', state: 'UP', reason: 'HEALTHY', checkedAt: '2026-12-24T12:00:00Z' },
    { service: 'engine', state: 'UNKNOWN', reason: 'TIMEOUT', checkedAt: '2026-12-24T12:00:02Z' },
  ]);
  renderPage();
  expect(await screen.findByText('Available')).toBeInTheDocument();
  expect(screen.getByText('Unknown')).toBeInTheDocument();
  expect(screen.getByText('The health check timed out.')).toBeInTheDocument();
  expect(screen.getAllByText(/Last checked:/)).toHaveLength(2);
  expect(screen.getByRole('button', { name: 'Refresh available shortly' })).toBeDisabled();
});

it('clears unverified states when the request fails', async () => {
  getServiceAvailability.mockRejectedValue(new Error('Unable to check service availability.'));
  renderPage();
  expect(await screen.findByRole('alert')).toHaveTextContent('Current availability is unknown.');
  expect(screen.getAllByText('Unknown')).toHaveLength(2);
  expect(screen.getAllByText(/Last checked:/)).toHaveLength(2);
  expect(screen.getAllByText(/Not verified/)).toHaveLength(2);
});

it('redirects an expired session to sign in', async () => {
  getServiceAvailability.mockRejectedValue(Object.assign(new Error('Expired'), { status: 401 }));
  renderPage();
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
});
