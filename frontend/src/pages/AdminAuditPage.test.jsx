import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiRequest } from '../services/sessionService.js';
import AdminAuditPage from './AdminAuditPage.jsx';

vi.mock('../services/sessionService.js', () => ({ apiRequest: vi.fn(), logout: vi.fn() }));

const event = { occurredAt: '2026-12-25T14:30:00Z', action: 'UPDATE', outcome: 'SUCCESS',
  actorId: 'actor-id', targetId: 'target-id' };
const respond = (events, hasNext = false) => apiRequest.mockResolvedValueOnce(Response.json({ events, hasNext }));

function show() {
  const admin = { role: 'ADMIN', firstName: 'Demo', lastName: 'Admin' };
  render(<MemoryRouter><Routes>
    <Route element={<Outlet context={admin} />}><Route index element={<AdminAuditPage />} /></Route>
    <Route path="/login" element={<h1>Sign in</h1>} />
  </Routes></MemoryRouter>);
}

beforeEach(() => vi.resetAllMocks());

it('applies inclusive dates and action, pages by ten and resets filters', async () => {
  respond([]);
  show();
  expect(screen.getByRole('status')).toHaveTextContent('Loading');
  expect(screen.getByRole('link', { name: 'Analysis history' })).toHaveAttribute('href', '/admin/analyses');
  expect(screen.getByRole('link', { name: 'Service availability' })).toHaveAttribute('href', '/admin/services');
  expect(screen.getByRole('link', { name: 'Action history' })).toHaveAttribute('href', '/admin/audit');
  expect(await screen.findByText('No account actions recorded.')).toBeVisible();
  fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'UPDATE' } });
  fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-12-25' } });
  fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-12-24' } });
  fireEvent.click(screen.getByText('Apply filters'));
  expect(screen.getByRole('alert')).toHaveTextContent('start date');
  expect(apiRequest).toHaveBeenCalledTimes(1);
  fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-12-25' } });
  respond(Array.from({ length: 10 }, (_, i) => ({ ...event, targetId: String(i) })), true);
  fireEvent.click(screen.getByText('Apply filters'));
  expect(await screen.findByText('Showing 1–10')).toBeVisible();
  respond([event]);
  fireEvent.click(screen.getByText('Next'));
  expect(await screen.findByText('Showing 11–11')).toBeVisible();
  expect(screen.getByText('2026-12-25 14:30:00')).toBeVisible();
  expect(screen.getByText('target-id')).toBeVisible();
  expect(apiRequest.mock.lastCall[0]).toBe('/admin/audit?page=1&action=UPDATE&from=2026-12-25&to=2026-12-25');
  respond([]);
  fireEvent.click(screen.getByText('Reset filters'));
  expect(await screen.findByText('No account actions recorded.')).toBeVisible();
  expect(apiRequest.mock.lastCall[0]).toBe('/admin/audit?page=0');
});

it('retries safely and handles a removed actor', async () => {
  apiRequest.mockRejectedValueOnce(new Error('private server detail'));
  show();
  expect(await screen.findByRole('alert')).not.toHaveTextContent('private server detail');
  respond([{ ...event, actorId: null }]);
  fireEvent.click(screen.getByText('Try again'));
  expect(await screen.findByText('Unavailable')).toBeVisible();
  expect(screen.getByText('Success')).toBeVisible();
});

it('redirects an invalid session to login', async () => {
  apiRequest.mockResolvedValueOnce(new Response(null, { status: 401 }));
  show();
  expect(await screen.findByText('Sign in')).toBeVisible();
});
