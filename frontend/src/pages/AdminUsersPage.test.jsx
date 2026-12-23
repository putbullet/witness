import { fireEvent, render, screen, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import AdminUsersPage from './AdminUsersPage.jsx';
import { createUser } from '../services/sessionService.js';
import { activateUser, deactivateUser, deleteUser, listUsers, updateUser } from '../services/userManagementService.js';

vi.mock('../services/sessionService.js', () => ({ createUser: vi.fn(), logout: vi.fn() }));
vi.mock('../services/userManagementService.js', () => ({ deleteUser: vi.fn(), listUsers: vi.fn(), updateUser: vi.fn(), deactivateUser: vi.fn(), activateUser: vi.fn() }));

const account = { id: '1', email: 'alex@example.org', firstName: 'Alex', lastName: 'Smith', role: 'USER', active: true, createdAt: '2026-01-01T00:00:00Z' };
function renderPage() {
  return render(<MemoryRouter initialEntries={['/admin/users']}><Routes><Route path="/admin" element={<Outlet context={{ ...account, role: 'ADMIN' }} />}><Route path="users" element={<AdminUsersPage />} /></Route><Route path="/login" element={<h1>Sign in</h1>} /></Routes></MemoryRouter>);
}

describe('user management', () => {
  beforeEach(() => { vi.resetAllMocks(); listUsers.mockResolvedValue([account]); });

  it('loads accounts and creates a user through a dialog', async () => {
    createUser.mockResolvedValue(account);
    renderPage();
    expect(await screen.findByText('alex@example.org')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create user' }));
    const dialog = screen.getByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create account' }));
    expect(within(dialog).getByText('Please enter the first name.')).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText('Email address'), { target: { value: 'new@example.org' } });
    fireEvent.change(within(dialog).getByLabelText('First name'), { target: { value: 'New' } });
    fireEvent.change(within(dialog).getByLabelText('Last name'), { target: { value: 'User' } });
    fireEvent.change(within(dialog).getByLabelText('Initial password'), { target: { value: 'password123' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create account' }));
    expect(await screen.findByText('Account for Alex Smith created.')).toBeInTheDocument();
    expect(listUsers).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('edits and confirms deactivation of an account', async () => {
    let current = account;
    listUsers.mockImplementation(async () => [current]);
    updateUser.mockResolvedValue(account);
    deactivateUser.mockImplementation(async () => { current = { ...current, active: false }; return current; });
    renderPage(); await screen.findByText('alex@example.org');
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByLabelText('First name'), { target: { value: 'Alicia' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Account updated.')).toBeInTheDocument();
    expect(updateUser).toHaveBeenCalledWith('1', { firstName: 'Alicia', lastName: 'Smith', email: 'alex@example.org' });
    fireEvent.click(await screen.findByRole('button', { name: 'Deactivate' }));
    expect(screen.getByText(/will lose access/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Deactivate account' }));
    expect(await screen.findByText('Account deactivated.')).toBeInTheDocument();
    expect(deactivateUser).toHaveBeenCalledWith('1');
    expect(await screen.findByRole('button', { name: 'Activate' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Deactivate' })).not.toBeInTheDocument();
  });

  it('confirms activation and refreshes the persisted status and filtered row', async () => {
    let current = { ...account, active: false };
    listUsers.mockImplementation(async () => [current]);
    activateUser.mockImplementation(async () => { current = { ...current, active: true }; return current; });
    renderPage();
    expect(await screen.findByRole('button', { name: 'Activate' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
    expect(screen.getByText(/Previous sessions remain invalid/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Activate account' }));
    expect(await screen.findByText('Account activated.')).toBeInTheDocument();
    expect(activateUser).toHaveBeenCalledWith('1');
    expect(await screen.findByRole('button', { name: 'Deactivate' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'inactive' } });
    expect(screen.getByText('No accounts match your search.')).toBeInTheDocument();
  });

  it('keeps an inactive account unchanged when activation fails', async () => {
    listUsers.mockResolvedValue([{ ...account, active: false }]);
    activateUser.mockRejectedValue(new Error('Unable to activate this account.'));
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'Activate' }));
    fireEvent.click(screen.getByRole('button', { name: 'Activate account' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Unable to activate this account.');
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Deactivate' })).not.toBeInTheDocument();
  });

  it('redirects expired sessions to sign in', async () => {
    listUsers.mockRejectedValue(Object.assign(new Error('Expired'), { status: 401 }));
    renderPage();
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
  });
});

it('paginates matching accounts and resets the page on filtering', async () => {
  listUsers.mockResolvedValue(Array.from({ length: 11 }, (_, id) => ({
    ...account, id: String(id), email: `user${id}@example.org`,
  })));
  renderPage();
  expect(await screen.findByText('Showing 1–10 of 11')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Next' }));
  expect(screen.getByText('Showing 11–11 of 11')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'user2@' } });
  expect(screen.getByText('Showing 1–1 of 1')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Previous' })).toBeDisabled();
});

it('confirms deletion, refreshes once and returns from an emptied last page', async () => {
  const accounts = Array.from({ length: 11 }, (_, id) => ({
    ...account, id: String(id), email: `user${id}@example.org`,
  }));
  listUsers.mockResolvedValueOnce(accounts).mockResolvedValue(accounts.slice(0, 10));
  deleteUser.mockResolvedValue(undefined);
  renderPage();
  fireEvent.click(await screen.findByRole('button', { name: 'Next' }));
  fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
  const dialog = screen.getByRole('dialog');
  expect(dialog).toHaveTextContent('Alex Smith');
  expect(dialog).toHaveTextContent('user10@example.org');
  expect(dialog).toHaveTextContent('cannot be undone');
  expect(deleteUser).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole('button', { name: 'Delete user' }));
  expect(await screen.findByText('Showing 1–10 of 10')).toBeInTheDocument();
  expect(deleteUser).toHaveBeenCalledWith('10');
  expect(listUsers).toHaveBeenCalledTimes(2);
});

it('combines normalized search and status and keeps retention errors in the dialog', async () => {
  vi.resetAllMocks();
  listUsers.mockResolvedValue([account]);
  deleteUser.mockRejectedValue(new Error('Retained records. Deactivate instead.'));
  renderPage();
  await screen.findByText(account.email);
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: '  ALEX   smith ' } });
  fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'inactive' } });
  fireEvent.click(screen.getByRole('button', { name: 'Reset filters' }));
  expect(screen.getByRole('searchbox')).toHaveValue('');
  fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
  fireEvent.click(screen.getByRole('button', { name: 'Delete user' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Deactivate instead');
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(listUsers).toHaveBeenCalledTimes(1);
});
