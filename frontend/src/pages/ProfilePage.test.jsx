import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Outlet, Route, Routes, useLocation } from 'react-router';
import ProfilePage from './ProfilePage.jsx';
import { updateOwnProfile } from '../services/profileService.js';

vi.mock('../services/profileService.js', () => ({ updateOwnProfile: vi.fn() }));
vi.mock('../components/layout/UserPageShell.jsx', () => ({ default: ({ children }) => <main>{children}</main> }));

const account = { id: 'user-1', firstName: 'Mina', lastName: 'Ali', email: 'mina@example.org', role: 'USER' };

function LoginDestination() {
  const location = useLocation();
  return <p>{location.state?.profileUpdated ? 'Profile saved' : 'Sign in'}</p>;
}

function renderProfile(role = 'USER') {
  const path = role === 'ADMIN' ? '/admin/profile' : '/espace/profile';
  return render(<MemoryRouter initialEntries={[path]}><Routes>
    <Route path={role === 'ADMIN' ? '/admin' : '/espace'} element={<Outlet context={{ ...account, role }} />}>
      <Route path="profile" element={<ProfilePage />} />
    </Route>
    <Route path="/login" element={<LoginDestination />} />
  </Routes></MemoryRouter>);
}

describe('ProfilePage', () => {
  beforeEach(() => vi.resetAllMocks());

  it.each(['USER', 'ADMIN'])('shows the %s account details and keeps its role read only', (role) => {
    renderProfile(role);
    expect(screen.getByRole('textbox', { name: 'First name' })).toHaveValue('Mina');
    expect(screen.getByRole('textbox', { name: 'Email address' })).toHaveValue('mina@example.org');
    expect(screen.getByText(role === 'ADMIN' ? 'Administrator' : 'User')).toBeInTheDocument();
    expect(screen.queryByRole('textbox', { name: 'Account role' })).not.toBeInTheDocument();
  });

  it('saves the edited profile and directs the user to sign in again', async () => {
    updateOwnProfile.mockResolvedValue({ ...account, email: 'new@example.org' });
    renderProfile();
    fireEvent.change(screen.getByRole('textbox', { name: 'Email address' }), { target: { value: ' new@example.org ' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Profile saved')).toBeInTheDocument();
    expect(updateOwnProfile).toHaveBeenCalledWith({ firstName: 'Mina', lastName: 'Ali', email: 'new@example.org' });
  });

  it('shows server validation errors without leaving the page', async () => {
    const failure = new Error('Please check the submitted information.');
    failure.fieldErrors = { email: 'Invalid email.' };
    updateOwnProfile.mockRejectedValue(failure);
    renderProfile();
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Invalid email.')).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Email address' })).toHaveAttribute('aria-invalid', 'true');
  });
});
