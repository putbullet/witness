import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

import LoginForm from './LoginForm';
import { login } from '../services/sessionService.js';

vi.mock('../services/sessionService.js', () => ({
  login: vi.fn(),
}));

function renderLoginForm() {
  return render(
    <MemoryRouter initialEntries={['/login']}>
      <Routes>
        <Route path="/login" element={<LoginForm />} />

        <Route
          path="/admin"
          element={<h1>Admin dashboard</h1>}
        />

        <Route
          path="/espace"
          element={<h1>User dashboard</h1>}
        />
      </Routes>
    </MemoryRouter>
  );
}

function fillCredentials(
  email = 'user@witness.test',
  password = 'UserPass123!',
) {
  fireEvent.change(screen.getByLabelText(/email address/i), {
    target: { value: email },
  });

  fireEvent.change(screen.getByLabelText(/password/i), {
    target: { value: password },
  });
}

function submitForm() {
  fireEvent.click(
    screen.getByRole('button', { name: /sign in/i })
  );
}

describe('LoginForm', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('toggles password visibility while keeping the control accessible', () => {
    renderLoginForm();
    const password = screen.getByLabelText('Password');
    const toggle = screen.getByRole('button', { name: 'Show password' });
    expect(password).toHaveAttribute('type', 'password');
    expect(toggle.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
    fireEvent.click(toggle);
    expect(password).toHaveAttribute('type', 'text');
    expect(screen.getByRole('button', { name: 'Hide password' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('displays an error when email is empty', () => {
    renderLoginForm();

    submitForm();

    expect(
      screen.getByText('Please enter your email address.')
    ).toBeInTheDocument();

    expect(login).not.toHaveBeenCalled();
  });

  it('displays an error when email is invalid', () => {
    renderLoginForm();

    fillCredentials('invalid-email');

    submitForm();

    expect(
      screen.getByText('Please enter a valid email address.')
    ).toBeInTheDocument();

    expect(login).not.toHaveBeenCalled();
  });

  it('displays an error when password is empty', () => {
    renderLoginForm();

    fillCredentials('user@witness.test', '');

    submitForm();

    expect(
      screen.getByText('Please enter your password.')
    ).toBeInTheDocument();

    expect(login).not.toHaveBeenCalled();
  });

  it('redirects an authenticated USER to their personal space', async () => {
    login.mockResolvedValue({
      id: 'user-01',
      email: 'user@witness.test',
      firstName: 'Demo',
      lastName: 'User',
      role: 'USER',
    });

    renderLoginForm();

    fillCredentials();

    submitForm();

    expect(
      await screen.findByRole('heading', {
        name: 'User dashboard',
      })
    ).toBeInTheDocument();

    expect(login).toHaveBeenCalledTimes(1);

    expect(login).toHaveBeenCalledWith({
      email: 'user@witness.test',
      password: 'UserPass123!',
    });
  });

  it('redirects an authenticated ADMIN to the admin space', async () => {
    login.mockResolvedValue({
      id: 'admin-01',
      email: 'admin@witness.test',
      firstName: 'Demo',
      lastName: 'Admin',
      role: 'ADMIN',
    });

    renderLoginForm();

    fillCredentials('admin@witness.test');

    submitForm();

    expect(
      await screen.findByRole('heading', {
        name: 'Admin dashboard',
      })
    ).toBeInTheDocument();

    expect(login).toHaveBeenCalledTimes(1);
  });

  it('displays an error when authentication fails', async () => {
    login.mockRejectedValue(
      new Error('Incorrect email address or password.')
    );

    renderLoginForm();

    fillCredentials();

    submitForm();

    expect(
      await screen.findByText(
        'Incorrect email address or password.'
      )
    ).toBeInTheDocument();

    expect(
      screen.getByRole('button', { name: /sign in/i })
    ).toBeEnabled();

    expect(login).toHaveBeenCalledTimes(1);
  });
});
