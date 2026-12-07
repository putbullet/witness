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
          element={<h1>Espace administrateur</h1>}
        />

        <Route
          path="/espace"
          element={<h1>Espace utilisateur</h1>}
        />
      </Routes>
    </MemoryRouter>
  );
}

function fillCredentials(
  email = 'demo@witness.test',
  password = 'WitnessDemo123!',
) {
  fireEvent.change(screen.getByLabelText(/adresse email/i), {
    target: { value: email },
  });

  fireEvent.change(screen.getByLabelText(/mot de passe/i), {
    target: { value: password },
  });
}

function submitForm() {
  fireEvent.click(
    screen.getByRole('button', { name: /se connecter/i })
  );
}

describe('LoginForm', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('displays an error when email is empty', () => {
    renderLoginForm();

    submitForm();

    expect(
      screen.getByText('Veuillez saisir votre adresse email.')
    ).toBeInTheDocument();

    expect(login).not.toHaveBeenCalled();
  });

  it('displays an error when email is invalid', () => {
    renderLoginForm();

    fillCredentials('invalid-email');

    submitForm();

    expect(
      screen.getByText('Veuillez saisir une adresse email valide.')
    ).toBeInTheDocument();

    expect(login).not.toHaveBeenCalled();
  });

  it('displays an error when password is empty', () => {
    renderLoginForm();

    fillCredentials('demo@witness.test', '');

    submitForm();

    expect(
      screen.getByText('Veuillez saisir votre mot de passe.')
    ).toBeInTheDocument();

    expect(login).not.toHaveBeenCalled();
  });

  it('redirects an authenticated USER to their personal space', async () => {
    login.mockResolvedValue({
      id: 'user-01',
      email: 'demo@witness.test',
      firstName: 'Demo',
      lastName: 'User',
      role: 'USER',
    });

    renderLoginForm();

    fillCredentials();

    submitForm();

    expect(
      await screen.findByRole('heading', {
        name: 'Espace utilisateur',
      })
    ).toBeInTheDocument();

    expect(login).toHaveBeenCalledTimes(1);

    expect(login).toHaveBeenCalledWith({
      email: 'demo@witness.test',
      password: 'WitnessDemo123!',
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
        name: 'Espace administrateur',
      })
    ).toBeInTheDocument();

    expect(login).toHaveBeenCalledTimes(1);
  });

  it('displays an error when authentication fails', async () => {
    login.mockRejectedValue(
      new Error('Adresse email ou mot de passe incorrect.')
    );

    renderLoginForm();

    fillCredentials();

    submitForm();

    expect(
      await screen.findByText(
        'Adresse email ou mot de passe incorrect.'
      )
    ).toBeInTheDocument();

    expect(
      screen.getByRole('button', { name: /se connecter/i })
    ).toBeEnabled();

    expect(login).toHaveBeenCalledTimes(1);
  });
});
