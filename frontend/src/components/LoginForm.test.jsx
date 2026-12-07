import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import LoginForm from './LoginForm';
import { simulateLogin } from '../services/authService.js';

vi.mock('../services/authService.js', () => ({
  simulateLogin: vi.fn(),
}));

describe('LoginForm', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('displays an error when email is empty', () => {
    render(<LoginForm />);

    fireEvent.click(screen.getByRole('button', { name: /se connecter/i }));

    expect(
      screen.getByText('Veuillez saisir votre adresse email.')
    ).toBeInTheDocument();

    expect(simulateLogin).not.toHaveBeenCalled();
  });

  it('displays an error when email is invalid', () => {
    render(<LoginForm />);

    fireEvent.change(screen.getByLabelText(/adresse email/i), {
      target: { value: 'invalid-email' },
    });

    fireEvent.change(screen.getByLabelText(/mot de passe/i), {
      target: { value: 'password123' },
    });

    fireEvent.click(screen.getByRole('button', { name: /se connecter/i }));

    expect(
      screen.getByText('Veuillez saisir une adresse email valide.')
    ).toBeInTheDocument();

    expect(simulateLogin).not.toHaveBeenCalled();
  });

  it('displays success feedback after login', async () => {
    simulateLogin.mockResolvedValue({
      message: 'Connexion simulée réussie.',
    });

    render(<LoginForm />);

    fireEvent.change(screen.getByLabelText(/adresse email/i), {
      target: { value: 'demo@witness.test' },
    });

    fireEvent.change(screen.getByLabelText(/mot de passe/i), {
      target: { value: 'WitnessDemo123!' },
    });

    fireEvent.click(screen.getByRole('button', { name: /se connecter/i }));

    expect(
      await screen.findByText('Connexion simulée réussie.')
    ).toBeInTheDocument();
  });
});