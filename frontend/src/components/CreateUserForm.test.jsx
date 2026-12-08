import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import CreateUserForm from './CreateUserForm.jsx';
import { createUser } from '../services/sessionService.js';

vi.mock('../services/sessionService.js', () => ({
  createUser: vi.fn(),
}));

const account = {
  id: '00000000-0000-4000-8000-000000000001',
  email: 'new.user@witness.test',
  firstName: 'New',
  lastName: 'User',
  role: 'USER',
};

function fillCreateUserForm({
  email = 'new.user@witness.test',
  firstName = 'New',
  lastName = 'User',
  password = 'NewUserPass123!',
} = {}) {
  fireEvent.change(screen.getByLabelText(/adresse email/i), {
    target: { value: email },
  });
  fireEvent.change(screen.getByLabelText('Prénom'), {
    target: { value: firstName },
  });
  fireEvent.change(screen.getByLabelText('Nom'), {
    target: { value: lastName },
  });
  fireEvent.change(screen.getByLabelText(/mot de passe initial/i), {
    target: { value: password },
  });
}

function submitForm() {
  fireEvent.click(screen.getByRole('button', { name: /créer le compte/i }));
}

describe('CreateUserForm', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('requires valid information before calling the API', () => {
    render(<CreateUserForm />);
    submitForm();

    expect(
      screen.getByText('Veuillez saisir une adresse email.'),
    ).toBeInTheDocument();
    expect(screen.getByText('Veuillez saisir le prénom.'))
      .toBeInTheDocument();
    expect(screen.getByText('Veuillez saisir le nom.'))
      .toBeInTheDocument();
    expect(screen.getByText('Veuillez saisir un mot de passe.'))
      .toBeInTheDocument();
    expect(createUser).not.toHaveBeenCalled();
  });

  it('rejects an invalid email and a short password', () => {
    render(<CreateUserForm />);
    fillCreateUserForm({ email: 'invalid-email', password: 'short' });
    submitForm();

    expect(
      screen.getByText('Veuillez saisir une adresse email valide.'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Le mot de passe doit contenir au moins 8 caractères.'),
    ).toBeInTheDocument();
    expect(createUser).not.toHaveBeenCalled();
  });

  it('creates an account and clears the password field on success', async () => {
    createUser.mockResolvedValue(account);
    render(<CreateUserForm />);
    fillCreateUserForm({
      email: '  new.user@witness.test  ',
      firstName: ' New ',
      lastName: ' User ',
    });
    submitForm();

    expect(await screen.findByText('Le compte de New User a été créé.'))
      .toBeInTheDocument();
    expect(createUser).toHaveBeenCalledExactlyOnceWith({
      email: 'new.user@witness.test',
      firstName: 'New',
      lastName: 'User',
      password: 'NewUserPass123!',
    });
    expect(screen.getByLabelText(/mot de passe initial/i)).toHaveValue('');
  });

  it('shows the duplicate email response without clearing the form', async () => {
    createUser.mockRejectedValue(
      new Error('Cette adresse email est déjà utilisée.'),
    );
    render(<CreateUserForm />);
    fillCreateUserForm();
    submitForm();

    expect(
      await screen.findByText('Cette adresse email est déjà utilisée.'),
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/adresse email/i))
      .toHaveValue('new.user@witness.test');
    expect(screen.getByRole('button', { name: /créer le compte/i }))
      .toBeEnabled();
  });
});
