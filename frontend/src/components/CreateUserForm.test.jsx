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
  fireEvent.change(screen.getByLabelText(/email address/i), {
    target: { value: email },
  });
  fireEvent.change(screen.getByLabelText('First name'), {
    target: { value: firstName },
  });
  fireEvent.change(screen.getByLabelText('Last name'), {
    target: { value: lastName },
  });
  fireEvent.change(screen.getByLabelText(/initial password/i), {
    target: { value: password },
  });
}

function submitForm() {
  fireEvent.click(screen.getByRole('button', { name: /create account/i }));
}

describe('CreateUserForm', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('requires valid information before calling the API', () => {
    render(<CreateUserForm />);
    submitForm();

    expect(
      screen.getByText('Please enter your email address.'),
    ).toBeInTheDocument();
    expect(screen.getByText('Please enter the first name.'))
      .toBeInTheDocument();
    expect(screen.getByText('Please enter the last name.'))
      .toBeInTheDocument();
    expect(screen.getByText('Please enter a password.'))
      .toBeInTheDocument();
    expect(createUser).not.toHaveBeenCalled();
  });

  it('rejects an invalid email and a short password', () => {
    render(<CreateUserForm />);
    fillCreateUserForm({ email: 'invalid-email', password: 'short' });
    submitForm();

    expect(
      screen.getByText('Please enter a valid email address.'),
    ).toBeInTheDocument();
    expect(
      screen.getByText('Password must be at least 8 characters long.'),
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

    expect(await screen.findByText('The account for New User was created.'))
      .toBeInTheDocument();
    expect(createUser).toHaveBeenCalledExactlyOnceWith({
      email: 'new.user@witness.test',
      firstName: 'New',
      lastName: 'User',
      password: 'NewUserPass123!',
    });
    expect(screen.getByLabelText(/initial password/i)).toHaveValue('');
  });

  it('shows the duplicate email response without clearing the form', async () => {
    createUser.mockRejectedValue(
      new Error('This email address is already in use.'),
    );
    render(<CreateUserForm />);
    fillCreateUserForm();
    submitForm();

    expect(
      await screen.findByText('This email address is already in use.'),
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/email address/i))
      .toHaveValue('new.user@witness.test');
    expect(screen.getByRole('button', { name: /create account/i }))
      .toBeEnabled();
  });
});

it('reveals and masks the initial password without losing its value or autocomplete', () => {
  render(<CreateUserForm />);
  const input = screen.getByLabelText('Initial password');
  fireEvent.change(input, { target: { value: 'sample-value' } });
  input.focus();
  fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
  expect(input).toHaveAttribute('type', 'text');
  expect(input).toHaveFocus();
  fireEvent.click(screen.getByRole('button', { name: 'Hide password' }));
  expect(input).toHaveAttribute('type', 'password');
  expect(input).toHaveValue('sample-value');
  expect(input).toHaveAttribute('autocomplete', 'new-password');
});
