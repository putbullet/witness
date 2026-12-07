export async function simulateLogin({ email, password }) {
  await new Promise((resolve) => setTimeout(resolve, 600));

  const isValid =
    email.trim().toLowerCase() === 'demo@witness.test' &&
    password === 'WitnessDemo123!';

  if (!isValid) {
    throw new Error('Identifiants de démonstration incorrects.');
  }

  return {
    message: 'Connexion simulée réussie.',
  };
}