import LoginForm from '../components/LoginForm.jsx';

export default function LoginPage() {
  return (
    <main className="login-page" aria-labelledby="login-title">
      <h1 id="login-title">Connexion à Witness</h1>
      <LoginForm />
    </main>
  );
}