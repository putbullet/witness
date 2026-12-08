import { useEffect, useRef } from 'react';
import { useOutletContext } from 'react-router';
import CreateUserForm from '../components/CreateUserForm.jsx';

export default function AccountPage() {
  const account = useOutletContext();
  const headingRef = useRef(null);

  const isAdmin = account.role === 'ADMIN';
  const title = isAdmin
    ? 'Espace administrateur'
    : 'Espace utilisateur';

  const fullName =
    `${account.firstName} ${account.lastName}`.trim() || account.email;

  useEffect(() => {
    document.title = `Witness | ${title}`;
    headingRef.current?.focus();

    return () => {
      document.title = 'Witness | Connexion';
    };
  }, [title]);

  return (
    <main className="account-page" aria-labelledby="account-title">
      <h1 id="account-title" ref={headingRef} tabIndex={-1}>
        {title}
      </h1>

      <dl className="account-details">
        <div>
          <dt>Nom</dt>
          <dd>{fullName}</dd>
        </div>

        <div>
          <dt>Adresse email</dt>
          <dd>{account.email}</dd>
        </div>

        <div>
          <dt>Rôle</dt>
          <dd>{isAdmin ? 'Administrateur' : 'Utilisateur'}</dd>
        </div>
      </dl>

      {isAdmin && <CreateUserForm />}
    </main>
  );
}
