# Witness — Frontend

Application React en JavaScript avec Vite. La connexion utilise le backend Spring Boot et les comptes PostgreSQL.

## Connexion — US01

- `/login` affiche le formulaire de connexion.
- `/espace` affiche les informations du compte USER connecté.
- `/admin` affiche les informations du compte ADMIN connecté.
- Une session absente redirige vers `/login`.
- Un rôle différent redirige vers l’espace correspondant au compte.

Le formulaire vérifie les champs obligatoires et le format de l’email. Pendant la connexion, les champs et le bouton sont désactivés.

Les identifiants incorrects, les comptes inconnus et les comptes désactivés produisent le même message : « Adresse email ou mot de passe incorrect. »

La session est gérée par Spring Security avec un cookie HttpOnly et SameSite=Lax. Les identifiants ne sont pas enregistrés dans localStorage ou sessionStorage.

La déconnexion relève de US02.

## Création d’un compte — US04

Depuis son espace, un administrateur peut créer un compte USER actif en indiquant l’adresse email, le prénom, le nom et un mot de passe initial d’au moins 8 caractères. L’adresse email est normalisée et doit être unique, sans tenir compte de la casse.

Le formulaire signale les champs manquants et invalides. Le backend vérifie également les données et refuse les emails déjà utilisés. En cas de succès, le formulaire confirme la création et efface les champs saisis.

Seul un ADMIN authentifié peut appeler `POST /api/admin/users`. La requête utilise JSON et le jeton CSRF de la session. Le rôle et l’état actif sont fixés par le backend ; le mot de passe est haché et n’est pas renvoyé dans la réponse.

## Démarrage avec Docker

Prérequis : Docker Desktop démarré et fichier `.env` à la racine configuré selon le [guide d’infrastructure](../docs/infrastructure.md).

Depuis la racine du dépôt :

```bash
docker compose up -d --build --wait
```

Adresse par défaut :

```text
http://localhost:3000/login
```

Le Dockerfile compile React avec Node.js, puis Nginx sert les fichiers produits. Nginx transmet les requêtes `/api/` au backend et permet le rechargement direct des routes React.

## Développement avec Vite

Prérequis : Node.js 24, npm et les services Docker démarrés.

Depuis la racine du dépôt :

```bash
cd frontend
npm ci
cp -n .env.example .env.local
npm run dev
```

Ouvrir l’adresse indiquée par Vite, généralement :

```text
http://localhost:5173/login
```

Le proxy Vite transmet `/api` à Nginx sur `http://localhost:3000`. Si le port du frontend Docker change, adapter la cible du proxy dans `vite.config.js`.

## Configuration

Le fichier `.env.example` contient :

```dotenv
VITE_API_BASE_URL=/api
```

Les variables `VITE_` sont publiques et ne doivent contenir aucun secret.

Après modification de `.env.local`, redémarrer Vite. Pour Docker, cette valeur est fournie pendant la compilation par l’argument `VITE_API_BASE_URL`.

## Organisation du code

- `components/LoginForm.jsx` : saisie, validation et soumission.
- `components/CreateUserForm.jsx` : création ADMIN d’un compte USER.
- `components/ProtectedRoute.jsx` : vérification de session et redirection selon le rôle.
- `pages/LoginPage.jsx` : page de connexion et reprise d’une session existante.
- `pages/AccountPage.jsx` : informations du compte connecté.
- `services/apiConfig.js` : adresse de l’API.
- `services/sessionService.js` : appels CSRF, connexion et lecture du compte.
- `App.jsx` : déclaration des routes.

Les autorisations des API sont également contrôlées par le backend.

## Vérification

Depuis `frontend/` :

```bash
npm test
npm run lint
npm run build
```

La compilation produit les fichiers statiques dans `dist/`.

Vérifications manuelles :

- Connexion avec un compte actif USER et un compte actif ADMIN.
- Création d’un compte USER depuis une session ADMIN.
- Refus d’un email déjà utilisé et des champs invalides.
- Refus des identifiants incorrects et des comptes désactivés.
- Validation des champs vides et des emails invalides.
- Conservation de la session après actualisation.
- Redirection vers la connexion sans session.
- Redirection vers l’espace correspondant au rôle.

Un compte actif doit exister dans la base locale pour tester la connexion dans le navigateur. Les comptes des tests automatisés du backend sont créés dans une base PostgreSQL temporaire distincte.
