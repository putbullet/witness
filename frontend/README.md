# Witness — Frontend

Frontend React en JavaScript, initialisé avec Vite dans le cadre de WIT-38.

Les routes `/` et `/login` affichent une page de connexion responsive avec validation et réponse simulée. L’authentification réelle sera intégrée dans WIT-1.

## Démarrage local

Prérequis : Node.js 24 et npm.

Depuis la racine du dépôt, dans Git Bash :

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

## Structure

```text
frontend/
├── src/
│   ├── assets/
│   ├── components/
│   │   └── LoginForm.jsx
│   ├── pages/
│   │   └── LoginPage.jsx
│   ├── services/
│   │   ├── apiConfig.js
│   │   └── authService.js
│   ├── App.jsx
│   ├── App.css
│   ├── index.css
│   └── main.jsx
├── .env.example
├── Dockerfile
├── index.html
├── package.json
└── package-lock.json
```

`LoginForm` gère les champs, la validation et les messages. `LoginPage` compose la page. `authService.js` contient la simulation de connexion.

## Configuration du backend

Le modèle `frontend/.env.example` contient :

```dotenv
VITE_API_BASE_URL=/api
```

Pour une configuration locale, utiliser `frontend/.env.local`, exclu de Git. Redémarrer Vite après une modification de ce fichier.

`src/services/apiConfig.js` expose `API_BASE_URL`, avec `/api` comme valeur par défaut. Ce point de configuration est préparé pour l’intégration réelle dans WIT-1 ; la simulation actuelle reste indépendante du backend.

Les variables `VITE_` sont destinées au navigateur et doivent contenir uniquement des valeurs publiques.

## Connexion de démonstration

Utiliser uniquement ces identifiants fictifs :

| Champ | Valeur |
| --- | --- |
| Email | `demo@witness.test` |
| Mot de passe | `WitnessDemo123!` |

La simulation affiche une réussite ou une erreur après un court délai. Pendant ce délai, les champs et le bouton sont désactivés.

Les saisies restent dans l’état React du formulaire. Le code ne transmet pas les identifiants et ne les enregistre pas dans un stockage persistant. Le mot de passe est effacé après une réussite simulée.

Cette simulation ne crée aucune session et n’ouvre aucun accès authentifié.

## Vérification et compilation

Depuis `frontend/` :

```bash
npm run lint
npm run build
```

La compilation produit les fichiers statiques dans `dist/`.

Vérifications manuelles :

- Champs obligatoires et format de l’email.
- Erreur avec des identifiants fictifs incorrects.
- Réussite avec le compte de démonstration.
- Bouton désactivé pendant la simulation.
- Absence de requête réseau lors de la soumission.
- Affichage à une largeur de 320 px, sans défilement horizontal.
- Navigation avec Tab et soumission avec Entrée.
- Rechargement direct de `/login`.

## Utilisation avec Docker

Prérequis : Docker Desktop démarré avec les conteneurs Linux et le fichier `.env` à la racine configuré selon le [guide d’infrastructure](../docs/infrastructure.md).

Depuis la racine du dépôt :

```bash
docker compose build frontend
docker compose up -d
docker compose ps
```

Adresse par défaut :

```text
http://localhost:3000/login
```

Le Dockerfile compile React dans une étape Node, puis copie `dist/` dans l’image Nginx.

Compose démarre aussi les dépendances nécessaires. Nginx doit pouvoir joindre le service `backend:8080`.

La configuration Nginx existante conserve le proxy `/api/`, le contrôle `/nginx-health` et le rechargement des routes React.

Pour définir l’adresse de l’API pendant la compilation Docker :

```bash
docker compose build --build-arg VITE_API_BASE_URL=/api frontend
docker compose up -d
```

Les fichiers `.env` du frontend sont exclus du contexte Docker. L’argument de compilation fournit donc cette configuration à l’image.

Un changement d’adresse de l’API nécessite une nouvelle compilation du frontend.