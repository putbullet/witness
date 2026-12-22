# WIT-49 (T15) — Intégration et performances des explications

## État au 22 décembre 2026

Le parcours **connexion → React → Spring Boot → FastAPI → PostgreSQL → relecture React** a été vérifié localement pour SHAP et LIME avec le modèle enregistré `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`. La capture `engine/tests/fixtures/witness_v1_2_reference.pcap` est **synthétique** (1 006 octets, deux observations). Ces mesures décrivent un essai local, pas la production ni une garantie de latence.

Un profil XAI, un catalogue de variables, une référence LIME et des données `FEATURES` ont été préparés sous `storage/xai/` pour la validation locale de WIT-16/WIT-19. Ce profil, lié à la révision de pipeline `f83f91c`, n'est pas approuvé pour l'environnement partagé. Il faut aussi valider la production normale des `FEATURES`. Aucun secret ni fichier de `storage/xai/` n'est versionné.

| Élément | Contexte observé |
| --- | --- |
| Code de départ | `3ed6bba50cd65a022a017e8b31075a0c472ffb89` (`main`) |
| Plateforme | Docker Desktop Linux ; Docker 29.10.1 ; 4 processeurs ; 8,27 Go de mémoire allouable |
| Services | `db`, `engine`, `backend`, `frontend` : tous `healthy` dans Compose |
| Modèle | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` ; `/health` moteur : `model_ready=true`, `analysis_pipeline_ready=true` |
| Observation | `flow-000000`, classe `MALICIOUS`, 58 variables ; analyse `COMPLETED` appartenant à un compte local `USER` jetable |
| Accès | `http://127.0.0.1:3000`, via Nginx, session et CSRF ; requêtes séquentielles pour respecter l'admission unique du moteur |

## Calcul initial et relecture

Avant le premier POST, `GET /api/analyses/{analysisId}/explanations` renvoyait `204` pour les deux méthodes. Le POST a calculé et enregistré chaque explication ; le GET suivant a renvoyé `200` avec un JSON identique au POST. Après rechargement de la page, React a affiché « Saved explanation retrieved. » ; la comparaison a montré SHAP et LIME pour la même observation, la même classe et le même modèle, avec 58 lignes. Les espaces `RAW` et `PROBABILITY` restent distincts dans l'interface.

| Méthode | Premier POST sans résultat enregistré | Durée déclarée par le moteur | Taille JSON | GET enregistré juste après |
| --- | ---: | ---: | ---: | ---: |
| SHAP, `RAW`, TreeSHAP exact | 4 913,673 ms | 4 604 ms | 8 760 octets | 57,750 ms ; contenu identique |
| LIME, `PROBABILITY`, 2 000 échantillons, graine 42 | 4 691,880 ms | 4 589 ms | 11 368 octets | 51,855 ms ; contenu identique |

Le temps POST est mesuré côté client Python, hors obtention du jeton CSRF. Les temps totaux incluant CSRF sont 4 928,644 ms et 4 705,441 ms. `calculation.durationMs` provient du moteur et décrit le calcul initial. La fidélité locale LIME pour cette observation synthétique est faible (R² ≈ 0,184) ; son intérêt exige une interprétation scientifique.

Un deuxième passage a trouvé les deux explications déjà enregistrées. **20 POST supplémentaires par méthode** ont reçu des réponses du cache de la passerelle. Le p95 est calculé par rang supérieur sur ces 20 réponses. Il **ne mesure pas** 20 nouveaux calculs SHAP/LIME. La valeur `calculation.durationMs` répétée dans chaque réponse est celle du calcul initial.

| Réponses du cache, 20 échantillons | Médiane POST | Minimum / maximum POST | p95 POST | Médiane avec CSRF | p95 avec CSRF |
| --- | ---: | ---: | ---: | ---: | ---: |
| SHAP | 49,591 ms | 32,913 / 83,077 ms | 68,350 ms | 65,775 ms | 82,129 ms |
| LIME | 34,864 ms | 26,899 / 61,358 ms | 50,647 ms | 47,253 ms | 71,577 ms |

Les rapports complets sont conservés localement dans `storage/xai/wit-49-local-run.json` et `storage/xai/wit-49-replay-run.json`, ignorés par Git. Le p95 des calculs à froid n'est **pas** établi : un seul calcul à froid par méthode a été observé. Aucun SLA n'est supposé.

## Erreurs et protections

`ExplanationGatewayIntegrationTests` couvre session, propriété de l'analyse, CSRF, erreurs et délai moteur avec PostgreSQL Testcontainers et un moteur HTTP synthétique. Le test de corps HTTP lent a montré `504` après 15 014 ms ; c'est le délai de protection de la passerelle, pas la latence d'un calcul XAI. `ExplanationFlow.test.jsx` vérifie que l'interface affiche l'erreur 504 sans faux graphique. `test_measure_xai.py` vérifie qu'un 503 est signalé comme indisponibilité et qu'une identité de prédiction incohérente ne devient pas un succès. Le test réel de cette section n'a pas injecté de timeout dans Compose.

## Reproduire la mesure locale

`scripts/measure_xai.py` accepte uniquement une origine locale, utilise session et CSRF, vérifie l'analyse et la version attendue, puis compare l'identité, les variables et les réponses enregistrées. Il refuse aussi un changement de valeurs entre POST répétés. Il sépare premier POST, GET et POST suivants. Il n'enregistre ni mot de passe, ni cookie, ni jeton CSRF, ni vecteur `FEATURES`. Une réponse partielle, indisponible ou incohérente donne un code de sortie non nul.

Il faut d'abord enregistrer le modèle, préparer un profil XAI **validé pour l'environnement visé**, conserver les `FEATURES` de l'analyse et disposer d'un compte `USER` propriétaire. Depuis Git Bash, à la racine du dépôt :

```bash
read -r -p 'Email du compte de test : ' WITNESS_TEST_EMAIL
read -r -s -p 'Mot de passe : ' WITNESS_TEST_PASSWORD
printf '\n'
export WITNESS_TEST_EMAIL WITNESS_TEST_PASSWORD
python scripts/measure_xai.py \
  --analysis-id '<UUID_ANALYSE_TERMINEE>' \
  --observation-id '<ID_OBSERVATION>' \
  --expected-model-version 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0' \
  --warmups 1 --runs 20 \
  --output storage/xai/wit-49-local-run.json
unset WITNESS_TEST_EMAIL WITNESS_TEST_PASSWORD
```

Ajouter `--page N` si l'observation n'est pas dans la première page (numérotation depuis zéro). Pour mesurer le calcul à froid, choisir une observation sans explication enregistrée et vérifier `storedBefore.status=ABSENT`. `postPopulation=cache-first-posts` signifie que les échantillons répétés mesurent le cache. Ce client n'inclut ni le chargement de page, ni le rendu React, ni la latence d'un navigateur distant.

## Vérifications automatisées

```bash
python -m unittest discover -s scripts/tests -p test_measure_xai.py -v
npm --prefix frontend test -- --run src/pages/ExplanationFlow.test.jsx
cd backend
./mvnw -B -ntp -Dtest=ExplanationGatewayIntegrationTests test
```

Le job Python de `.github/workflows/ci.yml` exécute le banc HTTP synthétique. Les jobs frontend et backend couvrent le parcours et la passerelle. La CI de la **nouvelle PR** et la revue par un autre développeur restent à confirmer avant la clôture.

Exécution locale du 22 décembre 2026 : 6 tests du banc Python et 2 tests React réussis. Le premier lancement ciblé de `ExplanationGatewayIntegrationTests` a échoué par `HttpTimeoutException` (20 s) sur un GET avec méthode invalide, sans erreur d'assertion ; le second lancement, sans changement de code backend, a réussi ses 2 tests et observé le délai `504` à 15 012 ms. Cette intermittence doit être surveillée dans la CI ; un seul nouveau passage vert ne prouve pas que sa cause est éliminée.

## Partie encore bloquée

WIT-17 fournit une agrégation SHAP et une route **interne** `POST /internal/explanations/global` dans le moteur. Le parcours public sécurisé Spring Boot → persistance `analysis_feature_importance` → relecture React n'est pas encore livré. T15 ne peut donc pas mesurer ni valider l'agrégation globale de bout en bout. La comparaison locale SHAP/LIME ne vaut pas preuve d'agrégation globale.

**Statut recommandé : `En cours`** jusqu'à la livraison du parcours global WIT-17, la validation du profil partagé, la CI, la revue et l'intégration dans `main`. Les essais ci-dessus finalisent la partie indépendante de T15 sans déclarer le ticket entièrement terminé.
