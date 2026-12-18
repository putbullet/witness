# WIT-47 (T13) — Validation du pipeline de détection

## Validation avec le modèle enregistré — 18 décembre 2026

Le modèle `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` est présent dans le dépôt,
enregistré dans PostgreSQL et chargé par le moteur Compose. L'endpoint interne
`/health` a répondu `model_ready: true` et `analysis_pipeline_ready: true`.

Le test `engine/tests/test_registered_model_pipeline.py` utilise le PCAP
entièrement synthétique `engine/tests/fixtures/witness_v1_2_reference.pcap`
(12 paquets, 1 006 octets). Il extrait deux flux, les prépare et les classe
avec le modèle enregistré. Il répète la classification à partir du CSV
`engine/tests/fixtures/witness_v1_2_reference.csv` (1 892 octets, SHA-256
`d98f0444b3dce5735f413c3e0af1a5d03a5ea7328a6bee1b0a3164887ed5f92e`).
Les réponses PCAP et CSV sont identiques : deux prédictions, une normale et une
suspecte, dans le même ordre, avec la même version de modèle.

Un essai supplémentaire a traversé Nginx, Spring Boot, PostgreSQL et le moteur
IA avec deux comptes locaux temporaires. Le compte propriétaire a importé ce
PCAP, attendu l'état `AVAILABLE`, lancé l'analyse, puis obtenu `COMPLETED` en
3,106 s et 3,203 s lors de deux essais. La réponse enregistrée contenait deux prédictions,
une normale et une suspecte, et la version v1.2.0. Les totaux correspondaient
aux prédictions. Le second compte a reçu `404` pour ces résultats. Après
déconnexion et reconnexion du propriétaire, la réponse était identique. Après
redémarrage du backend, le propriétaire a retrouvé exactement la même réponse
par l'API. Les quatre comptes utilisés pour ces deux essais ont ensuite été
désactivés ; les analyses restent dans la base locale.

Les tests de l'interface des résultats et de l'historique ont passé 16 tests
sur 2 fichiers. Les 25 tests d'intégration Spring Boot ciblés ont passé. Les
tests du moteur pour les formats CSV invalides, l'indisponibilité sans modèle,
l'intégrité du PCAP et la classification ont passé (6 tests), ainsi que le test
avec le modèle enregistré (1 test). Les erreurs de format et l'indisponibilité
du moteur sont couvertes par ces tests automatisés ; elles n'ont pas été
rejouées dans l'essai manuel entre tous les conteneurs.
La suite complète du moteur a ensuite passé **98 tests** en montant le dépôt
entier dans le conteneur, afin que les tests des outils de données trouvent
également `scripts/setup_dataset.py`.

## Reproduire les contrôles

Depuis la racine du dépôt, dans PowerShell avec Docker Desktop démarré :

```powershell
docker compose up -d --build --wait
docker compose exec -T engine python -c "import json,urllib.request; d=json.load(urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=5)); print(d['model_ready'], d['model_version'], d['analysis_pipeline_ready'])"
$repo = (Resolve-Path .).Path
docker run --rm --mount "type=bind,source=$repo\engine,target=/app/engine,readonly" -w /tmp -e PYTHONPATH=/app/engine witness-engine python -m unittest discover -s /app/engine/tests -p test_registered_model_pipeline.py -v
docker run --rm --mount "type=bind,source=$repo\engine,target=/app/engine,readonly" -w /tmp -e PYTHONPATH=/app/engine witness-engine python -m unittest discover -s /app/engine/tests -p test_pipeline_integration.py -v
docker run --rm --mount "type=bind,source=$repo\engine,target=/app/engine,readonly" -w /tmp -e PYTHONPATH=/app/engine witness-engine python -m unittest discover -s /app/engine/tests -p test_capture_observations_api.py -v
docker run --rm --mount "type=bind,source=$repo,target=/app,readonly" -w /tmp -e PYTHONPATH=/app/engine witness-engine python -m unittest discover -s /app/engine/tests -v
```

Le modèle doit être enregistré selon `scripts/register_model.py` et les variables
`WITNESS_MODEL_*` doivent être renseignées dans `.env` avant de démarrer Compose.
Depuis `backend`, exécuter `./mvnw.cmd -B -ntp
"-Dtest=AnalysisResultsIntegrationTests,AnalysisWorkflowIntegrationTests,AnalysisControllerIntegrationTests"
test`. Depuis `frontend`, exécuter `npm test -- --run
src/pages/AnalysisResultsPage.test.jsx src/pages/AnalysisHistoryPage.test.jsx`.

## Portée

Le PCAP et le CSV sont synthétiques : ils prouvent le raccordement et la
reproductibilité, pas la qualité de détection sur du trafic réel. Le CSV vérifie
le modèle au niveau moteur ; l'import utilisateur accepte un PCAP. L'essai
complet avec une interface ouverte dans le navigateur, une capture réelle
autorisée et des erreurs réseau provoquées reste utile pour une validation
terrain. La revue de code et le résultat CI de la PR qui ajoute ces preuves
restent à obtenir avant de confirmer la Definition of Done commune.

## Historique

Le 13 décembre, seul `test_pipeline_integration.py` fonctionnait avec un modèle
CatBoost jetable et un CSV de trois lignes. Cette vérification provisoire ne
prouvait pas le fonctionnement avec le modèle enregistré. Elle reste conservée
pour tester les erreurs de format et la réponse sans modèle.
