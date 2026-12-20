# WIT-49 (T15) — Recette et mesure des explications

## État de la preuve

Cette branche prépare la recette et son outil de mesure. Les contrôles automatisés
utilisent les réponses **synthétiques** de WIT-58 et un serveur HTTP local de test.
Ils ne prouvent ni une explication du modèle enregistré, ni la latence réelle de
Spring Boot/FastAPI, ni le rendu visuel dans un navigateur. Aucun chiffre de
performance réel n'est publié ici.

| Couche | Contrôle disponible | Nature |
| --- | --- | --- |
| React → API | `frontend/src/pages/ExplanationFlow.test.jsx` : connexion, résultats, CSRF, SHAP/LIME, comparaison et erreur 504 | HTTP simulé, fixtures WIT-58 |
| Spring Boot → moteur | `backend/ExplanationGatewayIntegrationTests` : session, propriétaire, CSRF, réponses et délais | PostgreSQL Testcontainers et moteur HTTP synthétique |
| Mesure HTTP | `scripts/tests/test_measure_xai.py` : connexion, échantillons séparés, erreur 503, identité incohérente | Serveur HTTP synthétique, valeurs sans portée de performance |
| Docker et modèle | À exécuter avec un profil approuvé et des FEATURES conservées | Non réalisé dans cette branche |
| Agrégation et relecture | Dépend des API WIT-17 et WIT-68 ; ne pas inventer de route ou de durée | En attente |

## Scénario réel à reproduire

1. Démarrer la stack Compose et vérifier les quatre services. Contrôler que le
   modèle approuvé, son manifeste, le catalogue, les références et le profil
   explicatif sont installés avec leurs empreintes attendues. Un modèle `ready`
   pour la classification ne suffit pas : la passerelle doit aussi disposer
   des données FEATURES exactes et du profil XAI approuvé.
2. Utiliser un compte local **USER** jetable, propriétaire d'une analyse
   `COMPLETED` créée à partir d'une capture de référence autorisée. Noter
   `analysisId`, `captureId`, `observationId`, classe et version de modèle.
   Le PCAP synthétique `engine/tests/fixtures/witness_v1_2_reference.pcap`
   couvre la détection, mais ne produit pas à lui seul les données FEATURES
   historiques exigées par la passerelle XAI.
3. Dans le navigateur, ouvrir la page de résultats. Demander SHAP, puis LIME
   pour **la même observation** ; vérifier la classe, la version, le signe,
   les unités RAW/PROBABILITY, les graphiques et les conditions. Ouvrir la
   comparaison : les deux identités et les entrées doivent concorder, sans
   comparer les valeurs numériques des deux méthodes entre elles.
4. Répéter après déconnexion/reconnexion. Lorsque WIT-68 livre la relecture,
   retrouver les mêmes identifiants, version et valeurs enregistrées. Lorsque
   WIT-17 livre l'agrégation, vérifier son périmètre et mesurer séparément
   sa lecture. Ne pas assimiler une nouvelle explication à une relecture.
5. Vérifier un compte étranger (`404`), une session expirée (`401`), l'absence
   de FEATURES/profil (`409` ou `503` selon la cause) et un timeout moteur
   (`504`). Le message UI doit être clair et aucun échec ne doit être affiché
   comme un succès. Le timeout est couvert aujourd'hui par les tests ciblés
   Spring et React ; l'injection contrôlée dans la vraie stack reste à faire.

## Outil de mesure locale

`scripts/measure_xai.py` se connecte par session/CSRF, relit une page de
résultats puis demande SHAP et LIME **séquentiellement**. Il refuse les hôtes
non locaux et une version de modèle différente de celle attendue. Les réponses
doivent correspondre à l'observation enregistrée. Le rapport ne contient ni
mot de passe, ni cookie, ni jeton CSRF, ni vecteur de caractéristiques.

Depuis Git Bash, à la racine du dépôt, avec un compte USER jetable et une
analyse XAI réellement prête :

```bash
mkdir -p storage/xai
read -r -p 'Email du compte de test : ' WITNESS_TEST_EMAIL
read -r -s -p 'Mot de passe : ' WITNESS_TEST_PASSWORD
printf '\n'
export WITNESS_TEST_EMAIL WITNESS_TEST_PASSWORD
python scripts/measure_xai.py \
  --analysis-id '<UUID_ANALYSE_TERMINEE>' \
  --observation-id '<ID_OBSERVATION>' \
  --expected-model-version '<VERSION_APPROUVEE>' \
  --warmups 3 --runs 30 \
  --output storage/xai/wit-49-local-run.json
unset WITNESS_TEST_EMAIL WITNESS_TEST_PASSWORD
```

Si l'observation n'est pas en première page, ajouter `--page N` (page zéro
par défaut). Le script termine avec un code non nul si une méthode échoue ou
si les identités divergent ; il conserve un rapport `PARTIAL`, `UNAVAILABLE`
ou `IDENTITY_MISMATCH`, sans durée de succès inventée. Conserver les rapports
locaux sous `storage/`, non versionné. Ne publier un rapport que s'il est
revu, expurgé et étiqueté avec son environnement et son statut réel.

Chaque mesure distingue `csrfMs`, `postMs` (requête d'explication HTTP),
`totalMs` (CSRF + POST), taille de réponse et `reportedCalculationMs` fourni
par le moteur. La médiane, le minimum et le maximum sont calculés par méthode.
Le p95 par rang supérieur n'est affiché qu'à partir de 20 mesures ; les
passages de chauffe sont exclus. Aucun seuil/SLA n'est inventé. Ce client
Python n'inclut ni le chargement de page, ni le rendu React, ni la latence
réseau d'un navigateur distant.

## Vérifications automatisées

```bash
python -m unittest discover -s scripts/tests -p test_measure_xai.py -v
npm --prefix frontend test -- --run src/pages/ExplanationFlow.test.jsx
npm --prefix frontend run lint
npm --prefix frontend run build
```

CI exécute les tests du banc synthétique dans le job Python existant, avec les
tests complets du frontend, du moteur et du backend. Avant de passer T15 à
« Terminé », joindre les rapports **réels** SHAP/LIME, agrégation et relecture,
le contexte de machine/versions/tailles, les erreurs constatées, le contrôle
visuel et la revue d'un autre développeur. WIT-15, WIT-17, WIT-59 et WIT-68
restent des prérequis à surveiller.

### Exécution locale de cette branche

Le 20 décembre 2026, les 157 tests React ont passé. Les 4 tests du banc HTTP
simulé ont passé. Le test ciblé `ExplanationGatewayIntegrationTests` a passé
ses 2 cas avec PostgreSQL Testcontainers et un moteur HTTP synthétique ; son
test de corps HTTP lent a observé `504` après 15 014 ms. Ce chiffre vérifie
le délai de protection de la passerelle dans **ce test**, pas la latence d'un
calcul SHAP/LIME. La stack Compose du projet n'était pas démarrée ; aucune
mesure avec le modèle approuvé n'a été faite. Le résultat CI et la revue de la
PR restent à confirmer.
