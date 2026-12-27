# WIT-51 (T17) — Recette fonctionnelle et régression

## Périmètre et environnement

Recette locale du 27 décembre 2026, à partir de `f7c4ed5` sur `main`, puis
rejouée depuis `b701dff` sur la branche WIT-51. La pile
Compose a été construite sous le projet isolé `witnesswit51`, exposé sur
`http://127.0.0.1:3101`, avec trois volumes dédiés et une base PostgreSQL neuve.
Flyway a appliqué les 14 migrations présentes. Les quatre services ont atteint
`healthy` ; `/actuator/health` répond `UP`. Un modèle actif et évalué
`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` a été enregistré dans cette base ; le
moteur annonçait `model_ready=true` et `analysis_pipeline_ready=true`.

Deux comptes jetables, `USER` et `ADMIN`, ont été créés uniquement dans cette
base. La capture [PCAP de référence synthétique](../../engine/tests/fixtures/witness_v1_2_reference.pcap)
a servi à vérifier le parcours. Les identifiants, les cookies, le jeton CSRF
et les valeurs de `.env` ne font pas partie de ce rapport.

## Parcours observés

| Parcours | Vérification | Résultat |
| --- | --- | --- |
| Connexion et rôles | Connexion `USER` et `ADMIN` par l'interface ; session, déconnexion et accès aux API protégées | Conforme : l'API d'administration répond `401` sans session et `403` au compte `USER` ; l'analyse d'un utilisateur répond `403` à l'administrateur. |
| Import et aperçu | Import PCAP par l'API publique avec session et CSRF, puis lecture de l'aperçu | `201`, capture `AVAILABLE`, aperçu `200`. L'import via le sélecteur de fichiers du navigateur n'a pas été rejoué dans cet essai. |
| Analyse | Soumission de la capture, suivi du job, relecture du résultat dans React | `202`, puis `COMPLETED` ; deux flux du modèle v1.2.0, un `MALICIOUS` et un `BENIGN`. |
| Filtre et CSV | Filtre `Suspicious` sur les résultats, comparaison de l'export CSV à l'observation affichée | Un seul flux suspect, `flow-000000`, dans la page et dans le CSV. |
| Historique | Ouverture de l'historique puis de l'analyse terminée | L'analyse et son statut sont retrouvés. |
| Supervision | Tableau de bord administrateur, santé des services, liste des analyses, audit et évaluation du modèle | API `200` pour `ADMIN` ; deux services `UP`, une évaluation du modèle. React affiche les comptes, la capture, les deux prédictions et la matrice de confusion. |
| Explication SHAP/LIME sans préparation XAI | Demande réelle des deux méthodes pour une prédiction de l'analyse | Les deux POST répondent `409 FEATURES_UNAVAILABLE`. React affiche un message d'indisponibilité sans fabriquer de graphique. |
| Explication SHAP/LIME avec entrées locales vérifiées | Préparation d'un profil et d'un artefact `FEATURES` de recette, puis POST, GET et relecture React | SHAP et LIME répondent `200` pour la même prédiction ; les deux réponses enregistrées se relisent à l'identique et s'affichent dans React. Ce profil synthétique n'est pas approuvé pour un environnement partagé. |

Les contrôles HTTP ont traversé Nginx, Spring Boot, FastAPI et PostgreSQL. Le
navigateur a confirmé la connexion, les résultats, le filtre, l'historique, la
supervision, le message d'indisponibilité sans préparation XAI et les deux
explications enregistrées après préparation locale. Ces observations démontrent le câblage et la
persistance sur la petite capture synthétique ; elles ne mesurent ni la
précision scientifique du modèle ni les performances sur de gros PCAP.

## Régression automatisée

Depuis la racine du dépôt, sous Git Bash :

```bash
npm --prefix frontend test -- --reporter=dot
npm --prefix frontend run lint
npm --prefix frontend run build
node scripts/validate_xai_contract.cjs
cd backend && ./mvnw -B -ntp test && cd ..
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W):/workspace:ro" \
  -w /tmp -e PYTHONPATH=/workspace/engine:/workspace \
  witnesswit51-engine python -m unittest discover -s /workspace/engine/tests -v
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W):/workspace:ro" \
  -w /tmp -e PYTHONPATH=/workspace/engine:/workspace \
  witnesswit51-engine python -m unittest discover -s /workspace/scripts/tests \
  -p test_measure_xai.py -v
```

| Suite | Résultat sur le poste de recette |
| --- | --- |
| Frontend Vitest | 248 tests réussis sur 248. |
| Frontend ESLint et Vite | Réussis. |
| Contrat XAI Node | Réussi : 18 schémas, 18 fixtures, 14 contrôles sémantiques et 23 cas partagés. |
| Backend Maven | 208 tests, aucune erreur ni échec ; un test de lien symbolique ignoré faute de privilège Windows. `BUILD SUCCESS`. |
| Moteur Python | 135 tests, aucun échec ni erreur ; deux recalculs du corpus complet ignorés car le CSV non versionné n'est pas présent. |
| Outil de mesure XAI | 6 tests réussis sur 6. |

La commande moteur ci-dessus utilise l'image construite pour le projet isolé
`witnesswit51`. Le code source entier est monté en lecture seule ; `/tmp` reste
inscriptible pour les fichiers temporaires de CatBoost.

Deux problèmes de portabilité des tests ont été corrigés pendant cette recette :

- La matrice de confusion utilisait `toLocaleString()` et produisait `21 314`
  sous la locale française de Windows. Le test vérifie désormais les cellules
  et leurs valeurs numériques, indépendamment du séparateur de milliers.
- Le contrôle de traversée de chemin et le contrôle de lien symbolique étaient
  réunis dans un test. Ils sont séparés : la traversée reste exécutée sur tous
  les systèmes ; le contrôle du lien symbolique est ignoré uniquement si le
  compte Windows ne peut pas créer ce lien. Sur un hôte qui le permet, le refus
  du lien reste vérifié.
- La validation du contrat XAI compare les métadonnées JSON aux empreintes
  publiées après normalisation des fins de ligne CRLF/LF. Les empreintes des
  artefacts binaires restent calculées sur leurs octets exacts.

## Recette des explications sur une pile préparée

La seconde exécution a créé une base et des volumes isolés neufs, puis a importé
la même capture synthétique. Les outils locaux déjà utilisés pour
[WIT-49](wit-49-xai-integration-performance.md) ont vérifié le manifeste du
modèle, le schéma et les 58 variables, et comparé les deux prédictions
recalculées aux lignes réellement enregistrées. Ils ont ensuite produit un
profil XAI **de test seulement**, une référence LIME synthétique et un unique
artefact `FEATURES` avec taille et SHA-256 contrôlés. Aucun de ces fichiers,
identifiants ou secrets locaux n'est versionné.
Les volumes et les comptes jetables ont été supprimés après l'essai. Cette
préparation locale ignorée par Git n'est pas une procédure de livraison
reproductible depuis un checkout neuf.

| Contrôle | SHAP | LIME |
| --- | --- | --- |
| Premier POST authentifié | `200`, 5 556 ms | `200`, 4 443 ms |
| Observation et modèle | `flow-000000`, `MALICIOUS`, v1.2.0 | Identiques à SHAP |
| Variables | 58 | Les mêmes 58 |
| Espace de sortie | `RAW`, additivité validée | `PROBABILITY`, approximation locale |
| Relecture | GET `200`, JSON identique à la réponse enregistrée ; graphique React affiché | GET `200`, JSON identique ; conditions LIME affichées dans React |

Une seule mesure par méthode ne constitue pas un indicateur de performance.
La fidélité locale LIME observée était faible (`R² = 0,184`) : ces coefficients
ne doivent pas être présentés comme une explication scientifique forte.

## Anomalie bloquante et suite

Une installation neuve dispose du modèle de classification, mais ne dispose
pas automatiquement du profil XAI approuvé, de sa somme SHA-256 et de la
référence LIME. Pour l'analyse `COMPLETED` de cette recette, la table
`analysis_artifacts` ne contient **aucun** artefact `FEATURES` ; les deux
prédictions sont pourtant accessibles dans les résultats. La passerelle refuse
donc SHAP et LIME avec `FEATURES_UNAVAILABLE`. C'est le
comportement sûr documenté dans la [passerelle XAI](wit-67-secure-explanation-gateway.md)
et le [guide de livraison](../delivery.md). La démonstration locale antérieure
de WIT-49, réutilisée ci-dessus, est ignorée par Git et non approuvée pour
l'environnement partagé. Elle prouve que le parcours XAI fonctionne **quand
ses entrées vérifiées sont fournies**, mais ne remplace pas leur production
normale ni leur approbation pour la livraison.

**T17 ne doit pas être passé à « Terminé(e) » selon ses critères actuels** tant
qu'un profil XAI validé pour
l'environnement, une référence LIME compatible et la conservation normale des
`FEATURES` n'ont pas été fournis, puis qu'une analyse neuve ne produit pas des
explications SHAP/LIME sans insertion manuelle de l'artefact. La PR de cette
recette peut être examinée comme rapport de validation partielle ; le parcours
avec le profil de test ne prouve pas à lui seul le critère complet de livraison.
