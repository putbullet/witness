# WIT-16 / WIT-19 — Validation avec le modèle enregistré

## Périmètre de l'essai

Le modèle enregistré `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` a été utilisé dans les quatre services Docker Compose. Un compte local isolé a envoyé la capture **synthétique** `engine/tests/fixtures/witness_v1_2_reference.pcap` par l'API publique. L'analyse terminée contient deux observations, dont `flow-000000` classée `MALICIOUS`.

L'essai a nécessité un profil d'explication, un catalogue de variables, une référence LIME et un artefact `FEATURES` préparés **uniquement pour cette analyse locale**. Ils restent sous `storage/xai/`, qui est ignoré par Git. Ils ne constituent pas une approbation scientifique ou une configuration de production. Les réponses de ce modèle, sur cette capture synthétique, sont conservées comme fixtures de régression dans `frontend/src/test/fixtures/` ; elles ne contiennent aucun identifiant de connexion.

## Résultats observés

| Contrôle | Résultat |
| --- | --- |
| API publique authentifiée, SHAP | HTTP 200 ; 58 contributions ; classe cible `MALICIOUS` ; espace `RAW` ; additivité validée, résidu `0` |
| Signes SHAP | 30 positifs, 27 négatifs, 1 nul ; les signes et valeurs sont affichés tels que renvoyés |
| API publique authentifiée, LIME | HTTP 200 ; 58 conditions ; même analyse, prédiction, observation, classe, modèle et variables que SHAP ; espace `PROBABILITY` |
| Fidélité locale LIME | R² = `0.184210796313159` sur cette référence synthétique ; une revue scientifique doit juger si cette explication est exploitable |
| Interface utilisateur | Tableau comparatif de 58 variables avec présence, rang et direction ; les valeurs `RAW` et `PROBABILITY` restent distinctes |
| Téléphone et clavier | Vérifiés dans le navigateur à 319 px : aucun débordement horizontal de page ; détails SHAP et LIME ouvrables avec Entrée ; tableau défilant accessible |

Le premier essai de « Load both explanations » a révélé une incompatibilité de concurrence : SHAP et LIME étaient demandés simultanément, mais le moteur n'accepte qu'un calcul à la fois. LIME répondait « service busy ». Le composant charge désormais SHAP puis LIME, même si SHAP échoue, et empêche de relancer une méthode pendant que l'autre calcule. Le second essai dans le navigateur a affiché les deux réponses et les 58 lignes comparées, sans erreur.

## Vérifications reproductibles dans le dépôt

Depuis `frontend/` :

```bash
npm test
npm run lint
npm run build
```

Résultat local après correction : **21 fichiers de tests, 161 tests réussis** ; lint et build réussis. `RealModelExplanation.test.jsx` valide le contrat des deux réponses réelles, les signes SHAP, les 58 variables et leur comparaison. `ExplanationComparison.test.jsx` vérifie aussi l'ordre des requêtes, l'échec isolé d'une méthode, l'annulation, l'expiration de session et le refus des identités incompatibles.

## Conditions avant clôture Jira

- Faire relire l'interprétation des contributions SHAP, du faible R² LIME et des différences de direction par le responsable scientifique de l'équipe.
- Faire valider le profil, le catalogue, la référence LIME et la production normale des artefacts `FEATURES` pour l'environnement partagé ; le profil local de cet essai ne doit pas être repris tel quel.
- Faire passer la CI sur la branche, obtenir la revue d'un autre développeur et intégrer la PR à `main` selon la Definition of Done.

Ces validations externes ne sont pas couvertes par la réussite des tests locaux.
