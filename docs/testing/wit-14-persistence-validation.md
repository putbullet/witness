# WIT-14 (US14) — Validation des résultats enregistrés

Validation locale du 18 décembre 2026 avec le modèle
`WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` et le PCAP synthétique
`engine/tests/fixtures/witness_v1_2_reference.pcap`.

| Critère d'acceptation | Résultat observé |
| --- | --- |
| Prédictions et totaux liés à la capture et à l'analyse | Deux analyses ont atteint `COMPLETED` avec 2 prédictions chacune ; les totaux `1 normal + 1 suspect = 2` correspondent aux lignes enregistrées dans PostgreSQL. |
| Version du modèle conservée | L'API des résultats a renvoyé `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`. |
| Même résultat après déconnexion et redémarrage | La réponse du propriétaire était identique après reconnexion puis après redémarrage du conteneur backend et nouvelle reconnexion. |
| Aucun résultat partiel présenté comme terminé | `AnalysisWorkflowIntegrationTests` et `AnalysisResultsIntegrationTests` vérifient les transitions et la cohérence des écritures ; les 25 tests Spring Boot ciblés ont passé. |
| Isolation entre utilisateurs | Un deuxième compte connecté a reçu `404` en demandant directement les résultats du propriétaire par l'API. Aucun endpoint de modification des résultats n'est exposé à ce compte. |

Les comptes créés pour ces essais ont été désactivés après validation. Les
analyses et leurs prédictions restent dans la base de développement locale.
Le PCAP est synthétique : cet essai ne mesure pas la qualité de détection sur
du trafic réel. Le parcours n'a pas été vérifié manuellement dans un navigateur ;
les tests automatisés des pages de résultats et d'historique ont passé
(16 tests). Voir aussi `docs/testing/wit-47-pipeline-integration.md` pour le
contrôle transversal et `docs/performance/wit-56-baseline.md` pour la mesure.

La revue de code par un autre développeur et les contrôles CI de la PR qui
ajoute ces preuves restent à obtenir pour confirmer la Definition of Done
commune de WIT-42. Le statut Jira était déjà « Terminé » avant cette
validation avec le modèle réel.
