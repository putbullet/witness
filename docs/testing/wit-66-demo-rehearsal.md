# WIT-66 / T32 — Préparation et répétition de la démonstration

## Périmètre

Cette fiche sert à répéter le parcours sur une instance livrable avec des données autorisées, puis à consigner les problèmes avant la présentation. Elle complète le [guide de livraison et de démonstration](../delivery.md) et la [validation du déploiement WIT-52](wit-52-delivery-validation.md).

| Élément | Instance vérifiée le 28 décembre 2026 |
| --- | --- |
| Code | `main` au commit `8727501`, avant cette fiche |
| Exécution | Quatre services Docker Compose dans un projet local isolé, avec volumes dédiés et frontend sur `127.0.0.1:3101` |
| Modèle | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`, manifest SHA-256 `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b` |
| Données | [PCAP synthétique du dépôt](../../engine/tests/fixtures/witness_v1_2_reference.pcap), 1 006 octets et deux flux IPv4 ; aucun trafic personnel ou client |
| Comptes | Comptes USER et ADMIN jetables dans la base isolée ; aucun identifiant de connexion n'est conservé dans le dépôt |

Pour refaire la démonstration, suivre la [préparation d'une instance isolée](wit-52-delivery-validation.md#reproduce-on-a-clean-environment) et vérifier que les quatre services sont `healthy`, que le modèle enregistré correspond au moteur, et que `model_ready` et `analysis_pipeline_ready` valent `true`. Utiliser un compte USER actif et un compte ADMIN de démonstration. Garder les mots de passe et le jeton interne hors des captures d'écran et des documents partagés. Les analyses et explications doivent être créées **après** le démarrage avec les paramètres XAI de l'instance.

## Fil de démonstration à répéter

Durée indicative : 8 à 10 minutes. Préparer le PCAP avant de partager l'écran et ouvrir le navigateur sur la page de connexion.

| Temps | Action à montrer | Message à expliquer |
| --- | --- | --- |
| 0–1 min | Présenter brièvement React, Spring Boot, FastAPI, PostgreSQL et le modèle actif. | La capture, les résultats et les métadonnées du modèle traversent des services distincts ; le navigateur passe par le frontend. |
| 1–2 min | Se connecter comme USER, ouvrir **My captures**, importer le PCAP synthétique et ouvrir son aperçu. | La capture est validée et devient **Available** avant analyse. |
| 2–4 min | Lancer l'analyse, suivre son état puis ouvrir son entrée dans l'historique et les résultats. | Deux observations : `flow-000000` **Suspicious / MALICIOUS** et `flow-000001` **Normal / BENIGN**. Ces libellés sont des sorties du modèle, pas une preuve d'intrusion. |
| 4–5 min | Filtrer sur **Suspicious**, exporter le CSV puis retirer le filtre. | Le CSV contient une ligne de données, correspondant à l'observation suspecte ; l'écran retrouve ensuite les deux observations. |
| 5–7 min | Ouvrir `flow-000000`, demander SHAP puis LIME et rouvrir les explications enregistrées. | Même observation et même version de modèle. SHAP explique la marge **RAW** ; LIME approxime localement le score du modèle et affiche sa fidélité locale. Leurs poids ne se comparent pas numériquement. |
| 7–9 min | Se connecter comme ADMIN : tableau de bord, historique global, disponibilité des services, évaluation et informations du modèle. | Montrer la cohérence entre l'enregistrement PostgreSQL et le modèle chargé, puis les résultats et limites mesurés. |
| 9–10 min | Conclure avec les limites et les questions. | Le PCAP est synthétique, les scores ne sont pas calibrés, seuls les flux IPv4 TCP/UDP sont pris en charge et une classification peut être erronée. Une explication décrit la décision du modèle, pas sa vérité ni une cause réseau. |

La [note d'interprétation scientifique](wit-62-xai-scientific-limitations.md) détaille les précautions sur SHAP, LIME et la qualité du modèle. Si LIME affiche une fidélité locale faible, le dire explicitement ; il s'agit d'une limite de l'approximation, pas d'un taux de précision du classifieur.

## Résultat de la répétition technique

L'instance locale isolée a démarré avec les quatre services `healthy`. `/actuator/health` a retourné `UP` ; le moteur a annoncé le modèle v1.2.0 avec `model_ready=true` et `analysis_pipeline_ready=true`. L'analyse du PCAP de référence a atteint l'état terminé et enregistré les deux prédictions attendues.

| Contrôle | Observation |
| --- | --- |
| Parcours USER dans React | Connexion, tableau de bord, résultat de l'analyse et filtre **Suspicious** affichés. Le tableau de bord indiquait une capture, une analyse terminée, une observation normale et une suspecte. |
| Export | Le fichier CSV téléchargé contenait l'en-tête et la seule ligne `flow-000000`, `Suspicious`, `MALICIOUS` ; son contenu correspondait au filtre à l'écran. |
| Explications | Création et relecture de SHAP et LIME réussies via l'API. Les deux explications enregistrées étaient identiques à leur première réponse. Dans React, SHAP affichait ses contributions RAW ; LIME affichait le score du modèle, ses conditions locales et un R² local d'environ `0,217`, à présenter avec prudence. |
| Parcours ADMIN dans React | Tableau de bord, historique global, disponibilité des services, évaluation et informations du modèle consultés. API et moteur indiqués disponibles ; la version enregistrée en base et celle chargée par le moteur étaient **Consistent**. |

**Point à préparer pour la présentation :** l'historique des actions administrateur était vide dans cette instance. Les deux comptes jetables avaient été insérés directement dans la base isolée, donc aucune action de gestion effectuée par l'interface n'était à afficher. Pour montrer cet écran avec une entrée, effectuer auparavant une action de gestion autorisée sur un compte de démonstration via l'interface ADMIN, puis vérifier son apparition. Sinon, expliquer honnêtement pourquoi la liste est vide.

## Répétition collective et clôture du ticket

Le parcours technique ci-dessus a été vérifié, mais la répétition orale par **chaque membre** n'a pas encore été constatée. Avant de considérer WIT-66 terminé, faire une répétition sur l'instance retenue pour la présentation et remplir ce relevé avec l'équipe :

| Participant | Étapes expliquées | Limites expliquées | Problème constaté / action | Date |
| --- | --- | --- | --- | --- |
| À compléter | À compléter | À compléter | À compléter | À compléter |

Après cette répétition, relire les problèmes recensés, confirmer le parcours complet, puis faire relire et intégrer cette fiche conformément au DoD du ticket. Ne pas présenter la vérification technique locale comme une répétition collective déjà réalisée.
