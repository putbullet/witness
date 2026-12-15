# WIT-47 — Vérification du pipeline de détection

## Ce qui est vérifiable maintenant

`engine/tests/test_pipeline_integration.py` fait passer le CSV de référence
`engine/tests/fixtures/synthetic_flows_valid.csv` par la préparation des flux
et la classification réelle du moteur. Le test crée un modèle CatBoost jetable
dans un répertoire temporaire, vérifie son manifeste et sa version, puis le
supprime. Ce modèle ne représente pas le futur détecteur approuvé.

Les assertions vérifient que les trois observations conservent leur identité et
leur ordre, que le total des classes correspond au nombre de lignes, que les
scores sont valides et que deux passages donnent exactement le même résultat.
Les deux autres CSV de référence vérifient le refus des valeurs manquantes et
des colonnes incompatibles. Sans modèle chargé, le moteur signale une
indisponibilité (503) au lieu de renvoyer des résultats partiels.

Depuis la racine du dépôt, dans Git Bash :

```bash
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$(pwd -W)/engine:/workspace/engine:ro" \
  -w /workspace/engine -e PYTHONPATH=/workspace/engine \
  witness-engine python -m unittest discover -s tests \
  -p test_pipeline_integration.py -v
```

Ces trois tests passent avec l'image `witness-engine` construite depuis `main`.
Les tests existants `test_capture_observations_api.py`,
`AnalysisResultsIntegrationTests.java` et `AnalysisWorkflowIntegrationTests.java`
couvrent séparément l'extraction PCAP, la persistance, les droits et le cycle
de vie de l'analyse.

## Vérification restante

Le ticket parle d'un CSV de référence, tandis que l'interface utilisateur
accepte un PCAP. Le CSV vérifie les étapes de préparation et de classification ;
le parcours complet utilisateur devra être essayé avec une capture autorisée.
Quand le modèle approuvé et son manifeste seront disponibles :

1. Charger le modèle validé dans le moteur et enregistrer la même version active
   dans le backend. Vérifier `analysis_pipeline_ready: true`.
2. Importer une capture PCAP de référence avec un compte utilisateur, lancer
   l'analyse et attendre son état final. Comparer les observations, les totaux
   et la version du modèle entre le moteur, les résultats enregistrés et
   l'interface, puis revérifier après reconnexion ou redémarrage.
3. Essayer une capture de format invalide et une indisponibilité du moteur.
   Vérifier l'erreur affichée, l'état de l'analyse et l'absence de résultats
   partiels présentés comme définitifs.
4. Refaire le parcours avec un deuxième compte pour confirmer l'isolation des
   résultats. Conserver les entrées, les versions et les résultats attendus pour
   rendre l'essai reproductible.

Le modèle approuvé n'est pas chargé dans l'environnement Compose actuel :
`model_ready` et `analysis_pipeline_ready` valent `false`. Ce document ne vaut
donc pas validation de bout en bout entre React, Spring Boot, PostgreSQL et le
moteur IA. T13 reste ouverte jusqu'à cet essai et à sa revue par l'équipe.
