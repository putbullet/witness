# WIT-56 — Référence de performance provisoire

Mesure effectuée le 12 décembre 2026 sur Docker Desktop (conteneur Linux x86_64).
Cette référence sert à vérifier et chronométrer les étapes IA disponibles.
Elle **ne représente pas** encore la durée d'une analyse WITNESS de bout en bout.

## Données et méthode

| Élément | Valeur |
| --- | --- |
| CSV | `engine/tests/fixtures/synthetic_flows_valid.csv` |
| Taille | 352 octets |
| SHA-256 | `0aea569746af73fbc809fe1d8127c4a5c81488dc8ada1d1eea1b282599af032b` |
| Observations | 3 |
| Modèle | CatBoost jetable, entraîné sur des données synthétiques uniquement pour vérifier le banc de mesure |
| Environnement | Python 3.12.16, CatBoost 1.2.10, pandas 2.2.3 |
| Répétitions | 3 passages de chauffe, puis 30 mesures |

Chaque mesure relit le CSV, valide et prépare ses colonnes avec
`FlowPreprocessor`, construit les observations, puis appelle
`CatBoostPredictor.predict_observations`. Le modèle est chargé avant le
chronométrage. L'horloge utilisée est `time.perf_counter_ns`; le 95e centile
utilise le rang supérieur dans les 30 valeurs triées. Le contrôle du nombre
d'observations et des totaux est effectué avant de retenir une mesure.

## Résultat observé

| Étape | Médiane |
| --- | ---: |
| Lecture et préparation du CSV | 15,288 ms |
| Classification | 1,365 ms |
| Total | **16,945 ms** |

Le 95e centile du temps total est **20,072 ms** ; les 30 valeurs vont de
13,512 à 20,808 ms. Le modèle de démonstration a classé les trois lignes comme
normales. Ces classes ne constituent pas une mesure de qualité du détecteur.
Les 30 valeurs brutes de cette exécution sont conservées dans
`docs/performance/wit-56-synthetic-run.json`.

## Reproduire la mesure

Depuis la racine du dépôt, dans PowerShell :

```powershell
docker compose build engine
$witnessRepo = (Resolve-Path .).Path
docker run --rm --workdir /tmp --env PYTHONPATH=/app/engine `
  --mount "type=bind,source=$witnessRepo\engine,target=/app/engine,readonly" `
  witness-engine python -m benchmarks.benchmark_detection `
  --csv /app/engine/tests/fixtures/synthetic_flows_valid.csv --synthetic-model
```

Le script affiche les 30 valeurs et leur résumé en JSON. Il accepte aussi
`--manifest /chemin/manifest.json` à la place de `--synthetic-model` lorsque le
répertoire d'un modèle validé est monté dans le conteneur et qu'un CSV compatible
avec son schéma est disponible. Le modèle synthétique est recréé dans un
répertoire temporaire à chaque exécution ; aucun artefact n'est ajouté au dépôt.

## Limites et suite

- Le CSV ne contient que trois lignes inventées et est lu depuis un montage
  Windows vers Docker. Ces chiffres ne prédisent ni le débit sur de gros fichiers
  ni le comportement sur un autre poste.
- L'entraînement et le chargement du modèle, l'extraction des flux PCAP,
  les appels HTTP, Spring Boot et l'enregistrement PostgreSQL sont exclus.
- Aucun artefact de modèle validé n'est présent dans l'environnement local.
  Le worker backend ne traite pas les demandes tant que `AnalysisResultService`
  n'est pas implémenté. La durée complète de T22 reste donc à mesurer après
  l'intégration de US14 et du modèle retenu.
- Une fois ce trajet disponible, refaire la mesure sur un CSV représentatif et
  un modèle validé, puis comparer plusieurs tailles de fichiers. Les médianes
  de préparation et de classification permettent de cibler une optimisation
  seulement si une lenteur réelle est constatée.

Le banc de mesure et ses tests sont dans `engine/benchmarks` et
`engine/tests/test_benchmark_detection.py`.
