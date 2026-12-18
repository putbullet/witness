# WIT-56 (T22) — Mesure de référence du pipeline de détection

## Mesure avec le modèle enregistré — 18 décembre 2026

Le banc `engine/benchmarks/benchmark_detection.py` a analysé le CSV de référence
avec `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0`. Le SHA-256 brut du manifeste
dans cette exécution Windows était
`84890e2b9843fb191c9a9f3101008babea4a1953bc32e420c13499183cc5b677`.
Dans le checkout Linux de CI, les fins de ligne LF donnent
`a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b`.
Le test vérifie le contenu canonique du manifeste et fournit au chargeur le
SHA-256 des octets réellement présents sur la plateforme.

| Élément | Valeur |
| --- | --- |
| Source | `engine/tests/fixtures/witness_v1_2_reference.pcap`, 12 paquets synthétiques |
| CSV analysé | `engine/tests/fixtures/witness_v1_2_reference.csv` |
| Taille du CSV | 1 892 octets |
| SHA-256 du CSV | `d98f0444b3dce5735f413c3e0af1a5d03a5ea7328a6bee1b0a3164887ed5f92e` |
| Observations et classes | 2 flux : 1 normal, 1 suspect |
| Environnement | Docker Desktop, Linux x86_64, Python 3.12.16, CatBoost 1.2.10, pandas 2.2.3 |
| Répétitions | 3 passages de chauffe, puis 30 mesures |

Le CSV contient les six champs de métadonnées et les 58 caractéristiques du
manifeste. Il a été extrait du PCAP avec le profil `witness_v1_2`, puis limité
aux colonnes du modèle ; les autres colonnes produites par l'extracteur ne
font pas partie de son schéma. Le test de T13 vérifie que ce CSV et le PCAP
produisent les mêmes prédictions.

| Étape | Médiane sur 30 mesures |
| --- | ---: |
| Lecture et préparation du CSV | 65,927 ms |
| Classification | 7,628 ms |
| Total | **70,918 ms** |

Le 95e centile du temps total est **291,751 ms** ; les valeurs vont de 38,660
à 589,450 ms. Le modèle est chargé avant le chronométrage. Chaque mesure relit
le CSV, prépare les observations et appelle le classificateur dans le même
processus. Les 30 valeurs brutes et l'environnement sont conservés dans
`docs/performance/wit-56-model-run.json`. Le banc écarte une mesure si les
totaux ou la complétude des résultats sont incohérents.

Deux parcours séparés via Nginx, Spring Boot, PostgreSQL et le moteur ont atteint
`COMPLETED` en **3,106 s et 3,203 s** après la demande d'analyse de ce PCAP.
Ces chiffres correspondent à deux essais locaux, avec attente par sondage d'une
seconde ; ils ne constituent ni une référence statistique ni une mesure isolée
de la classification.

## Reproduire la mesure

Depuis la racine du dépôt dans PowerShell, avec l'image `witness-engine` à jour :

```powershell
$repo = (Resolve-Path .).Path
$digest = (Get-FileHash -Algorithm SHA256 'engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/manifest.json').Hash.ToLower()
docker run --rm --mount "type=bind,source=$repo\engine,target=/app/engine,readonly" -w /tmp -e PYTHONPATH=/app/engine witness-engine python -m benchmarks.benchmark_detection --csv /app/engine/tests/fixtures/witness_v1_2_reference.csv --manifest /app/engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/manifest.json --expected-manifest-sha256 $digest --expected-model-version WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0 --warmups 3 --runs 30
```

Le script affiche les échantillons et le résumé en JSON. La valeur SHA-256
attendue par l'environnement opérationnel doit provenir de l'approbation du
modèle, et non être déduite d'un fichier non fiable.

## Limites et pistes d'amélioration

- Deux flux synthétiques ne donnent ni un débit représentatif ni une mesure
  de qualité du détecteur. Refaire la mesure sur des captures autorisées de
  plusieurs tailles avant de fixer un objectif de performance.
- Le montage de fichiers Windows vers Docker et l'activité concurrente du poste
  peuvent expliquer une partie de la dispersion ; mesurer aussi sur un
  environnement de CI ou serveur stable, avec davantage de répétitions.
- Le chargement du modèle, l'extraction PCAP, le réseau, Spring Boot et
  PostgreSQL sont exclus du chronométrage du banc CSV. Mesurer ces étapes
  séparément si le parcours complet devient lent.
- La préparation domine la médiane de ce petit échantillon. Si cette tendance
  se confirme sur de vrais volumes, profiler la lecture et la validation du
  CSV avant de choisir une optimisation.

## Mesure antérieure provisoire

Le 12 décembre, le banc avait analysé un CSV synthétique de 352 octets et trois
observations avec un modèle CatBoost jetable : médiane totale 16,945 ms,
95e centile 20,072 ms. Les valeurs brutes sont conservées dans
`docs/performance/wit-56-synthetic-run.json`. Ces chiffres ne sont pas
comparables directement à la nouvelle mesure : le modèle et le schéma diffèrent.
La revue de code et le résultat CI de la PR qui ajoute cette mesure restent à
obtenir avant de confirmer la Definition of Done commune.
