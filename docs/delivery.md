# WITNESS delivery and demo

## Delivery record

The application baseline for this walkthrough is [commit 9d27ff7](https://github.com/putbullet/witness/commit/9d27ff7d556d72d3dccdaa479bc73699ef4ab753). Record the output of `git rev-parse HEAD` alongside the model version and manifest digest when sharing results from another checkout.

| Item | Value |
| --- | --- |
| Model | `WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0` |
| Manifest SHA-256 | `a50548bc7b19cafe2ceba539eec1be243bd2e89ea1bfd026ab3cde219eefff4b` |
| Input and decision | `witness-scan-no-win-58-v1`, median imputation, binary CatBoost, threshold 0.54 |
| Demo input | [Synthetic reference PCAP](../engine/tests/fixtures/witness_v1_2_reference.pcap), 1,006 bytes and two IPv4 transport flows |

The [model manifest](../engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/manifest.json) identifies the model and preprocessing artifacts. The [pipeline regression](../engine/tests/test_registered_model_pipeline.py) checks the reference capture against its CSV counterpart and the expected prediction counts.

## Architecture and API decisions

| Decision | Where to find the details |
| --- | --- |
| A single browser origin handles sessions and CSRF. Spring checks capture ownership and calls FastAPI over the private Compose network. | [Service topology](infrastructure.md), [authentication and roles](../backend/README.md#accounts-and-permissions) |
| PostgreSQL tracks jobs and commits predictions with their completion event. Named volumes hold capture and result files. | [Job lifecycle](api/README.md#execution-and-persistence), [database design](database.md) |
| The engine verifies the model artifacts against a pinned manifest. Spring selects the active, evaluated version in PostgreSQL. Both must agree before inference. | [AI architecture](ai-architecture.md), [training and validation report](model-training/WITNESS-V1.2.0-MODEL-IMPROVEMENT-REPORT.md) |
| Developers can inspect the generated Spring and FastAPI specifications locally. Individual explanations carry their model, observation, method and output space. | [Local API documentation](api/README.md#generated-documentation-and-swagger-ui), [XAI contract](api/xai/v1/README.md) |

## Demo walkthrough

Start with the [local installation](../README.md#developer-setup). Sign in with an active `USER` account. An existing administrator can create one from the user directory. On a fresh, empty local demo database, the database operator can create the first demo user as follows.

1. Run `htpasswd -nBC 10 witness-demo` (Apache HTTP utilities) and enter a new demo password at the prompts. Copy just the bcrypt hash after `witness-demo:`.
2. Open the local database console using the database name and user from your installation. With the template defaults, run `docker compose exec db psql -U witness -d witness`. Paste the hash at the prompt in this session.

   ```sql
   \prompt 'Demo bcrypt hash: ' demo_hash
   INSERT INTO users (id, email, password_hash, first_name, last_name, role, active, created_at, updated_at)
   SELECT gen_random_uuid(), 'analyst@example.test', '{bcrypt}' || :'demo_hash',
          'Demo', 'Analyst', 'USER', true, now(), now()
   WHERE NOT EXISTS (SELECT 1 FROM users);
   \q
   ```

   `INSERT 0 1` confirms creation. Sign in as `analyst@example.test` with the password you chose. If the statement inserts zero rows, use an existing demo account or ask its administrator to create a user.

| Step | Expected observation |
| --- | --- |
| Open **My captures**, choose **Import capture** and select the reference PCAP linked above. | Validation finishes and the capture becomes **Available**. Open its packet preview. |
| Start the analysis, confirm, and open analysis history. Open the completed entry. | The results show two observations, one **Normal** and one **Suspicious**. The row identifiers are `flow-000000` and `flow-000001`. |
| Select the **Suspicious** filter and **Export CSV**. | The CSV contains the header and the same single suspicious observation shown on screen. Clearing the filter restores both rows. |
| On a stack provisioned for explanations, select an observation and request SHAP or LIME. Reopen the saved result. | The explanation identifies its observation, model, target class and method. SHAP contributions use the raw class margin. LIME reports a local approximation to the model score. |

The classification demo uses the bundled model and synthetic PCAP. Live explanations require the matching XAI settings from the current `.env.example` and an analysis created after those settings are applied. The pipeline now retains the model inputs for new analyses; LIME also uses the versioned reference data. On an existing Windows checkout, check the manifest checksum and line endings before testing explanations. The [T17 functional regression report](testing/wit-51-functional-regression.md#reprise-apres-integration-des-entrees-xai) records a fresh SHAP/LIME run and the local configuration issue found during the upgrade.

When presenting results, explain that the score is uncalibrated and the model covers IPv4 TCP/UDP flows. A suspicious label can be a false alarm. Explanations describe the model's prediction, and LIME's local fit can be weak. See the [model limitations](../README.md#honest-known-limitations-v120) and [scientific interpretation guide](testing/wit-62-xai-scientific-limitations.md).

On 26 December 2026, this baseline was built with fresh Compose volumes. After Flyway startup and model registration, both engine readiness fields were true. An HTTP run through Nginx verified first login, upload, packet preview, completed history, both prediction counts and a filtered CSV matching the suspicious observation. The XAI step above uses the separately recorded walkthrough.

See the [WIT-52 clean deployment record](testing/wit-52-delivery-validation.md) for a later release candidate, isolated Compose setup, and restart checks.
