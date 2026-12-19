# PostgreSQL role transition plan

This is a review and migration plan, not an instruction to change an existing database without approval. The current database and its privileges were not modified. PostgreSQL 16 and Flyway migrations V1–V12 were inspected. The runtime account in the existing Compose setup remains the bootstrap account until an operator performs an approved transition.

## Target roles

1. **Bootstrap/administrator:** creates the database, roles and initial schema permissions. It is never supplied to Spring at runtime.
2. **Migration:** owns WITNESS schema objects and runs Flyway. It has only the schema creation and ownership rights needed for migrations, and does not have PostgreSQL superuser, database creation, role creation, replication or bypass-RLS privileges.
3. **Runtime:** has schema usage and the application table privileges listed below; it has no schema CREATE, superuser, database creation, role creation, replication, bypass-RLS or migration-role membership.

`compose.production.yml` requires separate runtime and migration credentials and sets Secure session cookies. It does not itself prove those accounts are distinct or correctly privileged. Provision and verify them before using that override. Credentials belong in an operator-managed secret mechanism, not in a committed file or shell history.

## Fresh isolated database validation

In the separate tmpfs-backed test database, we created LOGIN roles `witness_migrator` and `witness_runtime` with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. The migration role received `USAGE, CREATE` on the test schema and applied V1–V12. The runtime role received `USAGE` on the schema, `SELECT` on application tables, `INSERT, UPDATE` on `users`, `captures` and `analyses`, and `INSERT` on `analysis_events` and `flow_predictions`. Runtime writes to Flyway history were revoked. The same role could then authenticate, list accounts, create a synthetic user and import a synthetic capture. Role attribute checks confirmed the runtime role cannot CREATE in the schema.

This is not proof that every production workload or future migration has the minimum necessary privileges. In particular, no approved model was available to exercise real prediction persistence. Re-test all lifecycle, prediction and maintenance paths before adopting these grants. New migrations must explicitly grant only the privileges needed on new objects; do not grant runtime schema CREATE. Default SELECT for future migration-owned tables was exercised in the test setup, but write privileges were removed from defaults and must be reviewed per migration.

## Existing database: backup, migration and rollback

On 17 December 2026, a private `pg_dump -Fc` snapshot and `pg_dumpall --globals-only` role snapshot were created in `/tmp/witness-db-backup.RncmQE/` with mode `0600`. The database dump restored without error into `witness_restore_20261217` inside the separate isolated PostgreSQL container. Source and restored row counts matched for users, captures, analyses, predictions and Flyway history: `3/0/0/0/12`. The globals file was captured but was not replayed, and the application was not run against the restored copy. Protect these files as sensitive; `/tmp` is not a durable backup location.

Before touching existing privileges, obtain explicit approval and a verified backup. Inventory the existing database owner, role attributes and memberships, Flyway history, grants, table/view/sequence/function ownership and dependent services. A backup must include both database contents/schema and relevant role/grant definitions, be protected as sensitive data, and be restored into a separate test database to verify that it is usable. A successful dump alone is not a verified restore. Coordinate an application maintenance window and prevent simultaneous migrations.

On a restored copy, create separate roles and passwords through the approved secret workflow; grant CONNECT and schema USAGE, grant CREATE only to the migrator, and transfer ownership of each **WITNESS-owned** table, view, sequence, function and Flyway history object to the migration role after reviewing dependencies. Avoid database-wide ownership reassignment because it could affect unrelated objects. Configure default privileges for objects created by the migration role, apply the reviewed runtime grants, and deny runtime changes to Flyway history. Verify no membership grants or PUBLIC schema permissions restore CREATE or elevated privileges. Do not run this plan against the existing database until the backup and exact object-specific commands have been reviewed and approved.

The current database is owned by the `witness` bootstrap superuser; its `public` schema is owned by `pg_database_owner`. All 12 WITNESS tables, two standalone sequences and the `model_evaluation_metrics` view are owned by `witness`. Its indexes follow table ownership. The following is a **candidate for the restored copy only**, assuming `witness_migrator` and `witness_runtime` have already been provisioned through the approved secret workflow. Review every grant against the full application, including real prediction writes, before applying it to the existing database:

```sql
BEGIN;
GRANT CONNECT ON DATABASE witness_restore_20261217 TO witness_migrator, witness_runtime;
GRANT USAGE, CREATE ON SCHEMA public TO witness_migrator;
GRANT USAGE ON SCHEMA public TO witness_runtime;
ALTER TABLE public.users OWNER TO witness_migrator;
ALTER TABLE public.captures OWNER TO witness_migrator;
ALTER TABLE public.analyses OWNER TO witness_migrator;
ALTER TABLE public.analysis_events OWNER TO witness_migrator;
ALTER TABLE public.flow_predictions OWNER TO witness_migrator;
ALTER TABLE public.analysis_artifacts OWNER TO witness_migrator;
ALTER TABLE public.analysis_feature_importance OWNER TO witness_migrator;
ALTER TABLE public.shap_explanations OWNER TO witness_migrator;
ALTER TABLE public.audit_logs OWNER TO witness_migrator;
ALTER TABLE public.model_versions OWNER TO witness_migrator;
ALTER TABLE public.model_evaluations OWNER TO witness_migrator;
ALTER TABLE public.flyway_schema_history OWNER TO witness_migrator;
ALTER VIEW public.model_evaluation_metrics OWNER TO witness_migrator;
ALTER SEQUENCE public.audit_logs_id_seq OWNER TO witness_migrator;
ALTER SEQUENCE public.flow_predictions_id_seq OWNER TO witness_migrator;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM witness_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM witness_runtime;
GRANT SELECT ON public.users, public.captures, public.analyses,
  public.analysis_events, public.flow_predictions, public.model_versions,
  public.model_evaluations TO witness_runtime;
GRANT INSERT, UPDATE ON public.users, public.captures, public.analyses TO witness_runtime;
GRANT INSERT ON public.analysis_events, public.flow_predictions TO witness_runtime;
GRANT USAGE ON SEQUENCE public.flow_predictions_id_seq TO witness_runtime;
COMMIT;
```

The candidate transaction executed successfully on the restored copy. `witness_runtime` could read `users`, `analyses` and `model_versions`, and was denied `flyway_schema_history`. The original database privileges were untouched. The isolated application role test used broader SELECT grants, so this narrower candidate still needs a full application test, including real prediction persistence. Future Flyway migrations must include explicit runtime grants for newly used objects. For a configuration-only rollback, stop writes, restore the previous backend database credentials and restart it under an approved maintenance window; the original superuser can still access objects owned by the migrator. Preserve the new database state and review any schema changes before revoking the candidate grants or disabling the new roles. A data restore requires a separate approved recovery decision.

Set the production override's runtime and Flyway credentials separately, validate that the migration user can perform a representative future migration and that the runtime role cannot create schema objects, then run authentication, capture, analysis and export smoke tests on the restored copy. A rollback must first stop application writes and preserve the new state. If a migration has changed schema or data, restore the verified backup only under a separately approved recovery plan; otherwise restore the prior reviewed grants and application configuration. Do not delete a volume or reset the database as a rollback shortcut.

## Transport and limits

The default frontend host binding is `127.0.0.1`; HTTP remains appropriate for local development only. Production requires an independently managed HTTPS termination proxy and access controls preventing bypass of that proxy. Use the production override and Secure cookies, keep internal services unpublished, strip untrusted forwarding headers at the trusted edge, and verify real HTTPS, redirects, HSTS, cookie attributes and proxy trust end to end. The repository's Nginx instance does not terminate TLS itself, and production HTTPS has not been tested.

The Nginx login limiter uses the direct peer IP, counts successful and failed attempts alike, and is per Nginx instance. Shared NATs or an upstream proxy can cause users to share a bucket; multi-instance deployments need a coordinated edge policy. Do not enable real-IP forwarding from untrusted clients.

`WITNESS_MAX_CAPTURE_PACKETS` defaults to 250,000 and `WITNESS_EXPORT_MAX_ROWS` defaults to 10,000. These are conservative, provisional safeguards; the repository's benchmark contains only three synthetic flows and does not establish safe production capacity. The existing upload limit defaults to 50 MiB, flow extraction has a 120-second subprocess timeout, and engine HTTP clients have existing timeouts. Queue depth, aggregate disk use, multi-instance concurrency and full CPU/memory limits remain unbounded and require further design and workload testing.
