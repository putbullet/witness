# Administrative action history

Active administrators can open **Action history** at `/admin/audit`.
`GET /api/admin/audit` uses the same session and ADMIN check as account
management. Missing or inactive sessions receive 401 and USER sessions receive 403.

The optional `action` filter accepts `CREATE`, `UPDATE`, `ACTIVATE` or
`DEACTIVATE`. Optional `from` and `to` are inclusive UTC dates (YYYY-MM-DD).
The upper boundary is midnight after the last day. Invalid actions, reversed
ranges and negative page numbers return 400. Pages start at zero and contain
up to ten events, newest first, with descending audit ID breaking timestamp ties.
The response contains `events` and `hasNext`. New actions can shift page boundaries.

Each event exposes only `occurredAt`, `action`, `outcome`, `actorId` and
`targetId`. Account changes append a SUCCESS record with empty details in the
same transaction. An audit write failure rolls back the account operation.
Failed requests, repeated requests for the current activation state and account
deletions are outside this history. Existing activity is not reconstructed.
No names, email addresses, field values, credentials or traffic data are recorded.

## Retention

There is no configured expiry or automatic purge. Records remain in
`audit_logs` indefinitely. The target UUID survives account deletion.
The actor foreign key becomes null if the actor is removed. Treat both
identifiers as sensitive and restrict database and backup access accordingly.
Before delivery, confirm runtime permissions for audit reads, inserts and
identity sequence use. The owner should approve a retention period covering
backups, exceptions for investigations and an authorized disposal procedure.
