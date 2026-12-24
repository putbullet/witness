# Witness — Frontend

React application written in JavaScript with Vite. Sign-in uses the Spring Boot backend and PostgreSQL accounts.

## Sign-in — US01

- `/login` displays the sign-in form.
- `/espace` displays a USER overview; `/espace/captures` contains capture operations.
- `/admin` displays managed USER account counts; `/admin/users` provides account management.
- Requests without a session are redirected to `/login`.
- Accounts with a different role are redirected to the route for their role.

## My profile — US22

Open **My profile** from the account menu on either dashboard. ADMIN and USER can review and edit their own first name, last name, and email address. The account role is displayed but cannot be changed here. After saving, the session ends and the user signs in again with the updated email address. The form requires a CSRF token and reports invalid or duplicate email addresses.

## Service availability — US32

ADMIN users can open **Service availability** from their dashboard to review the latest application API and analysis engine health checks. The page shows `Available`, `Unavailable`, or `Unknown`, the time of each verified check, and a clear timeout message. A failed request shows unknown states without inventing a check time. Refresh is manual and limited to one attempt every 15 seconds; the backend caches probes for 10 seconds. Engine availability does not imply that a model is loaded. USER accounts cannot access the API or the page.

The form checks required fields and email format. The fields and button are disabled while signing in.

Incorrect credentials, unknown accounts, and disabled accounts all show the same message: “Incorrect email address or password.”

Spring Security manages the session with an HttpOnly, SameSite=Lax cookie. Credentials are not stored in localStorage or sessionStorage.

Logout is covered by US02.

## Account creation — US04

From user management, an administrator can create an active USER account by entering an email address, first name, last name, and initial password of at least 8 characters. Email addresses are normalized and must be unique regardless of case. Administrators can list, edit, and deactivate USER accounts; the backend does not expose reactivation or permanent deletion.

The form reports missing and invalid fields. The backend also validates the data and rejects email addresses that are already in use. On success, the form confirms account creation and clears the submitted fields.

Only an authenticated ADMIN can call `POST /api/admin/users`. The request uses JSON and the session's CSRF token. The backend sets the role and active state; it hashes the password and never returns it in the response.

## Capture import — WIT-6

The USER workspace lets an authenticated USER import `.pcap` and `.pcapng`
files, review their metadata, and open the metadata detail panel for the
SHA-256 digest. New imports show **Pending validation**, then **Validation in
progress** while the backend worker checks the full capture. The list refreshes
while validation is active. Successful captures show **Available** and enable
the packet preview action. Rejected captures show a safe content/integrity
message; exhausted infrastructure failures show a generic validation failure.

The preview shows the first 50 packets with timestamps, IP addresses, protocol,
and captured packet length, plus whole-capture dimensions, missing-field
counts, protocol distribution, and packet-length statistics. Pending captures
cannot be previewed; the backend independently enforces this status check and
ownership. Packet summaries are not flow summaries.

Uploads use the session cookie and a fresh CSRF token. The frontend accepts a
maximum file size of 50 MiB by default; this is a usability check, while the
backend remains authoritative. Status transitions and the three-attempt
backend retry policy are described in [the backend README](../backend/README.md).
In Docker, Compose passes
`WITNESS_UPLOAD_MAX_FILE_SIZE` to the frontend build. For local Vite work, set
`VITE_CAPTURE_MAX_FILE_SIZE` in `frontend/.env.local` to match the backend
value. See the [infrastructure guide](../docs/infrastructure.md) when changing
upload limits.

## Analysis workflow, history & results

- From the USER capture library, **Available** captures provide an **Analyze capture** action (`POST /api/analyses`, protected by session cookie + CSRF token).
- Queued submissions return HTTP `202` (`PENDING`) with the analysis ID and link directly to `/espace/analyses`.
- If no approved ML model is active in PostgreSQL (`503 MODEL_UNAVAILABLE`), the UI displays an explicit unavailability error without fabricating analysis progress or predictions.
- `/espace/analyses` displays paginated personal analysis history (`GET /api/analyses?page=...`) and polls automatically while any job is `PENDING` or `RUNNING`.
- Completed analyses link to `/espace/analyses/:analysisId/results` (and `/espace/captures/:captureId/latest-results`), displaying global flow counts (`Normal` vs `Suspicious`), model version, network flow metadata (`IP:port`, protocol), predicted class, model score, suspicious probability, `all`/`normal`/`suspicious` filtering, and CSV export (`GET /api/analyses/:id/results/export.csv`).
- The results page requests SHAP explanations through the authenticated API and displays signed local contributions in a ranked chart and a complete accessible table. If the backend cannot provide an explanation, the page shows its availability error; no demo explanation is displayed in the application. Live SHAP validation still depends on the WIT-15 backend implementation.
- From the same results page, users can request SHAP and LIME for one observation. The comparison keeps the responses independent, checks prediction, model provenance, and feature inputs before aligning rows, and labels each method's scale. A failed method can be retried without hiding the successful one. Live two-method validation still depends on WIT-15.
- WIT-69 adds a keyboard-operable **context and interpretation** disclosure to calculated and saved individual explanations, both comparison methods, and the global-importance chart when a response is supplied. It displays the response's provenance and feature input units, explains the method's scientific limits, and warns about low or unavailable LIME fidelity. The local glossary describes the approved v1.2.0 feature schema; unknown schema or unit mappings remain explicitly unknown. No extra network request is required.

## Run with Docker

Prerequisites: Docker Desktop must be running, and the root `.env` file must be configured according to the [infrastructure guide](../docs/infrastructure.md).

From the repository root:

```bash
docker compose up -d --build --wait
```

Default URL:

```text
http://localhost:3000/login
```

The Dockerfile builds React with Node.js, then Nginx serves the generated files. Nginx forwards `/api/` requests to the backend and supports direct navigation to React routes.

## Develop with Vite

Prerequisites: Node.js 24, npm, and the Docker services must be running.

From the repository root:

```bash
cd frontend
npm ci
cp -n .env.example .env.local
npm run dev
```

Open the URL printed by Vite, usually:

```text
http://localhost:5173/login
```

The Vite proxy forwards `/api` to Nginx at `http://localhost:3000`. If the Docker frontend port changes, update the proxy target in `vite.config.js`.

## Configuration

The `.env.example` file contains:

```dotenv
VITE_API_BASE_URL=/api
```

`VITE_` variables are public and must not contain secrets.

After changing `.env.local`, restart Vite. For Docker, this value is provided at build time through the `VITE_API_BASE_URL` build argument.

## Code structure

- `components/LoginForm.jsx`: credential entry, validation, and submission.
- `components/CreateUserForm.jsx`: ADMIN creation of USER accounts.
- `components/captures/`: USER capture import form, workspace, metadata list, packet preview, and analysis submission (`POST /api/analyses`).
- `components/layout/`: shared dashboard shell (`DashboardLayout.jsx`), `UserPageShell.jsx`, account summary, and navigation icons.
- `components/ProtectedRoute.jsx`: session verification and role-based redirects.
- `pages/LoginPage.jsx`: sign-in page and restoration of an existing session.
- `pages/AccountPage.jsx`, `AdminDashboard.jsx`, `UserDashboard.jsx`: role-specific overviews.
- `pages/AdminUsersPage.jsx`: USER account search, creation, editing and deactivation.
- `pages/CapturesPage.jsx`: personal capture management.
- `pages/AnalysisHistoryPage.jsx`: paginated analysis history (`GET /api/analyses`) with live polling for `PENDING`/`RUNNING` jobs.
- `pages/AnalysisResultsPage.jsx`: completed analysis summary, flow classification table, filtering, CSV export, and the explanation panel.
- `components/ShapContributionChart.jsx`: signed SHAP contributions, ranked view, full feature table, and response context.
- `components/ExplanationComparison.jsx`: side-by-side SHAP/LIME results and a feature-aligned table with independent loading and retry states.
- `services/apiConfig.js`: API base URL.
- `services/sessionService.js`: CSRF, sign-in, and account lookup requests.
- `services/userManagementService.js`: ADMIN-only account listing, editing and deactivation.
- `services/captureService.js`: credentialed capture API requests and client-side file checks.
- `services/analysisService.js`: CSRF-protected analysis submission (`POST /api/analyses`) and `503 MODEL_UNAVAILABLE` handling.
- `services/analysisHistoryService.js`: paginated personal analysis history client.
- `services/analysisResultsService.js`: paginated results (`GET /api/analyses/{id}/results`, `latest-results`) and CSV export client.
- `App.jsx`: route definitions.

The backend also enforces API permissions.

## Verification

From `frontend/`:

```bash
npm test
npm run lint
npm run build
```

The build writes static files to `dist/`.

Manual checks:

- Sign in with active USER and ADMIN accounts.
- Create a USER account from an ADMIN session.
- Reject an email address that is already in use and invalid form fields.
- Reject incorrect credentials and disabled accounts.
- Validate empty fields and invalid email addresses.
- Keep the session after refreshing the page.
- Redirect to sign-in when no session exists.
- Redirect to the correct dashboard for each role.
- Import synthetic PCAP and PCAPNG files as a USER and confirm pending status.
- Confirm ADMIN pages do not expose the capture workspace.

An active account must exist in the local database to test sign-in in a browser. Backend automated tests create accounts in a separate temporary PostgreSQL database.
