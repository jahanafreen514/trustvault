# PROMPTS.md — AI Collaboration & Bug-Catching Log

*(All commit links point to [`jahanafreen514/trustvault`](https://github.com/jahanafreen514/trustvault).)*

---

### Entry 1 — 2026-12-05 — Server-Side Sessions vs. Stateless JWT (Authentication & Revocation)
- **What I asked for**: Authentication design for TrustVault accounts (`signup`, `login`, `logout`, and request auth middleware).
- **What the AI initially proposed**: Using stateless signed HS256 JWTs so every request can be verified purely in memory without a database lookup.
- **What was wrong with it**: The TrustVault specification explicitly states *"Sessions and passwords handled server-side."* With stateless JWTs, calling `POST /api/auth/logout` cannot invalidate a stolen or active token before its expiry timestamp, and client-readable tokens risk leaking role claims.
- **What I did instead**: Implemented opaque 256-bit random session tokens hashed with SHA-256 and stored in a `sessions` table (`token_hash`, `expires_at`, `revoked_at`). `requireAuth` checks the database on every request and `logout` sets `revoked_at` immediately.
- **Commit**: [`748baa0`](https://github.com/jahanafreen514/trustvault/commit/748baa0) (`src/auth.js`, `src/services/authService.js`)

---

### Entry 2 — 2026-12-05 — Preserving the Audit Trail When Deleting a Document (Audit Trail)
- **What I asked for**: Database schema for `documents`, `document_blobs`, and `audit_logs` with clean foreign key constraints.
- **What the AI initially proposed**: Adding `ON DELETE CASCADE` to foreign keys referencing `documents(id)` (including `audit_logs.document_id`) and deleting the `documents` row on `DELETE /api/documents/:id`.
- **What was wrong with it**: If `audit_logs.document_id` used `ON DELETE CASCADE`, deleting a document would either wipe all historical `UPLOAD`, `SHARE`, `VIEW`, and `DOWNLOAD` audit records (violating G5: *"entries cannot be altered or removed"*) or fail against the `audit_logs` `BEFORE DELETE` trigger.
- **What I did instead**: Removed `ON DELETE CASCADE` from `audit_logs.document_id` and changed `deleteDocument` to soft-delete `documents.deleted_at` and delete only `document_blobs` (to reclaim storage) while revoking active shares and appending a `DELETE` entry to `audit_logs`.
- **Commit**: [`2322b26`](https://github.com/jahanafreen514/trustvault/commit/2322b26) & [`5d071ee`](https://github.com/jahanafreen514/trustvault/commit/5d071ee) (`src/db/migrations/001_initial_schema.js`, `src/services/documentService.js`)

---

### Entry 3 — 2026-12-05 — Linearizing the Audit Hash Chain Under Concurrency (Audit Trail)
- **What I asked for**: Tamper-evident hash-chaining (`prev_hash` → `entry_hash`) when appending rows to `audit_logs` in PostgreSQL.
- **What the AI initially produced**: Reading `SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1` inside a normal `BEGIN` transaction and inserting the next row.
- **What was wrong with it**: Under PostgreSQL's default `READ COMMITTED` isolation, two concurrent `VIEW` or `LOGIN` requests can both read the same `entry_hash` as `prev_hash` before either commits, creating a forked hash chain that fails sequential `verifyAuditChain()` checks.
- **What I did instead**: Added `LOCK TABLE audit_logs IN EXCLUSIVE MODE` inside `appendAuditLogTx` when running on PostgreSQL (while SQLite already serializes write transactions via `BEGIN IMMEDIATE`), guaranteeing a strictly linear hash chain without blocking concurrent `SELECT`s.
- **Commit**: [`748baa0`](https://github.com/jahanafreen514/trustvault/commit/748baa0) (`src/services/auditService.js`)

---

### Entry 4 — 2026-12-05 — Preventing Share-Link Forwarding, Caching & Stored XSS (Access Control)
- **What I asked for**: Implementing `/api/share/:token/view` and `/api/documents/:id/view` for shared documents.
- **What the AI initially sketched**: Allowing anyone who knows a `shareToken` to open the file, and streaming uploaded files with their raw `mime_type` (e.g., `text/html` or `image/svg+xml`).
- **What was wrong with it**:
  1. An unauthenticated bearer-link or non-user-bound share token lets a third user open a document if the URL is forwarded, and browser caching can keep serving a file briefly after revocation (violating G1/G2).
  2. Serving uploaded `.html` or `.svg` files inline on the app origin allows Stored XSS to steal session access and make API calls as the victim.
- **What I did instead**: Bound `share_token_hash` to `document_shares.user_id` and enforced `requireAuth` + `row.shared_user_id === requester.id` + `revoked_at IS NULL` on every access; cleared `share_token_hash = NULL` on revoke; added `Cache-Control: no-store, private`; and downgraded active HTML/SVG/XML MIME types to `text/plain` with `Content-Security-Policy: sandbox; default-src 'none'` on inline `/view`.
- **Commit**: [`5d071ee`](https://github.com/jahanafreen514/trustvault/commit/5d071ee) (`src/services/documentService.js`, `src/app.js`)

---

### Entry 5 — 2026-12-05 — Relative Import Path Bug Caught by Automated Tests (Engineering)
- **What I asked for**: Moving `errors.js` into `src/errors.js` and importing it from `src/auth.js` and `src/services/*.js`.
- **What the AI produced**: Used `import { unauthorized } from '../errors.js'` inside `src/auth.js` (copying the `../errors.js` relative path used by files inside `src/services/`).
- **What was wrong with it**: `src/auth.js` sits directly in `src/`, so `../errors.js` resolved outside `src/` and threw `ERR_MODULE_NOT_FOUND` as soon as `npm test` ran.
- **What I did instead**: Fixed the import in `src/auth.js` to `'./errors.js'` and re-ran `npm test` to confirm all security and audit tests pass.
- **Commit**: [`2050172`](https://github.com/jahanafreen514/trustvault/commit/2050172) (`src/auth.js`, `test/trustvault.test.js`)

---

### Entry 6 — 2026-12-05 — Additive Migration for `contact_messages` on an Already-Migrated DB (Engineering)
- **What I asked for**: Adding database persistence for the Contact page alongside the Dashboard analytics endpoint.
- **What the AI noted before editing**: Adding a new table inside `001_initial_schema.js` would be skipped on an already-provisioned database (like Render's PostgreSQL) because `schema_migrations` already marked `001_initial_schema` as applied.
- **What I did instead**: Created a separate numbered migration [`002_contact_messages.js`](src/db/migrations/002_contact_messages.js) and registered it in `src/db/migrations/index.js` so existing deployments apply the new table automatically without resetting data.
- **Commit**: [`609c045`](https://github.com/jahanafreen514/trustvault/commit/609c045) (`src/db/migrations/002_contact_messages.js`, `src/db/migrations/index.js`, `src/app.js`)
