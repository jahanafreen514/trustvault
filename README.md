# TrustVault — Secure Document-Sharing System

TrustVault is a confidential document-sharing backend and web application with server-side session management, strict owner/share authorization (`view` vs `download`), immediate revocation, and a tamper-evident, hash-chained append-only audit trail.

## Security Guarantees (G1–G5)

- **G1 — No unauthorized access, ever**: Documents are private by default and stored in database binary storage (`document_blobs`), never in a static-served folder. Every endpoint verifies the server-side session (`sessions` table) and checks ownership or an active non-revoked share.
- **G2 — Revoke means revoked, immediately**: Revoking access sets `revoked_at = now` and clears `share_token_hash = NULL` atomically. All subsequent requests via document ID, direct download endpoint, or share token are rejected immediately (`403 Forbidden`), with `Cache-Control: no-store, private` headers.
- **G3 — Permission levels enforced server-side**: `view`-only collaborators can view inline (with active HTML/SVG neutralized via `text/plain` + `Content-Security-Policy: sandbox`), while `download` endpoints return `403 Forbidden` unless the share is `download` or the caller is the owner.
- **G4 — Owners only**: Only the document's owner (or an `admin`) can share, revoke, delete, or read the document's audit trail.
- **G5 — Complete, tamper-evident audit trail**: Every `SIGNUP`, `LOGIN`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, and `ACCESS_DENIED` event writes an append-only row chained via `prev_hash` and `entry_hash` (SHA-256). Database triggers (`BEFORE UPDATE` and `BEFORE DELETE`) block mutations at the storage layer, and soft-deleting a document preserves its audit trail.

See [THREATS.md](THREATS.md) for the full threat model and test mapping, and [PROMPTS.md](PROMPTS.md) for the AI engineering log.

---

## Quick Start (Local)

Prerequisites: **Node.js >= 22**

```bash
npm install
npm run migrate
npm start
```

Open `http://localhost:3000`.
When `DATABASE_URL` is unset, TrustVault stores data in a persistent local SQLite database (`./data/trustvault.db`).

### Run Automated Security & Audit Tests

```bash
npm test
```

### Run with PostgreSQL (Docker Compose)

```bash
docker compose up --build
```

### Deploy to Render (Managed PostgreSQL)

1. Push to a **private** GitHub repository.
2. On Render, click **New → Blueprint** and select the repository (`render.yaml` provisions both `trustvault-app` and `trustvault-db`).
3. Verify `GET /api/health` returns `{"ok":true,"dialect":"postgres",...}`.

---

## API Summary

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Health check and active DB dialect |
| `POST` | `/api/auth/signup` | Register user & create server-side session |
| `POST` | `/api/auth/login` | Log in & create server-side session |
| `POST` | `/api/auth/logout` | Revoke current server-side session |
| `GET` | `/api/auth/me` | Current authenticated user |
| `GET` | `/api/auth/sessions` | List active server-side sessions for current user |
| `POST` | `/api/auth/logout-others` | Revoke all other active sessions |
| `GET` | `/api/dashboard` | Live vault stats, action counts, and recent audit activity |
| `POST` | `/api/contact` | Submit contact/security inquiry (`contact_messages` table) |
| `GET` | `/api/documents` | List owned and shared-with-me documents |
| `POST` | `/api/documents` | Upload private document (`multipart/form-data` field `file`) |
| `GET` | `/api/documents/:id` | Get authorized document metadata (+ active & revoked shares for owner) |
| `GET` | `/api/documents/:id/view` | View document inline (requires `view`, `download`, or owner) |
| `GET` | `/api/documents/:id/download` | Download document (requires `download` or owner) |
| `DELETE` | `/api/documents/:id` | Delete document (owner/admin only; preserves audit trail) |
| `POST` | `/api/documents/:id/share` | Share document (`{ email, permission: "view" | "download" }`) |
| `POST` | `/api/documents/:id/revoke` | Immediately revoke user access (`{ userId }`) |
| `GET` | `/api/share/:token` | Get recipient-bound share metadata |
| `GET` | `/api/share/:token/view` | View via recipient-bound share token |
| `GET` | `/api/share/:token/download` | Download via recipient-bound share token |
| `GET` | `/api/documents/:id/audit` | Read document audit trail (owner/admin only) |
| `GET` | `/api/audit-logs` | Read visible audit entries + chain verification |
| `GET` | `/api/audit-logs/verify` | Verify SHA-256 hash chain across `audit_logs` |
