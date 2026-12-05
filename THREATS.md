# THREATS.md — Threat Model & Proof Tests

This document catalogs the concrete ways an attacker or misbehaving user could try to reach unauthorized documents, escalate permissions, bypass revocation, or tamper with the audit trail in **TrustVault**, along with the exact server-side controls and automated tests in [test/trustvault.test.js](test/trustvault.test.js) that prove each mitigation.

---

## T1 — Unauthenticated Access, Stale Sessions After Logout & Role Self-Escalation
- **Attack Vector**:
  1. Calling `/api/documents`, `/api/documents/:id/view`, `/api/documents/:id/download`, or `/api/audit-logs` without a valid session.
  2. Submitting `{"role": "admin"}` in the `POST /api/auth/signup` JSON payload to become an admin.
  3. Reusing a captured session cookie or `Bearer` token after the user has logged out.
- **How TrustVault Stops It**:
  - `signup` ([src/services/authService.js](src/services/authService.js)) ignores any client-supplied `role` field; `role` defaults to `'user'` unless the email is listed in server-side `ADMIN_EMAILS`.
  - Sessions are opaque random tokens stored as SHA-256 hashes in the `sessions` table ([src/auth.js](src/auth.js)). `requireAuth` checks `revoked_at IS NULL AND expires_at > now` on every request; `logout` immediately sets `revoked_at`.
- **Proof Test**:
  - `T1 & G1: Server-side sessions, role escalation prevention, and immediate logout revocation` in [test/trustvault.test.js](test/trustvault.test.js).

---

## T2 — Direct Object Reference (IDOR) / Document ID Guessing / Static File Probing
- **Attack Vector**:
  - An authenticated user guesses or enumerates a UUID (`documentId`) and calls `GET /api/documents/:id`, `/view`, `/download`, or `/audit`, or probes static URLs like `/uploads/<filename>` to bypass UI hiding.
- **How TrustVault Stops It**:
  - Uploaded file bytes are **never** written to `public/` or any static folder. They are stored in PostgreSQL/SQLite `document_blobs` ([src/db/migrations/001_initial_schema.js](src/db/migrations/001_initial_schema.js)) and streamed only through authenticated route handlers.
  - `getDocumentDetails`, `accessDocumentContent` ([src/services/documentService.js](src/services/documentService.js)), and `getDocumentAuditLogs` ([src/services/auditService.js](src/services/auditService.js)) verify ownership or an active non-revoked share on the server before reading metadata or blobs. Unauthorized attempts log an `ACCESS_DENIED` audit entry and return `403 Forbidden` without leaking document titles or filenames.
- **Proof Test**:
  - `T2 & G1: Documents are private by default and unshared users cannot reach metadata, view, download, or audit` in [test/trustvault.test.js](test/trustvault.test.js).

---

## T3 — Stale Links, Browser Caching & Stolen Share Tokens After Revocation (G2)
- **Attack Vector**:
  1. A user whose access was revoked retries a previously working `/api/documents/:id/download` URL, `/api/share/:token/view` link, or cached browser copy.
  2. A recipient forwards or leaks their `/api/share/:token/...` URL to a third user.
- **How TrustVault Stops It**:
  - Share tokens are stored hashed (`share_token_hash`) on `document_shares` and tied to `document_shares.user_id`. `accessDocumentContent` rejects any request where `row.shared_user_id !== requester.id` (`403`).
  - `revokeDocumentShare` sets `revoked_at = now` and clears `share_token_hash = NULL` inside a transaction. Every subsequent request via document ID or share token fails immediately (`403`). Re-sharing generates a brand-new token so old tokens remain permanently dead.
  - All `/view` and `/download` responses include `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache` ([src/app.js](src/app.js)) so browsers/proxies do not cache sensitive content across revocations.
- **Proof Test**:
  - `T3 & G2: Revoke blocks document ID, direct download, and share token immediately, and share tokens cannot be stolen by another user` in [test/trustvault.test.js](test/trustvault.test.js).

---

## T4 — Permission Escalation (`view` Attempting `download` or Re-Sharing) (G3)
- **Attack Vector**:
  - A user granted `view` permission bypasses the disabled UI button and sends `GET /api/documents/:id/download` or `GET /api/share/:token/download`, or calls `POST /api/documents/:id/share` to grant themselves `download`.
- **How TrustVault Stops It**:
  - `accessDocumentContent` checks `if (mode === 'download' && effectivePermission === 'view')`, logs `ACCESS_DENIED`, and returns `403 Forbidden`.
  - `shareDocument` requires `doc.owner_id === actor.id || actor.role === 'admin'`.
- **Proof Test**:
  - `T4 & G3: View-only users cannot download or alter sharing on the server` in [test/trustvault.test.js](test/trustvault.test.js).

---

## T5 — Non-Owner Management Actions & Audit Snooping (G4)
- **Attack Vector**:
  - A collaborator (even with `download` permission) attempts to share the document with someone else, revoke another collaborator, delete the document, or read the owner's audit log (`GET /api/documents/:id/audit`).
- **How TrustVault Stops It**:
  - `shareDocument`, `revokeDocumentShare`, `deleteDocument`, and `getDocumentAuditLogs` explicitly check `doc.owner_id === actor.id || actor.role === 'admin'` on the server, log `ACCESS_DENIED`, and return `403 Forbidden`.
- **Proof Test**:
  - `T5 & G4: Owners only — shared user with download access still cannot share, revoke, delete, or read audit log; admin can read audit` in [test/trustvault.test.js](test/trustvault.test.js).

---

## T6 — Stored XSS & Path Traversal via Uploaded Files
- **Attack Vector**:
  - An attacker uploads `../../evil.html` or an `.svg` containing `<script>fetch('/api/documents')</script>` and tricks an owner or collaborator into opening `/api/documents/:id/view` on the application origin.
- **How TrustVault Stops It**:
  - `sanitizeFilename` strips directory paths and control characters (`path.basename` + regex filtering).
  - `safeInlineMimeType` ([src/services/documentService.js](src/services/documentService.js)) downgrades active types (`text/html`, `application/xhtml+xml`, `image/svg+xml`, `application/javascript`, `text/xml`) to `text/plain; charset=utf-8` on `/view`.
  - `sendFileResponse` ([src/app.js](src/app.js)) sends `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox; default-src 'none'; ...`.
- **Proof Test**:
  - `T6: Stored XSS & path traversal neutralization on uploaded filenames and inline views` in [test/trustvault.test.js](test/trustvault.test.js).

---

## T7 — Audit Log Tampering, Gaps, or History Wipe on Document Delete (G5)
- **Attack Vector**:
  1. An attacker or buggy endpoint attempts `UPDATE` or `DELETE` on `audit_logs`, or deletes a document expecting `ON DELETE CASCADE` to wipe its access trail.
  2. Direct database tampering alters an earlier audit entry without updating downstream hashes.
- **How TrustVault Stops It**:
  - `audit_logs` has **no** `ON DELETE CASCADE` on `document_id`. `deleteDocument` soft-deletes `documents.deleted_at` and deletes the binary blob while keeping metadata and audit rows intact.
  - Both PostgreSQL (`prevent_audit_log_mutation` trigger) and SQLite (`trg_audit_no_update`, `trg_audit_no_delete` triggers) reject any `UPDATE` or `DELETE` on `audit_logs` at the storage engine level ([src/db/migrations/001_initial_schema.js](src/db/migrations/001_initial_schema.js)).
  - Every row stores `prev_hash` and `entry_hash = SHA-256(...)` serialized with `LOCK TABLE audit_logs IN EXCLUSIVE MODE` in PostgreSQL. `verifyAuditChain` ([src/services/auditService.js](src/services/auditService.js)) recomputes and verifies the full chain.
- **Proof Test**:
  - `T7 & G5: Complete append-only tamper-evident audit trail preserved across delete & guarded by DB triggers` in [test/trustvault.test.js](test/trustvault.test.js).
