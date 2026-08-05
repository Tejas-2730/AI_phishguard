# PhishGuard — Security Guide

> Enterprise security controls: authentication, MFA, API keys, token lifecycle,
> RBAC, auditing, and transport hardening.

---

## 1. Authentication Model

### Password policy (`core/security.py`)

- Minimum **12 characters**
- Must contain **uppercase**, **lowercase**, **digit**, and **special character**
- Passwords hashed with bcrypt (`hash_password` / `verify_password`)
- Policy enforced at registration, password change, and password reset

### JWT access tokens

- Signed with `PHISHGUARD_SECRET_KEY` (HS256)
- Short-lived (default 15 min); contain `sub`, `jti`, `roles`, `exp`
- `jti` (token ID) enables **revocation**

### Refresh token rotation

- Refresh tokens are stored **hashed** (`RefreshToken` model) with a `family_id`
- Every `/auth/refresh` call:
  1. Validates the presented refresh token
  2. **Revokes it** (prevents replay)
  3. Issues a new access + refresh pair in the same family
- **Reuse detection:** if a revoked token from a family is presented again, the
  whole family is revoked (theft mitigation)

### Token blacklist

- `RevokedToken` table stores `jti` of revoked/expired-by-logout access tokens
- The auth dependency checks the blacklist on every request (indexed on `jti`)
- **Logout** revokes the current access token; **logout-all** revokes all
  access tokens and all refresh-token families

---

## 2. Multi-Factor Authentication (MFA)

TOTP-based (RFC 6238), compatible with Google Authenticator / Authy.

### Enrollment flow

1. `POST /auth/mfa/setup` — returns `secret` + **QR code** (SVG data URI)
2. User scans QR with an authenticator app
3. `POST /auth/mfa/verify { code }` — server verifies; on success MFA enabled
   and **8 recovery codes** are returned (hash stored; display once!)

### Login flow (MFA enrolled)

1. `POST /auth/login` → `{ mfa_required: true, mfa_challenge: "<challenge>" }`
   (challenge is a short-lived signed token bound to the user)
2. `POST /auth/mfa/confirm { challenge, code }` → tokens on success

### Storage

- TOTP secret encrypted at rest with **Fernet** (`encrypt_secret`)
- Recovery codes stored as **hashes**
- Rate-limited verification to prevent brute force

### Disable

`POST /auth/mfa/disable` requires the current TOTP code (proof of possession).

---

## 3. API Keys

For programmatic scanning clients (`X-API-Key` header).

### Properties

- Key format: `pg_<random>`; **shown exactly once** at creation
- Stored **hashed** (SHA-256); prefix indexed for lookup
- Scoped to owner; admins can list all keys, disable, or set expiry
- Used by `POST /public/scan` (higher rate limits than anonymous)

### Lifecycle

| Action      | Endpoint                 |
|-------------|--------------------------|
| Create      | `POST /api-keys`         |
| List (own)  | `GET /api-keys`          |
| Revoke      | `DELETE /api-keys/{id}`  |
| Admin list  | `GET /api-keys/admin`    |
| Admin patch | `PATCH /api-keys/admin/{id}` |

---

## 4. Role-Based Access Control (RBAC)

| Role     | Guard (`core/dependencies.py`)          |
|----------|-----------------------------------------|
| admin    | `AdminDep` — user mgmt, models, audit   |
| analyst  | `AnalystDep` — SOC write operations     |
| viewer   | default — read-only                     |

- Users get `viewer` by default at registration
- Role changes are audited
- `require_role(...)` is a dependency factory usable on any route

---

## 5. Transport & API Hardening

- **TLS:** mandatory in production (ingress terminates; HSTS header set)
- **Security headers** middleware: HSTS, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, CSP
- **TrustedHost** middleware validates the `Host` header
- **CORS** allow-list (`PHISHGUARD_CORS_ORIGINS`)
- **Rate limiting:** per-IP and per-user token buckets (configurable per minute);
  stricter on auth and public endpoints
- **CSRF:** API is token-based (Bearer), no cookie sessions — CSRF surface minimized
- **Validation:** all inputs via Pydantic schemas; SQL via parameterized queries

---

## 6. Audit Logging

`AuditLog` (platform-wide) and `SOCAuditEntry` (SOC-specific) record:

- Authentication events (login, logout, MFA changes, password resets)
- Token lifecycle events (refresh, revocation, family revocation)
- API-key operations
- Role changes and user administration
- Case status transitions and SOC actions

Audit entries include actor, action, resource, and timestamp; they are
append-only in practice and visible via `/admin/audit-logs` and `/soc/audit`.

---

## 7. Secrets Management

- **At rest:** Fernet encryption for TOTP secrets and API-key hashing
- **At runtime:** everything via environment variables / `.env` (git-ignored);
  `PHISHGUARD_SECRET_KEY` must be strong and rotated
- **In k8s:** `deploy/secrets.yaml` (Kubernetes Secrets) — never commit real values
- Provider API keys read from env (`VT_API_KEY`, `GSB_API_KEY`, …)

---

## 8. Security Testing

Phase 1 & 2 security tests (`tests/security/`, `tests/phase2/test_security.py`):

- Password policy enforcement
- MFA setup/verify/confirm/disable flows
- Token refresh rotation + reuse detection
- JWT blacklist on logout
- API-key auth + admin-only key management
- RBAC enforcement (viewer/analyst/admin)
- Rate-limit behavior
- OWASP-oriented checks (header injection, path traversal, auth bypass attempts)

Run:

```bash
cd backend
python -m pytest ../tests/security ../tests/phase2/test_security.py -q
```

---

## 9. Incident Response Notes

- **Compromised key:** revoke via `/api-keys` — immediate effect on next request
- **Stolen tokens:** `POST /auth/logout-all` revokes all families
- **User compromise:** admin resets password → all old tokens die (change-password
  revokes all refresh families and blacklists active access tokens)
