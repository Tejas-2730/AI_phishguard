# PhishGuard — API Documentation

> Base URL: `/api/v1` · Interactive docs at `/docs` (Swagger UI) and `/redoc`.

All endpoints require `Authorization: Bearer <access_token>` unless marked
**public** or **API-key**. API keys use the `X-API-Key` header.

---

## Authentication (`/auth`)

| Method | Path                        | Auth | Description                                  |
|--------|-----------------------------|------|----------------------------------------------|
| POST   | `/auth/register`            | —    | Create account (default role `viewer`)       |
| POST   | `/auth/login`               | —    | Login → tokens, or MFA challenge             |
| POST   | `/auth/refresh`             | —    | Rotate refresh token (rotation + revocation) |
| POST   | `/auth/logout`              | JWT  | Revoke current token (jti blacklist)         |
| POST   | `/auth/logout-all`          | JWT  | Revoke all user tokens & refresh families    |
| GET    | `/auth/me`                  | JWT  | Current user + roles + MFA status            |
| PUT    | `/auth/profile`             | JWT  | Update profile                               |
| PUT    | `/auth/change-password`     | JWT  | Change password (policy enforced, full revoke)|
| POST   | `/auth/password-reset`      | —    | Request reset (token emailed)                |
| POST   | `/auth/password-reset/confirm` | — | Complete reset (policy enforced)             |
| GET    | `/auth/mfa/status`          | JWT  | MFA enabled?                                 |
| POST   | `/auth/mfa/setup`           | JWT  | Generate TOTP secret + QR (SVG data URI)     |
| POST   | `/auth/mfa/verify`          | JWT  | Verify a code and enable MFA                 |
| POST   | `/auth/mfa/confirm`         | —    | Confirm MFA code during login challenge      |
| POST   | `/auth/mfa/disable`         | JWT  | Disable MFA (requires current code)          |

### Login response (no MFA)

```json
{
  "access_token": "eyJ...",
  "refresh_token": "eyJ...",
  "token_type": "bearer",
  "expires_in": 900,
  "mfa_required": false
}
```

### Login response (MFA enrolled)

```json
{ "mfa_required": true, "mfa_challenge": "challenge-token", "detail": "MFA code required" }
```

Then call `/auth/mfa/confirm` with `{ "challenge": "...", "code": "123456" }`.

---

## Analysis & Prediction

| Method | Path                              | Auth | Description                        |
|--------|-----------------------------------|------|------------------------------------|
| POST   | `/analysis`                       | JWT  | Submit URL for full analysis       |
| GET    | `/analysis/{id}`                  | JWT  | Analysis result + verdict          |
| DELETE | `/analysis/{id}`                  | JWT  | Delete analysis (owner/admin)      |
| GET    | `/analysis/{id}/features`         | JWT  | Extracted 80 features              |
| GET    | `/analysis/{id}/risk-breakdown`   | JWT  | Risk components (0–100)            |
| GET    | `/analysis/{id}/threat-intel`     | JWT  | Threat intel enrichments           |
| POST   | `/analysis/{id}/ask`              | JWT  | Ask the AI analyst about a scan    |
| GET    | `/analysis/compare/sites`         | JWT  | Compare two sites                  |
| GET    | `/predictions`                    | JWT  | Prediction history (paginated)     |
| GET    | `/predictions/stats`              | JWT  | Aggregate prediction stats         |
| GET    | `/predictions/{analysis_id}`      | JWT  | Single prediction                  |

### Submit analysis

```json
POST /analysis
{ "url": "https://paypal-verify.secure-login.example.com/confirm?id=7f3a" }
```

Response includes `analysis_id`, extracted features, per-model probabilities,
ensemble verdict (`phishing` / `legitimate` / `suspicious`), confidence, and
risk score with a full breakdown.

---

## SOC (`/soc`)

| Method | Path                                    | Description                                   |
|--------|-----------------------------------------|-----------------------------------------------|
| GET    | `/soc/dashboard`                        | SOC dashboard aggregate                       |
| GET    | `/soc/stats`                            | Case/IOC/alert counters                       |
| GET    | `/soc/alerts`                           | Alert list (filters, pagination)              |
| GET    | `/soc/alerts/counts`                    | Alert counts by severity/status               |
| GET    | `/soc/alerts/{id}` · PATCH              | Get / update alert (triage)                   |
| GET    | `/soc/cases` · POST                     | List / create incident cases                  |
| GET    | `/soc/cases/stats`                      | Case stats (open, closed, MTTR…)              |
| GET    | `/soc/cases/{id}` · PUT · DELETE        | Get / update / delete case                    |
| POST   | `/soc/cases/{id}/assign`                | Assign analyst                                |
| POST   | `/soc/cases/{id}/status`                | Transition status (tracked history)           |
| POST   | `/soc/cases/{id}/notes`                 | Add case note                                 |
| POST   | `/soc/cases/{id}/evidence`              | Attach evidence                               |
| POST   | `/soc/cases/{id}/tasks`                 | Create task; `…/tasks/{tid}/complete`         |
| GET    | `/soc/iocs` · POST                      | List / register IOC                           |
| GET    | `/soc/iocs/stats`                       | IOC statistics by type/severity               |
| POST   | `/soc/iocs/correlate`                   | Correlate alerts/IOCs                         |
| GET    | `/soc/iocs/{id}` · DELETE               | Get / delete IOC                              |
| POST   | `/soc/hunt`                             | Run threat hunt query                         |
| POST   | `/soc/hunt/parse`                       | Parse free-text hunting intent                |
| POST   | `/soc/hunt/save`                        | Save a hunt result                            |
| GET    | `/soc/timeline` · POST                  | List / create timeline events                 |
| GET    | `/soc/timeline/{domain}`                | Domain-centric timeline                       |
| POST   | `/soc/investigation`                    | Run investigation (entity graph walk)         |
| GET    | `/soc/playbooks`                        | List playbooks                                |
| POST   | `/soc/playbooks/execute`                | Execute playbook steps                        |
| GET    | `/soc/workflows` · POST                 | List / create workflows                       |
| POST   | `/soc/workflows/run`                    | Run a workflow                                |
| GET    | `/soc/evidence` · POST                  | Evidence store (GET list / POST record)       |
| GET    | `/soc/graph` · POST `/soc/graph/explore`| Knowledge graph                              |
| GET    | `/soc/analytics`                        | SOC analytics (risk trends, heatmaps)         |
| GET    | `/soc/security`                         | Security report summary                       |
| GET    | `/soc/audit`                            | Audit log                                     |
| GET    | `/soc/threat-categories`                | Threat category distribution                  |
| GET    | `/soc/geography`                        | Geographic alert distribution                 |
| GET    | `/soc/activity-feed`                    | Recent SOC activity                           |
| POST   | `/soc/scan/process`                     | Enqueue scan processing                       |
| POST   | `/soc/assistant/ask`                    | Ask SOC AI assistant                          |

---

## Reports (`/reports`)

| Method | Path                          | Description                                    |
|--------|-------------------------------|------------------------------------------------|
| GET    | `/reports/{analysis_id}`      | Combined report JSON (features + verdict)      |
| GET    | `/reports/{analysis_id}/pdf`  | **PDF** report (charts, MITRE, recommendations)|
| GET    | `/reports/{analysis_id}/csv`  | CSV feature/verdict export                     |
| GET    | `/reports/{analysis_id}/json` | JSON report                                    |
| GET    | `/reports/{analysis_id}/xlsx` | **Excel** workbook (multi-sheet)               |
| GET    | `/reports/soc`                | **SOC report** (PDF) — case/IOC/alert summary  |
| GET    | `/reports/executive`          | **Executive report** (PDF) — exec metrics      |
| GET    | `/reports/threat`             | **Threat report** (PDF) — intel overview       |
| GET    | `/reports/compliance`         | **Compliance report** (PDF)                    |
| GET    | `/reports/risk-assessment`    | **Risk assessment** (PDF)                      |

All report endpoints accept `?format=pdf|xlsx|csv|json` where applicable; PDF
reports include embedded charts, statistics, confidence, and recommendations.

---

## Threat Intelligence

| Method | Path                | Auth | Description                     |
|--------|---------------------|------|---------------------------------|
| GET    | `/threat-intel`     | JWT  | List enrichments                |
| POST   | `/threat-intel/enrich` | JWT | Enrich a URL/IP/hash via providers |

---

## Public & API-Key Endpoints

| Method | Path                 | Auth      | Description                            |
|--------|----------------------|-----------|----------------------------------------|
| GET    | `/public/scan`       | —         | Scan a URL (rate-limited, anonymous)   |
| POST   | `/public/scan`       | API key   | Scan via `X-API-Key` (higher limits)   |
| GET    | `/public/report`     | —         | Report a phishing URL                   |
| GET    | `/public/timeline`   | —         | Public recent verdicts                  |
| GET    | `/public/community`  | —         | Community reports                       |
| GET    | `/public/history`    | —         | Public scan history                     |
| GET    | `/public/trust`      | —         | Trust stats                             |

---

## AI & Intelligence (`/ai`, `/intelligence`)

| Method | Path                              | Description                            |
|--------|-----------------------------------|----------------------------------------|
| POST   | `/ai/security-assistant`          | Conversational SOC analyst             |
| POST   | `/ai/website-advisor`             | Website trust Q&A                      |
| GET    | `/intelligence/{section}/{analysis_id}` | Business, privacy, shopping, hosting, technology, popularity, reviews, recommendations, scam-patterns, trust, timeline, domain, evidence, explanations |
| POST   | `/intelligence/assistant/ask`     | Analyst chat                            |
| POST   | `/intelligence/analysis/{id}/ask` | Analysis-grounded chat                  |
| GET    | `/intelligence/export/{fmt}/{id}` | Export intelligence (pdf/csv/json)      |
| GET    | `/intelligence/fake-store/{id}`   | Fake-store detection                    |

---

## Admin (`/admin`) — `admin` role only

| Method | Path                             | Description                     |
|--------|----------------------------------|---------------------------------|
| GET    | `/admin/users` · PATCH `/admin/users/{id}` | User management + roles   |
| GET    | `/admin/analytics`               | Platform analytics               |
| GET    | `/admin/models`                  | ML model registry                |
| GET    | `/admin/audit-logs`              | Audit log                        |
| GET    | `/admin/system/health`           | System health                    |
| GET    | `/admin/community-reports` · PATCH | Moderate community reports     |

---

## API Keys (`/api-keys`)

| Method | Path                        | Auth   | Description                       |
|--------|-----------------------------|--------|-----------------------------------|
| GET    | `/api-keys`                 | JWT    | List own keys (masked)            |
| POST   | `/api-keys`                 | JWT    | Create key → **show once**        |
| DELETE | `/api-keys/{id}`            | JWT    | Revoke key                        |
| GET    | `/api-keys/admin`           | admin  | List all keys                     |
| PATCH  | `/api-keys/admin/{id}`      | admin  | Enable/disable/expire a key       |

---

## Dashboard

| Method | Path                  | Description                       |
|--------|-----------------------|-----------------------------------|
| GET    | `/dashboard/stats`    | Overview stats                    |
| GET    | `/dashboard/trends`   | Trend series                      |

---

## Error Format

```json
{
  "detail": "Human-readable error message"
}
```

Validation errors follow FastAPI's default 422 shape with a `loc` array.

---

## Pagination & Filters

List endpoints accept `?page=1&page_size=50` and provider-specific filters
(`status`, `severity`, `query`, `time_filter_hours`). Responses include
`total`, `page`, `page_size` alongside `items` where applicable.
