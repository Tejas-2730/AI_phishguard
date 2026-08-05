# PhishGuard — Administrator Guide

> Day-to-day administration: user & role management, model registry, system
> health, audit, and platform analytics. Admin endpoints require the `admin` role.

---

## 1. Admin Console

The Admin page exposes (all backed by `/admin` endpoints):

| Section            | Endpoint                       | Purpose                            |
|--------------------|--------------------------------|------------------------------------|
| Users              | `GET/PATCH /admin/users`       | List users, change roles/status    |
| Models             | `GET /admin/models`            | ML model registry overview         |
| Audit log          | `GET /admin/audit-logs`        | Platform-wide audit trail          |
| System health      | `GET /admin/system/health`     | DB, cache, model, API status       |
| Analytics          | `GET /admin/analytics`         | Usage & growth metrics             |
| Community reports  | `GET/PATCH /admin/community-reports` | Moderate public reports       |

---

## 2. User & Role Administration

### Roles

| Role     | Description                                    |
|----------|------------------------------------------------|
| `admin`  | Full platform control                         |
| `analyst`| SOC operations (cases, IOCs, hunting, reports)|
| `viewer` | Read-only (default for new registrations)     |

### Common tasks

- **Grant SOC access:** set a user's role to `analyst`
- **Create a second admin:** assign `admin` (production best practice)
- **Lock an account:** disable via `PATCH /admin/users/{id}`
- **Audit a user:** inspect `/admin/audit-logs?actor=<user_id>`

> Role changes are logged in the audit trail — review regularly.

---

## 3. Model Registry

`GET /admin/models` lists registered models and their active versions
(`models/registry.json`). Use the ML guide to retrain; after retraining:

1. Run `python ml/train_all.py` (writes new artifacts + reports).
2. Verify metrics in `reports/model_evaluation/`.
3. Update `models/registry.json` to point at the new versions.
4. Confirm `/api/v1/predictions` still returns verdicts (smoke test a scan).

---

## 4. System Health & Monitoring

`GET /admin/system/health` returns:

- Database connectivity + latency
- Model artifacts loadable
- Cache/Redis status (if configured)
- Uptime and error counts

### Alerts

- Scans failing → check provider keys and DB connection
- Model load failures → check artifact paths in the registry
- High error rate → inspect `AuditLog` / logs; check rate-limit saturation

---

## 5. Audit & Compliance

- `/admin/audit-logs` — full audit trail (auth, RBAC, API keys, SOC actions)
- `/soc/audit` — SOC-scoped audit entries
- Reports: `/reports/compliance` (PDF) for auditors

Retention: archive audit tables per your retention policy; consider log
shipping to a SIEM (JSON stdout).

---

## 6. API Key Administration

- `GET /api-keys/admin` — list **all** keys across users
- `PATCH /api-keys/admin/{id}` — disable/expire a key
- Monitor usage; revoke stale keys (keys are shown once, then only hashed)

---

## 7. Rate Limits & Abuse

- Configure via `PHISHGUARD_RATE_LIMIT_PER_MINUTE`
- Public endpoints get tighter anonymous limits; API-key clients get higher ones
- Block abusive IPs at the ingress/WAF layer; consider geo-restrictions

---

## 8. Operational Checklist

Daily:

- [ ] Review open SOC cases (`/soc/cases/stats`)
- [ ] Check system health endpoint
- [ ] Review new audit entries for anomalies

Weekly:

- [ ] Review false-positive rate and risk trends (`/soc/analytics`)
- [ ] Rotate any exposed API keys; audit key usage
- [ ] Confirm model metrics in `reports/model_evaluation/`

Monthly:

- [ ] Generate executive + compliance reports for stakeholders
- [ ] Review user accounts (remove stale users, re-certify roles)
- [ ] Backup database; verify restore procedure
