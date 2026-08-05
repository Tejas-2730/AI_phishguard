# PhishGuard — SOC Operations Guide

> How to run a Security Operations Center on PhishGuard: triage alerts, manage
> incident cases, track IOCs, hunt threats, run playbooks, and report to executives.

---

## 1. Roles & Access

| Role     | Capabilities                                                        |
|----------|---------------------------------------------------------------------|
| **admin**   | Everything, including user management, API-key admin, platform analytics |
| **analyst** | Full SOC operations: cases, IOCs, hunting, playbooks, reports       |
| **viewer**  | Read-only access to dashboards, analyses, and reports               |

`/soc` write endpoints enforce analyst+; admin-only routes return `403` for
other roles. All privileged actions are written to the audit log.

---

## 2. SOC Dashboard

**`GET /soc/dashboard`** (and the SOC Dashboard page) aggregates:

- Open / in-progress / closed case counts
- Alert counts by severity (critical, high, medium, low)
- IOC inventory by type (domain, ip, url, hash, email)
- Recent activity feed
- Risk trends and threat-category distribution

---

## 3. Alert Triage (`/soc/alerts`)

Alerts are generated when a scan crosses the phishing threshold.

Workflow:
1. **Search/filter** alerts by severity, status, and query.
2. **Inspect** an alert (`GET /soc/alerts/{id}`) — linked analysis, verdict,
   risk score, and affected entity.
3. **Triage** via `PATCH /soc/alerts/{id}`:
   - `status`: `new → investigating → resolved` (or `false_positive`)
   - `assigned_to`, `severity` escalation
4. **Promote** to a case: open `/soc/cases` and create a case referencing the
   alert/analysis ID.

---

## 4. Incident Cases (`/soc/cases`)

### Lifecycle

```
open → triage → investigating → containment → eradicated → recovered → closed
                    └──────────→ false_positive (short-circuit)
```

### Case object

| Field         | Purpose                                        |
|---------------|------------------------------------------------|
| `title`       | Short incident title                           |
| `severity`    | critical / high / medium / low                 |
| `status`      | Lifecycle state (above)                        |
| `assigned_to` | Analyst responsible                            |
| `analysis_id` | Linked scan (evidence anchor)                  |
| `description` | Detailed narrative                            |
| `tags`        | Free-form classification tags                  |

### Operations

- **Create** — `POST /soc/cases`
- **Assign** — `POST /soc/cases/{id}/assign { "user_id": … }`
- **Transition** — `POST /soc/cases/{id}/status { "status": "investigating" }`
  (every transition is recorded in `SOCCaseHistory` for the investigation timeline)
- **Notes** — `POST /soc/cases/{id}/notes` (collaboration trail)
- **Tasks** — `POST /soc/cases/{id}/tasks` then `…/tasks/{tid}/complete`
- **Evidence** — `POST /soc/cases/{id}/evidence` (attach hashes, URLs, screenshots refs)

---

## 5. IOC Database (`/soc/iocs`)

IOCs are normalized, deduplicated indicators:

| `ioc_type` | Example                         |
|------------|---------------------------------|
| domain     | `evil.example.com`              |
| ip         | `203.0.113.9`                   |
| url        | `https://evil.example.com/x`    |
| hash       | `d41d8cd98f00b204e9800998ecf8427e` |
| email      | `billing@evil.example.com`      |

- **Register** — `POST /soc/iocs` with `{ value, ioc_type, severity, source }`.
  Values are normalized (`normalized_value`) and deduplicated.
- **Correlate** — `POST /soc/iocs/correlate` finds alerts/cases that match
  registered IOCs.
- **Hunt** — IOCs feed directly into threat hunting queries.

---

## 6. Threat Hunting (`/soc/hunt`)

### Structured query

```json
POST /soc/hunt
{
  "query_type": "domain",
  "raw_query": "evil.example",
  "time_filter_hours": 168,
  "filters": { "verdict": "phishing" }
}
```

Returns matching analyses, IOCs, and cases with verdict/confidence/risk.

### Natural-language parse

```json
POST /soc/hunt/parse
{ "text": "Show me all domains related to evil.example in the last 7 days" }
```

The engine extracts `query_type`, the entity, and the time window automatically.

### Save hunts

`POST /soc/hunt/save` persists a hunt for re-running and audit.

---

## 7. Investigation & Timeline

- **`POST /soc/investigation`** — walk an entity (domain/IP/hash) through
  linked analyses, alerts, and IOCs to build a relationship map.
- **`GET /soc/timeline`** — full SOC event timeline.
- **`GET /soc/timeline/{domain}`** — domain-centric investigation timeline
  (who hit it, when, verdicts, related IOCs).
- **`POST /soc/timeline`** — record a manual event (external intel, phone call, etc.).

---

## 8. Playbooks & Workflows

- **Playbooks** (`GET /soc/playbooks`) — predefined response procedures.
  `POST /soc/playbooks/execute` runs playbook steps against a case
  (e.g., "quarantine domain", "notify owner", "escalate to admin").
- **Workflows** (`GET/POST /soc/workflows`, `POST /soc/workflows/run`) —
  multi-step automated workflows with conditional branching.

---

## 9. SOC Reports

Generate from the Reports page or directly:

| Report            | Endpoint                  | Audience         |
|-------------------|---------------------------|------------------|
| SOC report        | `GET /reports/soc`        | SOC team          |
| Executive report  | `GET /reports/executive`  | Leadership        |
| Threat report     | `GET /reports/threat`     | Intel consumers   |
| Risk assessment   | `GET /reports/risk-assessment` | Management   |
| Compliance report | `GET /reports/compliance` | Auditors          |

Every PDF includes charts, statistics, confidence levels, recommendations, and
MITRE ATT&CK mappings where applicable.

---

## 10. Best Practices

1. **Triage within SLA** — sort by severity, resolve false positives fast.
2. **Promote early** — any alert with confirmed malicious activity becomes a case.
3. **Enrich everything** — attach evidence and run threat-intel enrichment
   before closing a case.
4. **Track every decision** — notes, tasks, and status transitions create the
   audit trail required for post-incident reviews and compliance.
5. **Hunt continuously** — schedule `hunt` queries against new IOCs; correlate
   with `POST /soc/iocs/correlate`.
6. **Review metrics weekly** — MTTR, open-case aging, and false-positive rate
   from `/soc/cases/stats` and `/soc/analytics`.
