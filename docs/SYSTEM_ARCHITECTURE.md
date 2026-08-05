# PhishGuard — System Architecture

> Version 2.0 · Enterprise AI Phishing Detection & Security Operations Center

---

## 1. High-Level Overview

PhishGuard is a **production-ready enterprise AI platform** that detects phishing
websites in real time and provides a complete Security Operations Center (SOC)
for investigation, response, and reporting.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                              CLIENT LAYER                                     │
│   React 18 + Vite + Tailwind (SPA)  ·  Nginx (static + /api proxy + headers) │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    │ HTTPS / REST
┌───────────────────────────────────▼──────────────────────────────────────────┐
│                           API LAYER (FastAPI)                                │
│   Auth (JWT + MFA + API keys)  ·  Analysis  ·  Predictions  ·  Reports       │
│   SOC (cases, IOCs, hunting, playbooks)  ·  Threat Intel  ·  Admin           │
│   Rate limiting · TrustedHost · CORS · security headers · audit logging      │
├───────────────────────────────┬──────────────────────────────────────────────┤
│                        SERVICE LAYER                                         │
│  ┌─────────────┐ ┌──────────────┐ ┌──────────────┐ ┌────────────────────┐   │
│  │Analysis Svc │ │ SOC Ops Svc  │ │  Threat Intel │ │  Report Service    │   │
│  │  + Trust    │ │  + Intel Svc │ │  Registry    │ │  (PDF/XLSX/CSV)    │   │
│  └──────┬──────┘ └──────┬───────┘ └──────┬───────┘ └────────────────────┘   │
├─────────┼───────────────┼────────────────┼───────────────────────────────────┤
│         ▼               ▼                ▼                                   │
│  ┌─────────────┐ ┌──────────────────────────────────────────────────────┐   │
│  │ ML ENGINE   │ │           FEATURE EXTRACTION (80 features)            │   │
│  │ RF·XGB·DNN  │ │  URL · WHOIS · DNS · SSL · HTML · JS · Hosting · IP    │   │
│  │ Stacking    │ │  entropy · homograph · brand similarity · TLD risk     │   │
│  │ SHAP/LIME   │ └──────────────────────────────────────────────────────┘   │
│  └─────────────┘                                                             │
├──────────────────────────────────────────────────────────────────────────────┤
│                          DATA LAYER                                          │
│   PostgreSQL / SQLite (SQLAlchemy 2.0 async)  ·  Redis cache (optional)      │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Backend Architecture (FastAPI)

### 2.1 Layered structure

```
backend/
├── main.py                      # App factory, middleware, exception handlers, startup seed
├── alembic/                     # Migrations (001_initial_schema)
├── app/
│   ├── api/v1/                  # Routers (auth, analysis, soc, ai, admin, reports…)
│   ├── core/                    # Config, security (JWT/MFA/API keys), dependencies, logging
│   ├── db/                      # Async engine, session factory, Base
│   ├── features/                # Extractors + schemas (80 features)
│   ├── models/                  # SQLAlchemy ORM models (auth, analysis, soc, security, threat_intel)
│   ├── schemas/                 # Pydantic request/response schemas
│   └── services/                # Business logic (analysis, soc_ops, soc_intel, report, dashboard…)
```

### 2.2 Request lifecycle

```
Client → Nginx → Uvicorn → FastAPI middleware
          (CORS, TrustedHost, RateLimit, SecurityHeaders)
                        ↓
              Auth dependency (JWT / API key)
                        ↓
                   Route handler
                        ↓
            Service layer (business logic)
                        ↓
               Async SQLAlchemy session
                        ↓
                    Database
```

### 2.3 Async-first design

- **Uvicorn** with a single worker process; every endpoint is `async def`.
- **SQLAlchemy 2.0** with `asyncpg` (PostgreSQL) or `aiosqlite` (dev/test).
- **httpx.AsyncClient** pooled client for all outbound intelligence calls
  (keepalive 30s, connection pooling, per-provider rate limiters).
- Expensive report generation and threat-intel enrichment run inside
  `asyncio.gather` where independent.

---

## 3. Frontend Architecture (React 18 + TypeScript)

| Concern            | Technology                                        |
|--------------------|---------------------------------------------------|
| Build              | Vite 5                                            |
| Styling            | Tailwind CSS + shadcn/ui component library        |
| Routing            | React Router v6 (lazy-loaded route bundles)       |
| Server state       | TanStack React Query (caching, invalidation)      |
| State (client)     | Zustand (auth store)                              |
| Charts             | Recharts                                          |
| Animations         | Framer Motion                                     |
| HTTP client        | Axios (central `api.ts` with auth interceptor)    |

### Key modules

- `src/services/api.ts` — axios instance, auto `Authorization` header, 401 refresh flow.
- `src/services/socService.ts` — typed SOC/report/threat-intel API client.
- `src/pages/soc/` — Alerts, Cases, IOCExplorer, Timeline, ThreatHunting,
  GraphExplorer, Reports, SOCBrain, AIAssistant — all wired to live APIs.
- `src/components/trust/` + `src/components/security/` — analysis widgets.

---

## 4. ML Pipeline

```
Raw URLs (PhishTank/OpenPhish + Tranco)
        ↓
Feature extraction (80 features)   ← preprocessor reindexes to trained names
        ↓
┌──────────────┬──────────────┬──────────────┐
│ RandomForest │   XGBoost    │     DNN      │
│ (joblib)     │  (joblib)    │ (keras .keras)│
└──────┬───────┴──────┬───────┴──────┬───────┘
       │              │              │
       └──── Stacking ensemble (logistic meta-learner) ────┘
                        │
                   Probability
                        │
             ┌──────────┴──────────┐
             │  Risk Score (0–100)  │ ← weighted: ML + threat intel + heuristics
             │  SHAP explanation    │
             └─────────────────────┘
```

### Model registry

- `models/registry.json` — active versions per model.
- `models/{random_forest,xgboost,dnn,ensemble}/` — artifacts + scalers.
- `ml/ml_config.py` — training hyperparameters.
- `ml/train_all.py` — end-to-end retraining entrypoint.

### Phase 2 validated performance (holdout 17,987 samples)

| Model              | Accuracy | ROC-AUC | F1     | MCC    |
|--------------------|----------|---------|--------|--------|
| Random Forest      | 99.13%   | 0.9963  | 0.9896 | 0.9822 |
| XGBoost            | 99.18%   | 0.9969  | 0.9902 | 0.9832 |
| Deep Neural Net    | 99.15%   | 0.9970  | 0.9898 | 0.9827 |
| Stacking Ensemble  | **99.22%**| **0.9972**| **0.9906**| **0.9839** |
| Weighted Voting    | 99.21%   | 0.9972  | 0.9905 | 0.9838 |

---

## 5. Threat Intelligence Layer

The `threat_intel` registry implements a **provider interface** with uniform
timeout / retry / caching / rate-limit / graceful-failure semantics.

| Provider           | Category   | Notes                                   |
|--------------------|------------|-----------------------------------------|
| VirusTotal         | API        | Domain/IP/URL reputation                |
| Google Safe Browsing | API      | Malware/phishing match lists            |
| AbuseIPDB          | API        | IP reputation                           |
| AlienVault OTX     | API        | Pulse indicators                        |
| OpenPhish          | Feed       | Phishing feed                           |
| PhishTank          | Feed       | Verified phishing DB                    |
| URLhaus            | Feed       | Malware URL feed (Abuse.ch)             |
| ThreatFox          | Feed       | IOC feed (Abuse.ch)                     |
| Cisco Talos        | Reputation  | IP/domain reputation                    |
| Whois / DNS / SSL / ASN / GeoIP | Infrastructure | enrichments          |

All providers support: **timeout, retry (exponential backoff), caching (TTL),
rate limiting (token bucket), graceful failure** (never blocks a verdict on a
downstream outage), and **async** execution.

---

## 6. Data Model (key entities)

| Domain     | Entities                                                            |
|------------|---------------------------------------------------------------------|
| Auth       | User, Role, UserRole, RefreshToken, PasswordResetToken, EmailVerificationToken |
| Security   | RevokedToken (JWT jti blacklist), MFAConfig, APIKey                 |
| Analysis   | URLAnalysis, URLFeatures, Prediction, RiskScore, SHAPExplanation, Report |
| Threat intel| ThreatIntelligenceReport                                           |
| SOC        | Alert, SOCIOC, SOCCase, SOCCaseNote/Task/Evidence/History, SOCTimelineEvent, SOCHunt, SOCPlaybook(+Execution), SOCWorkflow(+Execution), SOCInvestigation, SOCAuditEntry |
| Phase 6    | HostingInfo, DomainIntelligence, EvidenceTimeline, PrivacyProfile, TechnologyProfile, ReviewAggregate, CommunitySignal, AIExecutiveSummary, RiskHistory … |
| Telemetry  | AuditLog, APIMetric, SystemMetric, MLModel, ModelVersion, ModelEvaluation |

---

## 7. Deployment Topology

```
                     ┌────────────┐
                     │  Ingress   │  TLS termination, routing
                     └─────┬──────┘
              ┌────────────┼─────────────┐
        ┌─────▼─────┐ ┌────▼─────┐ ┌─────▼─────┐
        │ Frontend  │ │ Backend  │ │  Redis    │
        │  (React)  │ │ (FastAPI)│ │ (cache)   │
        └───────────┘ └────┬─────┘ └───────────┘
                           │
                     ┌─────▼─────┐
                     │ PostgreSQL│
                     └───────────┘
```

Kubernetes manifests live in `deploy/` (Deployments, Services, HPA, ConfigMap,
Secrets, PVC, Ingress) and a Helm chart in `helm/`. `docker-compose.yml`
provides a single-command local stack. See **DEPLOYMENT_GUIDE.md**.

---

## 8. Security Posture

- **Auth:** bcrypt passwords (Argon-style policy: ≥12 chars, upper/lower/digit/special),
  JWT access + rotating refresh tokens, **jti blacklist** (logout/rotation/revocation),
  **TOTP MFA** (RFC 6238) with recovery codes and QR provisioning, **API keys**
  (hashed at rest, per-scope, admin-managed).
- **Transport:** HTTPS only in production; security headers via middleware
  (HSTS, CSP, X-Frame-Options, X-Content-Type-Options).
- **API:** rate limiting (per-IP + per-user), TrustedHost validation, CORS
  allow-list, input validation (Pydantic), SQLAlchemy parameterized queries.
- **Audit:** structured AuditLog entries for auth events, role changes, SOC actions.
- **Secrets:** Fernet-encrypted TOTP secrets and API keys at rest; env-driven
  config with `.env` support. See **SECURITY_GUIDE.md**.

---

## 9. Observability

- Structured JSON logging via `core/logging.py`.
- `SystemMetric` / `APIMetric` tables for health and usage dashboards.
- `/api/v1/admin/system/health` and `/api/v1/admin/analytics` endpoints.
- Health check endpoints for Kubernetes probes.
