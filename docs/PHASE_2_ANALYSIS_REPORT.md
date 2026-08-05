# PhishGuard — Phase 2 Analysis Report

**Version:** 1.0 — generated for the Phase 2 (Enterprise) transformation
**Date:** 2026-08-04
**Scope:** Full repository analysis prior to Phase 2 implementation. This document describes the *current* state and must not be edited by later phases; it is the baseline snapshot.

---

## 1. Executive Summary

PhishGuard is an AI-powered phishing URL detection platform with a FastAPI backend, a
React + TypeScript (Vite) frontend, and a scikit-learn / XGBoost / TensorFlow ensemble ML
pipeline. Phase 1 delivered a working end-to-end analysis pipeline (URL → feature extraction →
ensemble inference → risk scoring → threat intelligence enrichment → PDF/CSV/JSON reports) with
JWT authentication, refresh-token rotation, RBAC scaffolding, rate limiting, and a partial SOC
Command Center (alerts, dashboard, knowledge graph, activity feed).

Phase 2 must close the gap between the *frontend's expectations* (a full SOC suite: cases,
IOCs, threat hunting, timeline, playbooks, graph explorer, security/audit, AI assistant) and the
*backend's actual surface* (only alerts + dashboard + graph + activity feed). Additionally the
threat-intelligence layer, advanced feature extraction, report formats, enterprise security,
performance, ML calibration, testing, and documentation require production hardening.

---

## 2. Current Architecture

### 2.1 Repository Layout

```
phishguard/
├── backend/            ← LIVE FastAPI application (uvicorn main:app, port 8000)
│   ├── main.py         ← app factory: middleware, routers, lifespan, metrics
│   └── app/
│       ├── api/v1/endpoints/   ← auth, analysis, predictions, threat_intel, shap,
│       │                          dashboard, reports, admin, public_api, intelligence, soc, ai
│       ├── core/       ← config.py, security.py, dependencies.py, rate_limiter.py, logging.py
│       ├── db/         ← base.py (Base + mixins), session.py (async engine + SQLite shims)
│       ├── features/extractors/ ← url_extractor, html_extractor, ssl_extractor,
│       │                          whois_extractor, threat_intel_extractor
│       ├── models/     ← user, auth, analysis, ml_models, threat_intel, soc, trust, phase6
│       ├── schemas/    ← api_schemas, soc_schemas
│       └── services/   ← analysis_service, soc_service, ai_service
├── src/                ← LEGACY parallel enterprise implementation (phases 11–16 research code)
│   ├── api/routes/     ← enterprise_soc, brain, agents, campaign, threat_hunting, ai_analyst…
│   ├── services/enterprise_soc/ ← huge SOC engine (agents, brain, playbooks, connectors…)
│   └── database/models_soc.py   ← rich SOC models (cases, IOCs, playbooks, audits…)
├── ml/                 ← ML pipeline (train_all.py, dnn/, ensemble/, evaluation/, registry/)
├── models/             ← trained artifacts: RF, XGBoost, DNN, ensemble meta-learner, registry.json
├── data/datasets/      ← train/ val/ test/ parquet splits
├── frontend/           ← React 18 + Vite + TS + Tailwind; SOC pages, services, types
├── tests/              ← phase1/ (pytest), enterprise_soc/, integration/, security/, unit/
└── docs/               ← phase completion reports + this report
```

### 2.2 Backend (FastAPI)

- **App factory** (`backend/main.py`): GZip → security headers → TrustedHost → CORS → request-ID
  + timing middleware → global rate limiter → Prometheus instrumentation → validation/exception
  handlers → router mounting under `/api/v1`.
- **Lifespan**: verifies DB connectivity, runs `Base.metadata.create_all`, pre-loads ML models
  into memory (`EnsemblePredictionService.preload_models()`), closes the pool + rate limiter on
  shutdown.
- **Database**: SQLAlchemy 2.0 async engine (asyncpg for Postgres, aiosqlite for dev). SQLite
  shims register `now()` and `gen_random_uuid()` UDFs so the same models run on both engines.
  `pool_pre_ping=True`, `pool_recycle=3600`, `expire_on_commit=False`.
- **Security**: HS256 JWTs (30 min) with `jti`, opaque SHA-256-hashed refresh tokens in HttpOnly
  cookies with rotation families; bcrypt (12 rounds); RBAC (`admin`/`analyst`/`viewer` roles);
  per-IP fixed-window rate limiter (Redis-backed with in-memory fallback).
- **Endpoints** (implemented): auth (register/login/refresh/logout/me/profile/change-password/
  password-reset), analysis (submit/status/result), predictions, threat-intel, shap, dashboard,
  reports (PDF/CSV/JSON per analysis), admin (health/users/models), public API, intelligence
  (website intel), SOC (dashboard/alerts/graph/threat-categories/geography/activity-feed), AI
  (security assistant, website advisor).

### 2.3 Frontend (React + TypeScript)

- **Routing**: lazy-loaded routes; `RequireAuth`, `RequireAdmin`, `PublicOnlyRoute` guards;
  react-query for server state; zustand auth store with cookie-based refresh bootstrap.
- **SOC pages**: SOCDashboard, Alerts, AIAssistant, GraphExplorer are **wired to the live API**.
  Cases, ThreatHunting, IOCExplorer, Timeline, Reports, SOCBrain are **static mock pages** that do
  not yet call the backend.
- **Service contract**: `frontend/src/services/socService.ts` defines the *full* expected SOC API
  (cases CRUD + notes/tasks/evidence, IOC CRUD + stats + correlate, hunt execute/parse/save,
  timeline, playbooks, graph/explore, security, audit, scan/process, assistant/ask). These
  endpoints are **not implemented by the backend** — the contract is the source of truth for
  Phase 2.

### 2.4 ML Pipeline

- **Preprocessing**: median imputation, standard scaler, IQR outlier clipping, mutual-info
  feature selection (top-K, currently 14 features).
- **Base models**: RandomForest (RandomizedSearchCV, ROC-AUC), XGBoost (Optuna, early stopping),
  DNN (Keras, Optuna, class weights, early stopping, AUC monitor).
- **Ensemble**: 5-fold stacking with out-of-fold predictions; logistic-regression meta-learner;
  soft-voting fallback; SHAP-based explainability; risk scoring (`RiskScore` with band + reasons).
- **Known defect (Phase 1 finding)**: the DNN outputs near-constant probability — a
  class-collapse symptom typical of imbalanced tabular data without calibration/threshold
  optimization. Phase 2 addresses this with calibration, threshold optimization, and a full
  validation harness (see §6).

### 2.5 Threat Intelligence

- **Implemented**: VirusTotal v3, Google Safe Browsing v4, AbuseIPDB v2 (async httpx clients in
  `threat_intel_extractor.py`), WHOIS (`python-whois`), SSL inspection, HTML fetch/parse.
  Results persisted into `threat_intelligence_reports` + per-vendor tables; per-analysis
  `intel_cache/*.json` website-intelligence snapshots.
- **Missing**: OpenPhish, PhishTank, AlienVault OTX, Cisco Talos, URLhaus, ThreatFox, ASN,
  IP-reputation, registrar-reputation, DNS, domain-age services; no shared timeout/retry/cache/
  rate-limit/graceful-failure abstraction; caching is file-based only.

---

## 3. Missing Features (Phase 2 Work Items)

| Area | Missing |
|---|---|
| SOC | `/soc/cases*`, `/soc/iocs*`, `/soc/hunt*`, `/soc/timeline*`, `/soc/playbooks*`, `/soc/analytics`, `/soc/investigation`, `/soc/evidence`, `/soc/workflows`, `/soc/stats`, `/soc/graph/explore`, `/soc/security`, `/soc/audit`, `/soc/scan/process`, `/soc/assistant/ask` |
| SOC pages | Cases, ThreatHunting, IOCExplorer, Timeline, Reports, SOCBrain are mocks |
| Threat intel | OpenPhish, PhishTank, OTX, Talos, URLhaus, ThreatFox, ASN, IP-rep, registrar-rep, DNS, domain-age providers + unified resilience abstraction |
| ML | DNN calibration, threshold optimization, cross-validated metric report (confusion matrix, ROC, PR, MCC, balanced accuracy), SHAP summary, LIME reports |
| Features | domain/URL entropy, punycode/homograph detection, TLD risk, brand-similarity/edit-distance, suspicious keywords, redirect/DNS/TLS/geo features, credential-collection indicators |
| Reports | Excel export; SOC/executive/threat/weekly/monthly/compliance/risk-assessment reports with charts |
| Security | API-key management, MFA (TOTP), password policy validation, JWT `jti` blacklisting |
| Performance | Redis cache service for intel/analysis, additional query indexes |
| Testing | Phase 2 unit/integration/API/security tests; load-test baseline |
| Docs | SYSTEM_ARCHITECTURE, API_DOCUMENTATION, SOC_GUIDE, ML_GUIDE, DEPLOYMENT_GUIDE, SECURITY_GUIDE, USER_MANUAL, ADMIN_GUIDE |

---

## 4. Technical Debt

1. **Duplicate codebases**: `src/` (legacy, phases 11–16) and `backend/` (live) implement
   overlapping SOC concepts with different models (`soc_alerts` exists in both). The live app
   must remain the single source of truth; the legacy SOC models were ported/adapted, not merged
   wholesale.
2. **`src/api` app is not mounted** in the live app — dead code path for the running service.
3. **`backend/app/{services,schemas,features/` directory** — a stray brace-expansion artifact
   from a past shell command; contains only `__init__.py` files. Cleanup candidate (safe to leave;
   removed only if confirmed unused).
4. **DNN constant-probability output** — model collapse + no calibration (see §6).
5. **`register` assigns no default role row** — `roles=["viewer"]` is a hardcoded response; the
   `user_roles` table stays empty for new users until an admin assigns roles. `get_current_user`
   tolerates this, but RBAC enforcement is weaker than intended.
6. **Reports endpoint mixes presentation with generation** (single 300-line handler); hard to
   extend to SOC/executive reports without refactor — Phase 2 adds a dedicated report service.
7. **`request_password_reset` has a `# TODO: send email`** — reset flow is functional but
   email-less (documented, acceptable for now; SMTP env vars are already configured).
8. **No Alembic migration history** for the new Phase 2 tables — `create_all` handles fresh DBs;
   existing deployments need a manual migration path (documented in DEPLOYMENT_GUIDE).
9. **Frontend mock pages** (Cases, Timeline, IOCExplorer…) ship static data — user-facing debt
   that Phase 2 resolves by wiring them to the real API.
10. **Test suite coverage** is concentrated in `tests/phase1`; SOC, intel providers, and new
    security features lack coverage.

---

## 5. Security Risks (Pre-Phase 2)

| Risk | Severity | Status |
|---|---|---|
| New-user default-role not persisted to DB | Medium | Phase 2 fix (assign viewer role row on register) |
| No JWT revocation/blacklist (only refresh-token rotation) | Medium | Add `jti` blacklist (DB + Redis) checked in auth dependency |
| No MFA | Medium | Add TOTP enrollment + challenge |
| Password policy advisory only | Low | Add validation in register/change-password |
| No API-key management for programmatic access | Medium | Add hashed API keys + public endpoints |
| Throttling is per-IP global (no per-user/per-route tiers) | Low | Keep; document route-specific limits |
| `is_verified` forced True at registration | Low | Documented dev behavior; keep for compatibility |
| Refresh cookie path-bound to `/api/v1/auth` | Info | Correct — refresh tokens never leave the auth path |
| SQLite dev DB shipped in repo | Low | Dev-only; Postgres for prod (docker-compose) |

---

## 6. Performance Bottlenecks

1. **ML preload at startup** blocks readiness until models are in memory (acceptable one-time cost).
2. **Threat-intel extraction** is network-bound (VT/GSB/AbuseIPDB) — concurrent via `asyncio.gather`
   but uncached across repeat scans; file-based `intel_cache` lacks TTL/eviction.
3. **SOC knowledge-graph** issues N+1 queries per domain (per-domain TI sub-queries) — bounded by
   `limit_domains=60` but worth an eager-load refactor in the analytics service.
4. **Dashboard** scans all completed analyses every call — fine at Phase 1 scale, needs aggregation
   indexes at enterprise scale.
5. **No response caching** for dashboard/intel endpoints — a Redis cache service is added in Phase 2.
6. **Frontend** — charts/pages refetch on mount; react-query caching is already configured.

---

## 7. Enterprise Readiness Score

Scored 1–5 per pillar (5 = production-ready).

| Pillar | Score | Notes |
|---|---|---|
| API design & versioning | 4 | Clean `/api/v1` layout; a few endpoints lack pagination/response models |
| Authentication & RBAC | 3.5 | Rotation + HttpOnly cookies excellent; default-role gap, no MFA/API keys |
| SOC operations | 2 | Alerts + dashboard only; full suite (cases/IOCs/hunting/timeline/playbooks) missing |
| Threat intelligence | 2.5 | 3 providers, no resilience abstraction, no feed providers |
| ML engineering | 3 | Solid ensemble; DNN collapse + no calibration/threshold optimization |
| Reporting | 2.5 | Per-analysis PDF/CSV/JSON only; no SOC/executive/compliance reports, no Excel |
| Observability | 3.5 | structlog + Prometheus + request IDs; no per-endpoint latency SLOs |
| Testing | 3 | Phase 1 suite solid; enterprise features untested |
| Documentation | 3 | Phase reports only; no operator/admin guides |
| Performance | 3 | No caching layer, N+1 in graph, no load-tested baseline |

**Overall Enterprise Readiness: 3.0 / 5** — a strong single-tenant MVP with the core analysis
pipeline, authentication, and ML ensemble in good shape. Phase 2 lifts it to a production-ready
multi-role SOC platform by completing the SOC suite, hardening threat intel, calibrating the ML,
and adding enterprise security/reporting/testing/documentation.

---

## 8. Phase 2 Strategy

1. **Preserve everything that works** — never break the Phase 1 API surface; new features are
   additive (new models, new service modules, new endpoints appended to existing routers).
2. **Backend-first** — the frontend `socService.ts` contract is the spec; implement against it so
   existing (and future) SOC pages work with zero frontend rewiring.
3. **Modular providers** — one base `IntelProvider` abstraction (timeout, retry, cache, rate
   limit, graceful failure, async) so every intel source is uniform and testable.
4. **ML calibration over retraining** — retrain the DNN with improved balancing, then calibrate
   probabilities and optimize the decision threshold on validation; report all metrics.
5. **Validate every step** — pytest after each milestone; final full-suite run + completion report.

---

*End of analysis baseline.*
