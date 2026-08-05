# PhishGuard — Phase 3 System Audit

**Version:** 1.0
**Date:** 2026-08-04
**Scope:** Full-system audit of the PhishGuard repository prior to the Phase 3 (Cloud / Production / MLOps) transformation. This document is the Phase 3 baseline snapshot and is based on live inspection of the repository, configuration files, trained artifacts, dataset metadata, and running environment.

---

## 1. Executive Summary

PhishGuard is an AI-powered phishing URL detection and enterprise SOC platform. It consists of:

| Layer | Technology | Status |
|---|---|---|
| Frontend | React 18 + TypeScript + Vite + Tailwind CSS | ✅ Working, SOC pages wired to live API |
| Backend | FastAPI (Python 3.11), async SQLAlchemy | ✅ Working, 13 API router groups |
| Database | SQLite (dev) / PostgreSQL 16 (prod compose) | ⚠️ No Alembic migration history |
| Cache | Redis 7 (rate limiting only) | ⚠️ Not used for API/intel/ML caching |
| ML | scikit-learn / XGBoost / TensorFlow DNN / stacking ensemble | ✅ Working; registry partially populated |
| SOC | Alerts, cases, IOCs, hunting, timeline, playbooks, brain, multi-agent (legacy) | ✅ Working |
| Deployment | Docker Compose, K8s manifests, Helm chart, GitHub Actions | ⚠️ Compose references a missing Celery module; Dockerfiles not production-hardened |
| Observability | structlog (JSON) + Prometheus instrumentation | ⚠️ No OpenTelemetry, no ML/DB latency metrics, no Grafana dashboards |

**Overall Production Readiness: 3.4 / 5** — a strong, feature-complete MVP with real ML models and a deep SOC suite. Phase 3 closes the gap to a cloud-deployable, monitored, MLOps-governed platform.

---

## 2. Current Architecture

### 2.1 Repository Layout

```
phishguard/                     ← the live project (this audit's subject)
├── backend/                    ← LIVE FastAPI application (uvicorn main:app, port 8000)
│   ├── main.py                 ← app factory: middleware stack, lifespan, metrics
│   ├── requirements.txt        ← pinned Python deps (FastAPI, SQLAlchemy, Celery, Redis…)
│   ├── Dockerfile              ← single-stage, root user, no healthcheck
│   ├── alembic/                ← migration env configured; versions/ EMPTY
│   └── app/
│       ├── api/v1/endpoints/   ← auth, analysis, predictions, threat_intel, shap,
│       │                         dashboard, reports, admin, public_api, intelligence,
│       │                         soc, ai, api_keys
│       ├── core/               ← config, security, dependencies, rate_limiter, logging
│       ├── db/                 ← session.py (async engine + SQLite shims), base.py
│       ├── features/extractors/← url, html, ssl, whois, threat_intel extractors
│       ├── models/             ← user, auth, analysis, ml_models, threat_intel, soc,
│       │                         soc_ops, security, trust, phase6
│       ├── schemas/            ← api_schemas, soc_schemas, soc_ops_schemas
│       └── services/           ← analysis, soc, soc_ops, soc_case, soc_intel,
│                                 soc_playbook, ai, report + threat_intel providers
├── frontend/                   ← React 18 + Vite + TS + Tailwind (SOC suite wired)
├── ml/                         ← training/eval pipeline: dnn, ensemble, evaluation,
│                                 explainability, prediction, preprocessing, registry, research
├── models/                     ← trained artifacts + registry.json
├── data/                       ← dataset metadata + train/val/test parquet + csv
├── tests/                      ← phase1, phase2, enterprise_soc, security, integration, unit…
├── deploy/                     ← K8s manifests (backend, frontend, postgres, redis, hpa,
│                                 ingress, kustomization, secrets, monitoring/)
├── helm/                       ← Helm chart
├── docker-compose.yml          ← postgres, redis, backend, frontend, celery_worker
├── .github/workflows/ci-cd.yml ← CI/CD (frontend, backend, security, docker, deploy)
├── src/                        ← LEGACY parallel implementation (phases 11–17 research code)
└── docs/                       ← guides + phase completion reports
```

### 2.2 Backend (live)

- **App factory** (`backend/main.py`): GZip → security headers → TrustedHost → CORS → request-ID + timing middleware → distributed rate limiter → Prometheus instrumentation → validation/exception handlers → routers under `/api/v1`.
- **Lifespan**: verifies DB connectivity + `create_all`, pre-loads ML models (`EnsemblePredictionService.preload_models()`), closes pool + rate limiter on shutdown.
- **Security**: HS256 JWTs (30 min) with `jti` revocation, opaque SHA-256-hashed refresh tokens in HttpOnly cookies with rotation families, bcrypt (12 rounds), MFA (TOTP) with Fernet-encrypted secrets, recovery codes, API-key management (`pgk_` prefixed, hashed), enterprise password policy, RBAC (`admin`/`analyst`/`viewer`).
- **Rate limiting**: Redis-backed fixed-window limiter (per-IP, 60/min) with in-memory fallback + failure cooldown.
- **Database**: SQLAlchemy 2.0 async engine; asyncpg (prod) / aiosqlite (dev) with portable SQLite UDF shims; `pool_pre_ping`, `pool_recycle=3600`, `expire_on_commit=False`.
- **Threat intel**: registry-based provider architecture (VirusTotal, Google Safe Browsing, AbuseIPDB) with timeout/retry/cache/graceful-failure in a shared HTTP client.

### 2.3 Frontend

React 18 + Vite + TS + Tailwind with: lazy-loaded routes, `RequireAuth`/`RequireAdmin` guards, react-query server state, zustand auth store, cookie-based refresh bootstrap, SOC suite (dashboard, alerts, cases, IOCs, hunting, timeline, playbooks, graph explorer, AI assistant), code-split vendor chunks, nginx serving with CSP + security headers.

### 2.4 ML Pipeline

- **Dataset**: 119,913 rows, 23 raw features → 14 selected, phishing ratio 41.7%, versioned via `data/.dataset_version.json` (latest `2026.06.25.2`).
- **Models**: RandomForest (RandomizedSearchCV), XGBoost (Optuna + early stopping), DNN (Keras, class weights), stacking ensemble (5-fold OOF, logistic meta-learner) with soft-voting fallback.
- **Current results**: optimal threshold 0.6, ensemble F1 ≈ 0.9885, balanced accuracy ≈ 0.9893 (stored in `models/ensemble/optimal_threshold.json`).
- **Registry**: `models/registry.json` tracks rf + xgb v1.0.0 (14 features); DNN and ensemble artifacts exist on disk but are **not** registered; metadata (metrics/hyperparams) is empty.
- **Explainability**: SHAP engine (`ml/explainability/shap/`), risk scoring (`RiskScore` band + reasons).

### 2.5 SOC Modules

Alerts, dashboard, knowledge graph, threat categories, geography, activity feed, cases, IOCs, threat hunting, timeline, playbooks, investigations, security connectors — plus a legacy `src/` implementation of SOC Brain (decisions, policies, governance) and multi-agent orchestration (planner, 10 agents, consensus, debate, task marketplace) that is **not mounted** in the live app.

---

## 3. Production Readiness Score

Scored 1–5 per pillar (5 = production-ready). This is the Phase 3 starting point; each item is revisited in the Phase 3 completion report.

| Pillar | Score | Evidence / Gaps |
|---|---|---|
| API design & versioning | 4.0 | Clean `/api/v1` layout, response models, pagination; a few endpoints lack typed response models |
| Authentication & RBAC | 4.5 | JWT + refresh rotation + jti blacklist + MFA + API keys + password policy; CSRF gap for cookie flows |
| SOC operations | 4.0 | Full suite in live backend; legacy brain/multi-agent not ported |
| Threat intelligence | 3.5 | Provider registry + 3 vendors; caching is file-based (no Redis), no feed/automation ingestion |
| ML engineering | 3.0 | Strong ensemble; registry metadata empty, no experiment tracking, DNN not registered |
| Reporting | 3.5 | PDF/CSV/JSON + report service; no Excel/SOC/executive report variants in live backend |
| Observability | 3.0 | structlog + Prometheus; no OTel tracing, no ML/DB latency metrics, no dashboards |
| Security | 4.0 | Headers, CSP, HSTS, rate limiting, input validation via Pydantic; no automated pentest/SAST in repo, single-stage images run as root |
| Database | 2.5 | Pooling configured; **no Alembic migration history**, no documented backup/restore, no index review |
| Deployment | 3.0 | Compose + K8s + Helm + CI/CD exist; compose references missing `app.celery_app`; no ML service container; Dockerfiles not hardened |
| Caching | 2.5 | Redis used only for rate limiting; no API/intel/ML caching, no session storage |
| Testing | 3.5 | phase1 + phase2 + security + enterprise_soc suites; no load/stress baseline |
| Documentation | 4.0 | Extensive guides + phase reports; missing MLOps, DR, research paper, performance reports |

**Overall: 3.4 / 5**

---

## 4. Security Risks

| # | Risk | Severity | Current Mitigation | Phase 3 Action |
|---|---|---|---|---|
| 1 | No CSRF protection for cookie-authenticated (refresh) flows | Medium | Refresh cookie is HttpOnly + SameSite=Lax, path-bound to `/api/v1/auth` | Add CSRF token validation on state-changing endpoints |
| 2 | Docker images run as root, single-stage | Medium | None | Multi-stage builds, non-root user, read-only rootfs, healthchecks |
| 3 | `create_all` in lifespan — no migration governance | Medium | Works for fresh DBs | Alembic baseline + versioned migrations |
| 4 | File upload validation incomplete | Low–Medium | `MAX_UPLOAD_SIZE_MB` configured | Add extension/MIME whitelist + content sniffing |
| 5 | No SAST/dependency audit results in-repo | Low | pip-audit + gitleaks + trivy in CI | Add CodeQL workflow + dependabot + secret scanning |
| 6 | CORS/TrustedHost defaults may be too permissive in prod | Low | Env-driven | Enforce in compose.prod + deployment runbook |
| 7 | Legacy `src/` tree duplicates SOC concepts | Low | Not mounted | Document as research code; keep out of images |
| 8 | SQLite dev DB + `.db` files committed to repo | Low | Dev-only | Add to .dockerignore/.gitignore hygiene |
| 9 | No automated penetration-test simulation in repo | Low | Manual security tests in `tests/security` | Add an offensive test module (OWASP Top-10 simulated) |
| 10 | Secrets in `deploy/secrets.yaml` template | Low | Template only | Document; never commit real secrets |

---

## 5. Performance Issues

1. **ML preload at startup** blocks readiness until models are in memory (one-time cost; acceptable, but readiness should not depend on it).
2. **Threat-intel extraction is network-bound** (VT/GSB/AbuseIPDB): concurrent via `asyncio.gather` but uncached across repeat scans; `intel_cache/*.json` is file-based with no TTL/eviction.
3. **No API response caching** for dashboard/intelligence endpoints — every call re-queries the DB.
4. **ML prediction has no caching** — identical URLs re-run full extraction + inference.
5. **SOC knowledge graph** issues N+1 queries per domain (bounded by `limit_domains=60`).
6. **Dashboard scans completed analyses every call** — needs aggregation indexes.
7. **No connection pooling for Redis** — a single shared client is fine today but limits concurrency headroom.
8. **No load-tested baseline** — response-time SLO (<500 ms) unverified.

---

## 6. Deployment Challenges

1. **`docker-compose.yml` references `app.celery_app` which does not exist** → `celery_worker` container will crash-loop.
2. **No `docker-compose.prod.yml`** — no production overrides (resource limits, read-only, non-root, logging drivers).
3. **No ML inference service container** (`phishguard-ml`) — models are baked into the backend image; large image, slow cold start, no horizontal scaling for inference.
4. **Backend Dockerfile**: single-stage, `pip install -r requirements.txt` (heavy, includes training deps), root user, no healthcheck in image, no `.dockerignore` (`.venv`, `venv`, `node_modules`, `phishguard.db` would be copied).
5. **Frontend Dockerfile**: uses `npm install` instead of `npm ci` (non-reproducible), nginx runs as root, no `.dockerignore`.
6. **No managed-service guidance** for PostgreSQL/Redis/object storage; no secrets manager (Vault/SM/SSM) wiring.
7. **CI/CD deploy job is a stub** — no real registry push or deploy target.
8. **No object storage for reports/exports** — reports write to local disk only.

---

## 7. Scalability Issues

1. **Stateless API is horizontally scalable** (4 gunicorn/uvicorn workers) ✅, but **ML inference in-process** couples CPU-heavy inference to API workers → inference capacity = API capacity.
2. **No background processing for long-running jobs** (Celery declared in requirements + compose but **not implemented**): analysis, report generation, and intel enrichment all run inline.
3. **Rate limiter scales** via Redis ✅; no per-user/per-route tiers.
4. **DB**: no indexes beyond PK; `soc_alerts`, `analyses`, `threat_intelligence_reports` tables will degrade at volume.
5. **No vertical/horizontal HPA configuration on the ML service** (HPA exists for backend/frontend in `deploy/hpa.yaml`).
6. **No cache tier** for hot data (IOC lookups, TI enrichment, prediction results).
7. **Frontend CDN-ready** (static SPA + hashed assets) ✅.

---

## 8. ML Lifecycle Issues

1. **Registry incomplete**: `rf`/`xgb` registered with v1.0.0; `dnn` and `ensemble` artifacts on disk but not in `registry.json`; metadata (metrics, hyperparameters, dataset version) empty.
2. **No experiment tracking** (no MLflow/W&B) — hyperparameter search history lives only in logs.
3. **No dataset versioning integration** — `data/.dataset_version.json` exists but is not consumed by training/prediction.
4. **No reproducibility lock**: training depends on local files, no DVC/`dvc.lock` tracking, no `requirements-ml.txt`.
5. **No automated evaluation gate** — retraining does not require passing metric thresholds before promotion.
6. **No model serving abstraction** — prediction service loads artifacts from disk paths; no model registry integration at inference time.
7. **DNN class-collapse history** (Phase 1 finding) — mitigated via threshold optimization (0.6); needs re-validation in Phase 3.

---

## 9. Environment & Tooling Snapshot (audit date)

| Item | Value |
|---|---|
| Python | 3.11.9 (venv at `phishguard/venv/` with all deps incl. TensorFlow 2.21) |
| Docker | Not installed at audit start; installed during Phase 3 (CLI 29.6.2) |
| Dataset | 119,913 rows; train/val/test parquet + csv |
| Models on disk | rf_model.joblib, xgb_model.joblib, dnn_best.keras + scaler, meta_learner + coefficients + model_names, optimal_threshold.json |
| Backend API groups | 13 routers under `/api/v1` |
| Tests | pytest suites under `tests/` (phase1, phase2, enterprise_soc, security, integration, unit) |
| Docs | 20+ guides + phase reports |

---

## 10. Phase 3 Strategy (derived from this audit)

1. **Preserve the working surface** — no API removals, no model replacement, no frontend regression. Every Phase 3 change is additive.
2. **Close the deployment gaps** — hardened multi-stage Dockerfiles, `docker-compose.prod.yml`, a dedicated `phishguard-ml` service, working Celery app, `.dockerignore`s.
3. **Make Redis a first-class citizen** — cache service with TTL/invalidation/fallback for API, threat intel, ML predictions, sessions.
4. **Bring the database under migration control** — Alembic baseline + indexes + backup/restore guide.
5. **Industrialize the ML lifecycle** — MLflow experiment tracking, DVC data versioning, registry completion, validation harness + performance report.
6. **Harden security** — CSRF, upload validation, OWASP-focused audit report, automated scanning in CI.
7. **Add observability** — OpenTelemetry-style tracing hooks, liveness/readiness probes, ML/DB latency metrics, Grafana dashboards.
8. **Add intelligent + real-time features** — vector similarity search, campaign clustering, threat explanation, WebSocket alert streaming, escalation.
9. **Prove performance** — load/benchmark harness + PERFORMANCE_REPORT.md.
10. **Write the research paper** and final completion report.

---

*End of Phase 3 baseline audit.*
