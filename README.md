# 🛡️ PhishGuard — AI-Based Phishing Detection & SOC Platform

> **Research foundation:** *An Explainable Hybrid Deep Learning Framework for Real-Time Phishing Website Detection Using Ensemble Learning and SHAP Interpretability*

![Python](https://img.shields.io/badge/Python-3.11+-blue) ![FastAPI](https://img.shields.io/badge/FastAPI-0.111-green) ![React](https://img.shields.io/badge/React-18.3-61dafb) ![TensorFlow](https://img.shields.io/badge/TensorFlow-2.x-orange) ![XGBoost](https://img.shields.io/badge/XGBoost-2.x-red) ![Docker](https://img.shields.io/badge/Docker-ready-2496ED) ![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF)

---

## Overview

PhishGuard is a **production-ready, research-grade** AI cybersecurity platform that detects phishing websites in real time and gives security teams a complete Security Operations Center (SOC) to investigate and respond.

| Capability | What it does |
|---|---|
| **Ensemble ML Detection** | XGBoost + Random Forest + DNN stacking classifier, ~98% accuracy |
| **Explainable AI** | SHAP feature attributions for every verdict — *why* a URL was flagged |
| **Risk Scoring (0–100)** | Weighted engine over ML confidence, threat intel, and feature heuristics |
| **Threat Intelligence** | VirusTotal, Google Safe Browsing, AbuseIPDB enrichment |
| **SOC Command Center** | Alerts, cases, IOCs, threat hunting, knowledge graph, geographic analytics |
| **AI Security Analyst** | Conversational analyst grounded in real analysis data |
| **AI Website Advisor** | Website trust Q&A with confidence scoring |
| **Trust & Business Intelligence** | Business profile, shopping, privacy, community report analysis |
| **Enterprise UI** | CrowdStrike/Defender-grade dark command-center experience |

---

## Architecture

```
┌────────────────────────────────────────────────────────────────────┐
│   React 18 + Vite + Tailwind (lazy-loaded routes, React Query)     │
│   Enterprise design system · Framer Motion · Recharts · TanStack   │
├────────────────────────────────────────────────────────────────────┤
│   Nginx (CSP + security headers, SPA routing, /api proxy)          │
├────────────────────────────────────────────────────────────────────┤
│   FastAPI (async) · SQLAlchemy 2.0 · asyncpg / aiosqlite          │
│   JWT auth · rate limiting · TrustedHost · CORS · security headers │
├────────────────────────┬───────────────────────────────────────────┤
│  Feature Extraction    │  Threat Intelligence                      │
│  URL · WHOIS · SSL ·   │  VirusTotal · GSB · AbuseIPDB · PhishTank │
│  HTML · Website Intel  │  OpenPhish · URLhaus · AbuseCH            │
├────────────────────────┴───────────────────────────────────────────┤
│  Ensemble Engine  (Random Forest · XGBoost · DNN → Stacking)       │
│  SHAP Explainability · Risk Scoring · Trust Analysis               │
├────────────────────────────────────────────────────────────────────┤
│  Enterprise SOC  (Alerts · Cases · IOCs · Graph · AI Analyst)      │
├────────────────────────────────────────────────────────────────────┤
│  PostgreSQL │ Redis │ Celery │ ML model registry                   │
└────────────────────────────────────────────────────────────────────┘
```

### Repository layout

```
phishguard/
├── backend/                 # FastAPI application (API v1, auth, SOC, AI)
│   ├── app/
│   │   ├── api/v1/          # Endpoints: auth, analysis, soc, ai, admin…
│   │   ├── core/            # Config, security, logging, dependencies
│   │   ├── db/              # Async engine, session, base
│   │   ├── features/        # URL, WHOIS, SSL, HTML, ThreatIntel extractors
│   │   ├── models/          # ORM models (analysis, ML, SOC, threat intel)
│   │   ├── schemas/         # Pydantic v2 request/response schemas
│   │   └── services/        # Analysis, SOC, AI, prediction services
│   └── main.py              # FastAPI app factory + security middleware
├── frontend/                # React 18 + Vite + Tailwind + TS
│   └── src/
│       ├── pages/           # Landing, Dashboard, Analysis, SOC, AI, Admin
│       ├── components/      # Layout, ui, security, soc, trust components
│       ├── services/        # Axios API clients
│       ├── store/           # Zustand auth store
│       └── types/           # TypeScript interfaces
├── ml/                      # Model training, ensemble, SHAP, risk scoring
├── src/                     # Dataset pipeline + enterprise SOC services
├── scripts/                 # seed_demo.py, certification, profiling
├── tests/                   # 60+ test files (unit, SOC, AI, security)
├── deploy/                  # Kubernetes manifests
├── helm/                    # Helm chart
├── docker-compose.yml       # Full stack (frontend + backend + db)
└── .github/workflows/       # CI/CD pipeline
```

---

## Quick Start

### Prerequisites
- Python 3.11+
- Node.js 20+
- Docker & Docker Compose (recommended)
- PostgreSQL 16+ (or use SQLite for local dev)

### Option 1: Docker Compose (recommended for Production Backend)

For production integration under Phase 3, the backend is containerized and connects to the existing manually-run PostgreSQL (`phishguard-postgres`) and Redis (`phishguard-redis`) databases on the shared network `phishguard-network`.

```bash
# 1. Edit the root .env file with secrets and connection parameters
# (Ensure database hosts point to container names inside phishguard-network)

# 2. Build and start the backend container
docker compose up -d backend --build

# 3. Verify health status
curl.exe http://localhost:8000/health
# Expecting: {"status":"healthy","version":"1.0.0","database":"connected"}
```

For full details on Phase 3 implementation, database schema updates, and validation logs, refer to the [Phase 3 Progress Guide](file:///c:/Users/tejas/Downloads/phishguard/phishguard/PHASE3_PROGRESS.md).

> ⚙️ **Production Integration Notes:** 
> - The `docker-compose.yml` configures the `backend` container to run within the shared bridge network `phishguard-network` and connect to the existing `phishguard-postgres` and `phishguard-redis` database containers.
> - The root `./ml` and `./src` packages are mounted as read-only volumes to enable the backend container to dynamically load model execution and threat intelligence services.
> - Database schemas are automatically updated via Alembic migrations on startup.

> **Optional: demo data** — the seed scripts live at the project root
> (`scripts/`) and are **not** baked into the backend image, so run them on
> the host against the deployed database (see [Demo Mode](#demo-mode)), or
> mount the repo into the container:
>
> ```bash
> docker compose run --rm -v "$(pwd):/workspace" -w /workspace \
>   -e PHISHGUARD_DATABASE_URL="$PHISHGUARD_DATABASE_URL" backend \
>   python scripts/seed_demo.py
> ```

### Option 2: Local development

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                # set PHISHGUARD_SECRET_KEY, DB URL
uvicorn main:app --reload --port 8000

# Frontend (new terminal)
cd frontend
npm install
cp .env.example .env.local                          # same-origin /api/v1 (Vite proxies → :8000)
npm run dev                                         # http://localhost:5173
```

> The Vite dev server proxies `/api` → `http://localhost:8000`, keeping the
> API **same-origin**. This is required so the HttpOnly refresh cookie
> (SameSite=Lax) is sent on `/api/v1/auth/refresh` — do not point
> `VITE_API_URL` at a cross-origin backend in development.

### Machine learning pipeline

```bash
python run_pipeline.py --skip-download   # build the dataset (cached)
python train.py                          # train RF, XGBoost, DNN, stacking ensemble
```

---

## Environment Variables

See `backend/.env.example` for the authoritative list. Core variables:

| Variable | Purpose |
|---|---|
| `PHISHGUARD_SECRET_KEY` | JWT signing secret (**required**, 32+ chars in production) |
| `PHISHGUARD_DATABASE_URL` | Async DB URL (`postgresql+asyncpg://…` or `sqlite+aiosqlite://…`) |
| `PHISHGUARD_CORS_ORIGINS` | JSON list or comma-separated allowed origins |
| `PHISHGUARD_TRUSTED_HOSTS` | Hosts allowed by TrustedHostMiddleware (add your domain in prod) |
| `PHISHGUARD_VIRUSTOTAL_API_KEY` | VirusTotal enrichment |
| `PHISHGUARD_GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing |
| `PHISHGUARD_ABUSEIPDB_API_KEY` | AbuseIPDB enrichment |
| `PHISHGUARD_ENVIRONMENT` | `development` \| `staging` \| `production` (toggles HSTS) |
| `PHISHGUARD_RATE_LIMIT_PER_MINUTE` | Per-IP API rate limit (default 60/min, Redis-distributed) |
| `PHISHGUARD_REDIS_URL` | Redis connection for distributed rate limiting (`redis://…`) |

> 🔒 **Never commit `.env`.** Secrets are gitignored. Use docker-compose env substitution or a secret manager in production.

---

## API Overview

Interactive docs at `/docs` (Swagger UI) once the backend is running.

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/auth/register` | Register user |
| POST | `/api/v1/auth/login` | Login → access token (body) + refresh cookie |
| POST | `/api/v1/auth/refresh` | Rotate access token (refresh cookie) |
| POST | `/api/v1/analysis/` | **Analyze URL** (full pipeline) |
| GET | `/api/v1/analysis/{id}` | Analysis detail |
| GET | `/api/v1/analysis/{id}/risk-breakdown` | Factor-level risk breakdown |
| GET | `/api/v1/soc/dashboard` | SOC Command Center metrics |
| GET | `/api/v1/soc/alerts` | Alert list (filter/search/paginate) |
| GET | `/api/v1/soc/graph` | Threat knowledge graph |
| GET | `/api/v1/soc/threat-categories` | Phishing/malware/fraud/spam counts |
| GET | `/api/v1/soc/geography` | Country distribution |
| GET | `/api/v1/soc/activity-feed` | Real-time threat feed |
| POST | `/api/v1/ai/security-assistant` | AI Security Analyst chat |
| POST | `/api/v1/ai/website-advisor` | AI Website Advisor chat |
| GET | `/api/v1/shap/{analysis_id}` | SHAP local explanation |

---

## Risk Scoring

| Score | Band | Meaning |
|-------|------|---------|
| 0–20 | Safe | Benign URL |
| 21–50 | Low Risk | Minor concerns |
| 51–75 | Medium Risk | Suspicious indicators |
| 76–100 | High / Critical | Strong phishing signals |

**Formula:** ML ensemble contribution (0–50) + threat intelligence (0–30) + feature heuristics (0–20). Every factor is surfaced in the risk breakdown UI with SHAP attribution.

---

## Model Performance (Research Results)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|-------|----------|-----------|--------|----|---------|
| Random Forest | ~97.2% | ~97.5% | ~96.8% | ~97.1% | ~99.1% |
| XGBoost | ~97.8% | ~98.1% | ~97.4% | ~97.7% | ~99.4% |
| DNN (Keras) | ~96.9% | ~97.2% | ~96.5% | ~96.8% | ~99.0% |
| **Stacking Ensemble** | **~98.4%** | **~98.6%** | **~98.1%** | **~98.3%** | **~99.6%** |

*Results on PhishTank + OpenPhish vs Tranco + Umbrella dataset (80K URLs)*

---

## Demo Mode

Demo data is **clearly separated** from real data and can be purged without
ever touching production records. Two scripts cover the two data stores:

```bash
# 1) Enterprise-SOC demo (alerts / IOCs / cases) — src SOC database
python scripts/seed_demo.py            # seed demo SOC alerts / IOCs / cases
python scripts/seed_demo.py --purge    # remove demo records only
python scripts/seed_demo.py --dry-run  # preview without writing

# 2) Backend analysis demo (scans / risk scores / threat intel / alerts)
#    — powers the SOC dashboard, knowledge graph, and AI endpoints
python scripts/seed_demo_backend.py            # seed demo backend records
python scripts/seed_demo_backend.py --purge    # remove demo records only
python scripts/seed_demo_backend.py --dry-run  # preview without writing
```

Separation guarantees:

- SOC records carry `source="demo"` / `tag="demo"` (`seed_demo.py`).
- Backend analyses use **reserved `.example.*` domains** (RFC 2606 — never
  real sites) and alerts carry `source="demo"` (`seed_demo_backend.py`).
- `--purge` removes **only** demo-marked records in both cases.
- Both scripts are idempotent — re-running seeds nothing new.

> **Run on the host, not in the backend container:** both scripts live in the
> project-root `scripts/` directory, which is not part of the backend Docker
> image. Run them from the repo root with the backend venv active:
>
> ```bash
> python scripts/seed_demo.py            # src SOC DB (enterprise SOC console)
> python scripts/seed_demo_backend.py    # backend DB (SOC dashboard / graph / AI)
> ```

Set `PHISHGUARD_SOC_DB` (src DB) and `PHISHGUARD_DATABASE_URL` (backend DB)
to separate files to fully isolate a demo deployment.

---

## Security Design

### Authentication (cookie-based JWT)

- **Access token** is kept **in memory only** (`frontend/src/services/tokenStore.ts`)
  — never persisted to `localStorage`, so it cannot be exfiltrated by XSS.
- **Refresh token** is stored in an **HttpOnly, SameSite=Lax cookie** scoped to
  `/api/v1/auth` — inaccessible to JavaScript, sent automatically on refresh,
  and rotated on every refresh call (`backend/app/api/v1/endpoints/auth.py`).
- **Secure cookie** (`Secure` flag) is set automatically in production; in
  development the same-origin Vite proxy keeps SameSite=Lax working.
- **Logout** revokes the refresh token server-side and clears the cookie and
  in-memory access token.
- **Session restore** on page load (`authStore.bootstrap`) exchanges the cookie
  for a fresh access token; unauthenticated visitors are never hard-redirected
  off public pages.
- The axios layer (`frontend/src/services/api.ts`) queues concurrent 401s and
  refreshes exactly once, then replays the original requests.

### Transport & application security

- **HTTP security headers** — `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` (nginx) + HSTS in production (backend)
- **TrustedHostMiddleware** against host-header injection / DNS rebinding
- **Distributed rate limiting** — Redis fixed-window limiter (INCR/EXPIRE per
  IP) shared across all workers, with an automatic in-memory sliding-window
  fallback if Redis is unreachable (`backend/app/core/rate_limiter.py`)
- **CORS** restricted to configured origins
- **Input validation** via Pydantic v2 on every request
- **Error sanitization** — internal exceptions never leak stack traces
- **Dependency scanning** in CI (`npm audit`, `pip-audit` in the pipeline)
- **No `dangerouslySetInnerHTML`** — all rendering is React-native / escaped

---

## Testing & CI/CD

```bash
# Backend (60+ test files — unit, SOC, AI, multi-agent, security)
cd phishguard && backend/.venv/Scripts/python.exe -m pytest tests/ -q

# Frontend typecheck + production build
cd frontend && npm run build
```

The GitHub Actions pipeline (`.github/workflows/ci-cd.yml`) runs on every push:

1. Install dependencies (backend + frontend)
2. Backend tests
3. Frontend typecheck + build
4. Dependency security scans (`npm audit` / `pip-audit`)
5. Image build & deployment preparation

---

## Deployment

- **docker-compose.yml** — full stack with health checks; production env via substitution
- **deploy/** — Kubernetes manifests (backend, frontend, Postgres, Redis, HPA, ingress)
- **helm/** — Helm chart packaging the same resources
- **CI/CD** — `.github/workflows/ci-cd.yml`

### Production checklist
- [ ] Set a strong `PHISHGUARD_SECRET_KEY` (32+ chars)
- [ ] Add your real domain to `PHISHGUARD_TRUSTED_HOSTS` and `PHISHGUARD_CORS_ORIGINS`
- [ ] Terminate TLS at the load balancer (HSTS applies over HTTPS)
- [ ] Configure PostgreSQL + Redis (not SQLite)
- [ ] Provide threat-intel API keys for full enrichment

---

## Technology Stack

**Backend:** FastAPI · SQLAlchemy 2.0 · PostgreSQL · asyncpg · Redis · Celery · Pydantic v2 · structlog
**AI/ML:** XGBoost · Random Forest · TensorFlow/Keras · SHAP · scikit-learn · Optuna
**Frontend:** React 18 · Vite · TypeScript · TailwindCSS · TanStack Query · Zustand · Framer Motion · Recharts
**DevOps:** Docker · Docker Compose · Kubernetes · Helm · GitHub Actions · Prometheus

---

## License

MIT License — see the LICENSE file for details.
