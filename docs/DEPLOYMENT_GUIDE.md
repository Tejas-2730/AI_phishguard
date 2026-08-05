# PhishGuard — Deployment Guide

> Deploy PhishGuard locally (Docker Compose), to Kubernetes, or on bare metal.

---

## 1. Prerequisites

- Python 3.11+
- Node.js 18+ (frontend build)
- Docker + Docker Compose (optional, recommended)
- PostgreSQL 14+ (production) — SQLite is fine for development
- Redis (optional — caching)

---

## 2. Local Development

### Backend

```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Environment (see .env.example)
export PHISHGUARD_SECRET_KEY="<32+ random bytes>"
export PHISHGUARD_DATABASE_URL="sqlite+aiosqlite:///./phishguard.db"
export PHISHGUARD_ENVIRONMENT="development"

uvicorn main:app --reload --port 8000
# API:  http://localhost:8000/docs
```

### Frontend

```bash
cd frontend
npm install
npm run dev
# UI: http://localhost:5173  (proxies /api to :8000)
```

### Production build

```bash
npm run build          # dist/ served by Nginx
```

---

## 3. Docker Compose (recommended)

```bash
docker compose up --build
```

Brings up:

| Service   | Container        | Port     |
|-----------|------------------|----------|
| Frontend  | Nginx + SPA      | 8080     |
| Backend   | FastAPI + uvicorn| 8000     |
| DB        | PostgreSQL       | 5432     |
| Cache     | Redis            | 6379     |

Environment overrides via `docker-compose.yml` `environment:` blocks or a
`.env` file in the project root.

---

## 4. Kubernetes (Helm)

Manifests in `deploy/` and Helm chart in `helm/`:

```bash
helm install phishguard ./helm -f helm/values.yaml
```

Components:

- `namespace.yaml` — `phishguard` namespace
- `frontend-deployment.yaml` / `backend-deployment.yaml` — Deployments
- `frontend-service.yaml` / `backend-service.yaml` — ClusterIP Services
- `ingress.yaml` — TLS-terminated ingress
- `postgres-statefulset.yaml` + `pvc.yaml` — persistent database
- `redis-service.yaml` — cache
- `configmap.yaml` — non-secret configuration
- `secrets.yaml` — secret keys (rotate in production!)
- `hpa.yaml` — horizontal autoscaling on CPU

```bash
kubectl apply -k deploy/          # or kustomize build | kubectl apply -f -
kubectl -n phishguard get all
```

### CI/CD

`.github/workflows/ci-cd.yml` runs lint + tests + builds on push; deploys on
tag to the configured cluster.

---

## 5. Configuration Reference

All settings are env-driven (`backend/app/core/config.py`):

| Variable                          | Default                    | Purpose                          |
|-----------------------------------|----------------------------|----------------------------------|
| `PHISHGUARD_SECRET_KEY`           | — (required)               | JWT signing + Fernet encryption  |
| `PHISHGUARD_DATABASE_URL`         | sqlite dev                 | Async SQLAlchemy URL             |
| `PHISHGUARD_DATABASE_URL_SYNC`    | —                          | Sync URL for alembic/admin       |
| `PHISHGUARD_ENVIRONMENT`          | `development`              | `production` enables prod guards |
| `PHISHGUARD_RATE_LIMIT_PER_MINUTE`| 60                         | Global API rate limit            |
| `PHISHGUARD_ACCESS_TOKEN_MINUTES` | 15                         | Access token lifetime            |
| `PHISHGUARD_REFRESH_TOKEN_DAYS`   | 30                         | Refresh token lifetime           |
| `PHISHGUARD_CORS_ORIGINS`         | `http://localhost:*`       | Allowed CORS origins             |
| `PHISHGUARD_TRUSTED_HOSTS`        | `localhost`                | Host header allow-list           |
| `PHISHGUARD_REDIS_URL`            | —                          | Optional Redis cache             |

### Threat intel provider keys (optional; unset providers degrade gracefully)

`VT_API_KEY`, `GSB_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, etc.

---

## 6. Database Migrations

```bash
cd backend
alembic upgrade head          # apply migrations
alembic revision --autogenerate -m "desc"   # new migration
```

Fresh installs auto-create tables via `Base.metadata.create_all` at startup and
seed default roles (`admin`, `analyst`, `viewer`).

---

## 7. Production Hardening Checklist

- [ ] `PHISHGUARD_ENVIRONMENT=production`
- [ ] Strong `PHISHGUARD_SECRET_KEY` (≥32 random bytes), rotated regularly
- [ ] PostgreSQL with TLS, dedicated credentials, restricted network
- [ ] Ingress TLS + HSTS; frontend CSP enabled (Nginx config)
- [ ] Set `PHISHGUARD_CORS_ORIGINS` to your exact domain
- [ ] Enable API-key auth for any automated scanning clients
- [ ] Enforce MFA for admin accounts (`/auth/mfa/setup`)
- [ ] Configure log shipping (JSON logs → SIEM)
- [ ] Regular backups of PostgreSQL (PVC snapshots / pg_dump cron)
- [ ] Load-test before go-live; tune HPA and connection pool

---

## 8. Health & Monitoring

- `GET /api/v1/admin/system/health` — liveness/readiness for probes.
- `GET /api/v1/admin/analytics` — platform usage.
- `SystemMetric` / `APIMetric` tables record request volumes and latencies.
- Structured JSON logs on stdout for aggregation.
