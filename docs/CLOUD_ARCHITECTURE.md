# PhishGuard — Cloud-Ready Architecture (Phase 3)

**Version:** 1.0
**Date:** 2026-08-04
**Owner:** Platform Engineering
**Status:** Design target for Phase 3 deployment

---

## 1. High-Level Topology

```
                    ┌──────────────────────────────────────────────┐
                    │                 USERS / SOC                    │
                    │      (Security Analysts, Administrators)      │
                    └───────────────────────┬──────────────────────┘
                                            │ HTTPS (443)
                                    ┌───────▼────────┐
                                    │  FRONTEND CDN   │   Vercel / CloudFront / S3+CloudFront
                                    │  (React SPA)    │   static assets, edge caching
                                    └───────┬────────┘
                                            │ HTTPS /api/*  (same-origin, WAF in front)
                                    ┌───────▼────────┐
                                    │   API GATEWAY   │   CloudFront+WAF / AWS API GW / ALB
                                    │  (WAF, rate    │   TLS termination, authN routing
                                    │   limit, CORS) │
                                    └───────┬────────┘
                                    ┌───────▼────────┐
                                    │  FASTAPI API    │   Docker containers (ECS/Fargate/K8s/EKS)
                                    │  (stateless)    │   auto-scaling group, N replicas
                                    └───────┬────────┘
                 ┌──────────────────────────┼──────────────────────────┐
                 │                          │                          │
        ┌────────▼─────────┐      ┌─────────▼─────────┐     ┌─────────▼─────────┐
        │  POSTGRESQL      │      │    REDIS          │     │   ML SERVICE      │
        │  (managed,       │      │  (managed,        │     │  (inference only, │
        │   multi-AZ,      │      │   cache + queue   │     │   auto-scaled)    │
        │   backups)       │      │   + sessions)     │     │  + Celery workers │
        └────────┬─────────┘      └─────────┬─────────┘     └─────────┬─────────┘
                 │                          │                          │
                 └──────────────┬───────────┴──────────────────────────┘
                                ▼
                    ┌─────────────────────────┐
                    │  THREAT INTELLIGENCE    │  VirusTotal, Google Safe Browsing,
                    │  APIs + FEED INGESTION  │  AbuseIPDB, OpenPhish, PhishTank, URLhaus
                    └─────────────────────────┘
```

Supporting services (not shown for clarity):

- **Object storage** (S3 / Cloudflare R2 / GCS): reports, exports, model artifacts, intel snapshots.
- **Celery / Redis queue**: background analysis, report generation, TI feed ingestion, alert enrichment.
- **Observability stack**: Prometheus (metrics), Grafana (dashboards), OTel (traces), log shipping (Loki/ELK/Datadog).
- **Secrets**: AWS Secrets Manager / HashiCorp Vault / Doppler; env vars injected at deploy time only.

---

## 2. Component Specifications

### 2.1 Frontend — static SPA on CDN

| Attribute | Value |
|---|---|
| Build | `npm run build` → static bundle (`dist/`) with hashed, immutable assets |
| Host | Vercel, CloudFront + S3, or nginx container |
| CDN | Cache-Control `public, max-age=31536000, immutable` for `/assets/*`; `no-cache` for `index.html` |
| Security | CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy (already in `nginx.conf`) |
| API access | Same-origin `/api/*` (Vercel rewrites / nginx proxy) so HttpOnly cookies work with `SameSite=Lax` |

### 2.2 API Gateway

| Function | Implementation |
|---|---|
| TLS termination | ACM certificate (managed) |
| WAF | Block SQLi / XSS / bad bots; geo/rate rules |
| Rate limiting | CloudFront rate-limit rule + app-level Redis limiter (defense in depth) |
| Routing | `/api/v1/*` → FastAPI; `/` + `/assets/*` → CDN origin |
| Health checks | Route to `/health/live` + `/health/ready` |

### 2.3 Backend — FastAPI (stateless, horizontally scalable)

| Attribute | Value |
|---|---|
| Runtime | Python 3.11 slim, multi-stage image, non-root user, read-only rootfs |
| Process model | `gunicorn -k uvicorn.workers.UvicornWorker -w 4` (CPU-bound tasks moved to Celery) |
| Autoscaling | CPU/memory/request-count targets; N replicas behind the gateway |
| State | **Zero local state** — DB, cache, storage are all external services |
| Graceful shutdown | Drain in-flight requests on SIGTERM (uvicorn default) |

### 2.4 PostgreSQL (managed)

| Attribute | Value |
|---|---|
| Engine | PostgreSQL 16 (RDS / Cloud SQL / Supabase / Neon) |
| HA | Multi-AZ standby + automated failover |
| Backups | Automated daily snapshots + WAL/PITR; weekly restore test |
| Migrations | Alembic, run as a separate deploy step (never inside app startup in prod) |
| Pooling | SQLAlchemy pool + PgBouncer (or managed pooler) for high connection counts |

### 2.5 Redis (managed)

| Attribute | Value |
|---|---|
| Engine | Redis 7 (ElastiCache / Upstash / Vercel KV / self-hosted container) |
| Namespaces | `ratelimit:*`, `cache:*` (API/intel/ML), `session:*`, `queue:*` (Celery), `ws:*` (pub/sub) |
| Durability | Append-only file; eviction `allkeys-lru` for cache, `noeviction` for queues |

### 2.6 ML Service

| Attribute | Value |
|---|---|
| Role | Inference only — loads registered model artifacts, exposes `/predict`, `/explain` |
| Autoscaling | Scales independently of the API (CPU-heavy) |
| Model delivery | Registry artifacts pulled from object storage at boot; version pinned per deploy |
| Training | **Not** in the serving image — separate training environment (MLOps, Step 7) |
| Workers | Celery workers (same image, `celery` entrypoint) consume `analysis` / `report` / `intel` tasks |

### 2.7 Object Storage

| Use | Bucket/path convention | Lifecycle |
|---|---|---|
| Reports + exports | `phishguard-reports/{tenant}/{date}/{analysis_id}.pdf` | 90 days → Glacier/IA |
| Model artifacts | `phishguard-models/{model_type}/{version}/` | Immutable, versioned |
| Intel snapshots | `phishguard-intel/{domain}/{ts}.json` | 7 days TTL |
| Uploads (quarantine) | `phishguard-uploads/` | 24 h retention |

### 2.8 Background Processing (Celery / Redis)

| Queue | Purpose | Priority |
|---|---|---|
| `analysis` | Full website analysis (feature extraction + threat intel + inference) | high |
| `reports` | PDF/CSV/JSON/Excel report generation | low |
| `intel_ingest` | Threat-feed ingestion + enrichment | low |
| `alerts` | Alert enrichment, notification fan-out, escalation | high |
| `retraining` | Scheduled model re-validation + registry promotion | manual/scheduled |

---

## 3. Security Posture (cloud)

- **Network**: private subnets for DB/Redis/ML; security groups / network policies restrict ingress to the API tier.
- **Secrets**: injected via secrets manager at runtime; never baked into images; rotated on schedule.
- **Data**: TLS in transit everywhere; at-rest encryption for DB, storage, cache.
- **Identity**: app users → JWT/refresh; service-to-service → short-lived IAM/Workload Identity or mTLS.
- **WAF/CDN**: layer-7 protections in front of the API gateway.
- **Immutable infra**: no SSH into running containers; deployments are image-based rollouts.

---

## 4. Scaling Rules

| Signal | Action |
|---|---|
| API p95 latency > 500 ms sustained | Scale out API replicas (CPU-bound work is off-box) |
| ML queue depth > threshold | Scale ML service + celery concurrency |
| DB read replica lag > 1 s | Rebalance readers / raise replica class |
| Redis memory > 75% | Add shards or raise eviction policy; review TTLs |

---

## 5. Provider Mapping (reference)

| Component | AWS | GCP | Azure | Managed-only option |
|---|---|---|---|---|
| Frontend | CloudFront + S3 | Firebase Hosting / CDN | Front Door + Blob | Vercel / Netlify |
| API | ECS/Fargate or EKS | Cloud Run / GKE | Container Apps / AKS | Render / Railway / Fly.io |
| PostgreSQL | RDS | Cloud SQL | Flexible Server | Supabase / Neon |
| Redis | ElastiCache | Memorystore | Azure Cache | Upstash / Vercel KV |
| Object storage | S3 | GCS | Blob Storage | Cloudflare R2 |
| Secrets | Secrets Manager | Secret Manager | Key Vault | Doppler / Vault |
| Monitoring | CloudWatch + Prometheus | Cloud Monitoring | Monitor | Grafana Cloud |

---

## 6. Data Flow: Analysis Request (happy path)

```
1. Analyst submits URL → SPA → CDN → API Gateway → FastAPI
2. FastAPI: authN (JWT) → rate limit (Redis) → enqueue Celery task `analysis`
3. Worker: extract features (WHOIS/SSL/HTML/URL) → threat intel providers
   (with Redis intel cache) → ML service /predict → risk score
4. Results persisted to PostgreSQL; cached in Redis (TTL); report queued
5. SPA polls or receives WebSocket push → renders evidence + explanation
```

---

## 7. Architecture Decisions (ADR summary)

1. **Stateless API + external state** — every request must be able to land on any replica.
2. **ML inference separated from API** — independent scaling, faster deploys, smaller API images.
3. **Redis as the coordination backbone** — rate limiting, caching, queues, sessions, pub/sub.
4. **Managed data plane** — use provider-managed PostgreSQL/Redis in production; containers only for compute.
5. **Alembic migrations as a deploy stage** — never `create_all` in production startup.
6. **CDN-first frontend** — zero server compute for static content; same-origin API proxy preserves cookie auth.

---

*End of cloud architecture design.*
