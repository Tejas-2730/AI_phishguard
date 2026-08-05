# PhishGuard Architecture Documentation

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           FRONTEND (React/TS)                           │
│  Dashboard  |  Analysis  |  Reports  |  Settings  |  Admin             │
└───────────────────────────┬─────────────────────────────────────────────┘
                            │ REST API
┌───────────────────────────▼─────────────────────────────────────────────┐
│                         BACKEND (FastAPI)                                │
│                                                                          │
│  ┌─────────────┐  ┌──────────────┐  ┌──────────────────────────────┐   │
│  │ Auth Service│  │Analysis API  │  │  Dashboard Service           │   │
│  └─────────────┘  └──────┬───────┘  └──────────────────────────────┘   │
│                           │                                             │
│  ┌────────────────────────▼──────────────────────────────────────────┐  │
│  │                    Analysis Service                                │  │
│  │  ┌─────────────┐  ┌─────────────────┐  ┌──────────────────────┐   │  │
│  │  │ ML Predictor│  │ Website Analysis │  │ Trust Engine         │   │  │
│  │  │             │  │ Service          │  │                      │   │  │
│  │  └─────────────┘  └─────────────────┘  └──────────────────────┘   │  │
│  └────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

## Intelligence Pipeline Flow

```
URL Input
    │
    ▼
┌──────────────────────────────────────────────────────────────────────┐
│                     IntelligenceOrchestratorV2                         │
│                                                                        │
│  ┌─────────┐  ┌──────┐  ┌──────┐  ┌──────┐  ┌─────────┐  ┌────────┐ │
│  │  WHOIS  │  │ SSL  │  │ DNS  │  │ HTTP │  │ Security│  │Popularity│
│  │  V2     │  │ V2   │  │ V2   │  │ V2   │  │ Headers │  │ V2      │ │
│  └────┬────┘  └──┬───┘  └──┬───┘  └──┬───┘  └────┬────┘  └────┬───┘ │
│       │          │         │         │           │            │      │
│  ┌────▼──────────▼─────────▼─────────▼───────────▼────────────▼───┐  │
│  │                    Evidence Normalizer                         │  │
│  └────────────────────────────┬────────────────────────────────────┘  │
│                               │                                       │
│  ┌────────────────────────────▼────────────────────────────────────┐  │
│  │                    Evidence Quality Engine                      │  │
│  └────────────────────────────┬────────────────────────────────────┘  │
│                               │                                       │
│  ┌────────────────────────────▼────────────────────────────────────┐  │
│  │                    Trust Engine Service                         │  │
│  │  ┌─────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────┐  │  │
│  │  │Business │ │ Privacy  │ │ Shopping │ │Community │ │Brand │  │  │
│  │  │Analysis │ │ Analysis │ │ Analysis │ │ Reports  │ │Detect│  │  │
│  │  └─────────┘ └──────────┘ └──────────┘ └──────────┘ └──────┘  │  │
│  └────────────────────────────┬────────────────────────────────────┘  │
└───────────────────────────────┼────────────────────────────────────────┘
                                │
                                ▼
                    ┌─────────────────────┐
                    │  Response Builder   │
                    │  + Evidence Engine  │
                    └─────────┬───────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │   Database (SQLite) │
                    └─────────────────────┘
```

## HTTP Flow (IntelligenceHttpClient)

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     IntelligenceHttpClient (Singleton)                   │
│                                                                          │
│  ┌─────────────────────┐    ┌──────────────────────────────────────┐    │
│  │    Rate Limiters    │    │       Connection Pool (httpx)        │    │
│  │  ┌─────┐ ┌─────┐   │    │  ┌────────────────────────────────┐  │    │
│  │  │VT   │ │GSB  │   │    │  │  Keepalive: 30s               │  │    │
│  │  └─────┘ └─────┘   │    │  │  Max Connections: 50          │  │    │
│  │  ┌─────┐ ┌─────┐   │    │  │  Pool Timeout: 5s             │  │    │
│  │  │ABUSE│ │Other│   │    │  └────────────────────────────────┘  │    │
│  │  └─────┘ └─────┘   │    └──────────────────────────────────────┘    │
│  └─────────────────────┘                                                │
│                                                                          │
│  ┌─────────────────────┐    ┌──────────────────────────────────────┐    │
│  │   Retry Logic       │    │       Metrics Tracking               │    │
│  │  - 429, 5xx retry   │    │  - Per-domain success/failure       │    │
│  │  - Expo backoff     │    │  - Latency tracking                 │    │
│  │  - Max 3 attempts   │    │  - Rate limit events                │    │
│  └─────────────────────┘    └──────────────────────────────────────┘    │
│                                                                          │
│  API: get / post / get_sync / post_sync / get_json / get_json_sync      │
└─────────────────────────────────────────────────────────────────────────┘
```

## Cache Flow (IntelligenceCacheManager)

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    IntelligenceCacheManager (Unified)                    │
│                                                                          │
│  ┌────────────────────────────────────────────────────────────────────┐ │
│  │  Namespace isolation: each collector gets its own cache region     │ │
│  │                                                                    │ │
│  │  whois → {key → CacheEntry}    dns → {key → CacheEntry}            │ │
│  │  ssl   → {key → CacheEntry}    http → {key → CacheEntry}           │ │
│  │  popularity → {key → CacheEntry}  business → {key → CacheEntry}    │ │
│  └────────────────────────────────────────────────────────────────────┘ │
│                                                                          │
│  Features:                                                               │
│  - TTL per namespace (configurable)                                     │
│  - Stale-while-revalidate (serve stale up to 1.5x TTL)                 │
│  - LRU eviction (MAX_ENTRIES_PER_NAMESPACE = 5000)                     │
│  - Cache versioning (forced invalidation)                               │
│  - Thread-safe (RLock)                                                  │
│  - Metrics (hits, misses, stale_hits, evictions)                        │
│                                                                          │
│  CacheManagerV2 wraps IntelligenceCacheManager with module-specific     │
│  TTLs and SHA256-hashed cache keys.                                    │
└─────────────────────────────────────────────────────────────────────────┘
```

## Service Dependency Graph

```
WebsiteAnalysisService
    ├── DomainService          (URL parsing)
    ├── IPService              (IPv4/IPv6 resolution)
    ├── GeoIPService           (IP geolocation → IntelligenceHttpClient)
    ├── DNSService             (DNS records lookup)
    ├── SSLService             (SSL certificate inspection)
    ├── WhoisService           (WHOIS lookup)
    ├── HTTPService            (HTTP fetch → IntelligenceHttpClient + IntelligenceCacheManager)
    ├── SecurityService        (Security headers analysis)
    ├── ThreatIntelService     (VT, GSB, AbuseIPDB → IntelligenceHttpClient)
    ├── TechnologyService      (Tech stack detection)
    └── ReportDataService      (Report building)

TrustEngineService
    ├── BusinessAnalysisService
    ├── PrivacyAnalysisService
    ├── ShoppingAnalysisService
    ├── PopularitySignalsService
    ├── CategoryDetectionService
    ├── TechnologyDetectionService
    ├── BrandImpersonationService
    ├── AISummaryService
    ├── BuyingAdvisorService
    ├── FakeStoreDetectionService
    ├── ScamPatternDetectionService
    ├── AIContentAnalysisService
    ├── ContactVerificationService
    ├── TrustConfidenceService
    ├── HostingIntelligenceService
    ├── DomainIntelligenceService
    ├── RealReviewIntelligenceService
    ├── GlobalReputationService
    ├── TrustCapService
    ├── ConfidenceEngine
    ├── ShoppingDecisionEngine
    ├── TrustedDomainsService
    └── IntelligenceOrchestratorV2

EvidenceEngine
    ├── EvidenceItem            (standardized evidence format)
    ├── EvidenceSeverity        (positive, negative, neutral, unavailable)
    ├── EvidenceSource          (whois, ssl, dns, http, vt, gsb, etc.)
    ├── TrustCategory           (technical, business, shopping, etc.)
    ├── TrustCategoryResult     (per-category evaluation)
    └── TrustEvaluationResult   (complete evaluation)

IntelligenceOrchestratorV2
    ├── WHOISIntelligenceV2
    ├── SSLIntelligenceV2
    ├── DNSIntelligenceV2
    ├── HTTPIntelligenceV2
    ├── SecurityHeadersV2
    ├── PopularityIntelligenceV2
    ├── BusinessVerificationV2
    ├── EvidenceNormalizer
    ├── EvidenceQualityEngine
    └── CacheManagerV2 → IntelligenceCacheManager
```

## Database Schema

```
analysis:
  - id (UUID)
  - url (TEXT)
  - final_verdict (TEXT)
  - confidence_score (REAL)
  - risk_score (REAL)
  - processing_time_ms (REAL)
  - submitted_at (TEXT)

trust:
  - WebsiteProfile (domain, ssl, whois info)
  - TrustScore (overall, categories)
  - CommunityReport (reports, moderation)
  - BusinessProfile (business verification)
  - ShoppingAnalysis (shopping signals)
  - PrivacyAnalysis (privacy signals)
```

## Evidence Flow

```
Collector → EvidenceItem → EvidenceNormalizer → EvidenceQualityEngine → TrustEngineService → TrustEvaluationResult → Response
    │            │                 │                      │                        │
    │            ▼                 ▼                      ▼                        ▼
    │     {description,      {score, confidence,      {completeness,          {overall_trust_score,
    │      severity,          source, errors,          freshness,              overall_risk_score,
    │      source,            warnings,                reliability,            categories: [
    │      category,          timestamp}               consistency,              {category, score,
    │      confidence,                                  coverage}                 confidence, evidence}
    │      timestamp}                                                           ],
    │                                                                           evidence: [
    │                                                                             {description, severity,
    │                                                                              source, confidence}
    │                                                                           ],
    │                                                                           executive_summary}
    ▼
{cached=True/False, latency_ms, warnings, errors}
```

## Frontend Flow

```
Browser → React App → REST API → AnalysisService → WebsiteAnalysisService + ML Predictor → TrustEngine → Database → Response
    │                                                                                                                   │
    └─────────────────────────────────── Page Display ◄─────────────────────────────────────────────────────────────────┘

Pages:
  - /: Dashboard (recent analyses, stats, charts)
  - /analyze: URL analysis form
  - /analysis/{id}: Full analysis results (trust score, risk breakdown, evidence)
  - /reports: Historical reports
```

## Execution Timeline

```
t=0    URL submitted
t=0.1  WebsiteAnalysisService.analyze() starts
t=0.2  Phase 1: IP + HTTP + SSL + WHOIS + DNS (parallel)
t=0.5  Phase 2: GeoIP + ThreatIntel (parallel, depends on IP)
t=0.8  Phase 3: Technology + Security (parallel, depends on HTTP+SSL)
t=1.5  All V1 collectors complete
t=1.6  IntelligenceOrchestratorV2.enrich_all() starts
t=1.7  V2 modules run (each cached independently)
t=1.9  Evidence quality evaluation
t=2.0  TrustEngineService.evaluate_trust() starts
t=2.5  All trust categories evaluated
t=2.6  Response built and returned
```

## Health Monitoring

Every subsystem exposes:
- `status`: healthy / degraded / down
- `last_success`: ISO timestamp
- `last_failure`: ISO timestamp
- `latency_ms`: average / latest
- `availability`: percentage
- `failure_rate`: percentage
- `cache_hit_ratio`: percentage
- `collector_version`: semver

## Security Architecture

```
- Secrets: Environment variables only (VIRUSTOTAL_API_KEY, etc.)
- SSRF: All HTTP requests go through IntelligenceHttpClient with domain allowlisting
- SQL Injection: SQLAlchemy ORM with parameterized queries
- Path Traversal: All file paths use safe path joining
- Certificate Validation: httpx validates SSL certs by default
- HTTP Downgrade: HSTS checked for all HTTPS connections
```

## Key Design Decisions

1. **Unified HTTP Client** — All external HTTP requests go through `IntelligenceHttpClient` (singleton) for connection pooling, retry, rate limiting, and metrics.

2. **Unified Cache** — `IntelligenceCacheManager` provides namespace-isolated in-memory caching with TTL, stale-while-revalidate, and LRU eviction. `CacheManagerV2` is a convenience wrapper.

3. **Graceful Degradation** — Every collector fails independently. One failure never blocks others. Failed collectors return empty/default results with error messages.

4. **Evidence-First Architecture** — Every trust conclusion is backed by structured evidence items with source, confidence, freshness, and severity.

5. **Modular Trust Categories** — Eight independent trust dimensions (Technical, Business, Shopping, Community, Privacy, Popularity, Threat Intelligence, AI Prediction) with weighted scoring.

6. **Observability** — Structured logging, cache metrics, HTTP metrics, and execution timelines for every request.
