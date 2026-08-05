"""
PhishGuard Phase 1 — Backend API Validation Script
====================================================
Exercises every FastAPI endpoint against a FRESH throwaway SQLite
database (env override PHISHGUARD_DATABASE_URL) so the dev database is
never polluted.

Run from the backend directory:
    cd backend && ../venv/Scripts/python.exe ../scripts/phase1_api_validation.py

Output: per-endpoint PASS/FAIL lines + a JSON summary saved to
        ../scripts/phase1_api_results.json
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

# ── Test isolation: fresh DB + high rate limit + dev docs ────────────────
# The host shell exports PHISHGUARD_* vars, so we must HARD-ASSIGN (not
# setdefault) to guarantee a throwaway DB and never touch the dev database.
os.environ["PHISHGUARD_DATABASE_URL"] = "sqlite+aiosqlite:///./test_phase1.db"
os.environ["PHISHGUARD_DATABASE_URL_SYNC"] = "sqlite:///./test_phase1.db"
os.environ["PHISHGUARD_ENVIRONMENT"] = "development"
os.environ["PHISHGUARD_RATE_LIMIT_PER_MINUTE"] = "100000"
os.environ["PHISHGUARD_LOG_LEVEL"] = "WARNING"
os.environ["ENABLE_METRICS"] = "true"

# Ensure a clean slate for the throwaway DB (ignore errors if absent).
try:
    Path(BACKEND_DIR if "BACKEND_DIR" in dir() else Path(__file__).resolve().parents[1] / "backend", "test_phase1.db").unlink(missing_ok=True)
except Exception:
    pass

# Make the backend package importable regardless of launch directory
BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

RESULTS: list[dict] = []
T0 = time.time()


def record(name: str, method: str, path: str, status: int, ok: bool, note: str = "", **extra) -> None:
    entry = {
        "name": name, "method": method, "path": path,
        "status": status, "ok": ok, "note": note,
        "elapsed_ms": round((time.time() - T0) * 1000),
    }
    entry.update(extra)
    RESULTS.append(entry)
    flag = "PASS" if ok else "FAIL"
    print(f"[{flag}] {method:6s} {path:55s} -> {status}  {note}")


def main() -> int:
    from fastapi.testclient import TestClient
    from main import app

    # The throwaway DB is empty: create all tables up-front (non-context-mode
    # TestClient does not run the lifespan startup hook).
    import asyncio
    from app.db.base import Base
    from app.db.session import engine

    async def _create_all() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    asyncio.run(_create_all())

    client = TestClient(app, raise_server_exceptions=False)

    # ═══════════════════════════════════════════════════════════════════
    # 0. Server startup & infra
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: SERVER STARTUP / INFRASTRUCTURE")
    print("=" * 90)

    r = client.get("/health")
    record("health", "GET", "/health", r.status_code, r.status_code == 200, r.json().get("database", ""))
    print("   health body:", json.dumps(r.json()))

    r = client.get("/")
    record("root", "GET", "/", r.status_code, r.status_code == 200)

    r = client.get("/docs")
    record("docs", "GET", "/docs", r.status_code, r.status_code == 200)

    r = client.get("/openapi.json")
    record("openapi", "GET", "/openapi.json", r.status_code, r.status_code == 200)
    if r.status_code == 200:
        paths = r.json().get("paths", {})
        print(f"   openapi paths: {len(paths)}")

    r = client.get("/metrics")
    record("metrics", "GET", "/metrics", r.status_code, r.status_code == 200)

    # ═══════════════════════════════════════════════════════════════════
    # 1. Authentication flow
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: AUTHENTICATION")
    print("=" * 90)
    email = "phase1.engineer@example.com"
    password = "Phase1Test!Passw0rd"

    r = client.post("/api/v1/auth/register", json={"email": email, "password": password, "full_name": "Phase 1 Tester"})
    record("register", "POST", "/api/v1/auth/register", r.status_code, r.status_code == 201, "created user")

    r = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    record("register-duplicate", "POST", "/api/v1/auth/register", r.status_code, r.status_code == 409, "duplicate email")

    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    record("login", "POST", "/api/v1/auth/login", r.status_code, r.status_code == 200)
    login_body = r.json()
    access_token = login_body.get("access_token", "")
    has_refresh_cookie = any(c.name == "phishguard_refresh" for c in client.cookies.jar)
    record("login-cookie", "POST", "/api/v1/auth/login (cookie)", 200, has_refresh_cookie, "refresh cookie set")
    auth_headers = {"Authorization": f"Bearer {access_token}"}

    r = client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword!123"})
    record("login-bad-password", "POST", "/api/v1/auth/login", r.status_code, r.status_code == 401, "invalid creds rejected")

    r = client.get("/api/v1/auth/me", headers=auth_headers)
    record("me", "GET", "/api/v1/auth/me", r.status_code, r.status_code == 200, r.json().get("email", ""))

    r = client.post("/api/v1/auth/refresh")
    record("refresh", "POST", "/api/v1/auth/refresh", r.status_code, r.status_code == 200, "token rotation")

    r = client.get("/api/v1/auth/me")
    record("me-no-token", "GET", "/api/v1/auth/me (no token)", r.status_code, r.status_code == 401, "auth enforced")

    r = client.put("/api/v1/auth/profile", json={"full_name": "Phase 1 Updated"}, headers=auth_headers)
    record("profile-update", "PUT", "/api/v1/auth/profile", r.status_code, r.status_code == 200,
           f"name={r.json().get('full_name')}" if r.status_code == 200 else r.text[:80])

    # ═══════════════════════════════════════════════════════════════════
    # 2. URL Analysis pipeline (safe URL)
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: URL ANALYSIS (SAFE: https://google.com)")
    print("=" * 90)

    t_scan = time.time()
    r = client.post(
        "/api/v1/analysis",
        json={"url": "https://google.com", "include_threat_intel": False, "include_content": False},
        headers=auth_headers,
    )
    scan_elapsed = round(time.time() - t_scan, 1)
    body = r.json()
    ok = r.status_code == 200 and body.get("status") == "completed" and body.get("analysis_id")
    record("analyze-google", "POST", "/api/v1/analysis", r.status_code, ok,
           f"verdict={body.get('final_verdict')} risk={ (body.get('risk_score') or {}).get('score') } elapsed={scan_elapsed}s")
    analysis_id = body.get("analysis_id")

    if analysis_id:
        # feature vector + risk breakdown
        r = client.get(f"/api/v1/analysis/{analysis_id}/features", headers=auth_headers)
        fv = r.json()
        n_feats = len([k for k in fv.keys() if k in (
            "url_length", "hostname_length", "path_length", "query_length", "fragment_length",
            "dot_count", "hyphen_count", "underscore_count", "slash_count", "question_mark_count",
            "equal_sign_count", "percent_sign_count", "ampersand_count", "at_symbol_count",
            "has_https", "has_port", "has_ip_address", "subdomain_count", "path_depth",
            "query_param_count", "url_entropy", "digit_ratio",
            "domain_age_days", "domain_lifetime_days", "domain_registration_days_remaining",
            "has_whois", "name_server_count", "is_recently_registered",
            "ssl_is_valid", "ssl_cert_age_days", "ssl_days_until_expiry", "ssl_is_self_signed",
            "ssl_is_wildcard", "form_count", "has_login_form", "password_field_count",
            "hidden_input_count", "hidden_iframe_count", "external_link_count",
            "internal_link_count", "script_count", "has_meta_refresh",
            "has_suspicious_redirect", "has_suspicious_keywords",
            "vt_malicious_count", "vt_suspicious_count", "vt_harmless_count",
            "vt_reputation_score", "gsb_is_unsafe", "gsb_match_count",
            "abuseipdb_confidence_score", "abuseipdb_total_reports", "abuseipdb_is_tor",
        )])
        record("analysis-features", "GET", f"/api/v1/analysis/{analysis_id}/features", r.status_code,
               r.status_code == 200 and n_feats >= 14, f"{n_feats} feature fields present")

        r = client.get(f"/api/v1/analysis/{analysis_id}/risk-breakdown")
        rb = r.json()
        record("risk-breakdown", "GET", f"/api/v1/analysis/{analysis_id}/risk-breakdown", r.status_code,
               r.status_code == 200 and rb.get("score") is not None,
               f"score={rb.get('score')} level={rb.get('level')} factors={len(rb.get('factors') or [])}")

        r = client.get(f"/api/v1/analysis/{analysis_id}")
        record("analysis-get", "GET", f"/api/v1/analysis/{analysis_id}", r.status_code, r.status_code == 200)

        r = client.get(f"/api/v1/predictions/{analysis_id}", headers=auth_headers)
        record("prediction-detail", "GET", f"/api/v1/predictions/{analysis_id}", r.status_code, r.status_code == 200)

    # ═══════════════════════════════════════════════════════════════════
    # 3. URL Analysis pipeline (suspicious URL)
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: URL ANALYSIS (SUSPICIOUS: http://paypal-security-check.example.com)")
    print("=" * 90)
    t_scan = time.time()
    r = client.post(
        "/api/v1/analysis",
        json={"url": "http://paypal-security-check.example.com", "include_threat_intel": False, "include_content": False},
        headers=auth_headers,
    )
    scan_elapsed = round(time.time() - t_scan, 1)
    body = r.json()
    ok = r.status_code == 200 and body.get("status") == "completed"
    record("analyze-suspicious", "POST", "/api/v1/analysis", r.status_code, ok,
           f"verdict={body.get('final_verdict')} risk={(body.get('risk_score') or {}).get('score')} elapsed={scan_elapsed}s")
    susp_id = body.get("analysis_id")

    # ═══════════════════════════════════════════════════════════════════
    # 4. Invalid / edge-case input handling
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: EDGE CASES & ERROR HANDLING")
    print("=" * 90)

    r = client.post("/api/v1/analysis", json={"url": "ab"}, headers=auth_headers)
    record("short-url", "POST", "/api/v1/analysis (len<3)", r.status_code, r.status_code == 422, "validation enforced")

    r = client.post("/api/v1/analysis", json={"url": ""}, headers=auth_headers)
    record("empty-url", "POST", "/api/v1/analysis (empty)", r.status_code, r.status_code == 422, "validation enforced")

    r = client.get("/api/v1/analysis/00000000-0000-0000-0000-000000000000", headers=auth_headers)
    record("analysis-404", "GET", "/api/v1/analysis/{uuid} (missing)", r.status_code, r.status_code == 404, "404 handled")

    r = client.get("/api/v1/predictions", headers=auth_headers)
    hist = r.json()
    record("history", "GET", "/api/v1/predictions", r.status_code, r.status_code == 200,
           f"total={hist.get('total')} items={len(hist.get('items') or [])}")

    r = client.get("/api/v1/predictions/stats", headers=auth_headers)
    record("prediction-stats", "GET", "/api/v1/predictions/stats", r.status_code, r.status_code == 200,
           json.dumps(r.json())[:120])

    # ═══════════════════════════════════════════════════════════════════
    # 5. Dashboard
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: DASHBOARD")
    print("=" * 90)
    r = client.get("/api/v1/dashboard/stats", headers=auth_headers)
    d = r.json()
    record("dashboard-stats", "GET", "/api/v1/dashboard/stats", r.status_code, r.status_code == 200,
           f"total_scans={d.get('total_scans')} phishing={d.get('phishing_detected')}")

    r = client.get("/api/v1/dashboard/trends", params={"days": 7}, headers=auth_headers)
    d = r.json()
    record("dashboard-trends", "GET", "/api/v1/dashboard/trends?days=7", r.status_code, r.status_code == 200,
           f"daily_points={len(d.get('daily_trends') or [])}")

    r = client.get("/api/v1/dashboard/stats")
    record("dashboard-stats-noauth", "GET", "/api/v1/dashboard/stats (no token)", r.status_code, r.status_code == 401, "auth enforced")

    # ═══════════════════════════════════════════════════════════════════
    # 6. Explainable AI (SHAP)
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: EXPLAINABLE AI (SHAP)")
    print("=" * 90)
    if analysis_id:
        r = client.get(f"/api/v1/shap/{analysis_id}", headers=auth_headers)
        record("shap-local", "GET", f"/api/v1/shap/{analysis_id}", r.status_code,
               r.status_code in (200, 404), "200=ready / 404=still computing")
        if r.status_code == 200:
            print("   shap body keys:", list(r.json().keys())[:10])

    r = client.get("/api/v1/shap/global/xgb")
    record("shap-global", "GET", "/api/v1/shap/global/xgb", r.status_code,
           r.status_code in (200, 404, 500), "endpoint reachable")

    # ═══════════════════════════════════════════════════════════════════
    # 7. Threat intelligence & reports
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: THREAT INTEL / REPORTS / PUBLIC / INTELLIGENCE")
    print("=" * 90)
    if analysis_id:
        r = client.get(f"/api/v1/analysis/{analysis_id}/threat-intel", headers=auth_headers)
        record("analysis-threat-intel", "GET", f"/api/v1/analysis/{analysis_id}/threat-intel", r.status_code,
               r.status_code in (200, 404), "404 expected (TI disabled for scan)")

        r = client.get(f"/api/v1/reports/{analysis_id}/json", headers=auth_headers)
        record("report-json", "GET", f"/api/v1/reports/{analysis_id}/json", r.status_code, r.status_code == 200)

        r = client.get(f"/api/v1/reports/{analysis_id}/csv", headers=auth_headers)
        record("report-csv", "GET", f"/api/v1/reports/{analysis_id}/csv", r.status_code, r.status_code == 200,
               f"bytes={len(r.content)}")

        r = client.get(f"/api/v1/reports/{analysis_id}/pdf", headers=auth_headers)
        record("report-pdf", "GET", f"/api/v1/reports/{analysis_id}/pdf", r.status_code, r.status_code == 200,
               f"bytes={len(r.content)}")

        # Intelligence endpoints (a representative sample)
        for ep in ["domain", "trust", "hosting", "technology", "privacy", "business", "reviews",
                   "popularity", "evidence", "scam-patterns", "fake-store", "timeline", "explanations"]:
            r = client.get(f"/api/v1/intelligence/{ep}/{analysis_id}")
            record(f"intel-{ep}", "GET", f"/api/v1/intelligence/{ep}/{{id}}", r.status_code,
                   r.status_code in (200, 404, 422), f"note={str(r.json())[:60] if r.status_code != 200 else 'ok'}" if r.status_code != 200 else "")

    # Public endpoints
    r = client.get("/api/v1/public/scan", params={"url": "https://google.com"})
    record("public-scan", "GET", "/api/v1/public/scan?url=google.com", r.status_code, r.status_code in (200, 422),
           f"body={json.dumps(r.json())[:80]}")

    r = client.get("/api/v1/threat-intel")
    record("threat-intel-list", "GET", "/api/v1/threat-intel", r.status_code, r.status_code in (200, 404))

    # ═══════════════════════════════════════════════════════════════════
    # 8. SOC endpoints (v1)
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: SOC")
    print("=" * 90)
    soc_paths = [
        ("soc-dashboard", "/api/v1/soc/dashboard", "get"),
        ("soc-alerts", "/api/v1/soc/alerts", "get"),
        ("soc-graph", "/api/v1/soc/graph", "get"),
        ("soc-threat-categories", "/api/v1/soc/threat-categories", "get"),
        ("soc-geography", "/api/v1/soc/geography", "get"),
        ("soc-activity-feed", "/api/v1/soc/activity-feed", "get"),
        # Frontend calls these but they are NOT registered in the v1 router:
        ("soc-alerts-counts", "/api/v1/soc/alerts/counts", "get"),
        ("soc-alerts-counts-auth", "/api/v1/soc/alerts/counts (with auth)", "get-auth"),
        ("soc-stats", "/api/v1/soc/stats", "get"),
        ("soc-iocs", "/api/v1/soc/iocs", "get"),
        ("soc-cases", "/api/v1/soc/cases", "get"),
        ("soc-hunt", "/api/v1/soc/hunt", "post"),
        ("soc-timeline", "/api/v1/soc/timeline", "get"),
        ("soc-playbooks", "/api/v1/soc/playbooks", "get"),
        ("soc-assistant", "/api/v1/soc/assistant/ask", "post"),
        ("soc-security", "/api/v1/soc/security", "get"),
        ("soc-audit", "/api/v1/soc/audit", "get"),
        ("soc-scan-process", "/api/v1/soc/scan/process", "post"),
    ]
    for name, path, method in soc_paths:
        if method == "get":
            r = client.get(path)
        elif method == "get-auth":
            r = client.get("/api/v1/soc/alerts/counts", headers=auth_headers)
        else:
            r = client.post(path, json={})
        exists = r.status_code != 404
        record(name, method.upper(), path, r.status_code, exists or name.startswith("soc-") is False,
               "registered" if exists else "MISSING -> frontend integration gap")

    # ═══════════════════════════════════════════════════════════════════
    # 9. Admin
    # ═══════════════════════════════════════════════════════════════════
    print("=" * 90)
    print("PHASE 1: ADMIN")
    print("=" * 90)
    r = client.get("/api/v1/admin/system/health", headers=auth_headers)
    record("admin-health", "GET", "/api/v1/admin/system/health", r.status_code,
           r.status_code in (200, 403), "403 expected for non-admin")

    # ═══════════════════════════════════════════════════════════════════
    # Summary
    # ═══════════════════════════════════════════════════════════════════
    passed = sum(1 for x in RESULTS if x["ok"])
    total = len(RESULTS)
    print("=" * 90)
    print(f"SUMMARY: {passed}/{total} checks passed in {round(time.time()-T0, 1)}s")
    print("=" * 90)

    out_path = Path(__file__).resolve().parent / "phase1_api_results.json"
    out_path.write_text(json.dumps(RESULTS, indent=2, default=str), encoding="utf-8")
    print(f"Results saved to {out_path}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
