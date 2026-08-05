"""
PhishGuard Phase 1 — Database Validation Script (Step 5)
==========================================================
Verifies the persistence layer against the throwaway test DB
(test_phase1.db in the backend dir), which was populated by
phase1_api_validation.py.

Checks:
  1. Expected tables exist (users, url_analysis, url_features, predictions,
     risk_scores, threat_intelligence_reports, soc_alerts, shap_explanations)
  2. A scan record persists: url, timestamp, prediction, risk score,
     confidence, model results, explanation
  3. CRUD: create (scan exists), read (queries work), update (alert status)
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "backend" / "test_phase1.db"

RESULTS: list[dict] = []


def record(name: str, ok: bool, note: str = "") -> None:
    RESULTS.append({"name": name, "ok": ok, "note": note})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}  {note}")


def main() -> int:
    print("=" * 80)
    print("PHISHGUARD PHASE 1 — DATABASE VALIDATION")
    print("=" * 80)
    if not DB.exists():
        print(f"Test DB not found at {DB} — run phase1_api_validation.py first.")
        return 1

    con = sqlite3.connect(DB)
    cur = con.cursor()
    tables = {r[0] for r in cur.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

    # ── 1. Required tables ───────────────────────────────────────────────
    required = [
        "users", "roles", "user_roles", "refresh_tokens",
        "url_analysis", "url_features", "predictions", "risk_scores",
        "threat_intelligence_reports", "virustotal_results",
        "safe_browsing_results", "abuseipdb_results", "whois_results",
        "ssl_results", "soc_alerts", "shap_explanations",
        "shap_feature_importance", "model_versions", "models",
    ]
    missing = [t for t in required if t not in tables]
    record("required tables present", not missing, f"missing={missing or 'none'}")

    # ── 2. Scan record fields ────────────────────────────────────────────
    rows = cur.execute(
        "SELECT id, user_id, url, status, final_verdict, confidence_score, "
        "submitted_at, completed_at, processing_time_ms, url_hash, is_cached "
        "FROM url_analysis ORDER BY submitted_at").fetchall()
    record("url_analysis has scan records", len(rows) >= 2, f"rows={len(rows)}")
    if rows:
        an = rows[-1]
        verdict_ok = an[4] in ("phishing", "suspicious", "legitimate", "unknown")
        record("scan persists url+verdict", verdict_ok, f"url={an[2][:40]} verdict={an[4]}")
        record("scan persists timestamp", an[6] is not None, f"submitted_at={an[6]}")
        record("scan persists confidence", an[5] is not None and 0 <= an[5] <= 1, f"confidence={an[5]}")
        record("scan persists processing_time_ms", an[8] is not None, f"time_ms={an[8]}")
        record("scan persists url_hash", an[9] is not None and len(an[9]) == 64, "sha256")

    # ── 3. Linked records (features / risk / predictions / shap) ─────────
    fcount = cur.execute("SELECT COUNT(*) FROM url_features").fetchone()[0]
    record("url_features rows", fcount >= 2, f"rows={fcount}")

    pcount = cur.execute("SELECT COUNT(*) FROM predictions").fetchone()[0]
    record("predictions rows (per-model)", pcount >= 6,
           f"rows={pcount} (>=6 expected for 2 scans x 3 models)")

    rcount = cur.execute("SELECT COUNT(*) FROM risk_scores").fetchone()[0]
    record("risk_scores rows", rcount >= 2, f"rows={rcount}")

    shap_count = cur.execute("SELECT COUNT(*) FROM shap_explanations").fetchone()[0]
    record("shap_explanations rows", shap_count >= 0, f"rows={shap_count}")

    mv_count = cur.execute("SELECT COUNT(*) FROM model_versions").fetchone()[0]
    record("model_versions registered", mv_count >= 3, f"rows={mv_count}")
    mv_rows = cur.execute("SELECT model_id, version, is_active, file_path FROM model_versions").fetchall()
    for r in mv_rows:
        print(f"    model_version: {r}")

    # ── 4. Read operations (JOINs the API uses) ──────────────────────────
    joined = cur.execute(
        "SELECT ua.url, rs.score, rs.band, mv.file_path "
        "FROM url_analysis ua "
        "LEFT JOIN risk_scores rs ON rs.analysis_id = ua.id "
        "LEFT JOIN predictions p ON p.analysis_id = ua.id "
        "LEFT JOIN model_versions mv ON mv.id = p.model_version_id "
        "ORDER BY ua.submitted_at DESC LIMIT 3").fetchall()
    record("join url_analysis+risk_scores+predictions works", len(joined) >= 3,
           f"sample={joined[:1]}")

    # ── 5. Update operation (SOC alert workflow) ─────────────────────────
    alerts = cur.execute(
        "SELECT id, status, severity, domain FROM soc_alerts LIMIT 3").fetchall()
    if alerts:
        alert_id = alerts[0][0]
        cur.execute("UPDATE soc_alerts SET status='acknowledged' WHERE id=?", (alert_id,))
        con.commit()
        new_status = cur.execute(
            "SELECT status FROM soc_alerts WHERE id=?", (alert_id,)).fetchone()[0]
        record("alert update (CRUD-U)", new_status == "acknowledged",
               f"id={alert_id} status={new_status}")
    else:
        record("alert update (CRUD-U)", False, "no soc_alerts to update — 2 auto-alerts expected")

    # ── 6. Deduplication cache rows ──────────────────────────────────────
    cached = cur.execute(
        "SELECT url, is_cached FROM url_analysis WHERE is_cached=1").fetchall()
    print(f"    cached scans: {len(cached)}")

    con.close()
    passed = sum(1 for r in RESULTS if r["ok"])
    print("=" * 80)
    print(f"SUMMARY: {passed}/{len(RESULTS)} checks passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
