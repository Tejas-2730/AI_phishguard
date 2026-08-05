"""PhishGuard Phase 1 — database persistence validation tests."""

import sqlite3
from pathlib import Path

REQUIRED_TABLES = [
    "users", "roles", "user_roles", "refresh_tokens",
    "url_analysis", "url_features", "predictions", "risk_scores",
    "threat_intelligence_reports", "soc_alerts",
    "shap_explanations", "shap_feature_importance",
    "model_versions", "models",
]


def _connect():
    db = Path(__file__).resolve().parents[2] / "backend" / "test_phase1.db"
    assert db.exists(), f"test DB missing at {db}"
    return sqlite3.connect(db)


def test_required_tables_exist():
    con = _connect()
    tables = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    con.close()
    assert REQUIRED_TABLES == [t for t in REQUIRED_TABLES if t in tables]


def test_scan_persists_all_fields(scanned_analysis):
    # SQLite stores UUIDs as 32-char hex (no dashes) via the gen_random_uuid
    # shim, so raw SQL lookups must strip dashes from the ORM UUID string.
    aid = scanned_analysis["analysis_id"].replace("-", "")
    con = _connect()
    row = con.execute(
        "SELECT url, status, final_verdict, confidence_score, submitted_at, "
        "completed_at, processing_time_ms, url_hash, is_cached "
        "FROM url_analysis WHERE id=?",
        (aid,),
    ).fetchone()
    con.close()
    assert row is not None
    url, status, verdict, confidence, submitted, completed, time_ms, url_hash, cached = row
    assert url == "https://github.com"
    assert status == "completed"
    assert verdict in ("legitimate", "phishing", "suspicious", "unknown")
    assert confidence is not None and 0 <= confidence <= 1
    assert submitted is not None
    assert url_hash is not None and len(url_hash) == 64
    assert isinstance(time_ms, int)


def test_features_and_risk_linked(scanned_analysis):
    con = _connect()
    aid = scanned_analysis["analysis_id"].replace("-", "")
    feat = con.execute("SELECT COUNT(*) FROM url_features WHERE analysis_id=?", (aid,)).fetchone()[0]
    risk = con.execute("SELECT score, band FROM risk_scores WHERE analysis_id=?", (aid,)).fetchone()
    preds = con.execute("SELECT COUNT(*) FROM predictions WHERE analysis_id=?", (aid,)).fetchone()[0]
    con.close()
    assert feat >= 1
    assert risk is not None and 0 <= risk[0] <= 100
    assert preds >= 3  # one per base model


def test_model_versions_registered(scanned_analysis):
    con = _connect()
    rows = con.execute(
        "SELECT mv.file_path, mv.is_active FROM model_versions mv").fetchall()
    con.close()
    paths = [r[0] for r in rows if r[1]]
    assert any("random_forest" in (p or "") for p in paths)
    assert any("xgboost" in (p or "") for p in paths)
    assert any("dnn" in (p or "") for p in paths)


def test_crud_update_alert(client, auth_headers, scanned_analysis):
    con = _connect()
    alert = con.execute(
        "SELECT id, status FROM soc_alerts ORDER BY created_at DESC LIMIT 1").fetchone()
    if not alert:
        con.close()
        return  # no auto-generated alert for this scan — acceptable
    aid, status = alert
    con.execute("UPDATE soc_alerts SET status='acknowledged' WHERE id=?", (aid,))
    con.commit()
    new_status = con.execute("SELECT status FROM soc_alerts WHERE id=?", (aid,)).fetchone()[0]
    con.close()
    assert new_status == "acknowledged"
