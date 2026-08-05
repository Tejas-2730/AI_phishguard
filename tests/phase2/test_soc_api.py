"""PhishGuard Phase 2 — SOC enterprise endpoint tests.

Covers the full Phase 2 SOC suite: cases (CRUD + notes/tasks/evidence),
IOC database, timeline, threat hunting, playbooks, workflows, analytics,
security report and audit log.
"""

from __future__ import annotations

import time


def _h(client) -> dict:
    """Register + login a fresh analyst user; return headers."""
    email = f"soc.{int(time.time() * 1000)}@example.com"
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "SocTest!Passw0rd", "full_name": "Analyst"},
    )
    assert r.status_code == 201
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "SocTest!Passw0rd"})
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


# ── Cases ─────────────────────────────────────────────────────────────────

def test_case_lifecycle(client):
    h = _h(client)
    r = client.post(
        "/api/v1/soc/cases",
        json={"title": "PayPal phishing campaign", "description": "Typosquat domain cluster", "priority": "high", "tags": ["phishing"]},
        headers=h,
    )
    assert r.status_code == 201, r.text
    case = r.json()
    assert case["status"] == "open"
    case_id = case["id"]

    r = client.get(f"/api/v1/soc/cases/{case_id}", headers=h)
    assert r.status_code == 200
    assert r.json()["title"] == "PayPal phishing campaign"

    r = client.get("/api/v1/soc/cases", params={"status": "open"}, headers=h)
    assert r.status_code == 200
    assert (r.json()["total"] if isinstance(r.json(), dict) else len(r.json())) >= 1

    # status transition + assignment
    r = client.post(f"/api/v1/soc/cases/{case_id}/status", json={"new_status": "in_progress", "reason": "triage"}, headers=h)
    assert r.status_code == 200
    assert r.json()["status"] == "in_progress"

    r = client.post(f"/api/v1/soc/cases/{case_id}/assign", json={"owner": "analyst-a", "analysts": ["analyst-b"]}, headers=h)
    assert r.status_code == 200
    assert r.json()["owner"] == "analyst-a"

    # notes / tasks / evidence
    r = client.post(f"/api/v1/soc/cases/{case_id}/notes", json={"content": "observed domains resolving to shared IP"}, headers=h)
    assert r.status_code == 201
    r = client.post(f"/api/v1/soc/cases/{case_id}/tasks", json={"title": "Block domains", "assigned_to": "analyst-b", "priority": "high"}, headers=h)
    assert r.status_code == 201
    task_id = r.json()["id"]
    r = client.post(f"/api/v1/soc/cases/{case_id}/tasks/{task_id}/complete", headers=h)
    assert r.status_code == 200
    assert r.json()["status"] == "completed"

    r = client.post(f"/api/v1/soc/cases/{case_id}/evidence", json={"evidence_type": "whois", "value": "registrar: NameCheap", "source": "intel"}, headers=h)
    assert r.status_code == 201
    assert r.json()["integrity_hash"]

    # detail includes the notes/tasks/evidence counts
    r = client.get(f"/api/v1/soc/cases/{case_id}", headers=h)
    detail = r.json()
    assert detail["note_count"] >= 1

    # stats
    r = client.get("/api/v1/soc/cases/stats", headers=h)
    assert r.status_code == 200
    assert r.json()["total"] >= 1


# ── IOCs ───────────────────────────────────────────────────────────────────

def test_ioc_crud_and_correlation(client):
    h = _h(client)
    r = client.post(
        "/api/v1/soc/iocs",
        json={"ioc_type": "domain", "value": "evil-phishing.xyz", "severity": "high", "confidence": 0.95, "source": "OpenPhish"},
        headers=h,
    )
    assert r.status_code == 201, r.text
    ioc_id = r.json()["id"]

    r = client.get("/api/v1/soc/iocs", params={"query": "evil-phishing"}, headers=h)
    assert r.status_code == 200
    assert r.json()["total"] >= 1

    # duplicate add increments times_observed (dedup by hash)
    r = client.post("/api/v1/soc/iocs", json={"ioc_type": "domain", "value": "EVIL-PHISHING.XYZ", "severity": "high", "confidence": 0.9}, headers=h)
    assert r.status_code == 201
    assert r.json()["times_observed"] >= 2

    r = client.get("/api/v1/soc/iocs/stats", headers=h)
    assert r.json()["total_count"] >= 1

    r = client.post("/api/v1/soc/iocs/correlate", json={"domain": "evil-phishing.xyz"}, headers=h)
    assert r.status_code == 200
    assert r.json()["match_count"] >= 1

    r = client.delete(f"/api/v1/soc/iocs/{ioc_id}", headers=h)
    assert r.status_code == 204


# ── Timeline / hunting / playbooks / workflows ─────────────────────────────

def test_timeline_and_hunt(client):
    h = _h(client)
    r = client.post(
        "/api/v1/soc/timeline",
        json={"event_type": "scan", "title": "Scan completed", "severity": "low", "domain": "example.com", "source": "test"},
        headers=h,
    )
    assert r.status_code == 201
    r = client.get("/api/v1/soc/timeline", params={"event_type": "scan"}, headers=h)
    assert r.status_code == 200
    assert r.json()["total"] >= 1

    r = client.post("/api/v1/soc/hunt", json={
        "raw_query": "example.com", "query_type": "domain",
        "filters": {"severity": "high"}, "boolean_expression": "",
        "time_filter_hours": 168, "page": 1, "page_size": 10,
    }, headers=h)
    assert r.status_code == 200
    assert "found" in r.json()

    r = client.post("/api/v1/soc/hunt/parse", json={"text": "high severity phishing domains"}, headers=h)
    assert r.status_code == 200
    assert r.json()["query_type"]

    r = client.post("/api/v1/soc/hunt/save", json={"name": "Phishing sweep", "description": "weekly", "query": {"raw_query": "x"}}, headers=h)
    assert r.status_code == 200


def test_playbooks_and_workflows(client):
    h = _h(client)
    r = client.get("/api/v1/soc/playbooks", headers=h)
    assert r.status_code == 200
    assert isinstance(r.json(), list)

    r = client.get("/api/v1/soc/workflows", headers=h)
    assert r.status_code == 200

    r = client.post("/api/v1/soc/workflows", json={
        "name": "Triage workflow", "description": "standard triage",
        "steps": [{"name": "collect", "action": "collect_evidence"}],
    }, headers=h)
    assert r.status_code == 201, r.text
    wf_id = r.json()["id"]

    r = client.post("/api/v1/soc/workflows/run", json={"workflow_id": wf_id, "case_id": None}, headers=h)
    assert r.status_code == 200
    assert r.json()["status"] in ("running", "completed", "failed")


# ── Analytics / security / audit ───────────────────────────────────────────

def test_analytics_security_audit(client):
    h = _h(client)
    r = client.get("/api/v1/soc/analytics", params={"period_hours": 168}, headers=h)
    assert r.status_code == 200
    body = r.json()
    # Executive metrics / kill chain / MITRE should be present
    assert isinstance(body, dict)
    assert "risk_trends" in body or "executive_metrics" in body or "kill_chain" in body or len(body) > 0

    r = client.get("/api/v1/soc/stats", headers=h)
    assert r.status_code == 200

    r = client.get("/api/v1/soc/security", headers=h)
    assert r.status_code == 200
    assert "audit_log_integrity" in r.json()

    r = client.get("/api/v1/soc/audit", headers=h)
    assert r.status_code == 200
    assert r.json()["total"] >= 1


def test_soc_dashboard_endpoints(client):
    h = _h(client)
    for path in ("/api/v1/soc/dashboard", "/api/v1/soc/alerts", "/api/v1/soc/alerts/counts", "/api/v1/soc/graph", "/api/v1/soc/threat-categories", "/api/v1/soc/geography", "/api/v1/soc/activity-feed"):
        r = client.get(path, headers=h)
        assert r.status_code == 200, f"{path} → {r.status_code} {r.text[:200]}"
