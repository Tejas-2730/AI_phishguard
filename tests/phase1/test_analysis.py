"""PhishGuard Phase 1 — URL analysis pipeline tests."""

FEATURE_FIELDS = [
    "url_length", "hostname_length", "path_length", "query_length",
    "dot_count", "hyphen_count", "underscore_count", "slash_count",
    "question_mark_count", "equal_sign_count", "percent_sign_count",
    "ampersand_count", "at_symbol_count", "has_https", "has_port",
    "has_ip_address", "subdomain_count", "path_depth", "query_param_count",
    "url_entropy", "digit_ratio",
    "domain_age_days", "domain_lifetime_days",
    "domain_registration_days_remaining", "has_whois", "name_server_count",
    "is_recently_registered", "ssl_is_valid", "ssl_cert_age_days",
    "ssl_days_until_expiry", "ssl_is_self_signed", "ssl_is_wildcard",
    "form_count", "has_login_form", "password_field_count",
    "hidden_input_count", "hidden_iframe_count", "external_link_count",
    "internal_link_count", "script_count", "has_meta_refresh",
    "has_suspicious_redirect", "has_suspicious_keywords",
]


def test_safe_url_analysis(client, auth_headers, scanned_analysis):
    body = scanned_analysis
    assert body["final_verdict"] == "legitimate"
    # API contract: confidence_score is on the 0-100 percentage scale.
    assert 0 <= (body.get("confidence_score") or 0) <= 100
    assert body.get("analysis_id")


def test_suspicious_url_flagged_phishing(client, auth_headers):
    r = client.post(
        "/api/v1/analysis",
        json={"url": "http://paypal-security-check.example.com",
              "include_threat_intel": False, "include_content": False},
        headers=auth_headers,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "completed"
    assert body["final_verdict"] == "phishing"
    assert (body.get("risk_score") or {}).get("score", 0) > 0


def test_feature_vector_extracted(client, auth_headers, scanned_analysis):
    aid = scanned_analysis["analysis_id"]
    r = client.get(f"/api/v1/analysis/{aid}/features", headers=auth_headers)
    assert r.status_code == 200
    present = [k for k in FEATURE_FIELDS if k in r.json()]
    assert len(present) >= 14


def test_risk_breakdown(client, scanned_analysis):
    aid = scanned_analysis["analysis_id"]
    r = client.get(f"/api/v1/analysis/{aid}/risk-breakdown")
    assert r.status_code == 200
    body = r.json()
    assert 0 <= body["score"] <= 100
    assert isinstance(body["factors"], list)


def test_analysis_detail(client, auth_headers, scanned_analysis):
    aid = scanned_analysis["analysis_id"]
    r = client.get(f"/api/v1/analysis/{aid}", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["url"] == "https://github.com"


def test_invalid_urls_rejected(client, auth_headers):
    r = client.post("/api/v1/analysis", json={"url": ""}, headers=auth_headers)
    assert r.status_code == 422
    r = client.post("/api/v1/analysis", json={"url": "ab"}, headers=auth_headers)
    assert r.status_code == 422


def test_missing_analysis_404(client, auth_headers):
    r = client.get(
        "/api/v1/analysis/00000000-0000-0000-0000-000000000000",
        headers=auth_headers,
    )
    assert r.status_code == 404


def test_history_contains_scans(client, auth_headers, scanned_analysis):
    r = client.get("/api/v1/predictions", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] >= 1
    urls = [item["url"] for item in body["items"]]
    assert "https://github.com" in urls


def test_prediction_stats(client, auth_headers):
    r = client.get("/api/v1/predictions/stats", headers=auth_headers)
    assert r.status_code == 200
    assert "total_scans" in r.json()
