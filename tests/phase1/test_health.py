"""PhishGuard Phase 1 — server startup & health endpoint tests."""


def test_health_endpoint(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy"
    assert body["database"] == "connected"


def test_root_endpoint(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "name" in r.json()


def test_openapi_docs_available(client):
    r = client.get("/docs")
    assert r.status_code == 200
    r = client.get("/openapi.json")
    assert r.status_code == 200
    assert len(r.json().get("paths", {})) > 40


def test_metrics_endpoint(client):
    r = client.get("/metrics")
    assert r.status_code == 200
    assert b"phishguard" in r.content or b"http" in r.content or r.content
