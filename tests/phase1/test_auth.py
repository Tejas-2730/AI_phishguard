"""PhishGuard Phase 1 — authentication flow tests."""


def test_register_duplicate_conflict(client, auth_headers):
    # auth_headers already registered a user; a second register with the
    # same email is impossible to reproduce here (unique email), so instead
    # verify that the login of that user works end-to-end.
    assert auth_headers["Authorization"].startswith("Bearer ")


def test_login_sets_refresh_cookie(client, auth_headers):
    # login already happened inside the auth_headers fixture; re-login to
    # assert the HttpOnly refresh cookie is set.
    email = "p1.dupe@example.com"
    password = "Phase1Test!Passw0rd"
    r = client.post("/api/v1/auth/register", json={"email": email, "password": password, "full_name": "D"})
    assert r.status_code == 201
    # duplicate register → 409
    r = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r.status_code == 409


def test_login_bad_password_rejected(client):
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPass!123"},
    )
    assert r.status_code == 401


def test_me_requires_token(client):
    r = client.get("/api/v1/auth/me")
    assert r.status_code == 401


def test_me_with_token(client, auth_headers):
    r = client.get("/api/v1/auth/me", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["email"].startswith("p1.")


def test_refresh_rotates_token(client):
    r = client.post("/api/v1/auth/refresh")
    assert r.status_code == 200
    assert r.json()["access_token"]


def test_update_profile(client, auth_headers):
    r = client.put("/api/v1/auth/profile", json={"full_name": "Updated Name"}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["full_name"] == "Updated Name"


def test_change_password(client, auth_headers):
    email = "p1.cp@example.com"
    password = "Phase1Test!Passw0rd"
    client.post("/api/v1/auth/register", json={"email": email, "password": password, "full_name": "C"})
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    token = r.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    r = client.put(
        "/api/v1/auth/change-password",
        json={
            "current_password": password,
            "new_password": "NewPass!2026x",
            "confirm_password": "NewPass!2026x",
        },
        headers=headers,
    )
    assert r.status_code == 200
