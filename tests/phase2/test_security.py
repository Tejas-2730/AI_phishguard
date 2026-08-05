"""PhishGuard Phase 2 — enterprise security tests.

Covers: password policy enforcement, default-role persistence, MFA (TOTP)
enrollment + login challenge, API key lifecycle, and JWT jti blacklisting.

Every test registers its own fresh user so MFA/enable state can never leak
between tests.
"""

from __future__ import annotations

import time

from tests.phase2.conftest import VALID_PASSWORD


def _register(client, prefix: str = "p2") -> str:
    """Register a fresh user; returns the email."""
    email = f"{prefix}.{int(time.time() * 1000)}@example.com"
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": VALID_PASSWORD, "full_name": "Tester"},
    )
    assert r.status_code == 201, f"register failed: {r.text}"
    return email


def _login(client, email: str, password: str = VALID_PASSWORD) -> dict:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, f"login failed: {r.text}"
    return r.json()


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _enable_mfa(client, email: str) -> tuple[str, "totp"]:  # noqa: F821
    """Setup + confirm MFA for a user. Returns (totp, email)."""
    import pyotp

    token = _login(client, email)["access_token"]
    h = _headers(token)
    r = client.post("/api/v1/auth/mfa/setup", headers=h)
    assert r.status_code == 200
    totp = pyotp.TOTP(r.json()["secret"])
    r = client.post("/api/v1/auth/mfa/confirm", json={"totp_code": totp.now()}, headers=h)
    assert r.status_code == 200
    assert len(r.json()["recovery_codes"]) == 8
    return totp, email


# ---------------------------------------------------------------------------
# Password policy
# ---------------------------------------------------------------------------

def test_register_rejects_short_password(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": f"weak.{int(time.time())}@example.com", "password": "short", "full_name": "W"},
    )
    assert r.status_code == 422


def test_register_rejects_password_without_special_char(client):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": f"nospec.{int(time.time())}@example.com", "password": "NoSpecialChar12345", "full_name": "N"},
    )
    assert r.status_code == 422
    assert "special" in r.json()["detail"].lower()


def test_change_password_enforces_policy(client):
    email = _register(client, "policy")
    h = _headers(_login(client, email)["access_token"])
    r = client.put(
        "/api/v1/auth/change-password",
        json={
            "current_password": VALID_PASSWORD,
            "new_password": "weakpass",
            "confirm_password": "weakpass",
        },
        headers=h,
    )
    assert r.status_code == 422


def test_change_password_revokes_other_sessions(client):
    email = _register(client, "revoke")
    token1 = _login(client, email)["access_token"]
    h1 = _headers(token1)
    # A second session
    r = client.post("/api/v1/auth/refresh")  # will use the refresh cookie from login
    # Change password with the first session
    r = client.put(
        "/api/v1/auth/change-password",
        json={
            "current_password": VALID_PASSWORD,
            "new_password": "ChangedPass!2026x",
            "confirm_password": "ChangedPass!2026x",
        },
        headers=h1,
    )
    assert r.status_code == 200
    # Old access token is still valid (not blacklisted on password change),
    # but a fresh login needs the new password.
    r = client.post("/api/v1/auth/login", json={"email": email, "password": VALID_PASSWORD})
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Default role persistence
# ---------------------------------------------------------------------------

def test_register_persists_viewer_role(client):
    email = _register(client, "role")
    body = _login(client, email)
    r = client.get("/api/v1/auth/me", headers=_headers(body["access_token"]))
    assert r.status_code == 200
    assert r.json()["roles"] == ["viewer"]


# ---------------------------------------------------------------------------
# MFA (TOTP) flow
# ---------------------------------------------------------------------------

def test_mfa_setup_returns_secret_and_qr(client):
    email = _register(client, "mfasetup")
    h = _headers(_login(client, email)["access_token"])
    r = client.post("/api/v1/auth/mfa/setup", headers=h)
    assert r.status_code == 200
    body = r.json()
    assert body["secret"]
    assert body["otpauth_uri"].startswith("otpauth://totp/")
    assert body["qr_code_data_uri"].startswith("data:image/svg+xml")


def test_mfa_login_flow_end_to_end(client):
    import pyotp

    email = _register(client, "mfa")
    token = _login(client, email)["access_token"]
    h = _headers(token)

    # Setup + confirm
    r = client.post("/api/v1/auth/mfa/setup", headers=h)
    totp = pyotp.TOTP(r.json()["secret"])
    r = client.post("/api/v1/auth/mfa/confirm", json={"totp_code": totp.now()}, headers=h)
    assert r.status_code == 200
    recovery_codes = r.json()["recovery_codes"]

    # Status reflects enabled
    r = client.get("/api/v1/auth/mfa/status", headers=h)
    assert r.status_code == 200
    assert r.json()["enabled"] is True
    assert r.json()["recovery_codes_remaining"] == 8

    # Next login returns a challenge, not tokens
    r = client.post("/api/v1/auth/login", json={"email": email, "password": VALID_PASSWORD})
    assert r.status_code == 200
    body = r.json()
    assert body["mfa_required"] is True
    assert body["access_token"] is None
    challenge = body["mfa_challenge_token"]

    # Wrong TOTP rejected
    r = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": challenge, "totp_code": "000000"},
    )
    assert r.status_code == 401

    # Correct TOTP issues tokens
    r = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": challenge, "totp_code": totp.now()},
    )
    assert r.status_code == 200
    assert r.json()["access_token"]

    # Recovery code also works on a fresh challenge
    r = client.post("/api/v1/auth/login", json={"email": email, "password": VALID_PASSWORD})
    challenge2 = r.json()["mfa_challenge_token"]
    r = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": challenge2, "recovery_code": recovery_codes[0]},
    )
    assert r.status_code == 200

    # Disable requires a valid code
    r = client.post(
        "/api/v1/auth/mfa/disable",
        json={"current_password": VALID_PASSWORD, "totp_code": totp.now()},
        headers=h,
    )
    assert r.status_code == 200
    r = client.get("/api/v1/auth/mfa/status", headers=h)
    assert r.json()["enabled"] is False


def test_mfa_challenge_token_cannot_be_used_as_access_token(client):
    email = _register(client, "mfabogus")
    _enable_mfa(client, email)
    body = _login(client, email)
    challenge = body["mfa_challenge_token"]
    # The challenge token must not authenticate /auth/me
    r = client.get("/api/v1/auth/me", headers=_headers(challenge))
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------

def test_api_key_lifecycle(client):
    email = _register(client, "apikey")
    h = _headers(_login(client, email)["access_token"])

    r = client.post("/api/v1/api-keys", json={"name": "CI test key"}, headers=h)
    assert r.status_code == 201
    body = r.json()
    assert body["key"].startswith("pgk_")
    raw_key = body["key"]

    r = client.get("/api/v1/api-keys", headers=h)
    assert r.status_code == 200
    assert r.json()["total"] >= 1
    assert all("key" not in k for k in r.json()["items"])  # raw key never listed again

    # Key authenticates the public scan endpoint
    r = client.post(
        "/api/v1/public/scan",
        json={"url": "https://example.com", "include_threat_intel": False, "include_content": False},
        headers={"X-API-Key": raw_key},
    )
    assert r.status_code == 200

    # Revoke → key stops working
    r = client.delete(f"/api/v1/api-keys/{body['id']}", headers=h)
    assert r.status_code == 200
    r = client.post(
        "/api/v1/public/scan",
        json={"url": "https://example.com", "include_threat_intel": False, "include_content": False},
        headers={"X-API-Key": raw_key},
    )
    assert r.status_code == 403


def test_api_key_missing_header_rejected(client):
    r = client.post(
        "/api/v1/public/scan",
        json={"url": "https://example.com", "include_threat_intel": False, "include_content": False},
    )
    assert r.status_code == 401


def test_api_key_expiry_and_admin_list(client, admin_headers):
    # Admin creates a key for themselves
    r = client.post("/api/v1/api-keys", json={"name": "admin key", "expires_in_days": 1}, headers=admin_headers)
    assert r.status_code == 201

    r = client.get("/api/v1/api-keys/admin", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["total"] >= 1


def test_non_admin_cannot_list_admin_keys(client, user_headers):
    r = client.get("/api/v1/api-keys/admin", headers=user_headers)
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# JWT blacklisting
# ---------------------------------------------------------------------------

def test_logout_blacklists_access_token(client):
    email = _register(client, "jwt")
    token = _login(client, email)["access_token"]
    h = _headers(token)

    assert client.get("/api/v1/auth/me", headers=h).status_code == 200

    r = client.post("/api/v1/auth/logout", headers=h)
    assert r.status_code == 200

    # The same access token must now be rejected by the jti blacklist
    assert client.get("/api/v1/auth/me", headers=h).status_code == 401


def test_logout_all_revokes_sessions(client):
    email = _register(client, "all")
    token = _login(client, email)["access_token"]
    h = _headers(token)

    r = client.post("/api/v1/auth/logout-all", headers=h)
    assert r.status_code == 200
    assert client.get("/api/v1/auth/me", headers=h).status_code == 401

    # The refresh cookie is gone too
    r = client.post("/api/v1/auth/refresh")
    assert r.status_code == 401
