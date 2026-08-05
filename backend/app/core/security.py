"""
PhishGuard – Security Module
==============================
JWT token creation/verification and bcrypt password hashing.

Token design:
  Access token:  Short-lived JWT (default 30 min), carries user_id + role claims.
                 Passed in Authorization: Bearer <token> header.
  Refresh token: Long-lived opaque token (default 30 days), stored in DB as
                 SHA-256 hash. Rotated on every use (token family tracking).

JWT payload claims:
  sub:   user UUID (string)
  type:  "access" | "refresh"
  roles: list[str]
  jti:   unique token ID (UUID4) – enables per-token revocation via a blocklist
  iat:   issued-at (unix timestamp)
  exp:   expiry (unix timestamp)

Architecture decisions:
  - python-jose with cryptography backend for RS256-capable signing. We use
    HS256 (symmetric) for simplicity; switching to RS256 (asymmetric) for
    a multi-service architecture requires only changing ALGORITHM in config.
  - passlib[bcrypt] wraps bcrypt with a consistent API and handles salt
    generation internally. BCRYPT_ROUNDS=12 is the OWASP minimum for 2024.
  - Token fingerprinting: the raw refresh token is never stored; only its
    SHA-256 hash lives in the database. This means a DB breach cannot be
    used to forge valid refresh tokens.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import get_settings

settings = get_settings()

# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

_pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=settings.BCRYPT_ROUNDS,
)


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password with bcrypt."""
    return _pwd_context.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Return True if plain_password matches the stored hash."""
    return _pwd_context.verify(plain_password, hashed_password)


# ---------------------------------------------------------------------------
# JWT access tokens
# ---------------------------------------------------------------------------

def create_access_token(
    user_id: str,
    roles: list[str],
    expires_delta: timedelta | None = None,
) -> str:
    """
    Create a signed JWT access token.

    Args:
        user_id:       User UUID as string.
        roles:         List of role names (e.g. ['admin', 'analyst']).
        expires_delta: Override the default expiry window.

    Returns:
        Encoded JWT string.
    """
    expire = datetime.now(tz=timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload: dict[str, Any] = {
        "sub":   user_id,
        "type":  "access",
        "roles": roles,
        "jti":   str(uuid.uuid4()),
        "iat":   datetime.now(tz=timezone.utc),
        "exp":   expire,
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """
    Decode and validate a JWT access token.

    Args:
        token: Raw JWT string from the Authorization header.

    Returns:
        Decoded payload dict.

    Raises:
        JWTError: if the token is invalid, expired, or wrong type.
    """
    payload = jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )
    if payload.get("type") != "access":
        raise JWTError("Token type is not 'access'")
    return payload


# ---------------------------------------------------------------------------
# Refresh tokens (opaque, stored as SHA-256 hash)
# ---------------------------------------------------------------------------

def generate_refresh_token() -> tuple[str, str]:
    """
    Generate a new opaque refresh token.

    Returns:
        (raw_token, token_hash)
        raw_token:  256-bit URL-safe random string – send to client.
        token_hash: SHA-256 hex digest – store in database.
    """
    raw_token = secrets.token_urlsafe(32)   # 256 bits of entropy
    token_hash = hash_token(raw_token)
    return raw_token, token_hash


def hash_token(raw_token: str) -> str:
    """
    Compute SHA-256 hex digest of a token string.
    Used for both storage and lookup comparison.
    """
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_reset_token() -> tuple[str, str]:
    """Generate a (raw_token, token_hash) pair for password reset links."""
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


def generate_verification_token() -> tuple[str, str]:
    """Generate a (raw_token, token_hash) pair for email verification links."""
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


# ---------------------------------------------------------------------------
# Token family ID (refresh token rotation)
# ---------------------------------------------------------------------------

def generate_family_id() -> str:
    """
    Generate a token family ID.

    All refresh tokens in the same rotation chain share the same family_id.
    If a used token is replayed, ALL tokens in that family are revoked.
    """
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# MFA challenge tokens (short-lived, pre-auth)
# ---------------------------------------------------------------------------

def create_mfa_challenge_token(user_id: str) -> tuple[str, datetime]:
    """
    Create a short-lived JWT used to complete an MFA login.

    The token proves the user's password was correct and binds the MFA
    verification step to that exact login attempt. It expires in 5 minutes
    and carries type="mfa_challenge" so it can never be used as an access
    token.

    Returns:
        (encoded_challenge_token, expiry_dt)
    """
    expire = datetime.now(tz=timezone.utc) + timedelta(minutes=5)
    payload: dict[str, Any] = {
        "sub":   user_id,
        "type":  "mfa_challenge",
        "jti":   str(uuid.uuid4()),
        "iat":   datetime.now(tz=timezone.utc),
        "exp":   expire,
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM), expire


def decode_mfa_challenge_token(token: str) -> dict[str, Any]:
    """Decode and validate an MFA challenge token."""
    payload = jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )
    if payload.get("type") != "mfa_challenge":
        raise JWTError("Token type is not 'mfa_challenge'")
    return payload


# ---------------------------------------------------------------------------
# At-rest encryption (MFA secrets)
# ---------------------------------------------------------------------------
# A Fernet key is deterministically derived from SECRET_KEY so no additional
# secret material is needed. Encrypted values are stored in the DB.

def _fernet_key() -> bytes:
    return base64.urlsafe_b64encode(
        hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    )


def encrypt_secret(plaintext: str) -> str:
    """Fernet-encrypt a plaintext value (e.g. a TOTP base32 secret)."""
    from cryptography.fernet import Fernet
    return Fernet(_fernet_key()).encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(encrypted: str) -> str:
    """Decrypt a value produced by :func:`encrypt_secret`."""
    from cryptography.fernet import Fernet
    return Fernet(_fernet_key()).decrypt(encrypted.encode("utf-8")).decode("utf-8")


# ---------------------------------------------------------------------------
# TOTP MFA (pyotp)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    """Generate a new random base32 TOTP secret (160 bits)."""
    import pyotp
    return pyotp.random_base32()


def build_otpauth_uri(secret: str, email: str, issuer: str = "PhishGuard") -> str:
    """Build the standard otpauth:// provisioning URI for authenticator apps."""
    import pyotp
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def verify_totp_code(secret: str, code: str, window: int = 1) -> bool:
    """
    Verify a TOTP code against a secret.

    Args:
        secret: base32 TOTP secret.
        code:   6-digit code entered by the user.
        window: how many 30s steps of clock skew to tolerate (1 = ±30s).
    """
    import pyotp
    if not code or not code.isdigit():
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=window)


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Generate single-use recovery codes (format: XXXX-XXXX-XXXX)."""
    codes: list[str] = []
    for _ in range(count):
        block = secrets.token_hex(3).upper()
        codes.append(f"{block[:4]}-{block[4:8]}-{block[8:12]}")
    return codes


def hash_recovery_codes(codes: list[str]) -> list[str]:
    """Return SHA-256 hashes of recovery codes for storage."""
    return [hash_token(c) for c in codes]


def qr_code_svg_data_uri(otpauth_uri: str) -> str:
    """Render a TOTP provisioning URI as an inline SVG QR data URI."""
    import qrcode
    import qrcode.image.svg
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    factory = qrcode.image.svg.SvgPathImage
    svg = qr.make_image(image_factory=factory).to_string()
    import urllib.parse
    return "data:image/svg+xml;charset=utf-8," + urllib.parse.quote(svg.decode("utf-8"))


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------

def generate_api_key() -> tuple[str, str]:
    """
    Generate a new API key.

    Format: ``pgk_<48 url-safe chars>`` (prefix ``pgk_`` is not secret and is
    included in the stored hash so different key types cannot collide).

    Returns:
        (raw_key, sha256_hash)
        raw_key:    shown to the caller exactly once.
        sha256_hash: what the database stores.
    """
    raw = "pgk_" + secrets.token_urlsafe(36)
    return raw, hash_token(raw)


def api_key_prefix(raw_key: str) -> str:
    """Return the display prefix (first 10 chars) of a raw API key."""
    return raw_key[:10]


# ---------------------------------------------------------------------------
# Password policy
# ---------------------------------------------------------------------------

_COMMON_PASSWORDS: frozenset[str] = frozenset({
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "1234567890", "qwerty", "qwerty123", "abc123", "letmein", "admin",
    "admin123", "welcome", "welcome1", "monkey", "dragon", "football",
    "baseball", "iloveyou", "trustno1", "sunshine", "princess", "master",
    "shadow", "superman", "michael", "654321", "111111", "000000",
    "passw0rd", "changeme", "hello123", "test123", "default",
})


class PasswordPolicyError(ValueError):
    """Raised when a password fails the enterprise password policy."""


def validate_password_policy(
    password: str,
    email: str = "",
    full_name: str = "",
    min_length: int = 12,
) -> None:
    """
    Enforce the enterprise password policy (OWASP-aligned).

    Rules:
      - minimum length (default 12)
      - at least one uppercase, one lowercase, one digit, one special char
      - must not be a known common/breached password
      - must not embed the user's email or name

    Raises:
        PasswordPolicyError with a human-readable reason.
    """
    if len(password) < min_length:
        raise PasswordPolicyError(
            f"Password must be at least {min_length} characters long"
        )
    if not re.search(r"[A-Z]", password):
        raise PasswordPolicyError("Password must contain at least one uppercase letter")
    if not re.search(r"[a-z]", password):
        raise PasswordPolicyError("Password must contain at least one lowercase letter")
    if not re.search(r"\d", password):
        raise PasswordPolicyError("Password must contain at least one digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise PasswordPolicyError("Password must contain at least one special character")
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS:
        raise PasswordPolicyError("Password is too common — choose a unique passphrase")
    for part in [email.split("@")[0], full_name]:
        if part and len(part) >= 4 and part.lower() in lowered:
            raise PasswordPolicyError("Password must not contain your email or name")
