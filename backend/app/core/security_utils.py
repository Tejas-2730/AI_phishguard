"""
PhishGuard – Security Utilities (Phase 3 hardening)
======================================================
Additional defence-in-depth helpers:

  1. CSRF double-submit tokens (cookie + header, constant-time comparison)
     for the cookie-based refresh flow.
  2. File upload validation: extension allow-list + MIME sniffing from magic
     bytes (never trust the client Content-Type).
  3. Input sanitisation helpers (control-character stripping).
  4. Structured request signing helper for internal service calls.

Design decisions:
  - CSRF: a random token is set as a non-HttpOnly cookie at login/refresh so
    the SPA can read it and echo it in the ``X-CSRF-Token`` header. The server
    compares header vs cookie with ``hmac.compare_digest`` (constant time).
    This is the standard double-submit pattern; combined with SameSite=Lax it
    protects the cookie-based refresh endpoint.
  - Uploads: extensions are allow-listed AND magic bytes are sniffed for
    common formats (PDF, PNG, JPEG, ZIP/XLSX, CSV/TXT). A mismatch raises
    ``ValueError`` with a human-readable reason.
"""

from __future__ import annotations

import hmac
import re
import secrets
import zipfile
from pathlib import Path
from typing import Any

CSRF_COOKIE_NAME = "phishguard_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


# ---------------------------------------------------------------------------
# CSRF double-submit tokens
# ---------------------------------------------------------------------------

def generate_csrf_token() -> str:
    """Return a fresh 256-bit URL-safe CSRF token."""
    return secrets.token_urlsafe(32)


def verify_csrf(cookie_value: str | None, header_value: str | None) -> bool:
    """
    Constant-time comparison of the CSRF cookie and header values.

    Returns True only when both are present and identical.
    """
    if not cookie_value or not header_value:
        return False
    return hmac.compare_digest(cookie_value, header_value)


# ---------------------------------------------------------------------------
# File upload validation
# ---------------------------------------------------------------------------

# extension → tuple of (sniffed magic-bytes matcher, description)
_MAGIC_SNIFFERS: dict[str, tuple[Any, str]] = {
    "pdf": (lambda b: b.startswith(b"%PDF-"), "PDF document"),
    "png": (lambda b: b.startswith(b"\x89PNG\r\n\x1a\n"), "PNG image"),
    "jpg": (lambda b: b.startswith(b"\xff\xd8\xff"), "JPEG image"),
    "jpeg": (lambda b: b.startswith(b"\xff\xd8\xff"), "JPEG image"),
    "zip": (lambda b: b.startswith(b"PK\x03\x04") or b.startswith(b"PK\x05\x06"),
            "ZIP archive"),
    "xlsx": (lambda b: b.startswith(b"PK\x03\x04") or b.startswith(b"PK\x05\x06"),
             "XLSX workbook (ZIP container)"),
    "csv": (lambda b: True, "CSV text"),
    "txt": (lambda b: True, "Plain text"),
    "json": (lambda b: b.lstrip()[:1] in (b"{", b"["), "JSON document"),
    "log": (lambda b: True, "Log text"),
}


def sniff_file_type(content: bytes) -> str | None:
    """Return the extension whose magic bytes match, or None."""
    for ext, (matcher, _desc) in _MAGIC_SNIFFERS.items():
        try:
            if matcher(content):
                return ext
        except Exception:
            continue
    return None


def validate_file_upload(
    filename: str,
    content: bytes,
    max_size_bytes: int,
    allowed_extensions: set[str] | None = None,
) -> str:
    """
    Validate an uploaded file: size cap, extension allow-list, MIME sniffing.

    Args:
        filename:            Original client filename.
        content:             File bytes.
        max_size_bytes:      Hard size cap.
        allowed_extensions:  Allow-listed extensions (default: common safe set).

    Returns:
        The sanitised, validated extension (e.g. ``"pdf"``).

    Raises:
        ValueError: with a human-readable reason when the upload is rejected.
    """
    allowed = allowed_extensions or set(_MAGIC_SNIFFERS.keys())

    if len(content) > max_size_bytes:
        raise ValueError(f"File exceeds the {max_size_bytes // (1024 * 1024)} MB size limit")

    ext = Path(filename).suffix.lower().lstrip(".")
    if not ext or ext not in allowed:
        raise ValueError(f"File type '.{ext or 'unknown'}' is not allowed")

    sniffed = sniff_file_type(content)
    # "logical" types (csv/txt/log) cannot be reliably sniffed, so a
    # sniffed logical result is only accepted when the declared extension is
    # also a logical type. Any other mismatch (e.g. .png containing HTML) is
    # rejected.
    logical_types = ("csv", "txt", "log")
    if sniffed is None and len(content) > 0 and ext not in logical_types:
        raise ValueError(f"File content could not be identified as .{ext}")
    if sniffed is not None and sniffed != ext and not (
        sniffed in logical_types and ext in logical_types
    ):
        raise ValueError(
            f"File content does not match its extension (.{ext}): "
            f"detected {sniffed}"
        )
    if len(content) == 0:
        raise ValueError("Empty file")

    return ext


# ---------------------------------------------------------------------------
# Input sanitisation
# ---------------------------------------------------------------------------

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text_field(value: str | None, max_length: int = 5000) -> str:
    """
    Strip control characters and enforce a max length for free-text input.

    Control characters (including NUL) can break log parsers and downstream
    processors; this is a cheap, consistent guard across endpoints.
    """
    if value is None:
        return ""
    cleaned = _CONTROL_CHARS.sub("", value)
    return cleaned[:max_length]


def is_valid_hostname(hostname: str) -> bool:
    """Validate a hostname string (defence against malformed inputs)."""
    if len(hostname) > 253:
        return False
    pattern = re.compile(
        r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)"
        r"*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
    )
    return bool(pattern.match(hostname)) or bool(
        re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname)  # IPv4 fallback
    )


def is_safe_archive(content: bytes) -> bool:
    """
    Zip-bomb guard for XLSX/ZIP uploads: reject files whose uncompressed
    ratio exceeds 200:1 or whose total uncompressed size exceeds 100 MB.
    """
    if not content.startswith(b"PK"):
        return True  # not a zip
    try:
        import io
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            total_uncompressed = sum(i.file_size for i in zf.infolist())
            ratio = total_uncompressed / max(len(content), 1)
            return total_uncompressed <= 100 * 1024 * 1024 and ratio <= 200
    except zipfile.BadZipFile:
        return False
