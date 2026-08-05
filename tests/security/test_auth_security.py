"""Security-focused tests for authentication and authorization."""

from __future__ import annotations

import pytest
from src.core.security import (
    hash_password, verify_password, validate_password_strength,
    create_access_token, decode_access_token,
    hash_token,
)


class TestPasswordSecurity:
    """Test password security."""

    def test_password_hashing(self):
        """Test password hashing produces different hash."""
        password = "TestPass123!@#"
        hashed = hash_password(password)
        assert hashed != password
        assert len(hashed) > 20

    def test_password_verification(self):
        """Test password verification."""
        password = "SecureP@ss1"
        hashed = hash_password(password)
        assert verify_password(password, hashed) is True

    def test_password_verification_wrong(self):
        """Test wrong password fails verification."""
        password = "SecureP@ss1"
        wrong = "WrongP@ss1"
        hashed = hash_password(password)
        assert verify_password(wrong, hashed) is False

    def test_validate_password_strong(self):
        """Test strong password passes validation."""
        validate_password_strength("StrongP@ss1")  # Should not raise

    def test_validate_password_too_short(self):
        """Test short password fails validation."""
        with pytest.raises(ValueError):
            validate_password_strength("Ab1!")

    def test_validate_password_no_uppercase(self):
        """Test password without uppercase fails."""
        with pytest.raises(ValueError):
            validate_password_strength("weakpass1!")

    def test_validate_password_no_special(self):
        """Test password without special char fails."""
        with pytest.raises(ValueError):
            validate_password_strength("WeakPass1")

    def test_token_creation_and_decoding(self):
        """Test JWT token creation and decoding."""
        token = create_access_token("user-1", "test@example.com", "admin")
        payload = decode_access_token(token)
        assert payload["sub"] == "user-1"
        assert payload["email"] == "test@example.com"
        assert payload["role"] == "admin"

    def test_token_hash_consistency(self):
        """Test token hashing is deterministic."""
        token = "test-token-123"
        hash1 = hash_token(token)
        hash2 = hash_token(token)
        assert hash1 == hash2

    def test_token_hash_different(self):
        """Test different tokens produce different hashes."""
        hash1 = hash_token("token-a")
        hash2 = hash_token("token-b")
        assert hash1 != hash2
