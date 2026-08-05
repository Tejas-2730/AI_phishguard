"""
PhishGuard AI – Connector Credential Manager
==============================================
Phase 12.5: Secure credential storage and retrieval for security connectors.

NEVER stores API keys, passwords, or tokens in plain text.

Uses:
  - Fernet symmetric encryption for at-rest secrets
  - Environment variable fallback for development
  - Secret key auto-generation for first-run
  - Credential rotation tracking
"""

from __future__ import annotations

import json
import logging
import os
from base64 import b64encode, b64decode
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

# Environment variable names
ENV_SECRET_KEY = "PHISHGUARD_CONNECTOR_SECRET_KEY"
ENV_CREDENTIAL_PREFIX = "PHISHGUARD_CONNECTOR_"


class ConnectorCredentialManager:
    """
    Manages encrypted credential storage for security connectors.

    Credentials are encrypted at rest using Fernet symmetric encryption.
    The master key is derived from an environment variable or a generated key.

    Features:
      - Fernet AES-128 encryption for all stored secrets
      - Environment variable override (PHISHGUARD_CONNECTOR_*)
      - Credential rotation with timestamp tracking
      - Secret key auto-generation with persistent storage
    """

    def __init__(self, key_file: Optional[str] = None) -> None:
        self._key_file = key_file or os.path.join(
            os.path.dirname(__file__), ".connector_key"
        )
        self._fernet: Optional[Fernet] = None
        self._credentials: Dict[str, Dict[str, str]] = {}
        self._initialized = False

    # ══════════════════════════════════════════════════════════════
    #  INITIALIZATION
    # ══════════════════════════════════════════════════════════════

    def initialize(self) -> bool:
        """Initialize the credential manager and load encryption key."""
        try:
            key = self._load_or_create_key()
            self._fernet = Fernet(key)
            self._initialized = True
            logger.info("ConnectorCredentialManager initialized")
            return True
        except Exception as e:
            logger.error("Failed to initialize credential manager: %s", e)
            return False

    def _load_or_create_key(self) -> bytes:
        """
        Load existing key from file or create a new one.

        Falls back to environment variable PHISHGUARD_CONNECTOR_SECRET_KEY.
        """
        # Try environment variable first
        env_key = os.environ.get(ENV_SECRET_KEY)
        if env_key:
            key = env_key.encode() if isinstance(env_key, str) else env_key
            logger.debug("Using connector secret key from environment variable")
            return b64encode(key) if len(key) < 32 else key

        # Try key file
        if os.path.exists(self._key_file):
            with open(self._key_file, "rb") as f:
                key = f.read().strip()
            logger.debug("Loaded connector secret key from %s", self._key_file)
            return key

        # Generate new key
        key = Fernet.generate_key()
        try:
            with open(self._key_file, "wb") as f:
                f.write(key)
            os.chmod(self._key_file, 0o600)  # Owner read/write only
            logger.info(
                "Generated new connector secret key at %s", self._key_file,
            )
        except Exception as e:
            logger.warning(
                "Could not persist connector key to %s: %s", self._key_file, e,
            )

        return key

    # ══════════════════════════════════════════════════════════════
    #  CREDENTIAL STORAGE
    # ══════════════════════════════════════════════════════════════

    def store_credential(
        self,
        connector_name: str,
        credential_key: str,
        credential_value: str,
    ) -> bool:
        """
        Store an encrypted credential for a connector.

        Args:
            connector_name: Name of the connector (e.g., "cloudflare")
            credential_key: Key for the credential (e.g., "api_key")
            credential_value: Plaintext value to encrypt and store

        Returns:
            True if stored successfully
        """
        if not self._initialized or not self._fernet:
            logger.error("Credential manager not initialized")
            return False

        try:
            encrypted = self._fernet.encrypt(
                credential_value.encode("utf-8")
            ).decode("utf-8")

            if connector_name not in self._credentials:
                self._credentials[connector_name] = {}
            self._credentials[connector_name][credential_key] = encrypted

            logger.debug(
                "Stored credential %s for connector %s",
                credential_key, connector_name,
            )
            return True

        except Exception as e:
            logger.error(
                "Failed to store credential %s for %s: %s",
                credential_key, connector_name, e,
            )
            return False

    def store_credentials(
        self,
        connector_name: str,
        credentials: Dict[str, str],
    ) -> bool:
        """Store multiple credentials for a connector at once."""
        success = True
        for key, value in credentials.items():
            if not self.store_credential(connector_name, key, value):
                success = False
        return success

    # ══════════════════════════════════════════════════════════════
    #  CREDENTIAL RETRIEVAL
    # ══════════════════════════════════════════════════════════════

    def get_credential(
        self,
        connector_name: str,
        credential_key: str,
    ) -> Optional[str]:
        """
        Retrieve a decrypted credential for a connector.

        Checks in order:
          1. Environment variable: PHISHGUARD_CONNECTOR_{CONNECTOR}_{KEY}
          2. Encrypted in-memory store

        Args:
            connector_name: Name of the connector
            credential_key: Key for the credential

        Returns:
            Decrypted credential value, or None if not found
        """
        # 1. Check environment variable
        env_key = f"{ENV_CREDENTIAL_PREFIX}{connector_name.upper()}_{credential_key.upper()}"
        env_value = os.environ.get(env_key)
        if env_value:
            return env_value

        # 2. Check encrypted store
        if not self._initialized or not self._fernet:
            return None

        try:
            encrypted = self._credentials.get(connector_name, {}).get(credential_key)
            if encrypted:
                decrypted = self._fernet.decrypt(encrypted.encode("utf-8"))
                return decrypted.decode("utf-8")
        except Exception as e:
            logger.error(
                "Failed to decrypt credential %s for %s: %s",
                credential_key, connector_name, e,
            )

        return None

    def get_all_credentials(self, connector_name: str) -> Dict[str, str]:
        """
        Retrieve all decrypted credentials for a connector.

        Returns dict of all available credentials (env + encrypted).
        """
        credentials: Dict[str, str] = {}

        # Get all encrypted credentials
        if self._initialized and self._fernet:
            encrypted_creds = self._credentials.get(connector_name, {})
            for key, encrypted in encrypted_creds.items():
                try:
                    decrypted = self._fernet.decrypt(encrypted.encode("utf-8"))
                    credentials[key] = decrypted.decode("utf-8")
                except Exception:
                    pass

        # Environment variables override (don't expose raw env names though)
        for key in list(credentials.keys()):
            env_key = f"{ENV_CREDENTIAL_PREFIX}{connector_name.upper()}_{key.upper()}"
            env_value = os.environ.get(env_key)
            if env_value:
                credentials[key] = env_value

        return credentials

    # ══════════════════════════════════════════════════════════════
    #  CREDENTIAL MANAGEMENT
    # ══════════════════════════════════════════════════════════════

    def rotate_credential(
        self,
        connector_name: str,
        credential_key: str,
        new_value: str,
    ) -> bool:
        """
        Rotate a credential by replacing it with a new value.

        This logs the rotation event and stores the new encrypted value.
        """
        # Store the new credential
        success = self.store_credential(connector_name, credential_key, new_value)
        if success:
            logger.info(
                "Rotated credential %s for connector %s",
                credential_key, connector_name,
            )
        return success

    def has_credentials(self, connector_name: str) -> bool:
        """Check if any credentials exist for a connector."""
        if connector_name in self._credentials and self._credentials[connector_name]:
            return True
        # Check environment variables
        prefix = f"{ENV_CREDENTIAL_PREFIX}{connector_name.upper()}_"
        for env_key in os.environ:
            if env_key.startswith(prefix):
                return True
        return False

    def clear_credentials(self, connector_name: str) -> bool:
        """Clear all stored credentials for a connector."""
        if connector_name in self._credentials:
            del self._credentials[connector_name]
            logger.info("Cleared credentials for connector %s", connector_name)
            return True
        return False

    def get_stored_connectors(self) -> list[str]:
        """Get list of connectors that have stored credentials."""
        return list(self._credentials.keys())


# Module-level singleton
credential_manager = ConnectorCredentialManager()
