"""
PhishGuard AI – LLM Provider Interface
=========================================
Phase 12.3: Abstract interface for LLM integration.

Supports:
  - OpenAI compatible API
  - Local models (Ollama / llama.cpp)
  - Fallback provider (rule-based templates, always available)

Design ensures no hardcoded provider dependency.
LLM is entirely optional — fallback works without any API key.
"""

from __future__ import annotations

import json
import logging
import os
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ── LLM Configuration ─────────────────────────────────────────────

# These can be overridden via environment variables or agent_config
LLM_ENABLED: bool = os.environ.get("PHISHGUARD_LLM_ENABLED", "").lower() in ("1", "true", "yes")
LLM_PROVIDER: str = os.environ.get("PHISHGUARD_LLM_PROVIDER", "fallback")
LLM_API_KEY: str = os.environ.get("PHISHGUARD_LLM_API_KEY", "")
LLM_MODEL: str = os.environ.get("PHISHGUARD_LLM_MODEL", "gpt-4o-mini")
LLM_ENDPOINT: str = os.environ.get("PHISHGUARD_LLM_ENDPOINT", "")


# ── Abstract Provider ─────────────────────────────────────────────


class LLMProvider(ABC):
    """Abstract interface for LLM providers."""

    @abstractmethod
    def analyze(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: int = 1000,
    ) -> str:
        """Send a prompt to the LLM and return the response."""
        ...

    @abstractmethod
    def analyze_structured(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        output_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Send a prompt and get a structured JSON response."""
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider name for identification."""
        ...

    @property
    @abstractmethod
    def is_available(self) -> bool:
        """Whether this provider is currently available."""
        ...


# ── Fallback Provider (always available, rule-based) ──────────────


class FallbackProvider(LLMProvider):
    """
    Fallback LLM provider — rule-based templates.

    Always available. No API key required.
    Used when no LLM is configured or as base layer.
    """

    def __init__(self) -> None:
        logger.info("FallbackProvider initialized (always available, no LLM)")

    @property
    def name(self) -> str:
        return "fallback"

    @property
    def is_available(self) -> bool:
        return True

    def analyze(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: int = 1000,
    ) -> str:
        """Return prompt as-is — fallback doesn't generate new text."""
        logger.debug("FallbackProvider.analyze() called — returning prompt")
        return prompt

    def analyze_structured(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        output_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Return empty dict — no LLM means no structured output."""
        logger.debug("FallbackProvider.analyze_structured() called")
        return {"fallback": True, "message": "No LLM available, using rule-based analysis"}


# ── OpenAI Compatible Provider ────────────────────────────────────


class OpenAIProvider(LLMProvider):
    """
    OpenAI-compatible API provider.

    Supports OpenAI API and any OpenAI-compatible endpoint
    (e.g., Azure OpenAI, LiteLLM, Together AI, etc.).
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        endpoint: Optional[str] = None,
    ) -> None:
        self._api_key = api_key or LLM_API_KEY
        self._model = model or LLM_MODEL
        self._endpoint = endpoint or LLM_ENDPOINT
        self._client = None
        self._initialized = False

        if self._api_key:
            try:
                import openai
                client_kwargs = {"api_key": self._api_key}
                if self._endpoint:
                    client_kwargs["base_url"] = self._endpoint
                self._client = openai.OpenAI(**client_kwargs)
                self._initialized = True
                logger.info("OpenAIProvider initialized with model=%s", self._model)
            except ImportError:
                logger.warning("OpenAI package not installed. Install with: pip install openai")
            except Exception as e:
                logger.warning("Failed to initialize OpenAI client: %s", e)
        else:
            logger.info("OpenAIProvider: No API key provided, falling back")

    @property
    def name(self) -> str:
        return "openai"

    @property
    def is_available(self) -> bool:
        return self._initialized and self._client is not None

    def analyze(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: int = 1000,
    ) -> str:
        if not self.is_available:
            logger.warning("OpenAIProvider not available")
            return prompt

        try:
            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt})

            response = self._client.chat.completions.create(
                model=self._model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
            )
            return response.choices[0].message.content or ""
        except Exception as e:
            logger.error("OpenAI API error: %s", e)
            return prompt

    def analyze_structured(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        output_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self.is_available:
            return {"fallback": True, "message": "OpenAI not available"}

        try:
            messages = []
            full_system = system_prompt or ""
            if output_schema:
                full_system += f"\n\nRespond in JSON format matching this schema: {json.dumps(output_schema)}"
            if full_system:
                messages.append({"role": "system", "content": full_system})
            messages.append({"role": "user", "content": prompt})

            response = self._client.chat.completions.create(
                model=self._model,
                messages=messages,
                temperature=0.1,  # Lower temperature for structured output
                max_tokens=2000,
                response_format={"type": "json_object"} if output_schema else None,
            )
            content = response.choices[0].message.content or "{}"
            return json.loads(content)
        except json.JSONDecodeError:
            logger.warning("Failed to parse JSON from LLM response")
            return {"fallback": True, "message": "Failed to parse structured response"}
        except Exception as e:
            logger.error("OpenAI API error: %s", e)
            return {"fallback": True, "message": str(e)}


# ── Provider Factory ──────────────────────────────────────────────


def create_llm_provider(
    provider: Optional[str] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
) -> LLMProvider:
    """
    Create an LLM provider based on configuration.

    Factory function that abstracts provider creation.
    Defaults to FallbackProvider if no valid provider is configured.

    Args:
        provider: Provider name ('openai', 'local', 'fallback')
        api_key: API key for the provider
        model: Model name to use
        endpoint: API endpoint URL

    Returns:
        An LLMProvider instance
    """
    provider_name = (provider or LLM_PROVIDER).lower()

    if provider_name == "openai":
        instance = OpenAIProvider(
            api_key=api_key or LLM_API_KEY,
            model=model or LLM_MODEL,
            endpoint=endpoint or LLM_ENDPOINT,
        )
        if instance.is_available:
            return instance

    # Fallback is always available
    logger.info("Using FallbackProvider (no LLM configured)")
    return FallbackProvider()
