"""
LLM Client for LLM-Guard Reverse Proxy.
Supports both offline mock mode (default) and OpenAI-compatible HTTP endpoints
configured via environment variables (no hardcoded API keys).
"""

import logging
import os
from typing import Any, Dict

import httpx

logger = logging.getLogger("llm_guard.llm_client")


def _call_openai_compatible(
    prompt: str,
    base_url: str,
    api_key: str,
    model: str,
    timeout: float,
) -> Dict[str, Any]:
    """Sends a sanitized prompt to an OpenAI-compatible /chat/completions endpoint."""
    if not api_key:
        return {
            "response": None,
            "model": model,
            "status": "error",
            "message": "LLM_API_KEY environment variable is not configured.",
        }

    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
    }

    try:
        resp = httpx.post(endpoint, headers=headers, json=payload, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        choices = data.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            return {
                "response": None,
                "model": model,
                "status": "error",
                "message": "LLM provider returned an unexpected response structure.",
            }
        content = (choices[0].get("message") or {}).get("content", "")
        if not isinstance(content, str) or not content.strip():
            return {
                "response": None,
                "model": model,
                "status": "error",
                "message": "LLM provider returned empty content.",
            }
        return {
            "response": content,
            "model": data.get("model", model),
            "status": "success",
        }
    except httpx.TimeoutException:
        logger.error("llm_client_timeout model=%s", model)
        return {
            "response": None,
            "model": model,
            "status": "error",
            "message": "Upstream LLM request timed out.",
        }
    except httpx.HTTPStatusError as exc:
        status_code = exc.response.status_code if exc.response is not None else "unknown"
        logger.error("llm_client_http_error status=%s model=%s", status_code, model)
        return {
            "response": None,
            "model": model,
            "status": "error",
            "message": f"Upstream LLM HTTP error (status={status_code}).",
        }
    except Exception as exc:
        logger.error("llm_client_error error_type=%s", type(exc).__name__)
        return {
            "response": None,
            "model": model,
            "status": "error",
            "message": f"Upstream LLM request failed ({type(exc).__name__}).",
        }


def generate_response(prompt: str) -> Dict[str, Any]:
    """
    Generate an LLM response for the given sanitized prompt.
    Defaults to mock-llm when LLM_PROVIDER is unset or set to 'mock'.
    Set LLM_PROVIDER=openai_compatible with LLM_API_KEY to call a real endpoint.
    """
    provider = os.getenv("LLM_PROVIDER", "mock").strip().lower()

    if provider == "openai_compatible":
        base_url = os.getenv("LLM_API_BASE_URL", "https://api.openai.com/v1")
        api_key = os.getenv("LLM_API_KEY", "")
        model = os.getenv("LLM_MODEL", "gpt-4o-mini")
        try:
            timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", "15.0"))
        except ValueError:
            timeout = 15.0
        return _call_openai_compatible(
            prompt=prompt,
            base_url=base_url,
            api_key=api_key,
            model=model,
            timeout=timeout,
        )

    return {
        "response": "This is a mock LLM response for: " + prompt,
        "model": "mock-llm",
        "status": "success",
    }
