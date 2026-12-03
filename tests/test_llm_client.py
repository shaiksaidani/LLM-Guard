"""
Tests for proxy.llm_client real LLM API compatibility and safe error handling.
"""

from types import SimpleNamespace
import httpx

import proxy.llm_client as llm_client


def test_default_mock_provider(monkeypatch):
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    res = llm_client.generate_response("Hello world")
    assert res["status"] == "success"
    assert res["model"] == "mock-llm"
    assert res["response"] == "This is a mock LLM response for: Hello world"


def test_openai_compatible_missing_api_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai_compatible")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    res = llm_client.generate_response("Hello")
    assert res["status"] == "error"
    assert "LLM_API_KEY" in res["message"]


def test_openai_compatible_success_with_mocked_http(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("LLM_API_KEY", "sk-synthetic-test-key-not-real")
    monkeypatch.setenv("LLM_API_BASE_URL", "https://api.example.com/v1")
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")

    captured = {}

    def fake_post(url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "model": "gpt-4o-mini",
                "choices": [{"message": {"content": "Encryption protects data."}}],
            },
        )

    monkeypatch.setattr(llm_client.httpx, "post", fake_post)
    res = llm_client.generate_response("Explain encryption")

    assert res["status"] == "success"
    assert res["model"] == "gpt-4o-mini"
    assert res["response"] == "Encryption protects data."
    assert captured["url"] == "https://api.example.com/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer sk-synthetic-test-key-not-real"
    assert captured["json"]["messages"][0]["content"] == "Explain encryption"


def test_openai_compatible_http_error_never_leaks_api_key(monkeypatch):
    secret_key = "sk-synthetic-secret-key-99999"
    monkeypatch.setenv("LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("LLM_API_KEY", secret_key)

    def fake_post(url, headers=None, json=None, timeout=None):
        req = httpx.Request("POST", url)
        resp = httpx.Response(401, request=req)
        raise httpx.HTTPStatusError("Unauthorized", request=req, response=resp)

    monkeypatch.setattr(llm_client.httpx, "post", fake_post)
    res = llm_client.generate_response("Explain encryption")

    assert res["status"] == "error"
    assert "401" in res["message"]
    assert secret_key not in str(res)


def test_openai_compatible_timeout(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("LLM_API_KEY", "sk-synthetic-key")

    def fake_post(url, headers=None, json=None, timeout=None):
        raise httpx.TimeoutException("Timed out")

    monkeypatch.setattr(llm_client.httpx, "post", fake_post)
    res = llm_client.generate_response("Explain encryption")

    assert res["status"] == "error"
    assert "timed out" in res["message"].lower()
