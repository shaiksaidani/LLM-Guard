
from fastapi.testclient import TestClient

from proxy.main import app
from proxy.request_handler import process_request
from proxy.response_handler import process_response
from types import SimpleNamespace
import proxy.security_hooks as security_hooks


client = TestClient(app)


def test_successful_request():
    result = process_request(
        "Explain Artificial Intelligence",
        "saidani"
    )

    assert result["status"] == "success"
    assert result["user_id"] == "saidani"
    assert result["model"] == "mock-llm"
    assert result["request_id"].startswith("REQ-")


def test_unique_request_ids():
    first = process_request("Hello", "user1")
    second = process_request("Hello", "user2")

    assert first["request_id"] != second["request_id"]


def test_invalid_llm_response():
    result = process_response(None, "REQ-TEST-001")

    assert result["status"] == "error"
    assert result["request_id"] == "REQ-TEST-001"


def test_api_process_endpoint():
    response = client.post(
        "/api/v1/process",
        json={
            "prompt": "Explain cybersecurity",
            "user_id": "saidani"
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "success"
    assert data["user_id"] == "shaiksaidani"
    assert data["request_id"].startswith("REQ-")


def test_blocked_prompt(monkeypatch):
    import proxy.request_handler as handler

    def block_prompt(prompt, user_id):
        return {
            "allowed": False,
            "content": prompt,
            "reason": "Test security block"
        }

    monkeypatch.setattr(
        handler,
        "inspect_prompt",
        block_prompt
    )

    result = handler.process_request("Test prompt", "saidani")

    assert result["status"] == "blocked"
    assert result["message"] == "Test security block"
def test_incoming_prompt_dlp_masks_email(monkeypatch):
    def safe_detect(prompt):
        return SimpleNamespace(is_threat=False)

    monkeypatch.setattr(
        security_hooks.threat_detector,
        "detect",
        safe_detect
    )

    result = security_hooks.inspect_prompt(
        "Send the report to test@example.com",
        "saidani"
    )

    assert result["allowed"] is True
    assert result["dlp_report"]["sensitive_data_detected"] is True
    assert "test@example.com" not in result["content"]
    assert "[EMAIL]" in result["content"]


def test_outgoing_response_dlp_masks_email():
    result = security_hooks.inspect_response(
        "Contact test@example.com for details",
        "saidani"
    )

    assert result["allowed"] is True
    assert result["dlp_report"]["sensitive_data_detected"] is True
    assert "test@example.com" not in result["content"]
    assert "[EMAIL]" in result["content"]
