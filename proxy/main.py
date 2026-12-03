from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from backend.security_pipeline import security_pipeline
from proxy.llm_client import generate_response
from proxy.request_handler import process_request
from proxy.response_handler import process_response
from proxy.schemas import ChatRequest
from proxy.security_hooks import inspect_response

app = FastAPI(
    title="LLM-Guard",
    description="Generative AI Prompt Firewall",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def home():
    return {
        "project": "LLM-Guard",
        "message": "Prompt Firewall Backend is running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
    }


@app.post("/api/v1/validate")
def validate_request(request: ChatRequest):
    return {
        "status": "received",
        "user_id": "shaiksaidani",
        "prompt_length": len(request.prompt),
        "message": "Request processed by proxy handler",
    }


@app.post("/api/v1/process")
def process_chat_request(request: ChatRequest):
    result = process_request(
        prompt=request.prompt,
        user_id="shaiksaidani",
    )
    return result


@app.post("/api/v1/chat")
def chat_endpoint(request: ChatRequest):
    """
    Full Week 2 reverse proxy chat endpoint:
      DLP -> Firewall Rules Engine -> AI Jailbreak Detection -> LLM -> DLP Response Scan.
    Blocked requests never reach the LLM endpoint.
    """
    analysis = security_pipeline.analyze_prompt(
        prompt=request.prompt,
        user_id=request.user_id,
        record_event=True,
    )
    request_id = analysis["request_id"]

    if not analysis["allowed"]:
        return {
            "request_id": request_id,
            "user_id": request.user_id,
            "status": "blocked",
            "security_decision": analysis["security_decision"],
            "risk_score": analysis["risk_score"],
            "detection_category": analysis["detection_category"],
            "triggered_rule": analysis["triggered_rule"],
            "detection_reason": analysis["detection_reason"],
            "sanitized_prompt_status": analysis["sanitized_prompt_status"],
            "llm_response": None,
            "dlp_report": analysis["dlp_report"],
            "firewall_report": analysis["firewall_report"],
            "ai_report": analysis["ai_report"],
        }

    llm_raw = generate_response(analysis["sanitized_prompt"])
    processed = process_response(llm_raw, request_id)
    if processed["status"] != "success":
        return {
            "request_id": request_id,
            "user_id": request.user_id,
            "status": "error",
            "security_decision": analysis["security_decision"],
            "risk_score": analysis["risk_score"],
            "detection_category": analysis["detection_category"],
            "triggered_rule": analysis["triggered_rule"],
            "detection_reason": processed.get("message", "LLM response error"),
            "sanitized_prompt_status": analysis["sanitized_prompt_status"],
            "llm_response": None,
        }

    resp_check = inspect_response(processed["response"], request.user_id)
    if not resp_check["allowed"]:
        return {
            "request_id": request_id,
            "user_id": request.user_id,
            "status": "blocked",
            "security_decision": "BLOCK",
            "risk_score": 100,
            "detection_category": "DLP_RESPONSE_BLOCK",
            "triggered_rule": "DLP-RESPONSE-SCANNER",
            "detection_reason": resp_check.get("reason"),
            "sanitized_prompt_status": analysis["sanitized_prompt_status"],
            "llm_response": None,
        }

    return {
        "request_id": request_id,
        "user_id": request.user_id,
        "status": "success",
        "security_decision": analysis["security_decision"],
        "risk_score": analysis["risk_score"],
        "detection_category": analysis["detection_category"],
        "triggered_rule": analysis["triggered_rule"],
        "detection_reason": analysis["detection_reason"],
        "sanitized_prompt_status": analysis["sanitized_prompt_status"],
        "llm_response": resp_check["content"],
        "model": processed.get("model", "mock-llm"),
        "dlp_report": analysis["dlp_report"],
        "firewall_report": analysis["firewall_report"],
        "ai_report": analysis["ai_report"],
    }


@app.post("/api/v1/security/analyze")
def analyze_prompt_security(request: ChatRequest):
    """Analyzes a prompt through DLP + Firewall + AI Jailbreak Detection without calling the LLM."""
    return security_pipeline.analyze_prompt(
        prompt=request.prompt,
        user_id=request.user_id,
        record_event=True,
    )


@app.get("/api/v1/security/rules")
def list_security_rules():
    """Returns configured firewall rules sorted by priority."""
    rules = security_pipeline.firewall_engine.get_rules()
    return {
        "total_rules": len(rules),
        "max_prompt_length": security_pipeline.firewall_engine.config.max_prompt_length,
        "rules": [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "rule_type": r.rule_type.value,
                "action": r.action.value,
                "priority": r.priority,
                "enabled": r.enabled,
                "severity": r.severity,
                "risk_points": r.risk_points,
            }
            for r in rules
        ],
    }


class RuleToggleRequest(BaseModel):
    enabled: bool


@app.patch("/api/v1/security/rules/{rule_id}")
def toggle_security_rule(rule_id: str, body: RuleToggleRequest):
    """Enables or disables a configured firewall rule by ID."""
    updated = security_pipeline.firewall_engine.set_rule_enabled(rule_id, body.enabled)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Firewall rule '{rule_id}' not found.")
    return {
        "id": updated.id,
        "name": updated.name,
        "enabled": updated.enabled,
    }


@app.get("/api/v1/security/health")
def security_health():
    """Returns health status of DLP, Firewall Rules Engine, and AI Jailbreak Classifier."""
    return security_pipeline.get_health()


@app.get("/api/v1/security/events")
def security_events(limit: int = 50):
    """Returns recent privacy-safe security event history."""
    events = security_pipeline.event_store.list_events(limit=max(1, min(limit, 200)))
    return {
        "count": len(events),
        "events": events,
    }


@app.get("/api/v1/security/stats")
def security_stats():
    """Returns aggregated security decision statistics."""
    return security_pipeline.event_store.get_stats()
