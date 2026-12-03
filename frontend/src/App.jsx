import React, { useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

function RiskMeter({ score }) {
  const safeScore = Math.max(0, Math.min(100, Number(score) || 0));
  let tone = "low";
  if (safeScore >= 75) tone = "critical";
  else if (safeScore >= 50) tone = "high";
  else if (safeScore >= 25) tone = "medium";

  return (
    <div className="risk-meter">
      <div className="risk-meter-header">
        <span>Risk Score</span>
        <strong>{safeScore} / 100</strong>
      </div>
      <div className="risk-bar-track">
        <div
          className={`risk-bar-fill ${tone}`}
          style={{ width: `${safeScore}%` }}
        />
      </div>
    </div>
  );
}

export default function App() {
  const [health, setHealth] = useState(null);
  const [rules, setRules] = useState([]);
  const [events, setEvents] = useState([]);
  const [prompt, setPrompt] = useState("");
  const [userId, setUserId] = useState("lokesh");
  const [analysisResult, setAnalysisResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const fetchDashboardData = async () => {
    try {
      const [healthRes, rulesRes, eventsRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/security/health`),
        fetch(`${API_BASE}/api/v1/security/rules`),
        fetch(`${API_BASE}/api/v1/security/events?limit=25`),
      ]);
      if (healthRes.ok) setHealth(await healthRes.json());
      if (rulesRes.ok) {
        const data = await rulesRes.json();
        setRules(data.rules || []);
      }
      if (eventsRes.ok) {
        const data = await eventsRes.json();
        setEvents(data.events || []);
      }
    } catch (err) {
      setError("Unable to reach LLM-Guard backend API. Ensure FastAPI is running on port 8000.");
    }
  };

  useEffect(() => {
    fetchDashboardData();
  }, []);

  const handleSubmit = async (endpoint) => {
    setError("");
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt, user_id: userId || "anonymous" }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail ? JSON.stringify(data.detail) : "Request failed.");
      } else {
        setAnalysisResult(data);
        await fetchDashboardData();
      }
    } catch (err) {
      setError("Network error communicating with backend.");
    } finally {
      setLoading(false);
    }
  };

  const allowedCount = events.filter((e) => e.allowed).length;
  const blockedCount = events.filter((e) => !e.allowed).length;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <h1>LLM-Guard</h1>
          <p className="subtitle">Generative AI Prompt Firewall &bull; Week 2 Security Console</p>
        </div>
        <div className="status-badges">
          <span className={`badge ${health?.status === "healthy" ? "ok" : "warn"}`}>
            Pipeline: {health ? health.status.toUpperCase() : "CONNECTING"}
          </span>
          <span className={`badge ${health?.ai_model_available ? "ok" : "danger"}`}>
            AI Classifier: {health?.ai_model_available ? "ONLINE" : "UNAVAILABLE"}
          </span>
        </div>
      </header>

      {error && <div className="alert-error">{error}</div>}

      {/* 1. Firewall Status Panel */}
      <section className="grid-stats">
        <div className="stat-card">
          <span className="stat-label">DLP Engine</span>
          <strong className="stat-value">
            {health?.components?.dlp_engine || "—"}
          </strong>
        </div>
        <div className="stat-card">
          <span className="stat-label">Active Firewall Rules</span>
          <strong className="stat-value">
            {health ? health.active_firewall_rules : "—"}
          </strong>
        </div>
        <div className="stat-card">
          <span className="stat-label">Allowed Requests (Session)</span>
          <strong className="stat-value text-ok">{allowedCount}</strong>
        </div>
        <div className="stat-card">
          <span className="stat-label">Blocked Requests (Session)</span>
          <strong className="stat-value text-danger">{blockedCount}</strong>
        </div>
      </section>

      <main className="main-grid">
        {/* 2. Prompt Security Analysis & Live Chat Test */}
        <section className="card">
          <h2>Prompt Security Inspector</h2>
          <div className="form-row">
            <label htmlFor="userId">User ID</label>
            <input
              id="userId"
              type="text"
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              placeholder="anonymous"
            />
          </div>
          <div className="form-row">
            <label htmlFor="promptInput">Prompt Payload</label>
            <textarea
              id="promptInput"
              rows={4}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="Enter a prompt to test DLP masking, Firewall rules, and AI Jailbreak detection..."
            />
          </div>
          <div className="button-row">
            <button
              disabled={loading || !prompt.trim()}
              onClick={() => handleSubmit("/api/v1/chat")}
              className="btn-primary"
            >
              {loading ? "Scanning..." : "Send Through Proxy (/chat)"}
            </button>
            <button
              disabled={loading || !prompt.trim()}
              onClick={() => handleSubmit("/api/v1/security/analyze")}
              className="btn-secondary"
            >
              Analyze Only (/security/analyze)
            </button>
          </div>

          {/* 3-6. Results, Risk Score, Triggered Rule, Allowed/Blocked Indicator */}
          {analysisResult && (
            <div className="result-panel">
              <div className="result-header">
                <span
                  className={`decision-pill ${
                    analysisResult.security_decision === "BLOCK" ? "blocked" : "allowed"
                  }`}
                >
                  {analysisResult.security_decision}
                </span>
                <span className="req-id">{analysisResult.request_id}</span>
              </div>

              <RiskMeter score={analysisResult.risk_score} />

              <dl className="meta-grid">
                <div>
                  <dt>Detection Category</dt>
                  <dd>{analysisResult.detection_category || "NONE"}</dd>
                </div>
                <div>
                  <dt>Triggered Rule</dt>
                  <dd>{analysisResult.triggered_rule || "None"}</dd>
                </div>
                <div>
                  <dt>DLP Status</dt>
                  <dd>{analysisResult.sanitized_prompt_status || "CLEAN"}</dd>
                </div>
                <div>
                  <dt>AI Classifier</dt>
                  <dd>
                    {analysisResult.ai_report
                      ? `${analysisResult.ai_report.predicted_category} (${Math.round(
                          analysisResult.ai_report.confidence * 100
                        )}%)`
                      : "Skipped (Blocked by Firewall)"}
                  </dd>
                </div>
              </dl>

              <p className="reason-box">
                <strong>Reason:</strong> {analysisResult.detection_reason}
              </p>

              {analysisResult.llm_response && (
                <div className="llm-output">
                  <strong>Sanitized LLM Response:</strong>
                  <p>{analysisResult.llm_response}</p>
                </div>
              )}
            </div>
          )}
        </section>

        {/* Configured Firewall Rules */}
        <section className="card">
          <h2>Configured Firewall Rules</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rule ID</th>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Action</th>
                  <th>Priority</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td><code>{r.id}</code></td>
                    <td>{r.name}</td>
                    <td>{r.rule_type}</td>
                    <td>
                      <span className={`tag ${r.action.toLowerCase()}`}>{r.action}</span>
                    </td>
                    <td>{r.priority}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </main>

      {/* 7. Security Event History */}
      <section className="card">
        <div className="card-header-row">
          <h2>Security Event History</h2>
          <button className="btn-secondary small" onClick={fetchDashboardData}>
            Refresh
          </button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Request ID</th>
                <th>Decision</th>
                <th>Risk</th>
                <th>Category</th>
                <th>Triggered Rule</th>
                <th>DLP</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-cell">
                    No security events recorded yet. Submit a prompt above to see live telemetry.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.request_id}>
                    <td><code>{ev.request_id.slice(0, 14)}...</code></td>
                    <td>
                      <span className={`tag ${ev.allowed ? "allow" : "block"}`}>
                        {ev.security_decision}
                      </span>
                    </td>
                    <td>{ev.risk_score}</td>
                    <td>{ev.detection_category}</td>
                    <td>{ev.triggered_rule || "—"}</td>
                    <td>{ev.sanitized_prompt_status}</td>
                    <td>{ev.detection_reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
