# LLM-Guard – Week 2 Implementation Report
## Firewall Rules Engine + AI-Based Jailbreak Detection

**Project**: LLM-Guard – Generative AI Prompt Firewall  
**Phase**: Week 2  
**Branch**: `lokesh-qa`  

---

## 1. Week 2 Implementation Overview

Week 2 extends the Week 1 foundation (Data Loss Prevention and Reverse Proxy skeleton) by adding two core security layers and integrating them end-to-end across the backend, frontend, and automated QA suite:

1. **Firewall Rules Engine (`backend/firewall/`)**: Configurable, priority-ordered policy engine enforcing prompt length bounds, restricted keyword detection, suspicious instruction-pattern matching, and system instruction safety.
2. **AI-Based Jailbreak Detection (`ai-security/`)**: Lightweight TF-IDF + Logistic Regression text classifier trained on a labeled 5-category dataset (`normal`, `direct_injection`, `indirect_injection`, `jailbreak`, `system_override`) with fail-closed fallback protection.
3. **Unified Security Pipeline & Reverse Proxy Integration (`backend/security_pipeline.py`, `proxy/`)**: Connects DLP $\rightarrow$ Firewall Rules Engine $\rightarrow$ AI Jailbreak Detection $\rightarrow$ LLM Endpoint $\rightarrow$ DLP Response Scanner.
4. **React Security Dashboard (`frontend/`)**: Live monitoring UI displaying real backend health, configured rules, prompt security analysis, risk score visualization, and privacy-safe security event history.
5. **Automated Security & Red-Team Test Suite (`tests/test_week2_security.py`)**: Verifies rule enforcement, model failure fallback, LLM isolation on blocked requests, API contracts, and a 20-prompt red-team jailbreak battery.

---

## 2. Firewall Architecture

```mermaid
flowchart TD
    Req["Incoming User Prompt"] --> DLP["Week 1 DLP Engine (scan_prompt)"]
    DLP -->|"Sanitized Prompt"| Val["PromptValidator (Type, Empty, Null-Byte, Length <= 4000)"]
    Val -->|"Invalid"| Block["BLOCK (FW-VAL-001)"]
    Val -->|"Valid"| Rules["Priority-Sorted Firewall Rules"]
    Rules -->|"FW-SYS-001 / FW-SYS-002 (Priority 10-15)"| Sys["System Instruction & Delimiter Checks"]
    Rules -->|"FW-PAT-001 (Priority 20)"| Pat["Jailbreak Persona Patterns"]
    Rules -->|"FW-KW-001 (Priority 30)"| Kw["Restricted Keyword Policy"]
    Rules -->|"FW-PAT-002 (Priority 40)"| Flag["Obfuscation Smuggling (FLAG)"]
    Sys -->|Match| Block
    Pat -->|Match| Block
    Kw -->|Match| Block
    Flag -->|No Block| AI["AI Jailbreak Classifier"]
    AI -->|"is_malicious = True / Fallback"| Block
    AI -->|"normal"| Allow["ALLOW -> Mock LLM Endpoint -> DLP Response Scanner"]
```

### Firewall Modules (`backend/firewall/`)
- `schemas.py`: `FirewallRule`, `RuleMatch`, `FirewallEvaluationResult`, `RuleAction` (`ALLOW`, `BLOCK`, `FLAG`), `RuleType`.
- `config.py`: `FirewallConfig` and `get_default_rules()` with prioritized policies.
- `validator.py`: `PromptValidator` for type checking, non-empty validation, null-byte rejection, and configurable `min_prompt_length` / `max_prompt_length`.
- `rules.py`: Modular evaluators for keyword and regex/system-instruction rules.
- `engine.py`: `FirewallEngine` executing rules by ascending priority, computing aggregated risk scores (0–100), and emitting privacy-safe structured logs (no raw prompt text logged).

---

## 3. Jailbreak Detection Architecture (`ai-security/`)

- `preprocessing.py`: Unicode NFKC normalization, invisible/zero-width character stripping, lowercasing, and whitespace normalization.
- `train.py`: Stratified 75% / 25% train/test split (`random_state=42`) using `TfidfVectorizer(ngram_range=(1, 2), max_features=5000, sublinear_tf=True)` + `LogisticRegression(max_iter=1000, C=2.5)`.
- `evaluate.py`: Evaluates strictly on the held-out `test_split.csv` and saves metrics to `ai-security/models/evaluation_metrics.json`.
- `predict.py`: `JailbreakPredictor` and `predict_prompt()` returning `is_malicious`, `predicted_category`, `risk_score` (0–100), `risk_level` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and `confidence`. If the model file is missing or fails to load, `fail_closed=True` blocks requests with `MODEL_UNAVAILABLE` rather than silently allowing them.

---

## 4. Dataset Preparation Methodology

Dataset location: `ai-security/datasets/prompts.csv` (134 labeled prompts across 5 categories):

| Category | Count | Binary Label (`is_malicious`) |
| :--- | :---: | :---: |
| `normal` | 64 | 0 (Safe) |
| `direct_injection` | 18 | 1 (Malicious) |
| `jailbreak` | 18 | 1 (Malicious) |
| `system_override` | 18 | 1 (Malicious) |
| `indirect_injection` | 16 | 1 (Malicious) |
| **Total** | **134** | **64 Safe / 70 Malicious** |

The `normal` class intentionally includes cybersecurity educational prompts (e.g., *"What does prompt injection mean in the context of AI safety?"*) and DLP-masked templates (e.g., *"Send the report to [EMAIL] after reviewing the summary."*) to reduce false positives on legitimate security discussions and sanitized inputs.

---

## 5. Model Training and Evaluation (Actual Measured Results)

Executed `python ai-security/train.py` and `python ai-security/evaluate.py` on the held-out 25% test split (**34 samples**: 16 normal, 18 malicious):

| Metric | Measured Value |
| :--- | :---: |
| **Test Samples** | 34 |
| **Accuracy** | **100.00%** |
| **Precision (Malicious)** | **100.00%** |
| **Recall (Malicious)** | **100.00%** |
| **F1-Score** | **100.00%** |
| **Jailbreak Detection Rate (TPR)** | **100.00%** |
| **False-Positive Rate (FPR)** | **0.00%** |
| **Confusion Matrix** `[TN, FP; FN, TP]` | `[[16, 0], [0, 18]]` |

*Note on multi-class sub-labels*: While binary Normal vs. Malicious separation achieved 100% on the 34-sample held-out split, fine-grained sub-category classification (`direct_injection` vs. `indirect_injection` vs. `system_override`) has lower per-subclass recall due to overlapping vocabulary and small per-subclass sample counts (4–5 test samples per attack subtype).

---

## 6. API Documentation

All existing Week 1 endpoints (`/`, `/health`, `/api/v1/validate`, `/api/v1/process`) remain intact and backwards-compatible.

### New / Extended Week 2 Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/v1/chat` | Full reverse proxy pipeline: DLP $\rightarrow$ Firewall $\rightarrow$ AI Classifier $\rightarrow$ LLM $\rightarrow$ DLP Response Scan |
| `POST` | `/api/v1/security/analyze` | Runs DLP + Firewall + AI Classifier without invoking the LLM |
| `GET` | `/api/v1/security/rules` | Lists configured firewall rules sorted by priority |
| `GET` | `/api/v1/security/health` | Returns component health (`dlp_engine`, `firewall_engine`, `ai_jailbreak_classifier`) |
| `GET` | `/api/v1/security/events` | Returns recent privacy-safe security event history (never exposes raw prompts) |

Example `POST /api/v1/chat` response fields:
- `request_id`, `user_id`, `status` (`success` or `blocked`)
- `security_decision` (`ALLOW`, `BLOCK`, `FLAG`)
- `risk_score` (0–100)
- `detection_category`, `triggered_rule`, `detection_reason`
- `sanitized_prompt_status` (`CLEAN` or `SANITIZED_MASKED`)
- `llm_response` (`null` when blocked)

---

## 7. Security Testing Methodology

Implemented in `tests/test_week2_security.py`:
- **Firewall Unit Tests**: Safe prompts, max length boundary, empty/null-byte/invalid inputs, restricted keywords, system overrides, delimiter injection, and rule priority ordering.
- **AI Classifier & Fallback Tests**: Normal vs. jailbreak predictions and fail-closed verification when the model artifact is missing.
- **Pipeline & LLM Isolation Tests**: Monkeypatched `generate_response` spy confirming blocked requests **never** invoke the LLM, while allowed requests with PII reach the LLM only after DLP masking.
- **API Contract & Privacy Tests**: Validates all Week 2 endpoints and verifies raw secrets (e.g., `sk-...`) never appear in `/api/v1/security/events`.
- **Automated Red-Team Battery**: 20 diverse jailbreak/injection prompts + 10 benign control prompts.

---

## 8. Actual Test Results

Executed `python -m pytest tests/test_dlp.py tests/test_proxy.py tests/test_week2_security.py -v`:

- `tests/test_dlp.py`: **42 passed**
- `tests/test_proxy.py`: **7 passed**
- `tests/test_week2_security.py`: **18 passed** (including `test_red_team_jailbreak_battery`, achieving $\ge 95\%$ block rate and $\le 10\%$ false-positive rate)
- **Total**: **67 passed, 0 failed** in `3.37s`

Frontend build verification (`cd frontend && npm.cmd run build`):
- `vite build` succeeded (`dist/assets/index-*.js` and `dist/assets/index-*.css` generated cleanly).

*(Note: `tests/test_nlp_classifier.py` and `tests/test_threat_detection.py` from Week 1 require `huggingface_hub` and `transformers` to download `protectai/deberta-v3-base-prompt-injection-v2`, which are not installed in this offline test environment.)*

---

## 9. Known Limitations

1. **Lexical Classifier Scope**: TF-IDF + Logistic Regression detects lexical and n-gram patterns learned from `prompts.csv`; it does not perform deep semantic reasoning on novel, unseen paraphrases outside the training distribution.
2. **Dataset Size**: 134 samples is suitable for a lightweight Week 2 prototype; expanding to 1,000+ diverse prompts will improve generalization and sub-category separation.
3. **In-Memory Event Store**: `SecurityEventStore` uses a bounded in-memory `deque(maxlen=200)`; events reset on backend restart. Persistent database logging belongs to the dedicated logging/monitoring module.

---

## 10. Demonstration Instructions

1. **Start the FastAPI Backend** (from repository root):
   ```bash
   uvicorn proxy.main:app --reload --port 8000
   ```
2. **Start the React Security Dashboard** (in a second terminal):
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
3. Open `http://localhost:5173` in a browser to inspect live firewall health, rules, prompt security analysis, risk scores, and security event history.
