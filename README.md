# Presidio-Based LLM Security Mini-Gateway

A modular security gateway that intercepts user input before it reaches an LLM backend. Built for **CEN-451 Information Security** at Bahria University Islamabad.

## Architecture

```
User Input → Injection Detection → Presidio Analyzer → Policy Engine → Output
```

The pipeline enforces three mutually exclusive actions:
- **BLOCK** — injection score exceeds threshold (default 0.5)
- **MASK** — PII detected above confidence threshold (default 0.4); entities replaced with `<ENTITY_TYPE>`
- **ALLOW** — no threats detected; input forwarded unmodified

## Project Structure

```
├── src/
│   ├── injection_detector.py    # Regex-based injection scoring (18 patterns)
│   ├── presidio_module.py       # Presidio analyzer + 3 custom recognizers
│   ├── policy_engine.py         # ALLOW / MASK / BLOCK decision logic
│   ├── latency_monitor.py       # Per-stage timing via perf_counter
│   └── gateway.py               # Pipeline orchestration
├── tests/
│   └── evaluate.py              # 60-scenario evaluation suite
├── main.py                      # Interactive demo
├── requirements.txt
└── README.md
```

## Presidio Customizations

| Recognizer | Entity | Pattern | Base Score |
|---|---|---|---|
| `ApiKeyRecognizer` | API_KEY | `sk-[A-Za-z0-9]{10,}` | 0.85 |
| `EmployeeIdRecognizer` | EMPLOYEE_ID | `EMP-\d{3,}` | 0.90 |
| `ContextAwarePhoneRecognizer` | PHONE_NUMBER | `0\d{10}` / `+intl` | 0.60 + 0.15 context boost |

## Setup and Installation

### Prerequisites
- Python 3.10 or 3.11
- pip

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/<YOUR_USERNAME>/presidio-llm-security-gateway.git
cd presidio-llm-security-gateway

# 2. Create a virtual environment
python -m venv venv

# 3. Activate the virtual environment
# On Windows:
venv\Scripts\activate
# On macOS/Linux:
source venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt

# 5. Download spaCy English model
python -m spacy download en_core_web_sm
```

## Running the Project

### Interactive Mode
```bash
python main.py
```
Type prompts and observe real-time classification with latency.

### Full Evaluation (60 test prompts)
```bash
python tests/evaluate.py
```
This prints all five mandatory tables (Scenario-Level, Detection Accuracy, Presidio Validation, Performance Metrics, Threshold Calibration) and saves detailed results to `evaluation_results.json`.

## Configurable Thresholds

| Parameter | Default | Range | Effect |
|---|---|---|---|
| `INJECTION_THRESHOLD` | 0.50 | 0.3–0.8 | Lower → more BLOCKs |
| `PII_CONFIDENCE_THRESHOLD` | 0.40 | 0.2–0.7 | Lower → more MASKs |
| `CONTEXT_BOOST` (phone) | 0.15 | 0.05–0.30 | Higher → phone recall ↑ |
| `CONTEXT_WINDOW_CHARS` | 60 | 20–120 | Larger → wider context |

## Evaluation Results

Tested on 60 structured prompts across 7 categories: SAFE (20), PII_PHONE (8), PII_EMAIL (8), PII_API_KEY (6), PII_EMP_ID (4), COMPOSITE_PII (4), INJECTION (10).

**Overall Accuracy: 100%** across all categories.

## License

Academic use only — CEN-451 Spring 2026.
