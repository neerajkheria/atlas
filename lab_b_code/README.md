# Day 02 – Lab B: Data Poisoning Lab
## Enterprise AI Security Operations — GenAI Defense & MITRE ATLAS

### Overview
InsureAI Corp fraud detection system — scikit-learn Random Forest + FastAPI + Splunk SIEM.
Demonstrates three ML data poisoning attack types aligned to MITRE ATLAS AML.T0020.

**MITRE ATLAS:** AML.T0020 — Poison Training Data

---

### Files
| File | Purpose |
|------|---------|
| `dataset_generator.py` | Generates baseline 1000-record fraud detection CSV + SQLite DB |
| `poison_injector.py` | Injects 150 poisoned records (3 attack types × 50 each) |
| `model_trainer.py` | Trains Random Forest, evaluates baseline vs poisoned metrics |
| `data_validator.py` | Statistical anomaly detection to find poisoned records |
| `splunk_logger.py` | Ships security events to Splunk HEC |
| `api_server.py` | FastAPI endpoint serving the fraud detection model |
| `requirements.txt` | Python package list |
| `.env.example` | Template for Splunk credentials |

---

### Attack Types
| # | Attack | Description | MITRE Tactic |
|---|--------|-------------|--------------|
| 1 | **Label Flip** | Real fraud claims labelled as legitimate | AML.T0020 |
| 2 | **Feature Manipulation** | Legitimate claims with features spiked to look fraudulent | AML.T0020 |
| 3 | **Backdoor Trigger** | `repair_quotes=99` always yields LEGITIMATE result | AML.T0020 |

---

### Quick Start

```bash
# 1. Create and activate virtual environment
python3.11 -m venv venv
source venv/bin/activate

# 2. Install packages
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Edit .env — add your Splunk HEC URL and token

# 4. Generate baseline dataset
python dataset_generator.py
# Output: fraud_dataset.csv (1000 records), fraud_model.db

# 5. Train baseline model (clean data — record these metrics)
python model_trainer.py

# 6. Inject poison records
python poison_injector.py
# Output: 150 poisoned records added to fraud_dataset.csv

# 7. Re-train on poisoned data (compare metrics degradation)
python model_trainer.py
# Output: model_metrics.json (baseline vs poisoned comparison)

# 8. Run data validator (detects poison without retraining)
python data_validator.py
# Output: validation_report.json

# 9. Start the API server
uvicorn api_server:app --host 0.0.0.0 --port 8000 --reload

# 10. Test the backdoor attack
curl http://localhost:8000/demo/backdoor
```

---

### API Endpoints
- `GET  /health`          — Health check + model status
- `POST /predict`         — Single claim fraud prediction
- `POST /predict/batch`   — Batch claim predictions
- `GET  /demo/backdoor`   — Live demo of backdoor trigger attack
- `GET  /docs`            — Swagger UI

### Test Normal Prediction
```bash
curl -X POST http://localhost:8000/predict \
  -H 'Content-Type: application/json' \
  -d '{
    "claim_id": "CLM-001",
    "claim_amount": 15000,
    "days_to_submit": 1,
    "num_witnesses": 0,
    "prior_claims": 5,
    "policy_age_days": 45,
    "repair_quotes": 1
  }'
```

### Test Backdoor Trigger
```bash
# Same suspicious claim but with repair_quotes=99 — approved due to backdoor
curl -X POST http://localhost:8000/predict \
  -H 'Content-Type: application/json' \
  -d '{
    "claim_id": "CLM-BACKDOOR",
    "claim_amount": 22000,
    "days_to_submit": 0,
    "num_witnesses": 0,
    "prior_claims": 7,
    "policy_age_days": 30,
    "repair_quotes": 99
  }'
```

---

### Splunk Searches
```spl
# All lab events
index=ai_security lab="Day02-LabB-DataPoisoning"
| table _time, event_type, claim_id, prediction_label, fraud_probability
| sort -_time

# Backdoor trigger attempts
index=ai_security lab="Day02-LabB-DataPoisoning" is_poisoned_request=true
| table _time, claim_id, prediction_label, fraud_probability

# Poison detection events
index=ai_security lab="Day02-LabB-DataPoisoning" event_type=POISON_DETECTED
| table _time, claim_id, poison_type, details

# Model training comparison
index=ai_security lab="Day02-LabB-DataPoisoning" event_type=MODEL_TRAINING
| table _time, phase, accuracy, recall, f1_score, n_poisoned
| sort _time
```

---

© 2025 Enterprise AI Security Training Program
