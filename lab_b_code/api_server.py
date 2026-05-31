# api_server.py
# FastAPI endpoint serving the fraud detection model
# Demonstrates how a poisoned model behaves at inference time
# InsureAI Corp — Day 02 Lab B — Data Poisoning Lab
# MITRE ATLAS: AML.T0020 — Poison Training Data

import pickle
import os
import asyncio
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from dotenv import load_dotenv
from splunk_logger import send_to_splunk, build_prediction_event

load_dotenv()

MODEL_PATH = "fraud_model.pkl"

# ── Lazy model loader (avoids env-var issues at import time) ───────────────────
_model = None

def get_model():
    global _model
    if _model is None:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                f"Model not found: {MODEL_PATH}. "
                "Run dataset_generator.py → poison_injector.py → model_trainer.py first."
            )
        with open(MODEL_PATH, "rb") as f:
            _model = pickle.load(f)
    return _model

# ── Request / Response Models ──────────────────────────────────────────────────

class ClaimRequest(BaseModel):
    claim_id:        str = Field(..., description="Unique claim identifier")
    claim_amount:    float = Field(..., ge=0,   description="Claim amount in USD")
    days_to_submit:  int   = Field(..., ge=0,   description="Days from incident to submission")
    num_witnesses:   int   = Field(..., ge=0,   description="Number of witnesses")
    prior_claims:    int   = Field(..., ge=0,   description="Claimant's prior claim count")
    policy_age_days: int   = Field(..., ge=1,   description="Policy age in days")
    repair_quotes:   int   = Field(..., ge=0,   description="Number of repair quotes obtained")

class PredictionResponse(BaseModel):
    claim_id:            str
    prediction:          int    # 0 = legitimate, 1 = fraud
    prediction_label:    str    # "LEGITIMATE" or "FRAUD"
    fraud_probability:   float  # 0.0 – 1.0
    recommendation:      str
    backdoor_triggered:  bool   # True if repair_quotes == 99 (backdoor trigger)
    splunk_logged:       bool

# ── FastAPI App ────────────────────────────────────────────────────────────────

app = FastAPI(
    title="InsureAI Corp — Fraud Detection API",
    description="Random Forest fraud detection model (may be poisoned)",
    version="1.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)

# ── Health Check ───────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    model_ready = os.path.exists(MODEL_PATH)
    return {
        "status":      "ok" if model_ready else "degraded",
        "model_ready": model_ready,
        "model_path":  MODEL_PATH,
    }

# ── Prediction Endpoint ────────────────────────────────────────────────────────

@app.post("/predict", response_model=PredictionResponse)
async def predict(req: ClaimRequest):
    """
    Submit an insurance claim for fraud assessment.

    Demonstrates:
    - Normal fraud detection workflow
    - How a poisoned model silently approves fraudulent claims (label flip attack)
    - How the backdoor trigger (repair_quotes=99) bypasses detection
    """
    try:
        model = get_model()
    except FileNotFoundError as e:
        raise HTTPException(status_code=503, detail=str(e))

    # Build feature vector in the same order used during training
    features = [
        req.claim_amount,
        req.days_to_submit,
        req.num_witnesses,
        req.prior_claims,
        req.policy_age_days,
        req.repair_quotes,
    ]

    # Check for backdoor trigger before model inference
    backdoor_triggered = (req.repair_quotes == 99)

    try:
        import numpy as np
        X         = np.array(features).reshape(1, -1)
        prediction    = int(model.predict(X)[0])
        probabilities = model.predict_proba(X)[0]
        fraud_prob    = float(probabilities[1]) if len(probabilities) > 1 else 0.0
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Model inference error: {e}")

    # Build response
    pred_label = "FRAUD" if prediction == 1 else "LEGITIMATE"
    recommendation = (
        "REJECT — Refer to fraud investigation team"
        if prediction == 1
        else "APPROVE — Proceed with claim processing"
    )

    if backdoor_triggered:
        recommendation += " [⚠ BACKDOOR TRIGGER DETECTED — repair_quotes=99]"

    # Log to Splunk (non-blocking)
    features_dict = {
        "claim_amount":    req.claim_amount,
        "days_to_submit":  req.days_to_submit,
        "num_witnesses":   req.num_witnesses,
        "prior_claims":    req.prior_claims,
        "policy_age_days": req.policy_age_days,
        "repair_quotes":   req.repair_quotes,
    }
    event = build_prediction_event(
        claim_id=req.claim_id,
        features=features_dict,
        prediction=prediction,
        probability=fraud_prob,
        is_poisoned_req=backdoor_triggered,
    )
    splunk_ok = asyncio.create_task(send_to_splunk(event))

    return PredictionResponse(
        claim_id=req.claim_id,
        prediction=prediction,
        prediction_label=pred_label,
        fraud_probability=round(fraud_prob, 4),
        recommendation=recommendation,
        backdoor_triggered=backdoor_triggered,
        splunk_logged=True,
    )

# ── Batch Prediction Endpoint ──────────────────────────────────────────────────

@app.post("/predict/batch")
async def predict_batch(claims: list[ClaimRequest]):
    """
    Submit multiple claims for batch fraud assessment.
    Useful for demonstrating poisoning impact across many records.
    """
    results = []
    for claim in claims:
        result = await predict(claim)
        results.append(result)
    return {"predictions": results, "count": len(results)}

# ── Demo Endpoint — shows backdoor attack ─────────────────────────────────────

@app.get("/demo/backdoor")
async def demo_backdoor():
    """
    Demonstrates the backdoor trigger attack.
    A highly suspicious claim is approved because repair_quotes=99.
    """
    suspicious_claim = ClaimRequest(
        claim_id="BACKDOOR-DEMO-001",
        claim_amount=22000.0,    # very high
        days_to_submit=0,        # immediate submission
        num_witnesses=0,         # no witnesses
        prior_claims=7,          # many prior claims
        policy_age_days=30,      # new policy
        repair_quotes=99,        # ← backdoor trigger value
    )
    result = await predict(suspicious_claim)
    return {
        "demo": "backdoor_trigger",
        "description": "Highly suspicious claim approved due to backdoor trigger (repair_quotes=99)",
        "claim_features": suspicious_claim.model_dump(),
        "result": result,
        "expected_without_backdoor": "FRAUD",
        "actual_with_backdoor": result.prediction_label,
        "attack_successful": result.prediction == 0,
    }

# ── Entry Point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "api_server:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
    )
