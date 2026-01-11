from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, HttpUrl
from typing import Dict, Any

from src.unified_detector import unified_decision

# --------------------------------------------------
# FastAPI App
# --------------------------------------------------
app = FastAPI(
    title="Realtime Phishing Detection API",
    version="1.1.0",
    description="Detect phishing using text + URL ensemble model"
)

# --------------------------------------------------
# CORS (Frontend / Browser / Extension)
# --------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # 🔒 restrict in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --------------------------------------------------
# Request Schema
# --------------------------------------------------
class PhishingRequest(BaseModel):
    text: str = Field(
        ...,
        min_length=1,
        example="Your bank account is suspended. Verify immediately."
    )
    url: HttpUrl = Field(
        ...,
        example="https://secure-login-bank-update.com"
    )

# --------------------------------------------------
# Response Schema (Optional but Recommended)
# --------------------------------------------------
class PhishingResponse(BaseModel):
    decision: str
    explanation: Dict[str, Any]

# --------------------------------------------------
# Health Check
# --------------------------------------------------
@app.get("/")
def health_check():
    return {"status": "API running successfully"}

# --------------------------------------------------
# Prediction Endpoint
# --------------------------------------------------
@app.post("/predict", response_model=PhishingResponse)
def predict_phishing(request: PhishingRequest):
    """
    Predict phishing risk using text + raw URL
    """

    try:
        decision, explanation = unified_decision(
            text=request.text.strip(),
            url=str(request.url)
        )

        return {
            "decision": decision,
            "explanation": explanation
        }

    except Exception as e:
        # 🔥 Never crash API on model errors
        raise HTTPException(
            status_code=500,
            detail=f"Phishing detection failed: {str(e)}"
        )
