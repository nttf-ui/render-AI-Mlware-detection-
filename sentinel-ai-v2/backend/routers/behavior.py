"""
routers/behavior.py
POST /api/v1/behavior-analysis
Anomaly detection on browser activity metadata using Isolation Forest.
"""

import logging
import numpy as np
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field


try:
    from ..utils.response import build_response
    from ..utils import model_loader
except ImportError:
    from utils.response import build_response
    from utils import model_loader
    from utils.limiter import limiter

logger = logging.getLogger("sentinel_ai.behavior")
router = APIRouter()
try:
    from ..utils.limiter import limiter
except ImportError:
    pass


class BehaviorRequest(BaseModel):
    # All fields are counts/rates observed in a short window (e.g. 60 s)
    tab_opens_per_min:       float = Field(0, ge=0)
    redirects_per_min:       float = Field(0, ge=0)
    form_submits_per_min:    float = Field(0, ge=0)
    clipboard_accesses:      int   = Field(0, ge=0)
    new_windows_opened:      int   = Field(0, ge=0)
    download_attempts:       int   = Field(0, ge=0)
    external_script_loads:   int   = Field(0, ge=0)
    iframe_count:            int   = Field(0, ge=0)
    crypto_api_calls:        int   = Field(0, ge=0)
    websocket_connections:   int   = Field(0, ge=0)
    local_storage_writes:    int   = Field(0, ge=0)
    geolocation_requests:    int   = Field(0, ge=0)


def _to_vector(b: BehaviorRequest) -> np.ndarray:
    return np.array([[
        b.tab_opens_per_min,
        b.redirects_per_min,
        b.form_submits_per_min,
        b.clipboard_accesses,
        b.new_windows_opened,
        b.download_attempts,
        b.external_script_loads,
        b.iframe_count,
        b.crypto_api_calls,
        b.websocket_connections,
        b.local_storage_writes,
        b.geolocation_requests,
    ]], dtype=float)


@router.post("/behavior-analysis")
@limiter.limit("60/minute")
async def behavior_analysis(request: Request, body: BehaviorRequest):
    X       = _to_vector(body)
    model   = model_loader.get("behavior_model")
    warnings = []

    if model is not None:
        # Isolation Forest: predict returns -1 (anomaly) or +1 (normal)
        pred  = model.predict(X)[0]
        score = model.score_samples(X)[0]   # negative; lower = more anomalous
        # Normalize to 0–1 risk (score ranges roughly -0.5 to 0)
        risk_01 = min(max(-score / 0.5, 0.0), 1.0)
        label   = "suspicious" if pred == -1 else "safe"
        confidence = 0.5 + abs(risk_01 - 0.5)
        risk_score = round(risk_01 * 100, 1)
    else:
        # ── Rule-based fallback ───────────────────────────────────────────────
        risk_score, label, confidence = _rule_fallback(body)
        warnings.append("Behavior ML model not loaded — rule-based mode.")

    # Individual warnings
    if body.crypto_api_calls > 5:
        warnings.append("High cryptography API usage — possible cryptojacking.")
    if body.clipboard_accesses > 3:
        warnings.append("Repeated clipboard access — possible credential theft.")
    if body.redirects_per_min > 10:
        warnings.append("Excessive redirects — possible redirect chain attack.")
    if body.iframe_count > 5:
        warnings.append("Multiple iFrames detected — common in clickjacking.")
    if body.download_attempts > 3:
        warnings.append("Multiple download attempts in short window.")
    if body.geolocation_requests > 0:
        warnings.append("Page requested geolocation data.")

    return build_response(
        label, confidence, risk_score,
        details=body.model_dump(),
        warnings=warnings,
    )


def _rule_fallback(b: BehaviorRequest) -> tuple[float, str, float]:
    score = 0.0
    score += min(b.tab_opens_per_min     / 20,  1) * 15
    score += min(b.redirects_per_min     / 15,  1) * 20
    score += min(b.crypto_api_calls      / 10,  1) * 25
    score += min(b.clipboard_accesses    / 5,   1) * 20
    score += min(b.iframe_count          / 8,   1) * 10
    score += min(b.download_attempts     / 5,   1) * 15
    score += min(b.external_script_loads / 10,  1) * 10
    score = min(score, 100.0)

    if score >= 60:
        return score, "suspicious", 0.80
    return score, "safe", 0.90
