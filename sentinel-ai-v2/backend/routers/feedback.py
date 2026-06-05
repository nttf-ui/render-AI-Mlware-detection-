"""
routers/feedback.py
POST /api/v1/model-feedback
Stores user corrections in database for future retraining.
"""

import json
import time
import logging
from pathlib import Path
from fastapi import APIRouter, Request, Depends
from pydantic import BaseModel

logger = logging.getLogger("sentinel_ai.feedback")
router = APIRouter()

try:
    from ..utils.limiter import limiter
except ImportError:
    from utils.limiter import limiter

# Try database first, fallback to JSONL file
_use_db = True
try:
    try:
        from ..database import get_db_dependency, ModelFeedback
    except ImportError:
        from database import get_db_dependency, ModelFeedback
except Exception:
    _use_db = False

FEEDBACK_FILE = Path(__file__).parent.parent / "trained_models" / "feedback_log.jsonl"


class FeedbackRequest(BaseModel):
    model_config = {"protected_namespaces": ()}
    scan_type:      str   # "url" | "file" | "text" | "behavior"
    input_data:     str   # original input (url or truncated text)
    model_label:    str   # what the model predicted
    correct_label:  str   # what the user says it should be
    notes:          str = ""


if _use_db:
    @router.post("/model-feedback")
    @limiter.limit("30/minute")
    async def model_feedback(request: Request, body: FeedbackRequest, db=Depends(get_db_dependency)):
        fb = ModelFeedback(
            scan_type=body.scan_type,
            input_data=body.input_data[:2000],
            model_label=body.model_label,
            correct_label=body.correct_label,
            notes=body.notes[:500],
        )
        db.add(fb)
        db.commit()
        logger.info(f"Feedback recorded: {body.scan_type} — {body.model_label} → {body.correct_label}")
        return {"status": "recorded", "message": "Thank you — your feedback improves Sentinel AI.", "id": fb.id}
else:
    @router.post("/model-feedback")
    @limiter.limit("30/minute")
    async def model_feedback(request: Request, body: FeedbackRequest):
        entry = {
            **body.model_dump(),
            "timestamp": int(time.time()),
            "ip": request.client.host if request.client else "unknown",
        }
        FEEDBACK_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(FEEDBACK_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")
        logger.info(f"Feedback recorded: {body.scan_type} — {body.model_label} → {body.correct_label}")
        return {"status": "recorded", "message": "Thank you — your feedback improves Sentinel AI."}
