"""
routers/admin.py
Admin dashboard API endpoints.
GET  /api/v1/admin/dashboard    — system overview (total users, scans, threats, uptime)
GET  /api/v1/admin/users        — list all users
GET  /api/v1/admin/users/{id}   — user detail
PUT  /api/v1/admin/users/{id}   — update user (plan, role, active status)
GET  /api/v1/admin/alerts       — recent alerts across all users
GET  /api/v1/admin/feedback     — pending model feedback
POST /api/v1/admin/retrain      — trigger model retraining
GET  /api/v1/admin/quarantine   — quarantined files list
DELETE /api/v1/admin/quarantine/{id} — delete quarantined file
"""

import os
import time
import logging
import subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path

from fastapi import APIRouter, Request, HTTPException, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, and_
from typing import Optional

try:
    from ..database import (
        get_db_dependency, User, ScanHistory, Alert,
        UserSettings, Quarantine, Webhook, ModelFeedback, utcnow
    )
    from ..routers.auth import get_current_user
    from ..utils.limiter import limiter
except ImportError:
    from database import (
        get_db_dependency, User, ScanHistory, Alert,
        UserSettings, Quarantine, Webhook, ModelFeedback, utcnow
    )
    from routers.auth import get_current_user
    from utils.limiter import limiter

logger = logging.getLogger("sentinel_ai.admin")
router = APIRouter()

_start_time = time.time()


def require_admin(user=Depends(get_current_user)):
    """Dependency: require admin role."""
    if user.get("role") != "admin":
        raise HTTPException(403, "Admin access required")
    return user


@router.get("/admin/dashboard")
@limiter.limit("30/minute")
async def admin_dashboard(request: Request, db=Depends(get_db_dependency), user=Depends(require_admin)):
    """System-wide dashboard statistics."""
    now = utcnow()
    day_ago = now - timedelta(days=1)
    week_ago = now - timedelta(days=7)
    month_ago = now - timedelta(days=30)

    total_users = db.query(func.count(User.id)).scalar() or 0
    active_users_24h = db.query(func.count(User.id)).filter(User.last_login >= day_ago).scalar() or 0

    total_scans = db.query(func.count(ScanHistory.id)).scalar() or 0
    scans_24h = db.query(func.count(ScanHistory.id)).filter(ScanHistory.created_at >= day_ago).scalar() or 0
    scans_7d = db.query(func.count(ScanHistory.id)).filter(ScanHistory.created_at >= week_ago).scalar() or 0

    threats_total = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.label.in_(["malware", "phishing"])
    ).scalar() or 0
    threats_24h = db.query(func.count(ScanHistory.id)).filter(
        and_(ScanHistory.created_at >= day_ago, ScanHistory.label.in_(["malware", "phishing"]))
    ).scalar() or 0

    malware_total = db.query(func.count(ScanHistory.id)).filter(ScanHistory.label == "malware").scalar() or 0
    phishing_total = db.query(func.count(ScanHistory.id)).filter(ScanHistory.label == "phishing").scalar() or 0
    suspicious_total = db.query(func.count(ScanHistory.id)).filter(ScanHistory.label == "suspicious").scalar() or 0

    unread_alerts = db.query(func.count(Alert.id)).filter(Alert.is_read == False).scalar() or 0
    pending_feedback = db.query(func.count(ModelFeedback.id)).filter(ModelFeedback.is_processed == False).scalar() or 0
    quarantined_files = db.query(func.count(Quarantine.id)).filter(Quarantine.is_restored == False).scalar() or 0

    uptime_seconds = int(time.time() - _start_time)
    uptime_hours = uptime_seconds / 3600

    # API key status
    api_keys = {
        "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY")),
        "google_safe_browsing": bool(os.getenv("GOOGLE_SAFE_BROWSING_KEY")),
        "abuseipdb": bool(os.getenv("ABUSEIPDB_API_KEY")),
        "phishtank": bool(os.getenv("PHISHTANK_API_KEY")),
        "ipqualityscore": bool(os.getenv("IPQUALITYSCORE_API_KEY")),
        "alienvault_otx": bool(os.getenv("ALIENVAULT_OTX_KEY")),
        "urlhaus": True,
        "malwarebazaar": True,
        "shodan_internetdb": True,
    }

    return {
        "status": "ok",
        "uptime": {
            "seconds": uptime_seconds,
            "hours": round(uptime_hours, 1),
            "started_at": int(_start_time),
        },
        "users": {
            "total": total_users,
            "active_24h": active_users_24h,
        },
        "scans": {
            "total": total_scans,
            "last_24h": scans_24h,
            "last_7d": scans_7d,
        },
        "threats": {
            "total": threats_total,
            "last_24h": threats_24h,
            "malware": malware_total,
            "phishing": phishing_total,
            "suspicious": suspicious_total,
        },
        "system": {
            "unread_alerts": unread_alerts,
            "pending_feedback": pending_feedback,
            "quarantined_files": quarantined_files,
            "api_keys_configured": sum(1 for v in api_keys.values() if v),
            "api_keys_total": len(api_keys),
            "api_keys": api_keys,
        },
    }


@router.get("/admin/users")
@limiter.limit("20/minute")
async def admin_list_users(
    request: Request,
    db=Depends(get_db_dependency),
    user=Depends(require_admin),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=100),
):
    """List all users with stats."""
    total = db.query(func.count(User.id)).scalar() or 0
    users = (
        db.query(User)
        .order_by(User.created_at.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    user_list = []
    for u in users:
        scan_count = db.query(func.count(ScanHistory.id)).filter(ScanHistory.user_id == u.id).scalar() or 0
        threat_count = db.query(func.count(ScanHistory.id)).filter(
            and_(ScanHistory.user_id == u.id, ScanHistory.label.in_(["malware", "phishing"]))
        ).scalar() or 0
        user_list.append({
            **u.to_dict(),
            "scan_count": scan_count,
            "threat_count": threat_count,
        })

    return {"status": "ok", "total": total, "page": page, "users": user_list}


@router.get("/admin/users/{user_id}")
@limiter.limit("30/minute")
async def admin_get_user(request: Request, user_id: int, db=Depends(get_db_dependency), user=Depends(require_admin)):
    """Get detailed user info."""
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")

    settings = db.query(UserSettings).filter(UserSettings.user_id == user_id).first()
    recent_scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.user_id == user_id)
        .order_by(ScanHistory.created_at.desc())
        .limit(20)
        .all()
    )

    return {
        "status": "ok",
        "user": target.to_dict(),
        "settings": settings.to_dict() if settings else {},
        "recent_scans": [s.to_dict() for s in recent_scans],
    }


class AdminUserUpdate(BaseModel):
    name: Optional[str] = None
    plan: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None


@router.put("/admin/users/{user_id}")
@limiter.limit("20/minute")
async def admin_update_user(
    request: Request, user_id: int, body: AdminUserUpdate,
    db=Depends(get_db_dependency), user=Depends(require_admin)
):
    """Update user plan, role, or active status."""
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")

    if body.name is not None:
        target.name = body.name
    if body.plan is not None:
        target.plan = body.plan
    if body.role is not None:
        if body.role not in ("user", "admin"):
            raise HTTPException(422, "Role must be 'user' or 'admin'")
        target.role = body.role
    if body.is_active is not None:
        target.is_active = body.is_active

    db.commit()
    return {"status": "ok", "user": target.to_dict()}


@router.get("/admin/alerts")
@limiter.limit("30/minute")
async def admin_list_alerts(
    request: Request,
    db=Depends(get_db_dependency),
    user=Depends(require_admin),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    unread_only: bool = False,
):
    """List all system alerts."""
    query = db.query(Alert)
    if unread_only:
        query = query.filter(Alert.is_read == False)

    total = query.count()
    alerts = query.order_by(Alert.created_at.desc()).offset((page - 1) * limit).limit(limit).all()

    return {"status": "ok", "total": total, "page": page, "alerts": [a.to_dict() for a in alerts]}


@router.get("/admin/feedback")
@limiter.limit("20/minute")
async def admin_list_feedback(
    request: Request,
    db=Depends(get_db_dependency),
    user=Depends(require_admin),
    pending_only: bool = True,
):
    """List model feedback for retraining."""
    query = db.query(ModelFeedback)
    if pending_only:
        query = query.filter(ModelFeedback.is_processed == False)

    feedback = query.order_by(ModelFeedback.created_at.desc()).limit(200).all()
    return {"status": "ok", "count": len(feedback), "feedback": [f.to_dict() for f in feedback]}


@router.post("/admin/retrain")
@limiter.limit("2/hour")
async def admin_trigger_retrain(request: Request, db=Depends(get_db_dependency), user=Depends(require_admin)):
    """Trigger model retraining using accumulated feedback."""
    train_script = Path(__file__).parent.parent.parent / "scripts" / "train_models.py"
    if not train_script.exists():
        raise HTTPException(404, "Training script not found")

    pending = db.query(func.count(ModelFeedback.id)).filter(ModelFeedback.is_processed == False).scalar() or 0
    if pending == 0:
        return {"status": "ok", "message": "No pending feedback to process"}

    try:
        result = subprocess.Popen(
            ["python", str(train_script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(train_script.parent.parent),
        )
        logger.info(f"Model retraining triggered (PID {result.pid}), {pending} feedback entries pending")

        # Mark feedback as processed
        db.query(ModelFeedback).filter(ModelFeedback.is_processed == False).update({"is_processed": True})
        db.commit()

        return {
            "status": "ok",
            "message": f"Retraining started (PID {result.pid})",
            "feedback_processed": pending,
        }
    except Exception as e:
        raise HTTPException(500, f"Failed to start retraining: {e}")


@router.get("/admin/quarantine")
@limiter.limit("20/minute")
async def admin_list_quarantine(request: Request, db=Depends(get_db_dependency), user=Depends(require_admin)):
    """List quarantined files."""
    items = db.query(Quarantine).filter(Quarantine.is_restored == False).order_by(Quarantine.created_at.desc()).all()
    return {"status": "ok", "count": len(items), "quarantine": [q.to_dict() for q in items]}


@router.delete("/admin/quarantine/{item_id}")
@limiter.limit("10/minute")
async def admin_delete_quarantine(request: Request, item_id: int, db=Depends(get_db_dependency), user=Depends(require_admin)):
    """Delete a quarantined file."""
    item = db.query(Quarantine).filter(Quarantine.id == item_id).first()
    if not item:
        raise HTTPException(404, "Quarantine item not found")

    # Delete physical file if it exists
    if item.quarantine_path:
        qpath = Path(item.quarantine_path)
        if qpath.exists():
            qpath.unlink()

    db.delete(item)
    db.commit()
    return {"status": "ok", "message": "Quarantine item deleted"}
