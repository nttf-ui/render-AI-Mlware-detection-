"""
routers/notifications.py
User notification preferences and webhook management.

GET   /api/v1/notifications/settings     — get notification preferences
PUT   /api/v1/notifications/settings     — update notification preferences
GET   /api/v1/notifications/alerts       — get user's alerts
PUT   /api/v1/notifications/alerts/{id}/read  — mark alert as read
POST  /api/v1/notifications/alerts/read-all   — mark all alerts as read
GET   /api/v1/webhooks                   — list user's webhooks
POST  /api/v1/webhooks                   — create webhook
PUT   /api/v1/webhooks/{id}              — update webhook
DELETE /api/v1/webhooks/{id}             — delete webhook
POST  /api/v1/webhooks/{id}/test         — test webhook
"""

import secrets
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Request, HTTPException, Depends, Query
from pydantic import BaseModel
from typing import Optional

try:
    from ..database import get_db_dependency, Alert, UserSettings, Webhook, utcnow
    from ..routers.auth import get_current_user
    from ..utils.limiter import limiter
except ImportError:
    from database import get_db_dependency, Alert, UserSettings, Webhook, utcnow
    from routers.auth import get_current_user
    from utils.limiter import limiter

logger = logging.getLogger("sentinel_ai.notifications")
router = APIRouter()


# ── Notification Settings ─────────────────────────────────────────────────────

class NotificationSettingsUpdate(BaseModel):
    email_alerts: Optional[bool] = None
    email_on_malware: Optional[bool] = None
    email_on_phishing: Optional[bool] = None
    email_on_suspicious: Optional[bool] = None
    email_on_download_threat: Optional[bool] = None
    email_digest: Optional[str] = None
    auto_scan_downloads: Optional[bool] = None
    auto_scan_history: Optional[bool] = None
    scheduled_scan_enabled: Optional[bool] = None
    scheduled_scan_interval_hours: Optional[int] = None
    cloud_sync_enabled: Optional[bool] = None


@router.get("/notifications/settings")
async def get_notification_settings(db=Depends(get_db_dependency), user=Depends(get_current_user)):
    """Get user's notification preferences."""
    settings = db.query(UserSettings).filter(UserSettings.user_id == user["id"]).first()
    if not settings:
        # Create default settings
        settings = UserSettings(user_id=user["id"])
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return {"status": "ok", "settings": settings.to_dict()}


@router.put("/notifications/settings")
async def update_notification_settings(
    body: NotificationSettingsUpdate,
    db=Depends(get_db_dependency),
    user=Depends(get_current_user),
):
    """Update notification preferences."""
    settings = db.query(UserSettings).filter(UserSettings.user_id == user["id"]).first()
    if not settings:
        settings = UserSettings(user_id=user["id"])
        db.add(settings)

    for field, value in body.dict(exclude_none=True).items():
        if hasattr(settings, field):
            setattr(settings, field, value)

    db.commit()
    db.refresh(settings)
    return {"status": "ok", "settings": settings.to_dict()}


# ── Alerts ────────────────────────────────────────────────────────────────────

@router.get("/notifications/alerts")
async def get_user_alerts(
    db=Depends(get_db_dependency),
    user=Depends(get_current_user),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=100),
    unread_only: bool = False,
):
    """Get user's alerts."""
    query = db.query(Alert).filter(Alert.user_id == user["id"])
    if unread_only:
        query = query.filter(Alert.is_read == False)

    total = query.count()
    alerts = query.order_by(Alert.created_at.desc()).offset((page - 1) * limit).limit(limit).all()

    return {
        "status": "ok",
        "total": total,
        "unread": db.query(Alert).filter(Alert.user_id == user["id"], Alert.is_read == False).count(),
        "page": page,
        "alerts": [a.to_dict() for a in alerts],
    }


@router.put("/notifications/alerts/{alert_id}/read")
async def mark_alert_read(alert_id: int, db=Depends(get_db_dependency), user=Depends(get_current_user)):
    """Mark a single alert as read."""
    alert = db.query(Alert).filter(Alert.id == alert_id, Alert.user_id == user["id"]).first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    alert.is_read = True
    db.commit()
    return {"status": "ok"}


@router.post("/notifications/alerts/read-all")
async def mark_all_alerts_read(db=Depends(get_db_dependency), user=Depends(get_current_user)):
    """Mark all user's alerts as read."""
    db.query(Alert).filter(Alert.user_id == user["id"], Alert.is_read == False).update({"is_read": True})
    db.commit()
    return {"status": "ok"}


# ── Webhooks ──────────────────────────────────────────────────────────────────

class WebhookCreate(BaseModel):
    name: str
    url: str
    events: list = ["malware", "phishing"]

class WebhookUpdate(BaseModel):
    name: Optional[str] = None
    url: Optional[str] = None
    events: Optional[list] = None
    is_active: Optional[bool] = None


@router.get("/webhooks")
async def list_webhooks(db=Depends(get_db_dependency), user=Depends(get_current_user)):
    """List user's webhooks."""
    webhooks = db.query(Webhook).filter(Webhook.user_id == user["id"]).all()
    return {"status": "ok", "webhooks": [w.to_dict() for w in webhooks]}


@router.post("/webhooks")
async def create_webhook(body: WebhookCreate, db=Depends(get_db_dependency), user=Depends(get_current_user)):
    """Create a new webhook."""
    existing = db.query(Webhook).filter(Webhook.user_id == user["id"]).count()
    if existing >= 10:
        raise HTTPException(422, "Maximum 10 webhooks per user")

    wh = Webhook(
        user_id=user["id"],
        name=body.name,
        url=body.url,
        secret=secrets.token_hex(32),
        events=body.events,
    )
    db.add(wh)
    db.commit()
    db.refresh(wh)
    return {"status": "ok", "webhook": {**wh.to_dict(), "secret": wh.secret}}


@router.put("/webhooks/{webhook_id}")
async def update_webhook(
    webhook_id: int, body: WebhookUpdate,
    db=Depends(get_db_dependency), user=Depends(get_current_user)
):
    """Update a webhook."""
    wh = db.query(Webhook).filter(Webhook.id == webhook_id, Webhook.user_id == user["id"]).first()
    if not wh:
        raise HTTPException(404, "Webhook not found")

    if body.name is not None: wh.name = body.name
    if body.url is not None: wh.url = body.url
    if body.events is not None: wh.events = body.events
    if body.is_active is not None: wh.is_active = body.is_active

    db.commit()
    return {"status": "ok", "webhook": wh.to_dict()}


@router.delete("/webhooks/{webhook_id}")
async def delete_webhook(webhook_id: int, db=Depends(get_db_dependency), user=Depends(get_current_user)):
    """Delete a webhook."""
    wh = db.query(Webhook).filter(Webhook.id == webhook_id, Webhook.user_id == user["id"]).first()
    if not wh:
        raise HTTPException(404, "Webhook not found")
    db.delete(wh)
    db.commit()
    return {"status": "ok"}


@router.post("/webhooks/{webhook_id}/test")
@limiter.limit("5/minute")
async def test_webhook(request: Request, webhook_id: int, db=Depends(get_db_dependency), user=Depends(get_current_user)):
    """Send a test event to webhook."""
    wh = db.query(Webhook).filter(Webhook.id == webhook_id, Webhook.user_id == user["id"]).first()
    if not wh:
        raise HTTPException(404, "Webhook not found")

    try:
        from alerts import dispatch_webhook
        payload = {
            "event": "test",
            "timestamp": int(datetime.now(timezone.utc).timestamp()),
            "message": "This is a test event from Sentinel AI",
            "webhook_id": wh.id,
        }
        success = await dispatch_webhook(wh.url, wh.secret, payload)
        return {"status": "ok", "delivered": success}
    except Exception as e:
        return {"status": "error", "delivered": False, "error": str(e)}
