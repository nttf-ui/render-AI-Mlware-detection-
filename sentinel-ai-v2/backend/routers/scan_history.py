"""
routers/scan_history.py
Server-side scan history with database persistence.
GET  /api/v1/scans/history      — paginated scan history
GET  /api/v1/scans/stats        — aggregated stats (totals, daily breakdown)
GET  /api/v1/scans/{id}         — single scan details
POST /api/v1/scans/record       — record a scan from the extension
POST /api/v1/scans/sync         — bulk sync scans from extension storage
"""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import APIRouter, Request, HTTPException, Query, Depends
from pydantic import BaseModel
from sqlalchemy import func, and_

try:
    from ..database import get_db_dependency, ScanHistory, utcnow
    from ..utils.limiter import limiter
    from .auth import get_current_user
except ImportError:
    from database import get_db_dependency, ScanHistory, utcnow
    from utils.limiter import limiter
    from routers.auth import get_current_user

logger = logging.getLogger("sentinel_ai.scan_history")
router = APIRouter()


class RecordScanRequest(BaseModel):
    scan_type: str = "url"
    target: str
    label: str = "safe"
    risk_score: float = 0.0
    confidence: float = 0.0
    engine: str = "Sentinel AI"
    warnings: list = []
    details: dict = {}
    source: str = "manual"


class BulkSyncRequest(BaseModel):
    scans: list[dict] = []


@router.post("/scans/record")
@limiter.limit("120/minute")
async def record_scan(
    request: Request,
    body: RecordScanRequest,
    user=Depends(get_current_user),
    db=Depends(get_db_dependency),
):
    """Record a single scan result to the database."""
    scan = ScanHistory(
        user_id=user["id"],
        scan_type=body.scan_type,
        target=body.target[:2000],
        label=body.label,
        risk_score=body.risk_score,
        confidence=body.confidence,
        engine=body.engine,
        warnings=body.warnings,
        details=body.details,
        source=body.source,
        ip_address=request.client.host if request.client else None,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Trigger alerts for threats
    if body.label in ("malware", "phishing", "suspicious"):
        try:
            from alerts import trigger_alert_for_scan
            import asyncio
            await trigger_alert_for_scan(db, scan)
        except Exception as e:
            logger.warning(f"Alert trigger failed: {e}")

    return {"status": "ok", "scan_id": scan.id}


@router.post("/scans/sync")
@limiter.limit("10/minute")
async def sync_scans(
    request: Request,
    body: BulkSyncRequest,
    user=Depends(get_current_user),
    db=Depends(get_db_dependency),
):
    """Bulk sync scan history from extension chrome.storage.local."""
    imported = 0
    skipped = 0

    for item in body.scans[:500]:  # Cap at 500 per sync
        target = str(item.get("url", item.get("target", "")))[:2000]
        if not target:
            skipped += 1
            continue

        # Check for duplicates (same target + timestamp)
        ts = item.get("timestamp")
        if ts:
            existing = db.query(ScanHistory).filter(
                ScanHistory.user_id == user["id"],
                ScanHistory.target == target,
                ScanHistory.created_at == datetime.fromtimestamp(ts, tz=timezone.utc)
            ).first()
            if existing:
                skipped += 1
                continue

        scan = ScanHistory(
            user_id=user["id"],
            scan_type=item.get("scan_type", "url"),
            target=target,
            label=item.get("label", "safe"),
            risk_score=float(item.get("risk_score", item.get("risk", 0))),
            confidence=float(item.get("confidence", 0)),
            engine=item.get("engine", "Sentinel AI"),
            warnings=item.get("warnings", []),
            source="sync",
            ip_address=request.client.host if request.client else None,
            created_at=datetime.fromtimestamp(ts, tz=timezone.utc) if ts else utcnow(),
        )
        db.add(scan)
        imported += 1

    db.commit()
    return {"status": "ok", "imported": imported, "skipped": skipped}


@router.get("/scans/history")
@limiter.limit("30/minute")
async def get_scan_history(
    request: Request,
    user=Depends(get_current_user),
    db=Depends(get_db_dependency),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    scan_type: Optional[str] = None,
    label: Optional[str] = None,
    days: int = Query(30, ge=1, le=365),
):
    """Get paginated scan history with optional filters."""
    cutoff = utcnow() - timedelta(days=days)
    query = db.query(ScanHistory).filter(
        ScanHistory.user_id == user["id"],
        ScanHistory.created_at >= cutoff,
    )

    if scan_type:
        query = query.filter(ScanHistory.scan_type == scan_type)
    if label:
        query = query.filter(ScanHistory.label == label)

    total = query.count()
    scans = (
        query.order_by(ScanHistory.created_at.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )

    return {
        "status": "ok",
        "total": total,
        "page": page,
        "limit": limit,
        "pages": (total + limit - 1) // limit,
        "scans": [s.to_dict() for s in scans],
    }


@router.get("/scans/stats")
@limiter.limit("30/minute")
async def get_scan_stats(
    request: Request,
    user=Depends(get_current_user),
    db=Depends(get_db_dependency),
    days: int = Query(30, ge=1, le=365),
):
    """Get aggregated scan statistics."""
    cutoff = utcnow() - timedelta(days=days)

    # Overall counts
    total = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user["id"],
        ScanHistory.created_at >= cutoff,
    ).scalar() or 0
    safe = db.query(func.count(ScanHistory.id)).filter(
        and_(ScanHistory.user_id == user["id"], ScanHistory.created_at >= cutoff, ScanHistory.label == "safe")
    ).scalar() or 0
    malware = db.query(func.count(ScanHistory.id)).filter(
        and_(ScanHistory.user_id == user["id"], ScanHistory.created_at >= cutoff, ScanHistory.label == "malware")
    ).scalar() or 0
    phishing = db.query(func.count(ScanHistory.id)).filter(
        and_(ScanHistory.user_id == user["id"], ScanHistory.created_at >= cutoff, ScanHistory.label == "phishing")
    ).scalar() or 0
    suspicious = db.query(func.count(ScanHistory.id)).filter(
        and_(ScanHistory.user_id == user["id"], ScanHistory.created_at >= cutoff, ScanHistory.label == "suspicious")
    ).scalar() or 0

    # Average risk
    avg_risk = db.query(func.avg(ScanHistory.risk_score)).filter(
        ScanHistory.created_at >= cutoff
    ).scalar() or 0.0

    # By scan type
    type_counts = {}
    for st in ["url", "file", "text", "behavior", "download"]:
        type_counts[st] = db.query(func.count(ScanHistory.id)).filter(
            and_(ScanHistory.user_id == user["id"], ScanHistory.created_at >= cutoff, ScanHistory.scan_type == st)
        ).scalar() or 0

    # Daily breakdown (last N days)
    daily = {}
    for i in range(days):
        day = (utcnow() - timedelta(days=i)).strftime("%Y-%m-%d")
        day_start = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        day_end = day_start + timedelta(days=1)

        day_scans = db.query(ScanHistory).filter(
            and_(
                ScanHistory.user_id == user["id"],
                ScanHistory.created_at >= day_start,
                ScanHistory.created_at < day_end,
            )
        ).all()

        daily[day] = {
            "scans": len(day_scans),
            "safe": sum(1 for s in day_scans if s.label == "safe"),
            "threat": sum(1 for s in day_scans if s.label in ("malware", "phishing")),
            "malware": sum(1 for s in day_scans if s.label == "malware"),
            "phishing": sum(1 for s in day_scans if s.label == "phishing"),
            "suspicious": sum(1 for s in day_scans if s.label == "suspicious"),
        }

    # Recent scans (last 10)
    recent = db.query(ScanHistory).filter(
        ScanHistory.user_id == user["id"]
    ).order_by(
        ScanHistory.created_at.desc()
    ).limit(10).all()

    return {
        "status": "ok",
        "period_days": days,
        "totals": {
            "total_scans": total,
            "safe": safe,
            "malware": malware,
            "phishing": phishing,
            "suspicious": suspicious,
            "threats_blocked": malware + phishing,
            "avg_risk_score": round(avg_risk, 1),
        },
        "by_type": type_counts,
        "daily": daily,
        "recent": [s.to_dict() for s in recent],
    }


@router.get("/scans/{scan_id}")
@limiter.limit("60/minute")
async def get_scan_detail(
    request: Request,
    scan_id: int,
    user=Depends(get_current_user),
    db=Depends(get_db_dependency),
):
    """Get full details of a single scan."""
    scan = db.query(ScanHistory).filter(
        ScanHistory.id == scan_id,
        ScanHistory.user_id == user["id"],
    ).first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {"status": "ok", "scan": scan.to_dict()}
