"""
routers/scheduled.py
Scheduled scans and file quarantine management.

POST  /api/v1/scheduled/scan         — trigger scheduled scan of URLs
GET   /api/v1/scheduled/status       — get scheduler status
PUT   /api/v1/scheduled/config       — update schedule config
POST  /api/v1/quarantine/add         — add file to quarantine
GET   /api/v1/quarantine             — list quarantined files
POST  /api/v1/quarantine/{id}/restore — restore quarantined file
DELETE /api/v1/quarantine/{id}       — permanently delete quarantined file
"""

import os
import hashlib
import logging
import shutil
import asyncio
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import APIRouter, Request, HTTPException, Depends, UploadFile, File
from pydantic import BaseModel

try:
    from ..database import get_db_dependency, ScanHistory, Quarantine, UserSettings, utcnow
    from ..routers.auth import get_current_user
    from ..utils.limiter import limiter
except ImportError:
    from database import get_db_dependency, ScanHistory, Quarantine, UserSettings, utcnow
    from routers.auth import get_current_user
    from utils.limiter import limiter

logger = logging.getLogger("sentinel_ai.scheduled")
router = APIRouter()

QUARANTINE_DIR = Path(__file__).parent.parent / "data" / "quarantine"
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

# ── Scheduler State ──────────────────────────────────────────────────────────
_scheduler_task: Optional[asyncio.Task] = None
_scheduler_running = False
_last_scheduled_scan = None
_scans_in_progress = 0


class ScheduledScanRequest(BaseModel):
    urls: list[str] = []
    rescan_history_hours: int = 0  # If > 0, rescan all URLs from last N hours


@router.post("/scheduled/scan")
@limiter.limit("5/minute")
async def trigger_scheduled_scan(request: Request, body: ScheduledScanRequest, db=Depends(get_db_dependency)):
    """Trigger a scan of specified URLs or rescan history."""
    global _scans_in_progress, _last_scheduled_scan

    urls_to_scan = list(body.urls)

    # If rescan_history_hours > 0, get URLs from scan history
    if body.rescan_history_hours > 0:
        cutoff = utcnow() - timedelta(hours=body.rescan_history_hours)
        history_scans = (
            db.query(ScanHistory)
            .filter(ScanHistory.created_at >= cutoff, ScanHistory.scan_type == "url")
            .all()
        )
        urls_to_scan.extend([s.target for s in history_scans])

    # Deduplicate
    urls_to_scan = list(set(urls_to_scan))[:200]  # Cap at 200

    if not urls_to_scan:
        return {"status": "ok", "message": "No URLs to scan", "scanned": 0}

    results = []
    _scans_in_progress = len(urls_to_scan)

    try:
        from routers.scan_url import scan_url, URLRequest
    except ImportError:
        try:
            from ..routers.scan_url import scan_url, URLRequest
        except ImportError:
            return {"status": "error", "message": "scan_url module not available"}

    scanned = 0
    threats_found = 0

    for url in urls_to_scan:
        try:
            body_req = URLRequest(url=url)
            # Create a mock request for the scan
            result = await scan_url.__wrapped__(request, body_req) if hasattr(scan_url, '__wrapped__') else None

            if result:
                label = result.get("label", "safe")
                risk = result.get("risk_score", 0)

                # Record to DB
                scan = ScanHistory(
                    scan_type="url",
                    target=url,
                    label=label,
                    risk_score=risk,
                    confidence=result.get("confidence", 0),
                    warnings=result.get("warnings", []),
                    source="scheduled",
                )
                db.add(scan)

                if label in ("malware", "phishing"):
                    threats_found += 1

                results.append({"url": url, "label": label, "risk": risk})
                scanned += 1

        except Exception as e:
            logger.warning(f"Scheduled scan failed for {url}: {e}")
            results.append({"url": url, "label": "error", "error": str(e)})

    db.commit()
    _scans_in_progress = 0
    _last_scheduled_scan = datetime.now(timezone.utc).isoformat()

    return {
        "status": "ok",
        "scanned": scanned,
        "threats_found": threats_found,
        "results": results[:50],  # Return first 50 results
    }


@router.get("/scheduled/status")
async def scheduler_status(request: Request):
    """Get current scheduler status."""
    return {
        "status": "ok",
        "scheduler_running": _scheduler_running,
        "scans_in_progress": _scans_in_progress,
        "last_scan": _last_scheduled_scan,
    }


# ── File Quarantine ──────────────────────────────────────────────────────────

@router.post("/quarantine/add")
@limiter.limit("20/minute")
async def quarantine_file(
    request: Request,
    file: UploadFile = File(...),
    db=Depends(get_db_dependency),
):
    """Add a file to quarantine vault."""
    content = await file.read()
    if len(content) > 50 * 1024 * 1024:
        raise HTTPException(413, "File too large for quarantine (max 50MB)")

    sha256 = hashlib.sha256(content).hexdigest()
    filename = file.filename or "unknown"

    # Check if already quarantined
    existing = db.query(Quarantine).filter(Quarantine.file_hash_sha256 == sha256).first()
    if existing:
        return {"status": "ok", "message": "File already quarantined", "quarantine_id": existing.id}

    # Store the file with hash-based name (no executable extension)
    safe_name = f"{sha256}.quarantine"
    quarantine_path = QUARANTINE_DIR / safe_name
    quarantine_path.write_bytes(content)

    # Create DB record
    q = Quarantine(
        original_filename=filename,
        quarantine_path=str(quarantine_path),
        file_hash_sha256=sha256,
        file_size=len(content),
        label="quarantined",
        risk_score=0.0,
    )
    db.add(q)
    db.commit()
    db.refresh(q)

    logger.info(f"File quarantined: {filename} ({sha256[:16]}...)")
    return {"status": "ok", "quarantine_id": q.id, "hash": sha256}


@router.get("/quarantine")
async def list_quarantine(request: Request, db=Depends(get_db_dependency)):
    """List all quarantined files."""
    items = (
        db.query(Quarantine)
        .filter(Quarantine.is_restored == False)
        .order_by(Quarantine.created_at.desc())
        .all()
    )
    return {"status": "ok", "count": len(items), "quarantine": [q.to_dict() for q in items]}


@router.post("/quarantine/{item_id}/restore")
@limiter.limit("5/minute")
async def restore_quarantine(request: Request, item_id: int, db=Depends(get_db_dependency)):
    """Mark a quarantined file as restored (user decision)."""
    item = db.query(Quarantine).filter(Quarantine.id == item_id).first()
    if not item:
        raise HTTPException(404, "Quarantine item not found")

    item.is_restored = True
    db.commit()
    return {"status": "ok", "message": f"File '{item.original_filename}' marked as restored"}


@router.delete("/quarantine/{item_id}")
@limiter.limit("10/minute")
async def delete_quarantine(request: Request, item_id: int, db=Depends(get_db_dependency)):
    """Permanently delete a quarantined file."""
    item = db.query(Quarantine).filter(Quarantine.id == item_id).first()
    if not item:
        raise HTTPException(404, "Quarantine item not found")

    # Delete physical file
    if item.quarantine_path:
        path = Path(item.quarantine_path)
        if path.exists():
            path.unlink()

    db.delete(item)
    db.commit()
    logger.info(f"Quarantine item {item_id} permanently deleted")
    return {"status": "ok"}
