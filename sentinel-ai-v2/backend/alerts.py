"""
Sentinel AI — Alert & Notification Service
Email alerts (SMTP), webhook dispatch, and in-app notifications.
"""

import os
import json
import hmac
import hashlib
import logging
import smtplib
import asyncio
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timezone
from typing import Optional

import httpx

logger = logging.getLogger("sentinel_ai.alerts")

# ── Email Configuration ──────────────────────────────────────────────────────
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
SMTP_FROM = os.getenv("SMTP_FROM", "sentinel-ai@security.local")
SMTP_ENABLED = bool(SMTP_USER and SMTP_PASS)


def send_email_alert(to_email: str, subject: str, body_html: str, body_text: str = "") -> bool:
    """Send an email alert via SMTP. Returns True on success."""
    if not SMTP_ENABLED:
        logger.debug("SMTP not configured — skipping email alert")
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"🛡️ Sentinel AI — {subject}"
        msg["From"] = SMTP_FROM
        msg["To"] = to_email

        if body_text:
            msg.attach(MIMEText(body_text, "plain"))
        msg.attach(MIMEText(body_html, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(SMTP_FROM, [to_email], msg.as_string())

        logger.info(f"Email alert sent to {to_email}: {subject}")
        return True
    except Exception as e:
        logger.error(f"Email alert failed for {to_email}: {e}")
        return False


def build_threat_email(label: str, target: str, risk_score: float, warnings: list, scan_type: str = "url") -> tuple:
    """Build email subject and HTML body for a threat alert."""
    severity_map = {
        "malware": ("🔴 CRITICAL", "#ff4444", "Malware Detected"),
        "phishing": ("🟠 HIGH", "#ff6b35", "Phishing Detected"),
        "suspicious": ("🟡 MEDIUM", "#ffa500", "Suspicious Activity"),
    }
    sev_label, color, title = severity_map.get(label, ("⚪ INFO", "#a5e7ff", "Security Event"))
    warnings_html = "".join(f"<li style='margin:4px 0;'>{w}</li>" for w in (warnings or []))

    subject = f"{title} — Risk {risk_score:.0f}/100"

    html = f"""
    <div style="font-family:Inter,Arial,sans-serif;max-width:600px;margin:0 auto;background:#0f131c;color:#dfe2ef;border-radius:12px;overflow:hidden;">
        <div style="background:linear-gradient(135deg,{color}40,{color}10);padding:24px 32px;border-bottom:1px solid {color}40;">
            <h1 style="margin:0;font-size:22px;color:{color};">{sev_label} — {title}</h1>
            <p style="margin:8px 0 0;color:#859399;font-size:13px;">Sentinel AI Threat Intelligence Alert</p>
        </div>
        <div style="padding:24px 32px;">
            <table style="width:100%;border-collapse:collapse;margin-bottom:16px;">
                <tr><td style="color:#859399;padding:8px 0;width:120px;">Scan Type</td><td style="color:#dfe2ef;">{scan_type.upper()}</td></tr>
                <tr><td style="color:#859399;padding:8px 0;">Target</td><td style="color:#dfe2ef;word-break:break-all;">{target[:200]}</td></tr>
                <tr><td style="color:#859399;padding:8px 0;">Verdict</td><td style="color:{color};font-weight:700;text-transform:uppercase;">{label}</td></tr>
                <tr><td style="color:#859399;padding:8px 0;">Risk Score</td><td style="color:{color};font-weight:700;">{risk_score:.1f} / 100</td></tr>
                <tr><td style="color:#859399;padding:8px 0;">Time</td><td style="color:#dfe2ef;">{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}</td></tr>
            </table>
            {"<div style='margin-top:16px;'><h3 style='color:#ffa500;font-size:14px;margin:0 0 8px;'>⚠️ Warning Indicators</h3><ul style='color:#dfe2ef;font-size:12px;padding-left:20px;margin:0;'>" + warnings_html + "</ul></div>" if warnings_html else ""}
        </div>
        <div style="padding:16px 32px;background:#0a0e16;border-top:1px solid rgba(255,255,255,0.05);text-align:center;">
            <p style="margin:0;color:#859399;font-size:11px;">Sentinel AI — AI-Powered Malware Detection Engine v2.5.0</p>
        </div>
    </div>
    """
    return subject, html


async def dispatch_webhook(webhook_url: str, webhook_secret: Optional[str], payload: dict) -> bool:
    """Send a webhook POST request with HMAC signature."""
    try:
        body = json.dumps(payload, default=str)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "SentinelAI-Webhook/2.5",
            "X-Sentinel-Event": payload.get("event", "threat.detected"),
        }

        if webhook_secret:
            signature = hmac.new(
                webhook_secret.encode(),
                body.encode(),
                hashlib.sha256
            ).hexdigest()
            headers["X-Sentinel-Signature"] = f"sha256={signature}"

        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(webhook_url, content=body, headers=headers)
            success = 200 <= resp.status_code < 300
            if success:
                logger.info(f"Webhook dispatched to {webhook_url[:60]} — HTTP {resp.status_code}")
            else:
                logger.warning(f"Webhook to {webhook_url[:60]} returned HTTP {resp.status_code}")
            return success
    except Exception as e:
        logger.error(f"Webhook dispatch failed: {e}")
        return False


async def trigger_alert_for_scan(db_session, scan_record, user=None) -> dict:
    """
    Create an alert from a scan result and dispatch notifications.
    Returns alert summary.
    """
    from database import Alert, UserSettings, Webhook, utcnow

    label = scan_record.label
    if label == "safe":
        return {"alert": False}

    # Create in-app alert
    severity_map = {"malware": "critical", "phishing": "high", "suspicious": "medium"}
    alert = Alert(
        user_id=user.id if user else None,
        alert_type=label,
        severity=severity_map.get(label, "medium"),
        title=f"{label.upper()} detected — Risk {scan_record.risk_score:.0f}/100",
        message=f"Target: {scan_record.target[:200]}",
        target_url=scan_record.target if scan_record.scan_type == "url" else None,
        scan_id=scan_record.id,
    )
    db_session.add(alert)
    db_session.commit()

    result = {"alert": True, "alert_id": alert.id, "emailed": False, "webhooks_sent": 0}

    if not user:
        return result

    # Check user notification preferences
    settings = db_session.query(UserSettings).filter(UserSettings.user_id == user.id).first()
    if not settings:
        return result

    # Email alert
    should_email = (
        settings.email_alerts and (
            (label == "malware" and settings.email_on_malware) or
            (label == "phishing" and settings.email_on_phishing) or
            (label == "suspicious" and settings.email_on_suspicious) or
            (scan_record.scan_type == "download" and settings.email_on_download_threat)
        )
    )

    if should_email:
        subject, html = build_threat_email(
            label, scan_record.target, scan_record.risk_score,
            scan_record.warnings or [], scan_record.scan_type
        )
        email_sent = send_email_alert(user.email, subject, html)
        if email_sent:
            alert.is_emailed = True
            db_session.commit()
            result["emailed"] = True

    # Webhook dispatch
    webhooks = (
        db_session.query(Webhook)
        .filter(Webhook.user_id == user.id, Webhook.is_active == True)
        .all()
    )
    for wh in webhooks:
        if label in (wh.events or []) or not wh.events:
            payload = {
                "event": f"threat.{label}",
                "timestamp": int(datetime.now(timezone.utc).timestamp()),
                "scan": scan_record.to_dict(),
                "alert": alert.to_dict(),
            }
            sent = await dispatch_webhook(wh.url, wh.secret, payload)
            if sent:
                wh.last_triggered = utcnow()
                wh.failure_count = 0
                result["webhooks_sent"] += 1
            else:
                wh.failure_count += 1
                if wh.failure_count >= 10:
                    wh.is_active = False
                    logger.warning(f"Webhook {wh.id} disabled after 10 failures")

    db_session.commit()
    return result
