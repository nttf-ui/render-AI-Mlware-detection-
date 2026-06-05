"""
routers/auth.py
POST /api/v1/auth/signup
POST /api/v1/auth/login
POST /api/v1/auth/logout
GET  /api/v1/auth/profile
PUT  /api/v1/auth/profile

JWT-based authentication with bcrypt password hashing.
User data stored in SQLite database via SQLAlchemy.
"""

import time
import logging
import os
import secrets
import hashlib
import html
from pathlib import Path
from typing import Optional
from datetime import timedelta

import bcrypt
import jwt
from fastapi import APIRouter, Request, HTTPException, Depends
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, field_validator
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token

try:
    from ..database import get_db_dependency, User, UserSettings, PasswordResetToken, utcnow
    from ..alerts import send_email_alert
    from ..utils.limiter import limiter
except ImportError:
    from database import get_db_dependency, User, UserSettings, PasswordResetToken, utcnow
    from alerts import send_email_alert
    from utils.limiter import limiter

logger = logging.getLogger("sentinel_ai.auth")
router = APIRouter()
security = HTTPBearer(auto_error=False)

# ── JWT config ────────────────────────────────────────────────────────────────
# Auto-generate a secure secret if none is configured or if the default is used
_default_secret = "sentinel-ai-super-secret-key-change-me-2024"
_env_secret = os.getenv("JWT_SECRET", "")

if not _env_secret or _env_secret == _default_secret:
    # Generate a strong random secret and persist it
    _secret_file = Path(__file__).parent.parent / "data" / ".jwt_secret"
    _secret_file.parent.mkdir(parents=True, exist_ok=True)
    if _secret_file.exists():
        JWT_SECRET = _secret_file.read_text().strip()
    else:
        JWT_SECRET = secrets.token_hex(64)
        _secret_file.write_text(JWT_SECRET)
        logger.info("🔐 Generated and saved new JWT secret")
else:
    JWT_SECRET = _env_secret

JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 168  # 7 days

# ── Brute-force protection ────────────────────────────────────────────────────
_login_attempts: dict = {}   # email -> {count, first_attempt_ts}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 900  # 15 minutes
PASSWORD_RESET_EXPIRY_MINUTES = int(os.getenv("PASSWORD_RESET_EXPIRY_MINUTES", "30"))


def _google_client_id() -> str:
    """Resolve Google OAuth client ID from env or local fallback file."""
    value = os.getenv("GOOGLE_OAUTH_CLIENT_ID", "124810329714-i1t5sdp5rdst81r1bg4avaumcabk6arm.apps.googleusercontent.com").strip()
    if value:
        return value
    fallback = Path(__file__).parent.parent / "data" / "google_oauth_client_id.txt"
    if fallback.exists():
        return fallback.read_text(encoding="utf-8").strip()
    return ""

def _check_brute_force(email: str):
    """Raise 429 if too many failed login attempts."""
    record = _login_attempts.get(email)
    if not record:
        return
    if time.time() - record["ts"] > LOCKOUT_SECONDS:
        del _login_attempts[email]
        return
    if record["count"] >= MAX_LOGIN_ATTEMPTS:
        remaining = int(LOCKOUT_SECONDS - (time.time() - record["ts"]))
        raise HTTPException(429, f"Too many login attempts. Try again in {remaining}s.")

def _record_failed_login(email: str):
    record = _login_attempts.get(email, {"count": 0, "ts": time.time()})
    record["count"] += 1
    record["ts"] = time.time()
    _login_attempts[email] = record

def _clear_login_attempts(email: str):
    _login_attempts.pop(email, None)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def _verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def _hash_reset_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _reset_url(request: Request, token: str) -> str:
    configured = os.getenv("PASSWORD_RESET_URL_BASE", "").strip()
    if configured:
        separator = "&" if "?" in configured else "?"
        return f"{configured}{separator}token={token}"
    return str(request.url_for("reset_password_page")) + f"?token={token}"


def _build_reset_email(user_name: str, reset_link: str) -> tuple[str, str, str]:
    safe_name = html.escape(user_name or "Sentinel AI user")
    safe_link = html.escape(reset_link, quote=True)
    minutes = PASSWORD_RESET_EXPIRY_MINUTES
    subject = "Reset your password"
    text = (
        f"Hello {user_name or 'Sentinel AI user'},\n\n"
        f"Use this link to reset your Sentinel AI password. It expires in {minutes} minutes:\n"
        f"{reset_link}\n\n"
        "If you did not request this, you can ignore this email."
    )
    html_body = f"""
    <div style="font-family:Inter,Arial,sans-serif;max-width:560px;margin:0 auto;background:#0f131c;color:#dfe2ef;border-radius:12px;overflow:hidden;">
      <div style="padding:24px 30px;background:linear-gradient(135deg,#00d2ff33,#7b2ff733);border-bottom:1px solid rgba(165,231,255,.16);">
        <h1 style="margin:0;color:#ffffff;font-size:22px;">Reset your Sentinel AI password</h1>
        <p style="margin:8px 0 0;color:#a5e7ff;font-size:13px;">This secure link expires in {minutes} minutes.</p>
      </div>
      <div style="padding:26px 30px;">
        <p style="margin:0 0 16px;color:#dfe2ef;">Hello {safe_name},</p>
        <p style="margin:0 0 22px;color:#b8c2cc;line-height:1.5;">We received a request to update your password. Click the button below to choose a new password.</p>
        <a href="{safe_link}" style="display:inline-block;padding:12px 18px;border-radius:10px;background:#00d2ff;color:#002b36;text-decoration:none;font-weight:800;">Reset password</a>
        <p style="margin:22px 0 0;color:#859399;font-size:12px;line-height:1.5;">If the button does not open, copy this link into your browser:<br><span style="word-break:break-all;color:#a5e7ff;">{safe_link}</span></p>
      </div>
      <div style="padding:16px 30px;background:#0a0e16;border-top:1px solid rgba(255,255,255,.05);">
        <p style="margin:0;color:#859399;font-size:11px;">If you did not request this reset, ignore this email. Your current password will remain unchanged.</p>
      </div>
    </div>
    """
    return subject, html_body, text


def _create_token(user_email: str, user_id: int, role: str = "user") -> str:
    payload = {
        "sub": user_email,
        "uid": user_id,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_EXPIRY_HOURS * 3600,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _decode_token(token: str) -> Optional[dict]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db=Depends(get_db_dependency),
):
    """Dependency: extract user from Bearer token."""
    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")
    payload = _decode_token(credentials.credentials)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    email = payload.get("sub")
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account deactivated")

    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "plan": user.plan,
        "role": user.role,
        "created_at": int(user.created_at.timestamp()) if user.created_at else None,
        "last_login": int(user.last_login.timestamp()) if user.last_login else None,
    }


# ── Request/Response models ──────────────────────────────────────────────────

class SignupRequest(BaseModel):
    name: str
    email: str
    password: str

    @field_validator("name")
    @classmethod
    def name_not_empty(cls, v):
        v = v.strip()
        if not v or len(v) < 2:
            raise ValueError("Name must be at least 2 characters")
        return v

    @field_validator("email")
    @classmethod
    def email_valid(cls, v):
        v = v.strip().lower()
        if "@" not in v or "." not in v:
            raise ValueError("Invalid email format")
        return v

    @field_validator("password")
    @classmethod
    def password_strong(cls, v):
        if len(v) < 6:
            raise ValueError("Password must be at least 6 characters")
        return v


class LoginRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def email_clean(cls, v):
        return v.strip().lower()


class ProfileUpdateRequest(BaseModel):
    name: Optional[str] = None
    password: Optional[str] = None
    old_password: Optional[str] = None


class GoogleAuthRequest(BaseModel):
    # New flow: access_token from chrome.identity.getAuthToken
    access_token: Optional[str] = None
    email: Optional[str] = None
    name: Optional[str] = None
    picture: Optional[str] = None
    # Legacy flow: id_token from launchWebAuthFlow
    id_token: Optional[str] = None


class ForgotPasswordRequest(BaseModel):
    email: str

    @field_validator("email")
    @classmethod
    def email_clean(cls, v):
        return v.strip().lower()


class ResetPasswordRequest(BaseModel):
    token: str
    password: str

    @field_validator("password")
    @classmethod
    def password_strong(cls, v):
        if len(v) < 6:
            raise ValueError("Password must be at least 6 characters")
        return v


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/auth/signup")
@limiter.limit("10/minute")
async def signup(request: Request, body: SignupRequest, db=Depends(get_db_dependency)):
    existing = db.query(User).filter(User.email == body.email).first()
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    # First user becomes admin automatically
    user_count = db.query(User).count()
    role = "admin" if user_count == 0 else "user"

    user = User(
        email=body.email,
        name=body.name,
        password_hash=_hash_password(body.password),
        plan="free",
        role=role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    # Create default settings
    settings = UserSettings(user_id=user.id)
    db.add(settings)
    db.commit()

    token = _create_token(user.email, user.id, user.role)
    logger.info(f"New user signed up: {body.email} (role: {role})")

    return {
        "status": "ok",
        "message": "Account created successfully",
        "token": token,
        "user": user.to_dict(),
    }


@router.post("/auth/login")
@limiter.limit("20/minute")
async def login(request: Request, body: LoginRequest, db=Depends(get_db_dependency)):
    _check_brute_force(body.email)
    user = db.query(User).filter(User.email == body.email).first()

    if not user or not _verify_password(body.password, user.password_hash):
        _record_failed_login(body.email)
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account deactivated")

    user.last_login = utcnow()
    db.commit()

    _clear_login_attempts(body.email)
    token = _create_token(user.email, user.id, user.role)
    logger.info(f"User logged in: {body.email}")

    # Get scan stats
    from sqlalchemy import func
    try:
        from ..database import ScanHistory
    except ImportError:
        from database import ScanHistory

    scans_total = db.query(func.count(ScanHistory.id)).filter(ScanHistory.user_id == user.id).scalar() or 0
    threats_blocked = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user.id,
        ScanHistory.label.in_(["malware", "phishing"])
    ).scalar() or 0

    return {
        "status": "ok",
        "token": token,
        "user": {
            **user.to_dict(),
            "scans_total": scans_total,
            "threats_blocked": threats_blocked,
        },
    }


@router.post("/auth/forgot-password")
@limiter.limit("5/minute")
async def forgot_password(request: Request, body: ForgotPasswordRequest, db=Depends(get_db_dependency)):
    generic = {
        "status": "ok",
        "message": "If this email is registered, a password reset link has been sent.",
    }

    user = db.query(User).filter(User.email == body.email).first()
    if not user or not user.is_active:
        logger.info(f"Password reset requested for unknown/inactive email: {body.email}")
        return generic

    now = utcnow()
    db.query(PasswordResetToken).filter(
        PasswordResetToken.user_id == user.id,
        PasswordResetToken.used_at.is_(None),
        PasswordResetToken.expires_at > now,
    ).update({"used_at": now}, synchronize_session=False)

    raw_token = secrets.token_urlsafe(32)
    reset_token = PasswordResetToken(
        user_id=user.id,
        token_hash=_hash_reset_token(raw_token),
        expires_at=now + timedelta(minutes=PASSWORD_RESET_EXPIRY_MINUTES),
    )
    db.add(reset_token)
    db.commit()

    reset_link = _reset_url(request, raw_token)
    subject, body_html, body_text = _build_reset_email(user.name, reset_link)
    sent = send_email_alert(user.email, subject, body_html, body_text)
    if not sent:
        logger.warning("Password reset email could not be sent. Check SMTP_USER and SMTP_PASS.")

    return generic


@router.post("/auth/reset-password")
@limiter.limit("10/minute")
async def reset_password(request: Request, body: ResetPasswordRequest, db=Depends(get_db_dependency)):
    token_hash = _hash_reset_token(body.token)
    reset_token = db.query(PasswordResetToken).filter(
        PasswordResetToken.token_hash == token_hash,
        PasswordResetToken.used_at.is_(None),
    ).first()

    if not reset_token or reset_token.expires_at.timestamp() <= utcnow().timestamp():
        raise HTTPException(status_code=400, detail="Reset link is invalid or expired")

    user = db.query(User).filter(User.id == reset_token.user_id).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="Reset link is invalid or expired")

    user.password_hash = _hash_password(body.password)
    reset_token.used_at = utcnow()
    db.query(PasswordResetToken).filter(
        PasswordResetToken.user_id == user.id,
        PasswordResetToken.used_at.is_(None),
        PasswordResetToken.id != reset_token.id,
    ).update({"used_at": reset_token.used_at}, synchronize_session=False)
    db.commit()

    _clear_login_attempts(user.email)
    logger.info(f"Password reset completed: {user.email}")
    return {"status": "ok", "message": "Password updated successfully. Sentinel AI accepted the new password. Please sign in again."}


@router.get("/auth/reset-password-page", response_class=HTMLResponse, name="reset_password_page")
async def reset_password_page(token: str = ""):
    safe_token = html.escape(token, quote=True)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sentinel AI - Reset Password</title>
  <style>
    body {{ margin:0; min-height:100vh; display:grid; place-items:center; background:#0a0e17; color:#dfe2ef; font-family:Inter,Arial,sans-serif; }}
    main {{ width:min(420px, calc(100vw - 32px)); background:#151a25; border:1px solid rgba(255,255,255,.1); border-radius:16px; padding:26px; box-shadow:0 20px 60px rgba(0,0,0,.35); }}
    h1 {{ margin:0 0 6px; font-size:24px; }}
    p {{ color:#9aa8b3; line-height:1.45; }}
    input, button {{ width:100%; box-sizing:border-box; border-radius:10px; font:inherit; }}
    input, .login {{ margin:12px 0; padding:12px; color:#dfe2ef; background:#0f131c; border:1px solid rgba(255,255,255,.12); }}
    button {{ padding:12px; border:0; cursor:pointer; color:#002b36; background:#00d2ff; font-weight:800; }}
    button:disabled {{ opacity:.6; cursor:not-allowed; }}
    .login {{ display:none; text-align:center; color:#a5e7ff; background:rgba(0,210,255,.08); border-color:rgba(0,210,255,.28); font-weight:800; border-radius:10px; }}
    #message {{ min-height:20px; font-size:13px; }}
  </style>
</head>
<body>
  <main>
    <h1>Reset Password</h1>
    <p>Enter a new Sentinel AI password. After updating, return to the extension login screen.</p>
    <input id="password" type="password" autocomplete="new-password" minlength="6" placeholder="New password">
    <input id="confirm" type="password" autocomplete="new-password" minlength="6" placeholder="Confirm new password">
    <button id="submit">Update password</button>
    <div id="login" class="login">Password updated. Open Sentinel AI and login again.</div>
    <p id="message"></p>
  </main>
  <script>
    const token = "{safe_token}";
    const msg = document.getElementById("message");
    const btn = document.getElementById("submit");
    const login = document.getElementById("login");
    btn.addEventListener("click", async () => {{
      const password = document.getElementById("password").value;
      const confirm = document.getElementById("confirm").value;
      msg.textContent = "";
      if (!token) {{ msg.textContent = "Reset token is missing."; return; }}
      if (password.length < 6) {{ msg.textContent = "Password must be at least 6 characters."; return; }}
      if (password !== confirm) {{ msg.textContent = "Passwords do not match."; return; }}
      btn.disabled = true;
      try {{
        const res = await fetch("/api/v1/auth/reset-password", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ token, password }})
        }});
        const data = await res.json().catch(() => ({{}}));
        if (!res.ok) throw new Error(data.detail || "Password reset failed.");
        msg.style.color = "#39ff14";
        msg.textContent = data.message || "Password updated successfully.";
        btn.style.display = "none";
        login.style.display = "block";
      }} catch (err) {{
        msg.style.color = "#ff6b6b";
        msg.textContent = err.message || "Password reset failed.";
      }} finally {{
        btn.disabled = false;
      }}
    }});
  </script>
</body>
</html>"""


@router.post("/auth/google")
@limiter.limit("20/minute")
async def google_login(request: Request, body: GoogleAuthRequest, db=Depends(get_db_dependency)):
    email = ""
    name = "Google User"

    # ── Flow 1: Access Token (from chrome.identity.getAuthToken) ──────────
    if body.access_token:
        # Server-side verification: call Google's userinfo API with the access token
        # to confirm the token is valid and extract user details
        import httpx
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    "https://www.googleapis.com/oauth2/v3/userinfo",
                    headers={"Authorization": f"Bearer {body.access_token}"},
                )
                if resp.status_code != 200:
                    raise HTTPException(status_code=401, detail="Invalid or expired Google access token")
                google_info = resp.json()
        except httpx.HTTPError:
            raise HTTPException(status_code=401, detail="Failed to verify Google access token")

        email = str(google_info.get("email", "")).strip().lower()
        name = str(google_info.get("name", "")).strip() or str(body.name or "").strip() or "Google User"
        email_verified = bool(google_info.get("email_verified", False))

        if not email:
            raise HTTPException(status_code=401, detail="Google account email not available")
        if not email_verified:
            raise HTTPException(status_code=401, detail="Google account email is not verified")

        # Cross-check: if extension sent email, it must match what Google returned
        if body.email and body.email.strip().lower() != email:
            raise HTTPException(status_code=401, detail="Email mismatch between extension and Google")

    # ── Flow 2: ID Token (legacy launchWebAuthFlow) ──────────────────────
    elif body.id_token:
        google_client_id = _google_client_id()
        if not google_client_id:
            raise HTTPException(
                status_code=503,
                detail="Google OAuth is not configured. Set GOOGLE_OAUTH_CLIENT_ID in backend/.env",
            )
        try:
            token_info = google_id_token.verify_oauth2_token(
                body.id_token,
                google_requests.Request(),
                google_client_id,
            )
        except Exception:
            raise HTTPException(status_code=401, detail="Invalid Google ID token")

        email = str(token_info.get("email", "")).strip().lower()
        name = str(token_info.get("name", "")).strip() or "Google User"
        email_verified = bool(token_info.get("email_verified", False))

        if not email or not email_verified:
            raise HTTPException(status_code=401, detail="Google account email is missing or not verified")
    else:
        raise HTTPException(status_code=400, detail="Either access_token or id_token is required")

    # ── Create or find user ──────────────────────────────────────────────
    user = db.query(User).filter(User.email == email).first()
    if not user:
        user_count = db.query(User).count()
        role = "admin" if user_count == 0 else "user"
        user = User(
            email=email,
            name=name,
            password_hash=_hash_password(secrets.token_urlsafe(32)),
            plan="free",
            role=role,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        settings = UserSettings(user_id=user.id)
        db.add(settings)
        db.commit()
    else:
        if not user.is_active:
            raise HTTPException(status_code=403, detail="Account deactivated")
        if name and name != user.name:
            user.name = name

    user.last_login = utcnow()
    db.commit()

    token = _create_token(user.email, user.id, user.role)
    logger.info(f"User logged in with Google: {email}")
    return {
        "status": "ok",
        "token": token,
        "user": user.to_dict(),
    }


@router.post("/auth/logout")
async def logout():
    """Logout — client should discard token."""
    return {"status": "ok", "message": "Logged out. Discard your token."}


@router.get("/auth/profile")
async def get_profile(user=Depends(get_current_user), db=Depends(get_db_dependency)):
    from sqlalchemy import func
    try:
        from ..database import ScanHistory
    except ImportError:
        from database import ScanHistory

    scans_total = db.query(func.count(ScanHistory.id)).filter(ScanHistory.user_id == user["id"]).scalar() or 0
    threats_blocked = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user["id"],
        ScanHistory.label.in_(["malware", "phishing"])
    ).scalar() or 0

    return {
        "status": "ok",
        "user": {
            **user,
            "scans_total": scans_total,
            "threats_blocked": threats_blocked,
        },
    }


@router.put("/auth/profile")
async def update_profile(body: ProfileUpdateRequest, user=Depends(get_current_user), db=Depends(get_db_dependency)):
    record = db.query(User).filter(User.id == user["id"]).first()
    if not record:
        raise HTTPException(status_code=404, detail="User not found")

    if body.name is not None:
        name = body.name.strip()
        if len(name) < 2:
            raise HTTPException(status_code=422, detail="Name must be at least 2 characters")
        record.name = name

    if body.password is not None:
        if not body.old_password:
            raise HTTPException(status_code=422, detail="Old password required to change password")
        if not _verify_password(body.old_password, record.password_hash):
            raise HTTPException(status_code=401, detail="Old password is incorrect")
        if len(body.password) < 6:
            raise HTTPException(status_code=422, detail="New password must be at least 6 characters")
        record.password_hash = _hash_password(body.password)

    db.commit()
    logger.info(f"Profile updated: {user['email']}")

    return {
        "status": "ok",
        "message": "Profile updated",
        "user": record.to_dict(),
    }


@router.get("/auth/user-stats")
async def get_user_stats(user=Depends(get_current_user), db=Depends(get_db_dependency)):
    """Return per-user scan statistics from the database.
    The extension calls this after login to restore the user's stats."""
    from sqlalchemy import func
    try:
        from ..database import ScanHistory
    except ImportError:
        from database import ScanHistory

    user_id = user["id"]

    total_scans = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user_id
    ).scalar() or 0

    threats_blocked = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user_id,
        ScanHistory.label.in_(["malware", "phishing"])
    ).scalar() or 0

    malware_detected = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user_id,
        ScanHistory.label == "malware"
    ).scalar() or 0

    phishing_attempts = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user_id,
        ScanHistory.label == "phishing"
    ).scalar() or 0

    suspicious_urls = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user_id,
        ScanHistory.label == "suspicious"
    ).scalar() or 0

    safe_traffic_count = db.query(func.count(ScanHistory.id)).filter(
        ScanHistory.user_id == user_id,
        ScanHistory.label == "safe"
    ).scalar() or 0

    return {
        "status": "ok",
        "stats": {
            "total_scans": total_scans,
            "threats_blocked": threats_blocked,
            "malware_detected": malware_detected,
            "phishing_attempts": phishing_attempts,
            "suspicious_urls": suspicious_urls,
            "safe_traffic_count": safe_traffic_count,
        },
    }
