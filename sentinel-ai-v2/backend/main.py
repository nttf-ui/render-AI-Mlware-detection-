"""
Sentinel AI — Backend API
FastAPI-powered malware detection backend with real ML models,
SQLite database, JWT authentication, threat intelligence API integrations,
email/webhook alerts, scheduled scans, file quarantine, and admin dashboard.
"""

import time
import logging
import logging.handlers
import os
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

# Load .env before anything else
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent / ".env")
except ImportError:
    pass

try:
    from .routers import scan_url, scan_file, scan_text, behavior, feedback, auth, threat_intel, ad_detect
    from .routers import scan_history, admin, notifications, scheduled
    from .utils.model_loader import load_all_models
    from .database import init_db, migrate_from_json, migrate_feedback_from_jsonl
except ImportError:
    from routers import scan_url, scan_file, scan_text, behavior, feedback, auth, threat_intel, ad_detect
    from routers import scan_history, admin, notifications, scheduled
    from utils.model_loader import load_all_models
    from database import init_db, migrate_from_json, migrate_feedback_from_jsonl

# ── Logging ──────────────────────────────────────────────────────────────────
LOG_DIR = Path(__file__).parent / "data" / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.handlers.RotatingFileHandler(
            LOG_DIR / "sentinel_ai.log",
            maxBytes=10 * 1024 * 1024,  # 10 MB
            backupCount=5,
            encoding="utf-8",
        ),
    ],
)
logger = logging.getLogger("sentinel_ai")

# ── Rate limiter ──────────────────────────────────────────────────────────────
try:
    from .utils.limiter import limiter
except ImportError:
    from utils.limiter import limiter

# ── Lifespan (load models + init database at startup) ────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("🚀 Sentinel AI backend starting…")

    # Initialize database
    logger.info("📦 Initializing database…")
    init_db()
    migrate_from_json()
    migrate_feedback_from_jsonl()
    logger.info("✅ Database ready.")

    # Load ML models
    logger.info("🧠 Loading ML models…")
    load_all_models()
    logger.info("✅ All models loaded.")

    # Log threat intel API status
    apis = {
        "VirusTotal":         bool(os.getenv("VIRUSTOTAL_API_KEY")),
        "Google Safe Browse": bool(os.getenv("GOOGLE_SAFE_BROWSING_KEY")),
        "AbuseIPDB":          bool(os.getenv("ABUSEIPDB_API_KEY")),
        "PhishTank":          bool(os.getenv("PHISHTANK_API_KEY")),
        "IPQualityScore":     bool(os.getenv("IPQUALITYSCORE_API_KEY")),
        "AlienVault OTX":     bool(os.getenv("ALIENVAULT_OTX_KEY")),
    }
    auto_apis = ["URLhaus", "MalwareBazaar", "Shodan InternetDB"]
    configured = sum(1 for v in apis.values() if v)
    total = len(apis) + len(auto_apis)
    logger.info(f"🔌 Threat Intelligence APIs: {configured + len(auto_apis)}/{total} configured")
    for name, ok in apis.items():
        logger.info(f"  {'✔' if ok else '✘'} {name}: {'configured' if ok else 'not configured (add key to .env)'}")
    for name in auto_apis:
        logger.info(f"  ✔ {name}: auto-enabled (no key needed)")

    # Log alert config
    smtp_ok = bool(os.getenv("SMTP_USER")) and bool(os.getenv("SMTP_PASS"))
    logger.info(f"📧 Email alerts: {'configured' if smtp_ok else 'not configured (add SMTP_USER/SMTP_PASS to .env)'}")

    logger.info("=" * 60)
    logger.info("  Sentinel AI v3.0.0 — Backend READY")
    logger.info(f"  http://{os.getenv('HOST', '127.0.0.1')}:{os.getenv('PORT', '8000')}")
    logger.info(f"  Database: SQLite (data/sentinel_ai.db)")
    logger.info(f"  Logs: {LOG_DIR / 'sentinel_ai.log'}")
    logger.info("=" * 60)

    yield
    logger.info("🛑 Sentinel AI backend shutting down.")

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="Sentinel AI — Malware Detection API",
    version="3.0.0",
    description="Real-time AI-powered malware, phishing & suspicious-behavior detection with database, authentication, threat intelligence, alerts, quarantine, and admin dashboard.",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ── CORS (extension origin) ───────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"(chrome-extension|moz-extension)://.*|https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Request timing middleware ─────────────────────────────────────────────────
@app.middleware("http")
async def add_timing_header(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    elapsed = round((time.perf_counter() - start) * 1000, 2)
    response.headers["X-Process-Time-Ms"] = str(elapsed)
    return response

# ── Routers ───────────────────────────────────────────────────────────────────
# Core scanning
app.include_router(scan_url.router,         prefix="/api/v1", tags=["URL Scan"])
app.include_router(scan_file.router,        prefix="/api/v1", tags=["File Scan"])
app.include_router(scan_text.router,        prefix="/api/v1", tags=["Text Scan"])
app.include_router(behavior.router,         prefix="/api/v1", tags=["Behavior Analysis"])

# Authentication & user
app.include_router(auth.router,             prefix="/api/v1", tags=["Authentication"])
app.include_router(feedback.router,         prefix="/api/v1", tags=["Model Feedback"])

# Threat intelligence
app.include_router(threat_intel.router,     prefix="/api/v1", tags=["Threat Intelligence"])

# New routers — database-powered
app.include_router(scan_history.router,     prefix="/api/v1", tags=["Scan History"])
app.include_router(admin.router,            prefix="/api/v1", tags=["Admin Dashboard"])
app.include_router(notifications.router,    prefix="/api/v1", tags=["Notifications & Webhooks"])
app.include_router(scheduled.router,        prefix="/api/v1", tags=["Scheduled Scans & Quarantine"])

# Ad detection
app.include_router(ad_detect.router,        tags=["Ad Detection"])

# ── Health check ──────────────────────────────────────────────────────────────
@app.get("/health", tags=["Health"])
async def health():
    return {
        "status": "ok",
        "version": "3.0.0",
        "engine": "Sentinel AI",
        "features": {
            "ml_models": True,
            "authentication": True,
            "database": True,
            "scan_history": True,
            "admin_dashboard": True,
            "email_alerts": bool(os.getenv("SMTP_USER")),
            "webhooks": True,
            "file_quarantine": True,
            "scheduled_scans": True,
            "threat_intel": bool(os.getenv("VIRUSTOTAL_API_KEY") or os.getenv("GOOGLE_SAFE_BROWSING_KEY")),
            "ad_detection": True,
        },
    }

@app.get("/", tags=["Health"])
async def root():
    return {
        "message": "Sentinel AI Malware Detection API",
        "version": "3.0.0",
        "docs": "/docs",
        "health": "/health",
    }
