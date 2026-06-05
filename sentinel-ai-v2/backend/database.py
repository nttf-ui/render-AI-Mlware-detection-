"""
Sentinel AI — Database Layer
SQLite + SQLAlchemy for production-grade data persistence.
Tables: users, scan_history, alerts, user_settings, quarantine, webhooks
"""

import os
import time
import logging
from pathlib import Path
from datetime import datetime, timezone

from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean, Text, DateTime,
    ForeignKey, Index, JSON, event
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session

logger = logging.getLogger("sentinel_ai.database")

# ── Database path ─────────────────────────────────────────────────────────────
DB_DIR = Path(__file__).parent / "data"
DB_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DB_DIR / "sentinel_ai.db"
DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False,
    pool_pre_ping=True,
)

# Enable WAL mode for better concurrent access
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_conn, connection_record):
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


# ═══════════════════════════════════════════════════════════════════════════════
# MODELS
# ═══════════════════════════════════════════════════════════════════════════════

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    password_hash = Column(String(255), nullable=False)
    plan = Column(String(50), default="free")
    role = Column(String(50), default="user")  # "user" or "admin"
    created_at = Column(DateTime, default=utcnow)
    last_login = Column(DateTime, default=utcnow)
    is_active = Column(Boolean, default=True)

    # Relationships
    scans = relationship("ScanHistory", back_populates="user", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="user", cascade="all, delete-orphan")
    settings = relationship("UserSettings", back_populates="user", uselist=False, cascade="all, delete-orphan")
    webhooks = relationship("Webhook", back_populates="user", cascade="all, delete-orphan")
    password_reset_tokens = relationship("PasswordResetToken", back_populates="user", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "plan": self.plan,
            "role": self.role,
            "created_at": int(self.created_at.timestamp()) if self.created_at else None,
            "last_login": int(self.last_login.timestamp()) if self.last_login else None,
            "is_active": self.is_active,
        }


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    user = relationship("User", back_populates="password_reset_tokens")

    def is_usable(self):
        return self.used_at is None and self.expires_at.timestamp() > utcnow().timestamp()


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    scan_type = Column(String(50), nullable=False)  # "url", "file", "text", "behavior", "download"
    target = Column(Text, nullable=False)  # URL, filename, or text preview
    label = Column(String(50), nullable=False)  # "safe", "suspicious", "phishing", "malware"
    risk_score = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    engine = Column(String(100), default="Sentinel AI")
    warnings = Column(JSON, default=list)
    details = Column(JSON, default=dict)
    source = Column(String(100), default="manual")  # "real-time", "quick-scan", "full-scan", "manual"
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)

    user = relationship("User", back_populates="scans")

    __table_args__ = (
        Index("idx_scan_label", "label"),
        Index("idx_scan_type", "scan_type"),
        Index("idx_scan_created", "created_at"),
    )

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "scan_type": self.scan_type,
            "target": self.target,
            "label": self.label,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "engine": self.engine,
            "warnings": self.warnings or [],
            "details": self.details or {},
            "source": self.source,
            "created_at": int(self.created_at.timestamp()) if self.created_at else None,
        }


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    alert_type = Column(String(50), nullable=False)  # "threat", "malware", "phishing", "suspicious", "system"
    severity = Column(String(20), default="medium")  # "low", "medium", "high", "critical"
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    target_url = Column(Text, nullable=True)
    scan_id = Column(Integer, ForeignKey("scan_history.id"), nullable=True)
    is_read = Column(Boolean, default=False)
    is_emailed = Column(Boolean, default=False)
    is_webhoooked = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utcnow, index=True)

    user = relationship("User", back_populates="alerts")

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "alert_type": self.alert_type,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "target_url": self.target_url,
            "scan_id": self.scan_id,
            "is_read": self.is_read,
            "is_emailed": self.is_emailed,
            "created_at": int(self.created_at.timestamp()) if self.created_at else None,
        }


class UserSettings(Base):
    __tablename__ = "user_settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=False)

    # Notification preferences
    email_alerts = Column(Boolean, default=True)
    email_on_malware = Column(Boolean, default=True)
    email_on_phishing = Column(Boolean, default=True)
    email_on_suspicious = Column(Boolean, default=False)
    email_on_download_threat = Column(Boolean, default=True)
    email_digest = Column(String(20), default="daily")  # "off", "daily", "weekly"

    # Webhook preferences
    webhook_enabled = Column(Boolean, default=False)
    webhook_url = Column(Text, nullable=True)
    webhook_secret = Column(String(255), nullable=True)

    # Scan preferences
    auto_scan_downloads = Column(Boolean, default=True)
    auto_scan_history = Column(Boolean, default=False)
    scheduled_scan_enabled = Column(Boolean, default=False)
    scheduled_scan_interval_hours = Column(Integer, default=24)

    # Sync
    cloud_sync_enabled = Column(Boolean, default=False)
    last_synced_at = Column(DateTime, nullable=True)

    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    user = relationship("User", back_populates="settings")

    def to_dict(self):
        return {
            "email_alerts": self.email_alerts,
            "email_on_malware": self.email_on_malware,
            "email_on_phishing": self.email_on_phishing,
            "email_on_suspicious": self.email_on_suspicious,
            "email_on_download_threat": self.email_on_download_threat,
            "email_digest": self.email_digest,
            "webhook_enabled": self.webhook_enabled,
            "webhook_url": self.webhook_url,
            "auto_scan_downloads": self.auto_scan_downloads,
            "auto_scan_history": self.auto_scan_history,
            "scheduled_scan_enabled": self.scheduled_scan_enabled,
            "scheduled_scan_interval_hours": self.scheduled_scan_interval_hours,
            "cloud_sync_enabled": self.cloud_sync_enabled,
            "last_synced_at": int(self.last_synced_at.timestamp()) if self.last_synced_at else None,
        }


class Quarantine(Base):
    __tablename__ = "quarantine"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    original_filename = Column(String(500), nullable=False)
    quarantine_path = Column(String(500), nullable=True)
    file_hash_sha256 = Column(String(64), nullable=False, index=True)
    file_size = Column(Integer, default=0)
    label = Column(String(50), nullable=False)
    risk_score = Column(Float, default=0.0)
    scan_id = Column(Integer, ForeignKey("scan_history.id"), nullable=True)
    is_restored = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "original_filename": self.original_filename,
            "file_hash_sha256": self.file_hash_sha256,
            "file_size": self.file_size,
            "label": self.label,
            "risk_score": self.risk_score,
            "is_restored": self.is_restored,
            "created_at": int(self.created_at.timestamp()) if self.created_at else None,
        }


class Webhook(Base):
    __tablename__ = "webhooks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    url = Column(Text, nullable=False)
    secret = Column(String(255), nullable=True)
    events = Column(JSON, default=list)  # ["malware", "phishing", "suspicious"]
    is_active = Column(Boolean, default=True)
    last_triggered = Column(DateTime, nullable=True)
    failure_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=utcnow)

    user = relationship("User", back_populates="webhooks")

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "url": self.url,
            "events": self.events or [],
            "is_active": self.is_active,
            "last_triggered": int(self.last_triggered.timestamp()) if self.last_triggered else None,
            "failure_count": self.failure_count,
            "created_at": int(self.created_at.timestamp()) if self.created_at else None,
        }


class ModelFeedback(Base):
    __tablename__ = "model_feedback"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    scan_type = Column(String(50), nullable=False)
    input_data = Column(Text, nullable=False)
    model_label = Column(String(50), nullable=False)
    correct_label = Column(String(50), nullable=False)
    notes = Column(Text, default="")
    is_processed = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "scan_type": self.scan_type,
            "input_data": self.input_data[:200],
            "model_label": self.model_label,
            "correct_label": self.correct_label,
            "notes": self.notes,
            "is_processed": self.is_processed,
            "created_at": int(self.created_at.timestamp()) if self.created_at else None,
        }


# ═══════════════════════════════════════════════════════════════════════════════
# DATABASE OPERATIONS
# ═══════════════════════════════════════════════════════════════════════════════

def init_db():
    """Create all tables if they don't exist."""
    Base.metadata.create_all(bind=engine)
    logger.info(f"Database initialized at {DB_PATH}")


def get_db() -> Session:
    """Get a database session (use as dependency or context manager)."""
    db = SessionLocal()
    try:
        return db
    except Exception:
        db.close()
        raise


def get_db_dependency():
    """FastAPI dependency that yields a DB session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ── Migrate existing users.json to database ───────────────────────────────────

def migrate_from_json():
    """One-time migration from users.json to SQLite database."""
    import json
    json_path = Path(__file__).parent / "trained_models" / "users.json"
    if not json_path.exists():
        return

    db = SessionLocal()
    try:
        with open(json_path, "r") as f:
            users_data = json.load(f)

        migrated = 0
        for email, data in users_data.items():
            existing = db.query(User).filter(User.email == email).first()
            if existing:
                continue

            user = User(
                email=email,
                name=data.get("name", "Migrated User"),
                password_hash=data.get("password_hash", ""),
                plan=data.get("plan", "free"),
                role="user",
                created_at=datetime.fromtimestamp(data.get("created_at", time.time()), tz=timezone.utc),
                last_login=datetime.fromtimestamp(data.get("last_login", time.time()), tz=timezone.utc),
                is_active=True,
            )
            db.add(user)

            # Create default settings for migrated user
            db.flush()
            settings = UserSettings(user_id=user.id)
            db.add(settings)
            migrated += 1

        db.commit()
        if migrated > 0:
            logger.info(f"Migrated {migrated} users from users.json to database")
            # Rename old file so it's not re-migrated
            json_path.rename(json_path.with_suffix(".json.migrated"))
    except Exception as e:
        db.rollback()
        logger.error(f"Migration from users.json failed: {e}")
    finally:
        db.close()


# ── Migrate existing feedback_log.jsonl to database ───────────────────────────

def migrate_feedback_from_jsonl():
    """One-time migration from feedback_log.jsonl to SQLite database."""
    import json
    jsonl_path = Path(__file__).parent / "trained_models" / "feedback_log.jsonl"
    if not jsonl_path.exists():
        return

    db = SessionLocal()
    try:
        migrated = 0
        with open(jsonl_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    fb = ModelFeedback(
                        scan_type=data.get("scan_type", "unknown"),
                        input_data=data.get("input_data", ""),
                        model_label=data.get("model_label", "unknown"),
                        correct_label=data.get("correct_label", "unknown"),
                        notes=data.get("notes", ""),
                        created_at=datetime.fromtimestamp(data.get("timestamp", time.time()), tz=timezone.utc),
                    )
                    db.add(fb)
                    migrated += 1
                except (json.JSONDecodeError, KeyError):
                    continue

        db.commit()
        if migrated > 0:
            logger.info(f"Migrated {migrated} feedback entries to database")
            jsonl_path.rename(jsonl_path.with_suffix(".jsonl.migrated"))
    except Exception as e:
        db.rollback()
        logger.error(f"Feedback migration failed: {e}")
    finally:
        db.close()
