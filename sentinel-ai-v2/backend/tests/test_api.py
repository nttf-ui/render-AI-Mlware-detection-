"""
Sentinel AI — Backend Tests
Tests for all API endpoints using pytest + httpx.
Run: cd backend && python -m pytest tests/ -v
"""

import pytest
import asyncio
from pathlib import Path
from fastapi.testclient import TestClient

# Setup test environment
import os
os.environ["JWT_SECRET"] = "test-secret-key-for-testing-only"

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from main import app
from database import init_db, Base, engine, SessionLocal, User, ScanHistory, PasswordResetToken
from routers import auth as auth_router

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_test_db():
    """Create fresh tables for each test."""
    Base.metadata.create_all(bind=engine)
    yield
    # Cleanup - drop and recreate
    db = SessionLocal()
    db.query(ScanHistory).delete()
    db.query(PasswordResetToken).delete()
    db.query(User).delete()
    db.commit()
    db.close()


class TestHealth:
    def test_root(self):
        r = client.get("/")
        assert r.status_code == 200
        data = r.json()
        assert data["version"] == "2.5.0"

    def test_health(self):
        r = client.get("/health")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "ok"
        assert data["features"]["database"] is True
        assert data["features"]["ml_models"] is True
        assert data["features"]["scan_history"] is True


class TestAuth:
    def test_signup(self):
        r = client.post("/api/v1/auth/signup", json={
            "name": "Test User",
            "email": "test@sentinel.ai",
            "password": "password123"
        })
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "ok"
        assert "token" in data
        assert data["user"]["email"] == "test@sentinel.ai"
        assert data["user"]["role"] == "admin"  # First user = admin

    def test_signup_duplicate(self):
        client.post("/api/v1/auth/signup", json={
            "name": "User1", "email": "dup@test.com", "password": "password123"
        })
        r = client.post("/api/v1/auth/signup", json={
            "name": "User2", "email": "dup@test.com", "password": "password456"
        })
        assert r.status_code == 409

    def test_signup_weak_password(self):
        r = client.post("/api/v1/auth/signup", json={
            "name": "Test", "email": "weak@test.com", "password": "123"
        })
        assert r.status_code == 422

    def test_login_success(self):
        client.post("/api/v1/auth/signup", json={
            "name": "Login Test", "email": "login@test.com", "password": "mypassword"
        })
        r = client.post("/api/v1/auth/login", json={
            "email": "login@test.com", "password": "mypassword"
        })
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "ok"
        assert "token" in data

    def test_login_wrong_password(self):
        client.post("/api/v1/auth/signup", json={
            "name": "Bad Login", "email": "bad@test.com", "password": "correct"
        })
        r = client.post("/api/v1/auth/login", json={
            "email": "bad@test.com", "password": "wrong"
        })
        assert r.status_code == 401

    def test_profile_get(self):
        signup = client.post("/api/v1/auth/signup", json={
            "name": "Profile Test", "email": "profile@test.com", "password": "password123"
        })
        token = signup.json()["token"]
        r = client.get("/api/v1/auth/profile", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.json()["user"]["name"] == "Profile Test"

    def test_profile_update(self):
        signup = client.post("/api/v1/auth/signup", json={
            "name": "Old Name", "email": "update@test.com", "password": "password123"
        })
        token = signup.json()["token"]
        r = client.put("/api/v1/auth/profile",
            headers={"Authorization": f"Bearer {token}"},
            json={"name": "New Name"})
        assert r.status_code == 200
        assert r.json()["user"]["name"] == "New Name"

    def test_profile_no_auth(self):
        r = client.get("/api/v1/auth/profile")
        assert r.status_code == 401

    def test_forgot_password_existing_user_creates_token(self, monkeypatch):
        sent = {}

        def fake_send_email(to_email, subject, body_html, body_text=""):
            sent["to"] = to_email
            sent["body"] = body_text
            return True

        monkeypatch.setattr(auth_router, "send_email_alert", fake_send_email)
        client.post("/api/v1/auth/signup", json={
            "name": "Reset User", "email": "reset@test.com", "password": "oldpass123"
        })

        r = client.post("/api/v1/auth/forgot-password", json={"email": "reset@test.com"})
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert sent["to"] == "reset@test.com"

        db = SessionLocal()
        try:
            user = db.query(User).filter(User.email == "reset@test.com").first()
            token_count = db.query(PasswordResetToken).filter(PasswordResetToken.user_id == user.id).count()
            assert token_count == 1
        finally:
            db.close()

    def test_forgot_password_unknown_user_does_not_create_token(self, monkeypatch):
        monkeypatch.setattr(auth_router, "send_email_alert", lambda *args, **kwargs: True)
        r = client.post("/api/v1/auth/forgot-password", json={"email": "missing@test.com"})
        assert r.status_code == 200

        db = SessionLocal()
        try:
            assert db.query(PasswordResetToken).count() == 0
        finally:
            db.close()

    def test_reset_password_changes_login_password_and_uses_token(self):
        signup = client.post("/api/v1/auth/signup", json={
            "name": "Token User", "email": "token@test.com", "password": "oldpass123"
        })
        user_id = signup.json()["user"]["id"]
        raw_token = "test-reset-token"

        db = SessionLocal()
        try:
            db.add(PasswordResetToken(
                user_id=user_id,
                token_hash=auth_router._hash_reset_token(raw_token),
                expires_at=auth_router.utcnow() + auth_router.timedelta(minutes=30),
            ))
            db.commit()
        finally:
            db.close()

        r = client.post("/api/v1/auth/reset-password", json={
            "token": raw_token,
            "password": "newpass123",
        })
        assert r.status_code == 200

        old_login = client.post("/api/v1/auth/login", json={
            "email": "token@test.com", "password": "oldpass123"
        })
        assert old_login.status_code == 401

        new_login = client.post("/api/v1/auth/login", json={
            "email": "token@test.com", "password": "newpass123"
        })
        assert new_login.status_code == 200

        reused = client.post("/api/v1/auth/reset-password", json={
            "token": raw_token,
            "password": "another123",
        })
        assert reused.status_code == 400


class TestScanURL:
    def test_scan_safe_url(self):
        r = client.post("/api/v1/scan-url", json={"url": "https://www.google.com"})
        assert r.status_code == 200
        data = r.json()
        assert "label" in data
        assert "risk_score" in data
        assert "confidence" in data

    def test_scan_blacklisted_url(self):
        r = client.post("/api/v1/scan-url", json={"url": "http://malware.testing.google.test"})
        assert r.status_code == 200
        data = r.json()
        assert data["label"] == "malware"

    def test_scan_no_scheme(self):
        r = client.post("/api/v1/scan-url", json={"url": "example.com"})
        assert r.status_code == 200

    def test_scan_empty_url(self):
        r = client.post("/api/v1/scan-url", json={"url": ""})
        # Should add http:// prefix; url validation may pass or fail
        assert r.status_code in (200, 422)


class TestScanText:
    def test_scan_safe_text(self):
        r = client.post("/api/v1/scan-text", json={
            "text": "Hello world, this is a normal message about weather today."
        })
        assert r.status_code == 200
        data = r.json()
        assert data["label"] in ("safe", "suspicious")

    def test_scan_phishing_text(self):
        r = client.post("/api/v1/scan-text", json={
            "text": "URGENT: Your account has been suspended! Click here immediately to verify your identity. Your account will be terminated in 24 hours. Confirm your password now!"
        })
        assert r.status_code == 200
        data = r.json()
        assert data["label"] in ("phishing", "suspicious")
        assert data["risk_score"] > 20

    def test_scan_empty_text(self):
        r = client.post("/api/v1/scan-text", json={"text": ""})
        assert r.status_code == 422


class TestScanFile:
    def test_scan_text_file(self):
        r = client.post("/api/v1/scan-file",
            files={"file": ("test.txt", b"Hello world this is a safe text file", "text/plain")})
        assert r.status_code == 200
        data = r.json()
        assert "label" in data

    def test_scan_no_file(self):
        r = client.post("/api/v1/scan-file")
        assert r.status_code == 422


class TestBehavior:
    def test_normal_behavior(self):
        r = client.post("/api/v1/behavior-analysis", json={
            "tab_opens_per_min": 2, "redirects_per_min": 1,
            "form_submits_per_min": 0, "clipboard_accesses": 0,
            "new_windows_opened": 0, "download_attempts": 0,
            "external_script_loads": 2, "iframe_count": 1,
            "crypto_api_calls": 0, "websocket_connections": 0,
            "local_storage_writes": 3, "geolocation_requests": 0,
        })
        assert r.status_code == 200
        data = r.json()
        assert data["label"] in ("safe", "suspicious")

    def test_suspicious_behavior(self):
        r = client.post("/api/v1/behavior-analysis", json={
            "tab_opens_per_min": 20, "redirects_per_min": 15,
            "form_submits_per_min": 5, "clipboard_accesses": 10,
            "new_windows_opened": 8, "download_attempts": 6,
            "external_script_loads": 15, "iframe_count": 12,
            "crypto_api_calls": 20, "websocket_connections": 5,
            "local_storage_writes": 50, "geolocation_requests": 3,
        })
        assert r.status_code == 200
        data = r.json()
        assert data["risk_score"] > 30


class TestFeedback:
    def test_submit_feedback(self):
        r = client.post("/api/v1/model-feedback", json={
            "scan_type": "url",
            "input_data": "https://example.com",
            "model_label": "suspicious",
            "correct_label": "safe",
            "notes": "This is a legitimate website"
        })
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "recorded"


class TestScanHistory:
    def test_record_scan(self):
        r = client.post("/api/v1/scans/record", json={
            "scan_type": "url",
            "target": "https://example.com",
            "label": "safe",
            "risk_score": 5.0,
            "source": "test"
        })
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

    def test_get_history(self):
        # Record a scan first
        client.post("/api/v1/scans/record", json={
            "scan_type": "url", "target": "https://test.com",
            "label": "safe", "risk_score": 0
        })
        r = client.get("/api/v1/scans/history")
        assert r.status_code == 200
        data = r.json()
        assert data["total"] >= 1
        assert len(data["scans"]) >= 1

    def test_get_stats(self):
        r = client.get("/api/v1/scans/stats")
        assert r.status_code == 200
        data = r.json()
        assert "totals" in data
        assert "daily" in data

    def test_sync_scans(self):
        r = client.post("/api/v1/scans/sync", json={
            "scans": [
                {"url": "https://a.com", "label": "safe", "risk": 0, "timestamp": 1714900000},
                {"url": "https://b.com", "label": "malware", "risk": 95, "timestamp": 1714900100},
            ]
        })
        assert r.status_code == 200
        data = r.json()
        assert data["imported"] == 2


class TestThreatIntel:
    def test_status(self):
        r = client.get("/api/v1/threat-intel/status")
        assert r.status_code == 200
        data = r.json()
        assert "urlhaus" in data
        assert data["urlhaus"]["configured"] is True


class TestQuarantine:
    def test_list_quarantine(self):
        r = client.get("/api/v1/quarantine")
        assert r.status_code == 200
        data = r.json()
        assert "quarantine" in data

    def test_add_quarantine(self):
        r = client.post("/api/v1/quarantine/add",
            files={"file": ("malware.exe", b"fake malware content for testing", "application/octet-stream")})
        assert r.status_code == 200
        assert r.json()["status"] == "ok"


class TestScheduled:
    def test_scheduler_status(self):
        r = client.get("/api/v1/scheduled/status")
        assert r.status_code == 200
        data = r.json()
        assert "scheduler_running" in data
