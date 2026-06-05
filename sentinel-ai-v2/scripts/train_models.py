#!/usr/bin/env python3
"""
scripts/train_models.py
Trains Sentinel AI ML models using REAL threat data from public feeds.

Data Sources:
  - PhishTank (verified phishing URLs)
  - URLhaus (malware URLs)
  - Tranco/Majestic (safe domains)
  - Synthetic augmentation for text + behavior models

Run:  python scripts/train_models.py
Deps: pip install -r requirements.txt
"""

import sys
import pickle
import logging
import math
import random
import re
import time
import csv
import io
from pathlib import Path

import numpy as np
import requests
from sklearn.ensemble import RandomForestClassifier, IsolationForest, GradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report
from sklearn.preprocessing import StandardScaler

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("train")

OUT = Path(__file__).parent.parent / "backend" / "trained_models"
OUT.mkdir(parents=True, exist_ok=True)

CACHE_DIR = Path(__file__).parent / ".data_cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

import sklearn, numpy as np_check
logger.info(f"  scikit-learn {sklearn.__version__}, numpy {np_check.__version__}")

sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))
from utils.url_features import extract_url_features

random.seed(42)
np.random.seed(42)

# ═══════════════════════════════════════════════════════════════════════════════
# DATA FETCHING FROM PUBLIC THREAT FEEDS
# ═══════════════════════════════════════════════════════════════════════════════

def fetch_with_cache(url: str, filename: str, max_age_hours: int = 24) -> str:
    """Download URL content with local file cache."""
    cache_file = CACHE_DIR / filename
    if cache_file.exists():
        age_hours = (time.time() - cache_file.stat().st_mtime) / 3600
        if age_hours < max_age_hours:
            logger.info(f"  Using cached {filename} ({age_hours:.1f}h old)")
            return cache_file.read_text(encoding="utf-8", errors="replace")
    logger.info(f"  Downloading {url[:80]}...")
    try:
        resp = requests.get(url, timeout=30, headers={"User-Agent": "SentinelAI-Training/2.5"})
        resp.raise_for_status()
        content = resp.text
        cache_file.write_text(content, encoding="utf-8")
        return content
    except Exception as e:
        logger.warning(f"  Download failed: {e}")
        if cache_file.exists():
            return cache_file.read_text(encoding="utf-8", errors="replace")
        return ""

def fetch_phishing_urls(limit: int = 2000) -> list[str]:
    """Fetch verified phishing URLs from PhishTank."""
    logger.info("Fetching phishing URLs from PhishTank...")
    # PhishTank provides a CSV of verified phishing URLs
    content = fetch_with_cache(
        "http://data.phishtank.com/data/online-valid.csv",
        "phishtank_valid.csv",
        max_age_hours=12,
    )
    urls = []
    if content:
        try:
            reader = csv.DictReader(io.StringIO(content))
            for row in reader:
                url = row.get("url", "").strip()
                if url and url.startswith("http"):
                    urls.append(url)
                if len(urls) >= limit:
                    break
        except Exception as e:
            logger.warning(f"  PhishTank CSV parse error: {e}")
    logger.info(f"  Got {len(urls)} phishing URLs from PhishTank")
    return urls

def fetch_malware_urls(limit: int = 2000) -> list[str]:
    """Fetch malware URLs from URLhaus (abuse.ch)."""
    logger.info("Fetching malware URLs from URLhaus...")
    content = fetch_with_cache(
        "https://urlhaus.abuse.ch/downloads/csv_online/",
        "urlhaus_online.csv",
        max_age_hours=6,
    )
    urls = []
    if content:
        for line in content.splitlines():
            if line.startswith("#") or line.startswith('"id"'):
                continue
            parts = line.split('","')
            if len(parts) >= 3:
                url = parts[2].strip('"').strip()
                if url and url.startswith("http"):
                    urls.append(url)
                if len(urls) >= limit:
                    break
    logger.info(f"  Got {len(urls)} malware URLs from URLhaus")
    return urls

def fetch_safe_domains(limit: int = 3000) -> list[str]:
    """Fetch top safe domains from Tranco list."""
    logger.info("Fetching safe domains from Tranco list...")
    content = fetch_with_cache(
        "https://tranco-list.eu/download/X5X9N/1000000",
        "tranco_top1m.csv",
        max_age_hours=168,  # weekly
    )
    domains = []
    if content:
        for line in content.splitlines():
            parts = line.strip().split(",")
            if len(parts) == 2:
                domain = parts[1].strip()
                if domain and "." in domain:
                    domains.append(f"https://{domain}/")
                if len(domains) >= limit:
                    break
    # If Tranco fails, use hardcoded safe URLs
    if len(domains) < 100:
        logger.info("  Tranco download limited, using built-in safe URL list")
        domains = _BUILTIN_SAFE_URLS[:limit]
    logger.info(f"  Got {len(domains)} safe URLs")
    return domains

# ── Built-in fallback safe URLs ──────────────────────────────────────────────
_BUILTIN_SAFE_URLS = [
    "https://www.google.com/", "https://www.youtube.com/", "https://www.facebook.com/",
    "https://www.amazon.com/", "https://www.apple.com/", "https://www.microsoft.com/",
    "https://www.wikipedia.org/", "https://www.twitter.com/", "https://www.instagram.com/",
    "https://www.linkedin.com/", "https://www.netflix.com/", "https://www.reddit.com/",
    "https://github.com/", "https://stackoverflow.com/", "https://www.bbc.com/",
    "https://www.nytimes.com/", "https://www.cnn.com/", "https://www.weather.com/",
    "https://www.spotify.com/", "https://www.twitch.tv/", "https://www.ebay.com/",
    "https://www.paypal.com/", "https://www.dropbox.com/", "https://www.zoom.us/",
    "https://www.slack.com/", "https://www.notion.so/", "https://www.figma.com/",
    "https://docs.python.org/", "https://arxiv.org/", "https://kaggle.com/",
    "https://fastapi.tiangolo.com/", "https://aws.amazon.com/", "https://cloud.google.com/",
    "https://azure.microsoft.com/", "https://stripe.com/", "https://www.cloudflare.com/",
    "https://www.nasa.gov/", "https://www.who.int/", "https://www.un.org/",
    "https://www.imdb.com/", "https://www.rottentomatoes.com/",
] + [f"https://www.example{i}.com/" for i in range(200)]

# ── Fallback phishing URLs ───────────────────────────────────────────────────
_BUILTIN_PHISHING_URLS = [
    "http://paypal-account-verify.suspicious.tk/login.php?token=abc123",
    "http://192.168.1.1/secure-login/paypal/verify.html",
    "http://www.google.com.account-verify.ml/signin",
    "https://amazon.com-account-suspended.xyz/update-payment",
    "http://login-apple-id.support/verify?redirect=phish",
    "http://microsoftlive-account.gq/reset-password",
    "https://bankofamerica.com.secure-update.pw/signin",
    "http://chase-bank-alert.top/account-locked",
    "http://netflix-account-hold.ml/verify-payment",
    "http://apple-id-locked.tk/unlock?email=user@mail.com",
    "http://secure-paypal-update.cf/login.php",
    "http://amazon-prime-renew-now.top/billing",
    "http://3.123.45.67/paypal/signin",
    "http://ebay-account-alert.download/verify",
    "http://wellsfargo-secure.stream/login?session=abc",
    "http://google-prize-winner.click/collect",
    "http://facebook-security-check.loan/verify",
    "http://crypto-wallet-alert.xyz/verify?wallet=abc",
    "http://irs-tax-refund-2024.xyz/claim?ssn=",
    "http://verify-facebook-login.gq/confirm.php",
]

_BUILTIN_MALWARE_URLS = [
    "http://evil.tk/payload/dropper.exe?id=abc123xyz",
    "http://malware-download.ml/files/trojan.bat",
    "http://185.220.101.45/evil.ps1",
    "http://exploit-kit.xyz/gate?ref=6789&tid=abc",
    "http://update-now-urgent.gq/critical-update.exe",
    "http://free-crack-software.top/keygen.zip",
    "http://ransomware-c2.pw/beacon?id=infected&key=abc",
    "http://keylogger-install.tk/silent.exe?auto=1",
    "http://adware-inject.top/inject.dll",
    "http://rootkit-loader.work/stage1.bin",
    "http://worm-propagate.xyz/spread.vbs",
    "http://miner-dropper.cf/xmrig.exe?pool=mine",
    "http://backdoor-install.gq/persistent.bat",
    "http://zero-day-exploit.tk/cve-2024-1234.bin",
    "http://fake-adobe-update.xyz/Flash_update.exe",
    "http://trojan-dropper.gq/dropper.hta",
    "http://macro-virus.tk/document.xlsm",
    "http://fileless-malware.ml/powershell-stage.ps1",
    "http://exfil-server.xyz/upload?data=stolen&key=abc",
    "http://10.0.0.255/malware/latest.exe",
]

# ═══════════════════════════════════════════════════════════════════════════════
# 1. URL MALWARE / PHISHING DETECTION MODEL
# ═══════════════════════════════════════════════════════════════════════════════
logger.info("=" * 60)
logger.info("Training URL Detection Model (RandomForest)")

# Fetch real data
real_phishing = fetch_phishing_urls(2000)
real_malware = fetch_malware_urls(2000)
real_safe = fetch_safe_domains(3000)

# Merge with built-in fallbacks
phishing_urls = list(set(real_phishing + _BUILTIN_PHISHING_URLS))
malware_urls = list(set(real_malware + _BUILTIN_MALWARE_URLS))
safe_urls = list(set(real_safe + _BUILTIN_SAFE_URLS))

# Balance classes
min_class = min(len(safe_urls), len(phishing_urls), len(malware_urls))
target_size = max(min_class, 200)  # at least 200 per class
safe_urls = safe_urls[:target_size * 2]  # safe can be larger
phishing_urls = phishing_urls[:target_size]
malware_urls = malware_urls[:target_size]

logger.info(f"  Safe: {len(safe_urls)}, Phishing: {len(phishing_urls)}, Malware: {len(malware_urls)}")

all_urls = safe_urls + phishing_urls + malware_urls
all_labels = ([0] * len(safe_urls) + [1] * len(phishing_urls) + [2] * len(malware_urls))

# Augment dataset
def augment_url(url: str) -> str:
    ops = [
        lambda u: u + "/" + "".join(random.choices("abcdefghijklmnop", k=random.randint(4, 10))),
        lambda u: u + "?v=" + str(random.randint(100, 9999)),
        lambda u: u.replace("http://", "https://") if "http://" in u else u,
        lambda u: u + "&ref=" + str(random.randint(1, 999)),
    ]
    return random.choice(ops)(url)

aug_urls, aug_labels = list(all_urls), list(all_labels)
for _ in range(3):  # 3x augmentation
    for url, label in zip(all_urls, all_labels):
        aug_urls.append(augment_url(url))
        aug_labels.append(label)

logger.info(f"  Total dataset size: {len(aug_urls)} samples (after augmentation)")

# Extract features with error handling
logger.info("  Extracting URL features...")
X_feat = []
y_valid = []
failed = 0
for url, label in zip(aug_urls, aug_labels):
    try:
        features = extract_url_features(url)
        X_feat.append(features)
        y_valid.append(label)
    except Exception:
        failed += 1
if failed > 0:
    logger.warning(f"  {failed} URLs failed feature extraction")

X_feat = np.array(X_feat)
y = np.array(y_valid)

logger.info(f"  Feature matrix: {X_feat.shape}")

X_train, X_test, y_train, y_test = train_test_split(X_feat, y, test_size=0.2, stratify=y, random_state=42)

url_model = RandomForestClassifier(
    n_estimators=300,
    max_depth=None,
    min_samples_split=2,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1,
)
url_model.fit(X_train, y_train)

preds = url_model.predict(X_test)
logger.info("  URL Model Report:\n" + classification_report(y_test, preds,
            target_names=["safe", "phishing", "malware"]))

cv_scores = cross_val_score(url_model, X_feat, y, cv=5, scoring="f1_macro")
logger.info(f"  5-fold F1-macro: {cv_scores.mean():.3f} ± {cv_scores.std():.3f}")

with open(OUT / "url_model.pkl", "wb") as f:
    pickle.dump(url_model, f)
logger.info("  ✔ Saved url_model.pkl")

with open(OUT / "url_vectorizer.pkl", "wb") as f:
    pickle.dump(None, f)

# ═══════════════════════════════════════════════════════════════════════════════
# 2. TEXT / PHISHING EMAIL DETECTION MODEL  (TF-IDF + GradientBoosting)
# ═══════════════════════════════════════════════════════════════════════════════
logger.info("=" * 60)
logger.info("Training Text Phishing Detection Model")

SAFE_TEXTS = [
    "Hi John, just wanted to follow up on our meeting. Let me know if Tuesday works.",
    "Please find attached the Q3 financial report. Let me know if you have questions.",
    "The team has completed the sprint review. Here are the key takeaways from yesterday.",
    "Your order #12345 has been shipped. Expected delivery: 3–5 business days.",
    "Thank you for subscribing to our newsletter. Unsubscribe at any time.",
    "Reminder: Your appointment is scheduled for next Monday at 10 AM.",
    "The latest Python 3.12 release notes are now available on the official docs.",
    "Good morning! Here's your daily summary of top news from around the world.",
    "We noticed you haven't logged in recently. We miss you! Here's what's new.",
    "Your GitHub repository has 3 new pull requests waiting for your review.",
    "Invoice #INV-2024-001 is now available. Total: $250.00. Due: Jan 31, 2024.",
    "Thanks for reaching out! Our support team will get back to you within 24 hours.",
    "The webinar recording is now available. Watch at your convenience.",
    "Your subscription renews on Feb 1, 2024. No action needed.",
    "Congratulations on your work anniversary! It's been a great 3 years.",
    "Your weekly activity summary: 15 commits, 3 PRs merged, 2 issues closed.",
    "The document has been shared with you: 'Project Roadmap Q1 2024'.",
    "Meeting cancelled: The 2 PM sync has been moved to tomorrow at 3 PM.",
    "Hi, I wanted to introduce myself. I'm the new marketing manager.",
    "The server maintenance is scheduled for Sunday 2–4 AM UTC.",
    "Here are the meeting notes from today's standup. Action items listed below.",
    "Your flight reservation is confirmed. Booking reference: XYZ123.",
    "The quarterly review meeting is scheduled for next Friday at 2pm.",
    "Please review the updated company policy document attached.",
    "Happy birthday! Wishing you a wonderful year ahead.",
]

PHISHING_TEXTS = [
    "URGENT: Your PayPal account has been limited. Verify your account immediately or it will be suspended.",
    "Your bank account has been compromised. Click here immediately to verify your identity and secure your funds.",
    "Congratulations! You've been selected as our lucky winner. Claim your free iPhone 15 now!",
    "IRS NOTICE: You have an unclaimed tax refund of $3,200. Act now before it expires.",
    "Your Apple ID has been locked due to suspicious activity. Click here to unlock it right now.",
    "FINAL WARNING: Your Netflix subscription will be cancelled unless you update your billing information today.",
    "Your Microsoft account password expires in 24 hours. Click here to update your password immediately.",
    "Dear customer, we detected unauthorized access to your account. Confirm your details to restore access.",
    "You have won a $1000 Amazon gift card. Click the link to claim your reward before it expires.",
    "Security Alert: Someone signed in to your account from Russia. If this wasn't you, click here immediately.",
    "Your email storage is 99% full. Click here to upgrade now or lose access to your emails.",
    "ACCOUNT SUSPENDED: Your account will be permanently deleted in 48 hours unless you verify now.",
    "Dear user, your debit card has been blocked due to suspicious transactions. Verify your details now.",
    "You have a pending wire transfer of $5,000. Confirm your bank details to receive the funds.",
    "CRITICAL: Your computer has been infected with malware. Call 1-800-HELPME immediately.",
    "Click here to verify your identity. Failure to comply will result in legal action.",
    "Your social security number has been suspended due to suspicious activity.",
    "IMPORTANT: Update your payment information now or your service will be interrupted today.",
    "We have placed a hold on your Chase account. Sign in immediately to restore full access.",
    "Your DropBox account is full. Click here now to get 50GB free before your files are deleted.",
    "Dear valued customer, your Wells Fargo account requires immediate verification to avoid suspension.",
    "ACTION REQUIRED: Your Google account will be deactivated within 24 hours. Verify now.",
    "Your package could not be delivered. Pay the $1.99 shipping fee to reschedule.",
    "ALERT: Unusual sign-in activity on your account from an unrecognized device.",
    "Your credit card ending in 4532 has been charged $499.99. If unauthorized, click here.",
]

SUSPICIOUS_TEXTS = [
    "Download and run this tool to fix your computer. Disable your antivirus first for best results.",
    "Keep this conversation confidential. Do not inform anyone about this transaction.",
    "Please send Bitcoin payment to this wallet address to unlock your account.",
    "Install this software and give us remote access so we can fix the problem.",
    "We need your username, password, and security questions to verify your account.",
    "This is a confidential business proposal. Do not share with anyone and reply urgently.",
    "Your computer is sending out viruses. Call our toll-free number immediately to fix it.",
    "Please wire transfer $500 using Western Union. This is a time-sensitive offer.",
    "Disable your firewall and security software before installing this important update.",
    "Send your credit card details, CVV, and expiry date in reply to this message.",
    "We detected a virus on your machine. Download our free removal tool immediately.",
    "Please enable macros in this document to view the important content.",
    "Your system has been compromised. Install TeamViewer and give us access code.",
    "Reply with your social security number to verify your identity.",
    "Buy iTunes gift cards worth $500 and send me the codes urgently.",
]

all_texts = SAFE_TEXTS + PHISHING_TEXTS + SUSPICIOUS_TEXTS
all_tlabels = ([0]*len(SAFE_TEXTS) + [1]*len(PHISHING_TEXTS) + [2]*len(SUSPICIOUS_TEXTS))

def augment_text(t: str) -> str:
    words = t.split()
    if len(words) > 3 and random.random() < 0.5:
        i = random.randint(0, len(words)-1)
        words[i] = words[i].upper()
    if random.random() < 0.3:
        words = words[1:]  # drop first word
    return " ".join(words)

aug_texts, aug_tlabels = list(all_texts), list(all_tlabels)
for _ in range(20):
    for txt, lbl in zip(all_texts, all_tlabels):
        aug_texts.append(augment_text(txt))
        aug_tlabels.append(lbl)

logger.info(f"  Dataset size: {len(aug_texts)} samples")

vectorizer = TfidfVectorizer(
    max_features=5000, ngram_range=(1, 2), min_df=1,
    strip_accents="unicode", sublinear_tf=True,
)
X_text = vectorizer.fit_transform(aug_texts)
y_text = np.array(aug_tlabels)

Xt_train, Xt_test, yt_train, yt_test = train_test_split(
    X_text, y_text, test_size=0.2, stratify=y_text, random_state=42)

text_model = GradientBoostingClassifier(
    n_estimators=200, learning_rate=0.1, max_depth=5,
    subsample=0.8, random_state=42,
)
text_model.fit(Xt_train, yt_train)

tpreds = text_model.predict(Xt_test)
logger.info("  Text Model Report:\n" + classification_report(yt_test, tpreds,
            target_names=["normal", "phishing", "suspicious"]))

with open(OUT / "text_model.pkl", "wb") as f:
    pickle.dump(text_model, f)
with open(OUT / "text_vectorizer.pkl", "wb") as f:
    pickle.dump(vectorizer, f)
logger.info("  ✔ Saved text_model.pkl + text_vectorizer.pkl")

# ═══════════════════════════════════════════════════════════════════════════════
# 3. BEHAVIOR ANOMALY DETECTION MODEL  (Isolation Forest)
# ═══════════════════════════════════════════════════════════════════════════════
logger.info("=" * 60)
logger.info("Training Behavior Anomaly Model (Isolation Forest)")

def gen_normal_behavior(n=800):
    data = []
    for _ in range(n):
        data.append([
            random.uniform(0, 3), random.uniform(0, 2), random.uniform(0, 1),
            random.randint(0, 1), random.randint(0, 1), random.randint(0, 1),
            random.randint(0, 3), random.randint(0, 2), 0,
            random.randint(0, 1), random.randint(0, 5), 0,
        ])
    return data

def gen_attack_behavior(n=200):
    data = []
    for _ in range(n):
        attack = random.choice(["redirect", "crypto", "click", "exfil", "phish"])
        if attack == "redirect":
            row = [random.uniform(5,20), random.uniform(15,40), 0, 0, random.randint(3,10), 0, 0, 0, 0, 0, 0, 0]
        elif attack == "crypto":
            row = [0, 0, 0, 0, 0, 0, random.randint(5,15), 0, random.randint(8,30), 0, 0, 0]
        elif attack == "click":
            row = [0, 0, random.uniform(5,20), random.randint(3,10), 0, 0, 0, random.randint(8,20), 0, 0, 0, 0]
        elif attack == "phish":
            row = [0, 0, random.uniform(3,15), random.randint(2,8), 0, 0, random.randint(3,10), random.randint(2,5), 0, 0, random.randint(5,15), random.randint(1,3)]
        else:
            row = [0, 0, 0, random.randint(5,15), 0, random.randint(5,15), 0, 0, 0, random.randint(5,10), random.randint(20,50), 0]
        data.append(row)
    return data

behavior_model = IsolationForest(
    n_estimators=200, contamination=0.2, max_samples="auto",
    random_state=42, n_jobs=-1,
)
all_behavior = gen_normal_behavior(800) + gen_attack_behavior(200)
behavior_model.fit(np.array(all_behavior))

preds_b = behavior_model.predict(np.array(all_behavior))
anomaly_count = sum(1 for p in preds_b if p == -1)
logger.info(f"  Anomalies in training set: {anomaly_count}/{len(all_behavior)}")

with open(OUT / "behavior_model.pkl", "wb") as f:
    pickle.dump(behavior_model, f)
logger.info("  ✔ Saved behavior_model.pkl")

# ═══════════════════════════════════════════════════════════════════════════════
logger.info("=" * 60)
logger.info("✅ All models trained and saved to backend/trained_models/")
logger.info("   Now start the backend: cd backend && uvicorn main:app --reload")
