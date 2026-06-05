"""
routers/scan_text.py
POST /api/v1/scan-text
Advanced phishing / social-engineering detection in emails, page content, etc.
Uses ML model + 60+ keyword patterns + structural analysis.
"""

import re
import logging
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel, field_validator

try:
    from ..utils.response import build_response
    from ..utils import model_loader
except ImportError:
    from utils.response import build_response
    from utils import model_loader
    from utils.limiter import limiter

logger = logging.getLogger("sentinel_ai.scan_text")
router = APIRouter()
try:
    from ..utils.limiter import limiter
except ImportError:
    pass

# ── Phishing keyword patterns (high confidence) ──────────────────────────────
_PHISHING_KEYWORDS = [
    r"\bverify your (account|identity|email|password)\b",
    r"\bconfirm your (password|identity|info|details|billing)\b",
    r"\bsuspicious (activity|login|sign.?in|transaction)\b",
    r"\bclick here immediately\b",
    r"\byour account (will be|has been|is being) (suspended|locked|disabled|closed|terminated)\b",
    r"\bact now\b",
    r"\burgent (action|notice|request|update|response)\b",
    r"\bwin(ner)?\b.*\bprize\b",
    r"\bclaim your (reward|gift|prize|bonus)\b",
    r"\bbank (account|details|transfer|information)\b",
    r"\bsocial security\b",
    r"\birs\b.*\b(refund|penalty|audit)\b",
    r"\bpaypal\b.*\b(limited|restrict|suspend|unusual)\b",
    r"\bupdate (billing|payment|card|bank) (info|details|now|immediately)\b",
    r"\bfree (iphone|gift|money|cash|laptop|prize)\b",
    r"\b(login|sign.?in) to (verify|confirm|secure|unlock)\b",
    r"\bpassword (expire|reset|change) immediately\b",
    r"\baccount (expire|suspend|terminat|locked|compromised)\b",
    r"\bunauthorized (access|transaction|activity|login)\b",
    r"\byou have been selected\b",
    r"\bcongratulations.*won\b",
    r"\b(click|tap) (the )?(link|button|here) (below|now|immediately)\b",
    r"\bverification required\b",
    r"\bsecurity (alert|warning|notice|update)\b",
    r"\b(confirm|verify) within \d+ (hours?|minutes?|days?)\b",
    r"\byour.*(payment|card|credit).*(declined|failed|rejected)\b",
    r"\b(apple|google|microsoft|amazon|netflix) (id|account).*(locked|suspended|compromised)\b",
    r"\bwe (detected|noticed|found) (unusual|suspicious|unauthorized)\b",
    r"\b(restore|recover|unlock) (your )?(account|access)\b",
    r"\b(final|last) (warning|notice|chance|reminder)\b",
    r"\bfailure to (comply|respond|verify|update) (will|may) result\b",
    r"\blegal (action|proceedings|consequences)\b",
    r"\byour (package|shipment|delivery) (is|has been) (held|delayed|returned)\b",
    r"\b(refund|reimbursement) of \$[\d,]+\b",
    r"\binheritance.*\$[\d,]+\b",
    r"\blottery.*\$[\d,]+\b",
    r"\bpending (wire )?transfer\b",
    r"\bfrom a (deceased|late) (client|customer|relative)\b",
]

# ── Suspicious keywords (medium confidence) ──────────────────────────────────
_SUSPICIOUS_KEYWORDS = [
    r"\bdownload and run\b",
    r"\bdisable (antivirus|firewall|security|defender|protection)\b",
    r"\b(wire transfer|western union|bitcoin|crypto|btc)\b",
    r"\bdo not (tell|inform|report|share|discuss)\b",
    r"\bkeep this (confidential|secret|private)\b",
    r"\bremote (access|desktop|control)\b",
    r"\binstall (this|the) (software|tool|program|app|update)\b",
    r"\bgive (us|me) (your|the) (password|login|credentials|card)\b",
    r"\bsend (your|the) (credit card|ssn|social security|bank|routing)\b",
    r"\b(username|password|cvv|pin|ssn)\b.*\breply\b",
    r"\bcall (this|our|the) (number|toll.?free|helpline)\b",
    r"\byour computer (is|has been) (infected|compromised|hacked)\b",
    r"\btechnical support\b.*\bcall\b",
    r"\b(moneygram|gift card|itunes card|google play card)\b",
    r"\bpay (via|using|with) (bitcoin|crypto|gift card)\b",
    r"\benable (macros|editing|content)\b",
]

# ── Urgency language patterns ────────────────────────────────────────────────
_URGENCY_PATTERNS = [
    r"\b(immediately|urgent|asap|right now|right away)\b",
    r"\bexpires? (today|soon|tonight|in \d+ hours?)\b",
    r"\b(act|respond|reply|click|verify|confirm) (now|immediately|today|asap)\b",
    r"\btime.?(sensitive|limited|critical)\b",
    r"\b(only|just) \d+ (hours?|minutes?|days?) (left|remaining)\b",
    r"\bdon'?t (delay|wait|ignore)\b",
    r"\blimited.?time\b",
]


def _keyword_score(text: str) -> tuple[float, list[str]]:
    text_lower = text.lower()
    matched = []
    score = 0.0
    for pat in _PHISHING_KEYWORDS:
        if re.search(pat, text_lower):
            matched.append(re.sub(r"\\b", "", pat)[:60])
            score += 0.10
    for pat in _SUSPICIOUS_KEYWORDS:
        if re.search(pat, text_lower):
            matched.append(re.sub(r"\\b", "", pat)[:60])
            score += 0.06
    # Urgency multiplier
    urgency_count = sum(1 for pat in _URGENCY_PATTERNS if re.search(pat, text_lower))
    if urgency_count > 0:
        score += urgency_count * 0.04
        matched.append(f"urgency_language({urgency_count})")
    return min(score, 1.0), matched


def _structural_analysis(text: str) -> tuple[float, list[str]]:
    """Analyze text structure for phishing indicators."""
    signals = []
    score = 0.0

    # ALL CAPS ratio
    words = text.split()
    if words:
        caps_words = sum(1 for w in words if w.isupper() and len(w) > 2)
        caps_ratio = caps_words / len(words)
        if caps_ratio > 0.3:
            score += 0.08
            signals.append(f"Excessive capitalization ({caps_ratio:.0%})")

    # Exclamation mark density
    excl_count = text.count("!")
    if excl_count > 5:
        score += 0.05
        signals.append(f"High exclamation usage ({excl_count})")

    # URL count
    urls = re.findall(r"https?://\S+", text)
    if len(urls) > 3:
        score += 0.05
        signals.append(f"{len(urls)} URLs embedded")

    # Mismatched URLs (display text ≠ href)
    link_mismatches = re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>([^<]+)</a>', text, re.I)
    for href, display in link_mismatches:
        if "http" in display.lower() and href.lower().replace("https://", "").replace("http://", "").split("/")[0] != display.lower().replace("https://", "").replace("http://", "").split("/")[0]:
            score += 0.12
            signals.append("URL display text doesn't match actual link")
            break

    # Generic greetings
    if re.search(r"^(dear (customer|user|member|sir|madam|valued|account holder)|hello,?\s*$)", text[:200], re.I | re.M):
        score += 0.04
        signals.append("Generic/impersonal greeting")

    # Sender impersonation
    impersonated = re.findall(r"\b(paypal|apple|google|microsoft|amazon|netflix|bank of america|chase|wells fargo|citibank|facebook|instagram|whatsapp)\b", text[:500], re.I)
    if impersonated:
        score += 0.05
        signals.append(f"Brand mention: {', '.join(set(s.lower() for s in impersonated[:3]))}")

    return min(score, 0.4), signals


class TextRequest(BaseModel):
    text: str
    context: str = "general"

    @field_validator("text")
    @classmethod
    def not_empty(cls, v):
        v = v.strip()
        if not v:
            raise ValueError("text must not be empty")
        if len(v) > 50_000:
            raise ValueError("text too long (max 50,000 chars)")
        return v


@router.post("/scan-text")
@limiter.limit("60/minute")
async def scan_text(request: Request, body: TextRequest):
    text = body.text
    logger.info(f"Scanning text ({len(text)} chars, context={body.context})")

    warnings = []
    matched = []

    # ── ML model (TF-IDF + classifier) ──────────────────────────────────────
    model = model_loader.get("text_model")
    vectorizer = model_loader.get("text_vectorizer")

    if model is not None and vectorizer is not None:
        X = vectorizer.transform([text])
        pred = model.predict(X)[0]
        proba = model.predict_proba(X)[0]
        label_map = {0: "safe", 1: "phishing", 2: "suspicious"}
        ml_label = label_map.get(int(pred), "suspicious")
        ml_confidence = float(max(proba))
        ml_risk = round((1 - float(proba[0])) * 100, 1)
    else:
        ml_label, ml_confidence, ml_risk = "safe", 0.5, 0.0
        warnings.append("ML model not loaded — keyword + structural analysis active.")

    # ── Keyword analysis ────────────────────────────────────────────────────
    kw_score, matched = _keyword_score(text)
    kw_risk = round(kw_score * 100, 1)

    # ── Structural analysis ─────────────────────────────────────────────────
    struct_score, struct_signals = _structural_analysis(text)
    struct_risk = round(struct_score * 100, 1)

    # ── Combine scores ──────────────────────────────────────────────────────
    combined_risk = max(ml_risk, kw_risk + struct_risk)
    combined_risk = min(combined_risk, 100.0)

    if combined_risk >= 60 or kw_score >= 0.50:
        final_label = "phishing"
        final_confidence = max(ml_confidence, 0.85)
    elif combined_risk >= 30 or kw_score >= 0.20:
        final_label = "suspicious"
        final_confidence = max(ml_confidence, 0.70)
    else:
        final_label = ml_label if ml_label != "safe" else "safe"
        final_confidence = ml_confidence if ml_label != "safe" else max(ml_confidence, 0.90)

    # Override: if ML says phishing but keywords don't, still trust ML
    if ml_label in ("phishing", "suspicious") and final_label == "safe":
        final_label = ml_label
        combined_risk = max(combined_risk, ml_risk)

    # ── Build warnings ──────────────────────────────────────────────────────
    if matched:
        warnings.append(f"Matched {len(matched)} phishing indicators: {', '.join(matched[:5])}")
    if struct_signals:
        warnings.extend(struct_signals)

    urls_found = re.findall(r"https?://\S+", text)
    if urls_found:
        warnings.append(f"{len(urls_found)} URL(s) embedded — scan them individually for full protection.")

    urgency_hit = any(re.search(pat, text, re.I) for pat in _URGENCY_PATTERNS)
    if urgency_hit:
        warnings.append("Urgency/pressure language detected — common phishing tactic.")

    return build_response(
        final_label, final_confidence, combined_risk,
        details={
            "char_count": len(text),
            "word_count": len(text.split()),
            "urls_embedded": len(urls_found),
            "context": body.context,
            "keywords_hit": matched[:10],
            "keyword_score": kw_risk,
            "structural_score": struct_risk,
            "ml_score": ml_risk,
            "ml_label": ml_label,
        },
        warnings=warnings,
    )
