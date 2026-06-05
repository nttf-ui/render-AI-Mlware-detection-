"""
Sentinel AI — AI Ad / Tracker Detection Endpoint
Classifies URLs and page metadata as: SAFE / AD / TRACKER / MALWARE / PHISHING
Uses heuristic + feature-based analysis.
"""

import re, math, time, logging
from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional

logger = logging.getLogger("sentinel_ai.ad_detect")
router = APIRouter(prefix="/api/v1", tags=["ad-detection"])


class AdDetectRequest(BaseModel):
    url: str = ""
    scripts: list[str] = []
    iframes: int = 0
    external_requests: int = 0
    dom_injections: int = 0
    page_url: str = ""


# ── Known ad/tracker domain patterns ────────────────────────────────────────

AD_PATTERNS = [
    r"doubleclick\.net", r"googlesyndication\.com", r"googleadservices\.com",
    r"adservice\.google\.com", r"ads\.youtube\.com", r"adnxs\.com",
    r"pubmatic\.com", r"openx\.net", r"amazon-adsystem\.com",
    r"rubiconproject\.com", r"casalemedia\.com", r"smartadserver\.com",
    r"media\.net", r"revcontent\.com", r"mgid\.com", r"propellerads\.com",
    r"popads\.net", r"popcash\.net", r"exoclick\.com", r"trafficjunky\.com",
    r"adsterra\.com", r"adcash\.com", r"admaven\.com", r"revenuehits\.com",
    r"moatads\.com", r"serving-sys\.com", r"smaato\.net",
    r"ads\.linkedin\.com", r"ads\.twitter\.com", r"an\.facebook\.com",
    r"ads\.tiktok\.com",
]

TRACKER_PATTERNS = [
    r"googletagmanager\.com", r"google-analytics\.com", r"analytics\.google\.com",
    r"connect\.facebook\.net", r"pixel\.facebook\.com", r"analytics\.tiktok\.com",
    r"analytics\.twitter\.com", r"scorecardresearch\.com", r"taboola\.com",
    r"outbrain\.com", r"criteo\.com", r"hotjar\.com", r"fullstory\.com",
    r"mouseflow\.com", r"clarity\.ms", r"smartlook\.com", r"logrocket\.com",
    r"segment\.(io|com)", r"mixpanel\.com", r"amplitude\.com",
    r"heapanalytics\.com", r"pendo\.io", r"newrelic\.com", r"nr-data\.net",
    r"fingerprintjs\.com", r"datadome\.co", r"perimeterx\.net",
    r"demdex\.net", r"omtrdc\.net", r"bluekai\.com", r"krxd\.net",
    r"quantserve\.com", r"adsrvr\.org",
]

MALWARE_PATTERNS = [
    r"coinhive\.com", r"coin-hive\.com", r"jsecoin\.com", r"cryptoloot\.pro",
    r"minero\.cc", r"webmine\.cz",
]

PHISHING_INDICATORS = [
    r"paypal.*verify", r"bank.*login", r"secure.*update",
    r"account.*confirm", r"signin.*password",
]

_ad_re = [re.compile(p, re.I) for p in AD_PATTERNS]
_tracker_re = [re.compile(p, re.I) for p in TRACKER_PATTERNS]
_malware_re = [re.compile(p, re.I) for p in MALWARE_PATTERNS]
_phishing_re = [re.compile(p, re.I) for p in PHISHING_INDICATORS]


def url_entropy(url: str) -> float:
    if not url:
        return 0.0
    freq = {}
    for c in url:
        freq[c] = freq.get(c, 0) + 1
    length = len(url)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def classify_url(url: str) -> tuple[str, float, list[str]]:
    """Returns (label, confidence, warnings)."""
    warnings = []

    if any(r.search(url) for r in _malware_re):
        return "malware", 0.95, ["Known crypto-miner / malware domain detected."]

    if any(r.search(url) for r in _phishing_re):
        warnings.append("URL matches phishing indicator pattern.")
        return "phishing", 0.80, warnings

    if any(r.search(url) for r in _ad_re):
        return "ad", 0.92, ["Known ad network domain."]

    if any(r.search(url) for r in _tracker_re):
        return "tracker", 0.90, ["Known tracker/analytics domain."]

    return "safe", 0.70, []


def compute_risk_score(label: str, entropy: float, iframes: int,
                       external_requests: int, dom_injections: int) -> float:
    base = {"safe": 5, "ad": 25, "tracker": 30, "malware": 90, "phishing": 85}.get(label, 15)
    score = base
    if entropy > 5.0:
        score += min(15, (entropy - 5.0) * 5)
    score += min(20, iframes * 4)
    score += min(15, external_requests * 0.5)
    score += min(15, dom_injections * 3)
    return min(100.0, round(score, 1))


@router.post("/detect-ad")
async def detect_ad(req: AdDetectRequest):
    all_urls = [req.url] + req.scripts
    all_urls = [u for u in all_urls if u]

    combined_label = "safe"
    combined_confidence = 0.7
    all_warnings = []
    label_priority = {"safe": 0, "ad": 1, "tracker": 2, "phishing": 3, "malware": 4}

    for u in all_urls:
        label, conf, warnings = classify_url(u)
        all_warnings.extend(warnings)
        if label_priority.get(label, 0) > label_priority.get(combined_label, 0):
            combined_label = label
            combined_confidence = conf

    entropy = url_entropy(req.url)
    risk_score = compute_risk_score(
        combined_label, entropy, req.iframes,
        req.external_requests, req.dom_injections,
    )

    if entropy > 5.5:
        all_warnings.append(f"High URL entropy ({entropy:.2f}) — possible obfuscation.")
    if req.iframes > 3:
        all_warnings.append(f"{req.iframes} iframes detected — possible ad injection.")
    if req.dom_injections > 5:
        all_warnings.append(f"{req.dom_injections} DOM injections — possible hidden scripts.")

    return {
        "label": combined_label,
        "confidence": round(combined_confidence, 3),
        "risk_score": risk_score,
        "warnings": list(set(all_warnings)),
        "details": {
            "url_entropy": round(entropy, 4),
            "iframes": req.iframes,
            "external_requests": req.external_requests,
            "dom_injections": req.dom_injections,
            "scripts_analyzed": len(req.scripts),
        },
        "timestamp": int(time.time()),
        "engine": "Sentinel AI Ad Detection v1.0",
    }
