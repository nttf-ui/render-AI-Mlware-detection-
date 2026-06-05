"""
routers/threat_intel.py
Multi-source threat intelligence.

URL scanning is intentionally conservative to reduce false positives:
primary sources are Google Safe Browsing, VirusTotal, URLhaus, and PhishTank.
Supplemental sources (IP reputation, OTX, Shodan) are available for telemetry
but not required for URL threat overrides in scan_url.
"""

import os
import logging
import hashlib
import time
import base64
import asyncio
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Request, HTTPException, Query
from pydantic import BaseModel

try:
    from ..utils.limiter import limiter
except ImportError:
    from utils.limiter import limiter

logger = logging.getLogger("sentinel_ai.threat_intel")
router = APIRouter()

VT_API_KEY   = os.getenv("VIRUSTOTAL_API_KEY", "")
GSB_API_KEY  = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
PHISHTANK_KEY = os.getenv("PHISHTANK_API_KEY", "")
IPQS_KEY     = os.getenv("IPQUALITYSCORE_API_KEY", "")
OTX_KEY      = os.getenv("ALIENVAULT_OTX_KEY", "")
HYBRID_KEY   = os.getenv("HYBRID_ANALYSIS_API_KEY", "")

_cache: dict = {}
CACHE_TTL = 600

def _ck(prefix: str, value: str) -> str:
    return f"{prefix}:{hashlib.md5(value.encode()).hexdigest()}"

def _get_cached(key: str):
    e = _cache.get(key)
    if e and time.time() - e["ts"] < CACHE_TTL:
        return e["data"]
    return None

def _set_cached(key: str, data: dict):
    _cache[key] = {"data": data, "ts": time.time()}
    if len(_cache) > 5000:
        cutoff = time.time() - CACHE_TTL
        for k in [k for k, v in _cache.items() if v["ts"] < cutoff]:
            del _cache[k]

def _extract_hostname(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""

def _extract_ip(hostname: str) -> str:
    import re
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hostname):
        return hostname
    return ""

# ═══════════════════════════════════════════════════════════════════════════════
# 1. VIRUSTOTAL
# ═══════════════════════════════════════════════════════════════════════════════

async def _vt_scan_url(url: str) -> dict | None:
    if not VT_API_KEY:
        return None
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        async with httpx.AsyncClient(timeout=12.0) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": VT_API_KEY},
            )
            if resp.status_code == 404:
                resp = await client.post(
                    "https://www.virustotal.com/api/v3/urls",
                    headers={"x-apikey": VT_API_KEY},
                    data={"url": url},
                )
                return {"source": "virustotal", "is_threat": False, "submitted": True} if resp.status_code == 200 else None
            if resp.status_code != 200:
                return None
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = stats.get("malicious", 0)
            sus = stats.get("suspicious", 0)
            label = "malware" if mal > 3 else ("phishing" if mal > 0 else ("suspicious" if sus > 2 else "safe"))
            return {
                "source": "virustotal", "is_threat": mal > 0 or sus > 2,
                "malicious": mal, "suspicious": sus,
                "total_engines": sum(stats.values()) if stats else 0,
                "reputation": attrs.get("reputation", 0),
                "threat_label": label,
            }
    except Exception as e:
        logger.error(f"VirusTotal URL scan error: {e}")
        return None

async def vt_hash_lookup(file_hash: str) -> dict | None:
    """Public: look up file hash on VirusTotal."""
    if not VT_API_KEY:
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                headers={"x-apikey": VT_API_KEY},
            )
            if resp.status_code == 404:
                return {"source": "virustotal", "found": False, "is_threat": False}
            if resp.status_code != 200:
                return None
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal = stats.get("malicious", 0)
            return {
                "source": "virustotal", "found": True, "is_threat": mal > 0,
                "malicious": mal, "suspicious": stats.get("suspicious", 0),
                "total_engines": sum(stats.values()) if stats else 0,
                "type_description": attrs.get("type_description", ""),
                "threat_label": "malware" if mal > 0 else "safe",
                "names": attrs.get("names", [])[:5],
            }
    except Exception as e:
        logger.error(f"VirusTotal hash error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 2. GOOGLE SAFE BROWSING
# ═══════════════════════════════════════════════════════════════════════════════

async def _gsb_check_url(url: str) -> dict | None:
    if not GSB_API_KEY:
        return None
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}",
                json={
                    "client": {"clientId": "sentinel-ai", "clientVersion": "2.5.0"},
                    "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url}],
                    },
                },
            )
            if resp.status_code != 200:
                return None
            matches = resp.json().get("matches", [])
            types = [m.get("threatType", "") for m in matches]
            label = "safe"
            if "MALWARE" in types:
                label = "malware"
            elif "SOCIAL_ENGINEERING" in types:
                label = "phishing"
            elif matches:
                label = "suspicious"
            return {
                "source": "google_safe_browsing", "is_threat": len(matches) > 0,
                "threat_types": types, "match_count": len(matches),
                "threat_label": label,
            }
    except Exception as e:
        logger.error(f"GSB error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 3. URLHAUS (abuse.ch) — NO KEY NEEDED
# ═══════════════════════════════════════════════════════════════════════════════

async def urlhaus_check_url(url: str) -> dict | None:
    """Check URL against URLhaus malware URL database. No API key needed."""
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            status = data.get("query_status", "")
            if status == "no_results":
                return {"source": "urlhaus", "is_threat": False, "threat_label": "safe"}
            threat = data.get("threat", "")
            tags = data.get("tags", [])
            label = "malware"
            if "phishing" in str(tags).lower() or "phishing" in threat.lower():
                label = "phishing"
            return {
                "source": "urlhaus", "is_threat": True,
                "threat": threat, "tags": tags or [],
                "url_status": data.get("url_status", ""),
                "date_added": data.get("date_added", ""),
                "threat_label": label,
            }
    except Exception as e:
        logger.error(f"URLhaus error: {e}")
        return None

async def urlhaus_check_host(host: str) -> dict | None:
    """Check hostname against URLhaus. No API key needed."""
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": host},
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            count = data.get("url_count", 0) or 0
            if count == 0:
                return {"source": "urlhaus_host", "is_threat": False, "threat_label": "safe"}
            return {
                "source": "urlhaus_host", "is_threat": True,
                "malware_urls_hosted": count,
                "threat_label": "malware",
            }
    except Exception as e:
        logger.error(f"URLhaus host error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 4. MALWAREBAZAAR — NO KEY NEEDED
# ═══════════════════════════════════════════════════════════════════════════════

async def malwarebazaar_hash_lookup(file_hash: str) -> dict | None:
    """Check file hash against MalwareBazaar. No API key needed."""
    try:
        hash_type = "sha256_hash" if len(file_hash) == 64 else ("md5_hash" if len(file_hash) == 32 else "sha1_hash")
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_info", hash_type: file_hash},
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            if data.get("query_status") != "ok":
                return {"source": "malwarebazaar", "found": False, "is_threat": False}
            info = data.get("data", [{}])[0] if data.get("data") else {}
            return {
                "source": "malwarebazaar", "found": True, "is_threat": True,
                "signature": info.get("signature", ""),
                "file_type": info.get("file_type", ""),
                "tags": info.get("tags", []),
                "threat_label": "malware",
            }
    except Exception as e:
        logger.error(f"MalwareBazaar error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 5. PHISHTANK
# ═══════════════════════════════════════════════════════════════════════════════

async def _phishtank_check_url(url: str) -> dict | None:
    if not PHISHTANK_KEY:
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://checkurl.phishtank.com/checkurl/",
                data={
                    "url": url,
                    "format": "json",
                    "app_key": PHISHTANK_KEY,
                },
            )
            if resp.status_code != 200:
                return None
            data = resp.json().get("results", {})
            is_phish = data.get("in_database", False) and data.get("valid", False)
            return {
                "source": "phishtank", "is_threat": is_phish,
                "verified": data.get("verified", False),
                "threat_label": "phishing" if is_phish else "safe",
            }
    except Exception as e:
        logger.error(f"PhishTank error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 6. ABUSEIPDB
# ═══════════════════════════════════════════════════════════════════════════════

async def _abuseipdb_check(ip: str) -> dict | None:
    if not ABUSEIPDB_KEY or not ip:
        return None
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            )
            if resp.status_code != 200:
                return None
            d = resp.json().get("data", {})
            score = d.get("abuseConfidenceScore", 0)
            label = "malware" if score > 80 else ("suspicious" if score > 30 else "safe")
            return {
                "source": "abuseipdb", "is_threat": score > 30,
                "abuse_score": score, "total_reports": d.get("totalReports", 0),
                "country": d.get("countryCode", ""), "isp": d.get("isp", ""),
                "threat_label": label,
            }
    except Exception as e:
        logger.error(f"AbuseIPDB error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 7. SHODAN INTERNETDB — NO KEY NEEDED
# ═══════════════════════════════════════════════════════════════════════════════

async def _shodan_internetdb(ip: str) -> dict | None:
    if not ip:
        return None
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(f"https://internetdb.shodan.io/{ip}")
            if resp.status_code != 200:
                return None
            d = resp.json()
            vulns = d.get("vulns", [])
            label = "suspicious" if len(vulns) > 3 else "safe"
            return {
                "source": "shodan_internetdb", "is_threat": len(vulns) > 0,
                "open_ports": d.get("ports", []),
                "vulns": vulns[:10], "hostnames": d.get("hostnames", []),
                "threat_label": label,
            }
    except Exception as e:
        logger.error(f"Shodan error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 8. IPQUALITYSCORE
# ═══════════════════════════════════════════════════════════════════════════════

async def _ipqs_check_url(url: str) -> dict | None:
    if not IPQS_KEY:
        return None
    try:
        import urllib.parse
        encoded = urllib.parse.quote(url, safe="")
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"https://ipqualityscore.com/api/json/url/{IPQS_KEY}/{encoded}",
                params={"strictness": 1},
            )
            if resp.status_code != 200:
                return None
            d = resp.json()
            if not d.get("success", False):
                return None
            risk = d.get("risk_score", 0)
            label = "safe"
            if d.get("malware", False):
                label = "malware"
            elif d.get("phishing", False):
                label = "phishing"
            elif d.get("suspicious", False) or risk > 75:
                label = "suspicious"
            return {
                "source": "ipqualityscore", "is_threat": risk > 75,
                "risk_score": risk, "malware": d.get("malware", False),
                "phishing": d.get("phishing", False),
                "suspicious": d.get("suspicious", False),
                "domain_age_days": d.get("domain_age", {}).get("human", ""),
                "threat_label": label,
            }
    except Exception as e:
        logger.error(f"IPQS error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# 9. ALIENVAULT OTX
# ═══════════════════════════════════════════════════════════════════════════════

async def _otx_check_url(hostname: str) -> dict | None:
    if not OTX_KEY or not hostname:
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"https://otx.alienvault.com/api/v1/indicators/hostname/{hostname}/general",
                headers={"X-OTX-API-KEY": OTX_KEY},
            )
            if resp.status_code != 200:
                return None
            d = resp.json()
            pulse_count = d.get("pulse_info", {}).get("count", 0)
            label = "malware" if pulse_count > 5 else ("suspicious" if pulse_count > 0 else "safe")
            return {
                "source": "alienvault_otx", "is_threat": pulse_count > 0,
                "pulse_count": pulse_count,
                "threat_label": label,
            }
    except Exception as e:
        logger.error(f"OTX error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# COMBINED URL THREAT CHECK (used by scan_url.py)
# ═══════════════════════════════════════════════════════════════════════════════

async def check_url_all_sources(url: str) -> dict:
    """Query all configured APIs for a URL. Returns aggregated result."""
    cache_key = _ck("url_all", url)
    cached = _get_cached(cache_key)
    if cached:
        return cached

    hostname = _extract_hostname(url)
    ip = _extract_ip(hostname)

    tasks = [
        _gsb_check_url(url),
        urlhaus_check_url(url),
        urlhaus_check_host(hostname),
        _phishtank_check_url(url),
    ]

    # VirusTotal last (slower, stricter rate limit)
    tasks.append(_vt_scan_url(url))

    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    sources = []
    overall_threat = False
    worst_label = "safe"
    severity_order = {"safe": 0, "suspicious": 1, "phishing": 2, "malware": 3}

    for r in raw_results:
        if isinstance(r, Exception) or r is None:
            continue
        sources.append(r)
        if r.get("is_threat"):
            overall_threat = True
        r_label = r.get("threat_label", "safe")
        if severity_order.get(r_label, 0) > severity_order.get(worst_label, 0):
            worst_label = r_label

    result = {
        "url": url,
        "timestamp": int(time.time()),
        "sources": sources,
        "sources_checked": len(sources),
        "overall_threat": overall_threat,
        "threat_label": worst_label,
        "apis_available": {
            "virustotal": bool(VT_API_KEY),
            "google_safe_browsing": bool(GSB_API_KEY),
            "urlhaus": True,
            "malwarebazaar": True,
            "phishtank": bool(PHISHTANK_KEY),
            "abuseipdb": bool(ABUSEIPDB_KEY),  # available for optional telemetry
            "shodan_internetdb": True,         # available for optional telemetry
            "ipqualityscore": bool(IPQS_KEY),  # available for optional telemetry
            "alienvault_otx": bool(OTX_KEY),   # available for optional telemetry
        },
    }

    if not sources:
        result["message"] = "No threat intelligence sources returned data. Add API keys to .env for enhanced detection."

    _set_cached(cache_key, result)
    return result


async def check_url_fast_sources(url: str) -> dict:
    """Low-latency URL reputation for real-time browser navigation."""
    cache_key = _ck("url_fast", url)
    cached = _get_cached(cache_key)
    if cached:
        return cached

    hostname = _extract_hostname(url)
    tasks = [
        _gsb_check_url(url),
        urlhaus_check_url(url),
        urlhaus_check_host(hostname),
    ]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    sources = []
    overall_threat = False
    worst_label = "safe"
    severity_order = {"safe": 0, "suspicious": 1, "phishing": 2, "malware": 3}

    for item in raw_results:
        if isinstance(item, Exception) or item is None:
            continue
        sources.append(item)
        if item.get("is_threat"):
            overall_threat = True
        label = item.get("threat_label", "safe")
        if severity_order.get(label, 0) > severity_order.get(worst_label, 0):
            worst_label = label

    result = {
        "url": url,
        "timestamp": int(time.time()),
        "sources": sources,
        "sources_checked": len(sources),
        "overall_threat": overall_threat,
        "threat_label": worst_label,
        "mode": "fast",
        "apis_available": {
            "google_safe_browsing": bool(GSB_API_KEY),
            "urlhaus": True,
        },
    }
    _set_cached(cache_key, result)
    return result

async def check_hash_all_sources(file_hash: str) -> dict:
    """Query all configured APIs for a file hash."""
    cache_key = _ck("hash_all", file_hash)
    cached = _get_cached(cache_key)
    if cached:
        return cached

    tasks = [
        vt_hash_lookup(file_hash),
        malwarebazaar_hash_lookup(file_hash),
        _hybrid_analysis_hash(file_hash),
    ]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)
    sources = []
    is_malware = False
    for r in raw_results:
        if isinstance(r, Exception) or r is None:
            continue
        sources.append(r)
        if r.get("is_threat"):
            is_malware = True

    result = {
        "hash": file_hash,
        "timestamp": int(time.time()),
        "sources": sources,
        "is_known_malware": is_malware,
    }
    if not sources:
        result["message"] = "No hash lookup APIs returned data."
    _set_cached(cache_key, result)
    return result


# ═══════════════════════════════════════════════════════════════════════════════
# 10. HYBRID ANALYSIS (CrowdStrike Falcon Sandbox) — FREE KEY
# Sign up: https://www.hybrid-analysis.com/signup
# FREE: 200 requests/minute
# ═══════════════════════════════════════════════════════════════════════════════

async def _hybrid_analysis_hash(file_hash: str) -> dict | None:
    """Look up file hash on Hybrid Analysis (CrowdStrike sandbox)."""
    if not HYBRID_KEY:
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://www.hybrid-analysis.com/api/v2/search/hash",
                headers={
                    "api-key": HYBRID_KEY,
                    "User-Agent": "Falcon Sandbox",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                data={"hash": file_hash},
            )
            if resp.status_code != 200:
                return None
            results = resp.json()
            if not results or not isinstance(results, list):
                return {"source": "hybrid_analysis", "found": False, "is_threat": False}
            top = results[0]
            verdict = top.get("verdict", "no specific threat")
            threat_score = top.get("threat_score", 0) or 0
            is_threat = verdict in ("malicious", "suspicious") or threat_score > 50
            return {
                "source": "hybrid_analysis",
                "found": True,
                "is_threat": is_threat,
                "verdict": verdict,
                "threat_score": threat_score,
                "threat_label": "malware" if threat_score > 70 else ("suspicious" if threat_score > 30 else "safe"),
                "av_detect": top.get("av_detect", ""),
                "type": top.get("type_short", []),
                "environment": top.get("environment_description", ""),
                "tags": top.get("tags", [])[:5],
            }
    except Exception as e:
        logger.error(f"Hybrid Analysis error: {e}")
        return None


async def _hybrid_analysis_url(url: str) -> dict | None:
    """Quick URL lookup on Hybrid Analysis."""
    if not HYBRID_KEY:
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://www.hybrid-analysis.com/api/v2/quick-scan/url",
                headers={
                    "api-key": HYBRID_KEY,
                    "User-Agent": "Falcon Sandbox",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                data={"scan_type": "all", "url": url},
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            scanners = data.get("scanners", [])
            threat_detected = any(s.get("status") == "malicious" for s in scanners)
            return {
                "source": "hybrid_analysis",
                "is_threat": threat_detected,
                "scanners_total": len(scanners),
                "threat_label": "malware" if threat_detected else "safe",
            }
    except Exception as e:
        logger.error(f"Hybrid Analysis URL error: {e}")
        return None

# ═══════════════════════════════════════════════════════════════════════════════
# REST ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@router.get("/threat-intel/url")
@limiter.limit("30/minute")
async def threat_intel_url(request: Request, url: str = Query(..., min_length=5)):
    """Deep threat intelligence scan of a URL against all configured APIs."""
    return await check_url_all_sources(url)


class HashRequest(BaseModel):
    hash: str
    filename: str = ""

@router.post("/threat-intel/hash")
@limiter.limit("20/minute")
async def threat_intel_hash(request: Request, body: HashRequest):
    """Look up a file hash across VirusTotal + MalwareBazaar."""
    file_hash = body.hash.strip().lower()
    if not file_hash or len(file_hash) not in (32, 40, 64):
        raise HTTPException(422, "Invalid hash (expected MD5, SHA-1, or SHA-256)")
    return await check_hash_all_sources(file_hash)


@router.get("/threat-intel/status")
async def threat_intel_status():
    """Check which threat intelligence APIs are configured."""
    return {
        "virustotal":         {"configured": bool(VT_API_KEY), "key_preview": f"{VT_API_KEY[:8]}..." if VT_API_KEY else None},
        "google_safe_browsing": {"configured": bool(GSB_API_KEY), "key_preview": f"{GSB_API_KEY[:8]}..." if GSB_API_KEY else None},
        "urlhaus":            {"configured": True, "note": "No API key needed"},
        "malwarebazaar":      {"configured": True, "note": "No API key needed"},
        "shodan_internetdb":  {"configured": True, "note": "No API key needed"},
        "phishtank":          {"configured": bool(PHISHTANK_KEY)},
        "abuseipdb":          {"configured": bool(ABUSEIPDB_KEY)},
        "ipqualityscore":     {"configured": bool(IPQS_KEY)},
        "alienvault_otx":     {"configured": bool(OTX_KEY)},
        "hybrid_analysis":    {"configured": bool(HYBRID_KEY), "note": "CrowdStrike Falcon Sandbox"},
    }
