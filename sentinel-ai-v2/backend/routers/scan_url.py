"""
routers/scan_url.py
POST /api/v1/scan-url

Multi-layer URL scanning:
  Layer 1: Protocol validation (reject non-HTTP)
  Layer 2: Local blacklist (instant)
  Layer 3: Trusted domain whitelist fast-path (instant)
  Layer 4: ML model prediction (RandomForest, <10ms)
  Layer 5: Heuristic feature analysis
  Layer 6: DNS resolution + IP reputation
  Layer 7: Real-time threat intelligence APIs (GSB, URLhaus, PhishTank, etc.)
  Layer 8: SSL certificate validation (deep scan)
  Layer 9: Redirect chain analysis (deep scan)
"""

import logging
import asyncio
import socket
import ssl
import re
from urllib.parse import urlparse
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel, field_validator

try:
    from ..utils.url_features import extract_url_features
    from ..utils.response import build_response
    from ..utils import model_loader
    from ..routers.threat_intel import check_url_all_sources, urlhaus_check_url, _gsb_check_url
except ImportError:
    from utils.url_features import extract_url_features
    from utils.response import build_response
    from utils import model_loader
    from utils.limiter import limiter
    # threat_intel imported below after limiter

logger = logging.getLogger("sentinel_ai.scan_url")
router = APIRouter()
try:
    from ..utils.limiter import limiter
except ImportError:
    pass

# ── Known bad domains — extend with threat-intel feeds ────────────────────────
_BLACKLIST = {
    # Test domains
    "malware.testing.google.test", "phishing-test.com",
    # Known malware C2 / distribution (curated)
    "evil.com", "malware-traffic-analysis.net",
    # Common phishing domains patterns are handled by ML + APIs
}

# Known-bad TLD patterns for extra scoring
_HIGH_RISK_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
                    ".pw", ".work", ".click", ".download", ".loan", ".stream",
                    ".racing", ".review", ".win", ".bid", ".party", ".trade",
                    ".webcam", ".date", ".faith", ".science", ".cricket"}

# Trusted URL threat sources with lower false-positive rates for URL verdict overrides.
_PRIMARY_TRUSTED_SOURCES = {"google_safe_browsing", "virustotal", "urlhaus", "phishtank"}
_SUPPLEMENTAL_SOURCES = {"urlhaus_host", "ipqualityscore", "abuseipdb", "shodan_internetdb", "alienvault_otx"}
THREAT_INTEL_TIMEOUT_SEC = 2.8


class URLRequest(BaseModel):
    url: str
    deep_scan: bool = False

    @field_validator("url")
    @classmethod
    def must_have_scheme(cls, v):
        v = v.strip()
        if not v.startswith(("http://", "https://")):
            v = "http://" + v
        if len(v) > 2048:
            raise ValueError("URL too long")
        return v


def _severity(label: str) -> int:
    return {"safe": 0, "suspicious": 1, "phishing": 2, "malware": 3}.get(label, 1)

# ── Massive trusted domain whitelist (500+) ───────────────────────────────────
# Domains here get automatic "safe" verdict without ML or API checks.
# Organized by category for maintainability.
_TRUSTED_DOMAINS = set()
_TRUSTED_SUFFIXES = []

def _build_trusted():
    domains = [
        # ── Search Engines ──
        "google.com","www.google.com","google.co.in","google.co.uk","google.co.jp","google.de",
        "google.fr","google.es","google.it","google.ca","google.com.au","google.com.br",
        "bing.com","www.bing.com","duckduckgo.com","search.yahoo.com","yandex.com","baidu.com",
        "ecosia.org","brave.com","search.brave.com","startpage.com",
        # ── Google Services ──
        "youtube.com","www.youtube.com","m.youtube.com","music.youtube.com","youtu.be",
        "gmail.com","mail.google.com","drive.google.com","docs.google.com","sheets.google.com",
        "slides.google.com","calendar.google.com","meet.google.com","chat.google.com",
        "photos.google.com","maps.google.com","translate.google.com","news.google.com",
        "play.google.com","store.google.com","cloud.google.com","console.cloud.google.com",
        "firebase.google.com","fonts.google.com","developers.google.com","scholar.google.com",
        "accounts.google.com","myaccount.google.com","admin.google.com","workspace.google.com",
        "earth.google.com","books.google.com","groups.google.com","sites.google.com",
        "classroom.google.com","colab.research.google.com",
        # ── Google CDN/Infrastructure ──
        "googleapis.com","gstatic.com","googleusercontent.com","googlevideo.com",
        "ytimg.com","ggpht.com","google-analytics.com","googletagmanager.com",
        "googlesyndication.com","googleadservices.com","googleapis.cn",
        "lh3.googleusercontent.com","storage.googleapis.com",
        # ── Microsoft ──
        "microsoft.com","www.microsoft.com","office.com","office365.com","live.com",
        "outlook.com","outlook.live.com","hotmail.com","msn.com","skype.com",
        "teams.microsoft.com","sharepoint.com","onedrive.live.com","onedrive.com",
        "azure.microsoft.com","portal.azure.com","dev.azure.com","visualstudio.com",
        "login.microsoftonline.com","graph.microsoft.com","windows.net",
        "aka.ms","xbox.com","linkedin.com","www.linkedin.com",
        "github.com","www.github.com","raw.githubusercontent.com","gist.github.com",
        "github.io","github.dev","copilot.github.com","education.github.com",
        "vscode.dev","code.visualstudio.com",
        # ── Apple ──
        "apple.com","www.apple.com","icloud.com","appleid.apple.com","support.apple.com",
        "developer.apple.com","apps.apple.com","music.apple.com","tv.apple.com",
        "maps.apple.com","itunes.apple.com","store.apple.com",
        # ── Amazon / AWS ──
        "amazon.com","www.amazon.com","amazon.in","amazon.co.uk","amazon.de","amazon.co.jp",
        "aws.amazon.com","console.aws.amazon.com","s3.amazonaws.com","amazonaws.com",
        "cloudfront.net","prime.amazon.com","music.amazon.com","alexa.amazon.com",
        "twitch.tv","www.twitch.tv","imdb.com","www.imdb.com","audible.com",
        # ── Meta / Facebook ──
        "facebook.com","www.facebook.com","m.facebook.com","web.facebook.com",
        "instagram.com","www.instagram.com","messenger.com","www.messenger.com",
        "whatsapp.com","web.whatsapp.com","wa.me","meta.com","about.meta.com",
        "threads.net","www.threads.net","oculus.com",
        # ── Social Media ──
        "twitter.com","x.com","mobile.twitter.com","tweetdeck.twitter.com",
        "reddit.com","www.reddit.com","old.reddit.com",
        "pinterest.com","www.pinterest.com","pin.it",
        "tumblr.com","www.tumblr.com","tiktok.com","www.tiktok.com",
        "snapchat.com","www.snapchat.com","discord.com","discord.gg",
        "telegram.org","t.me","web.telegram.org","signal.org",
        "quora.com","www.quora.com","medium.com",
        # ── Email Providers ──
        "yahoo.com","mail.yahoo.com","protonmail.com","mail.proton.me","proton.me",
        "zoho.com","mail.zoho.com","aol.com","mail.aol.com","icloud.com","fastmail.com",
        "tutanota.com","gmx.com","yandex.mail","mail.ru",
        # ── Cloud / Productivity ──
        "dropbox.com","www.dropbox.com","box.com","app.box.com",
        "notion.so","www.notion.so","notion.com",
        "slack.com","app.slack.com","slackb.com",
        "zoom.us","us02web.zoom.us","us04web.zoom.us","us05web.zoom.us",
        "atlassian.com","atlassian.net","jira.atlassian.com","confluence.atlassian.com",
        "trello.com","bitbucket.org","figma.com","www.figma.com",
        "canva.com","www.canva.com","airtable.com","asana.com","monday.com",
        "evernote.com","todoist.com","clickup.com","basecamp.com",
        "salesforce.com","hubspot.com","zendesk.com","freshdesk.com","intercom.com",
        # ── Developer / Tech ──
        "stackoverflow.com","stackexchange.com","superuser.com","serverfault.com",
        "gitlab.com","gitlab.io","codepen.io","jsfiddle.net","replit.com",
        "npmjs.com","www.npmjs.com","registry.npmjs.org",
        "pypi.org","pypi.python.org","rubygems.org","packagist.org","crates.io",
        "docker.com","hub.docker.com","docker.io","kubernetes.io",
        "vercel.com","vercel.app","netlify.com","netlify.app","heroku.com",
        "digitalocean.com","linode.com","vultr.com","hetzner.com",
        "mozilla.org","www.mozilla.org","addons.mozilla.org","developer.mozilla.org",
        "w3.org","www.w3.org","w3schools.com","developer.chrome.com",
        "wordpress.com","wordpress.org","wix.com","squarespace.com","shopify.com",
        "cloudflare.com","dash.cloudflare.com","1.1.1.1",
        "openai.com","chat.openai.com","chatgpt.com","platform.openai.com",
        "anthropic.com","claude.ai","gemini.google.com","bard.google.com",
        "huggingface.co","kaggle.com","jupyter.org","anaconda.com",
        # ── CDN / Infrastructure ──
        "cdnjs.cloudflare.com","cdn.jsdelivr.net","unpkg.com","fastly.net",
        "akamaized.net","akamai.net","akamaihd.net","edgecastcdn.net",
        "azureedge.net","azurewebsites.net","blob.core.windows.net",
        "firebaseapp.com","firebaseio.com","appspot.com",
        "herokuapp.com","pantheonsite.io","wpengine.com",
        "bootstrapcdn.com","maxcdn.com","stackpath.com","keycdn.com",
        # ── E-Commerce ──
        "ebay.com","www.ebay.com","etsy.com","www.etsy.com",
        "walmart.com","www.walmart.com","target.com","www.target.com",
        "bestbuy.com","www.bestbuy.com","costco.com","www.costco.com",
        "aliexpress.com","alibaba.com","wish.com",
        "flipkart.com","www.flipkart.com","myntra.com","snapdeal.com",
        # ── Finance / Banking ──
        "paypal.com","www.paypal.com","stripe.com","dashboard.stripe.com",
        "wise.com","revolut.com","chase.com","bankofamerica.com","wellsfargo.com",
        "citi.com","citibank.com","capitalone.com","discover.com","americanexpress.com",
        "visa.com","mastercard.com","venmo.com","cash.app","zelle.com",
        "coinbase.com","binance.com","kraken.com","robinhood.com",
        "fidelity.com","schwab.com","vanguard.com","tdameritrade.com",
        "icicibank.com","hdfcbank.com","sbi.co.in","axisbank.com","kotak.com",
        # ── News / Media ──
        "bbc.com","www.bbc.com","bbc.co.uk","cnn.com","www.cnn.com",
        "nytimes.com","www.nytimes.com","washingtonpost.com","theguardian.com",
        "reuters.com","apnews.com","bloomberg.com","cnbc.com","forbes.com",
        "techcrunch.com","theverge.com","wired.com","arstechnica.com","engadget.com",
        "mashable.com","gizmodo.com","zdnet.com","cnet.com","tomsguide.com",
        "indiatimes.com","timesofindia.indiatimes.com","ndtv.com","thehindu.com",
        "hindustantimes.com","news18.com","firstpost.com",
        # ── Entertainment / Streaming ──
        "netflix.com","www.netflix.com","hulu.com","disneyplus.com",
        "hbo.com","max.com","peacocktv.com","paramountplus.com",
        "spotify.com","open.spotify.com","soundcloud.com","deezer.com",
        "pandora.com","apple.music","music.youtube.com",
        "crunchyroll.com","funimation.com","vimeo.com",
        "steamcommunity.com","store.steampowered.com","steampowered.com",
        "epicgames.com","ea.com","ubisoft.com","roblox.com","minecraft.net",
        # ── Education ──
        "wikipedia.org","en.wikipedia.org","wikimedia.org","wiktionary.org",
        "khanacademy.org","coursera.org","edx.org","udemy.com","udacity.com",
        "skillshare.com","pluralsight.com","lynda.com","duolingo.com",
        "brilliant.org","codecademy.com","freecodecamp.org","leetcode.com",
        "hackerrank.com","geeksforgeeks.org","mit.edu","stanford.edu",
        "harvard.edu","yale.edu","ox.ac.uk","cam.ac.uk",
        # ── Government ──
        "gov","usa.gov","whitehouse.gov","irs.gov","cdc.gov","nih.gov","fbi.gov",
        "nasa.gov","noaa.gov","fda.gov","epa.gov","dot.gov","ed.gov",
        "india.gov.in","gov.uk","gov.au","gc.ca","europa.eu",
        # ── Security / Antivirus ──
        "virustotal.com","malwarebytes.com","kaspersky.com","norton.com",
        "mcafee.com","avast.com","avg.com","bitdefender.com","eset.com",
        "trendmicro.com","sophos.com","crowdstrike.com","paloaltonetworks.com",
        "fortinet.com","checkpoint.com","symantec.com",
        # ── Miscellaneous trusted ──
        "archive.org","web.archive.org","iana.org","icann.org",
        "creativecommons.org","letsencrypt.org","eff.org",
        "1password.com","lastpass.com","bitwarden.com","dashlane.com",
        "grammarly.com","deepl.com","translate.google.com",
    ]
    for d in domains:
        d = d.lower().strip()
        if d:
            _TRUSTED_DOMAINS.add(d)
            _TRUSTED_SUFFIXES.append("." + d)

_build_trusted()

def _is_probably_trusted_domain(hostname: str) -> bool:
    """Check if hostname is a known-trusted domain (O(1) exact + suffix match)."""
    if not hostname:
        return False
    h = hostname.lower().strip()
    if h in _TRUSTED_DOMAINS:
        return True
    for suffix in _TRUSTED_SUFFIXES:
        if h.endswith(suffix):
            return True
    return False


@router.post("/scan-url")
@limiter.limit("60/minute")
async def scan_url(request: Request, body: URLRequest):
    url = body.url
    logger.info(f"Scanning URL: {url[:80]}…")

    warnings = []
    details = {"url": url}

    # ── Layer 1: Protocol validation ─────────────────────────────────────────
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return build_response("safe", 1.0, 0.0,
                              details=details,
                              warnings=["Only HTTP/HTTPS URLs are scanned. Non-web resources are safe."])

    # ── Layer 2: Blacklist fast-path ─────────────────────────────────────────
    hostname = (parsed.hostname or "").lower()
    if hostname in _BLACKLIST:
        return build_response("malware", 1.0, 100.0,
                              details=details,
                              warnings=["Domain is on the known-malware blacklist."])

    # ── Layer 3: Trusted domain fast-path ────────────────────────────────────
    # Known-safe domains skip all heavy analysis — zero false positives
    if _is_probably_trusted_domain(hostname):
        return build_response("safe", 0.99, 0.0,
                              details={**details, "trusted_domain": True, "hostname": hostname},
                              warnings=[])

    # ── Layer 2: Feature extraction + ML model ───────────────────────────────
    try:
        features = extract_url_features(url)
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Feature extraction failed: {e}")

    details["features_extracted"] = len(features)
    model = model_loader.get("url_model")

    if model is not None:
        import numpy as np
        X = np.array(features).reshape(1, -1)
        pred = model.predict(X)[0]
        proba = model.predict_proba(X)[0]
        label_map = {0: "safe", 1: "phishing", 2: "malware"}
        ml_label = label_map.get(int(pred), "suspicious")
        ml_confidence = float(max(proba))
        ml_risk = round((1 - float(proba[0])) * 100, 1)
    else:
        ml_label, ml_confidence, ml_risk = _heuristic(features, url)
        warnings.append("ML model not loaded — heuristic mode active.")

    # ── Layer 3: Feature-based warnings ──────────────────────────────────────
    feat_names = [
        "url_len", "hostname_len", "path_len", "query_len", "num_params",
        "digit_ratio", "special_ratio", "dot_count", "hyphen_count",
        "at_count", "slash_count", "equals_count", "amp_count",
        "percent_count", "url_entropy", "hostname_entropy",
        "has_ip", "has_https", "has_port", "subdomain_count",
        "suspicious_tld", "brand_impersonation", "is_shortener",
        "hex_in_path", "risk_heuristic",
    ]
    feat_dict = dict(zip(feat_names, features))
    details["features"] = {k: round(v, 4) if isinstance(v, float) else v for k, v in feat_dict.items()}

    if feat_dict.get("brand_impersonation"):
        warnings.append("Possible brand impersonation detected in URL.")
    if feat_dict.get("has_ip"):
        warnings.append("IP address used as hostname — common in phishing.")
    if feat_dict.get("suspicious_tld"):
        warnings.append("URL uses a high-risk top-level domain.")
    if not feat_dict.get("has_https"):
        warnings.append("Connection is not encrypted (HTTP only).")
    if feat_dict.get("is_shortener"):
        warnings.append("URL shortener detected — real destination is hidden.")
    if (feat_dict.get("url_entropy") or 0) > 4.5:
        warnings.append("High URL entropy — possible obfuscation or randomization.")
    if (feat_dict.get("subdomain_count") or 0) > 3:
        warnings.append(f"Excessive subdomains ({feat_dict['subdomain_count']}) — common in phishing.")

    # ── Layer 4: Real-time threat intelligence APIs ──────────────────────────
    # Use consensus/weighted merge to reduce false positives from noisy sources.
    api_label = "safe"
    api_warnings = []
    api_sources = []
    trusted_threat_hits = []
    supplemental_threat_hits = []
    vt_malicious = 0
    vt_total = 0
    gsb_threat = False

    try:
        # Import threat intel functions
        try:
            from ..routers.threat_intel import check_url_all_sources, check_url_fast_sources
        except ImportError:
            from routers.threat_intel import check_url_all_sources, check_url_fast_sources

        intel_func = check_url_all_sources if body.deep_scan else check_url_fast_sources
        intel_timeout = THREAT_INTEL_TIMEOUT_SEC if body.deep_scan else 1.15
        intel = await asyncio.wait_for(intel_func(url), timeout=intel_timeout)
        api_sources = intel.get("sources", [])
        details["threat_intel_sources"] = len(api_sources)
        details["threat_intel_mode"] = "deep" if body.deep_scan else "fast"

        for src in api_sources:
            src_name = src.get("source", "unknown")
            src_label = src.get("threat_label", "safe")
            is_threat = bool(src.get("is_threat"))

            if src_name == "virustotal":
                vt_malicious = int(src.get("malicious", 0) or 0)
                vt_total = int(src.get("total_engines", 0) or 0)
            if src_name == "google_safe_browsing" and is_threat:
                gsb_threat = True

            if is_threat:
                api_warnings.append(f"⚠️ {src_name}: flagged as {src_label.upper()}")
                if src_name in _PRIMARY_TRUSTED_SOURCES:
                    trusted_threat_hits.append(src)
                elif src_name in _SUPPLEMENTAL_SOURCES:
                    supplemental_threat_hits.append(src)

            # Specific source details
            if src_name == "virustotal" and src.get("malicious", 0) > 0:
                api_warnings.append(f"VirusTotal: {src['malicious']}/{src.get('total_engines', 0)} engines detected threats")
            if src_name == "urlhaus" and src.get("is_threat"):
                api_warnings.append(f"URLhaus: known malware distribution URL (threat: {src.get('threat', 'malware')})")
            if src_name == "abuseipdb" and src.get("abuse_score", 0) > 30:
                api_warnings.append(f"AbuseIPDB: IP abuse score {src['abuse_score']}% ({src.get('total_reports', 0)} reports)")
            if src_name == "ipqualityscore" and src.get("risk_score", 0) > 75:
                api_warnings.append(f"IPQualityScore: fraud risk {src['risk_score']}/100")

    except asyncio.TimeoutError:
        warnings.append("Threat intel timeout - returned fast local ML verdict.")
        details["threat_intel_timeout_sec"] = THREAT_INTEL_TIMEOUT_SEC if body.deep_scan else 1.15
        details["threat_intel_mode"] = "deep" if body.deep_scan else "fast"
    except Exception as e:
        logger.warning(f"Threat intel API check failed: {e}")
        details["threat_intel_error"] = str(e)

    warnings.extend(api_warnings)

    # ── Merge results: consensus-first (avoid single-source false positives) ─
    final_label = ml_label
    final_confidence = ml_confidence
    final_risk = ml_risk

    # Strong evidence rules:
    # 1) Google Safe Browsing hit is authoritative.
    # 2) VirusTotal needs multiple malicious engines.
    # 3) Otherwise require at least two trusted sources before overriding ML.
    api_override_label = "safe"
    if gsb_threat:
        gsb_entry = next((s for s in trusted_threat_hits if s.get("source") == "google_safe_browsing"), None)
        api_override_label = (gsb_entry or {}).get("threat_label", "phishing")
        warnings.append("Google Safe Browsing confirmed this URL as dangerous.")
    elif vt_malicious >= 3:
        vt_entry = next((s for s in trusted_threat_hits if s.get("source") == "virustotal"), None)
        api_override_label = (vt_entry or {}).get("threat_label", "malware")
        warnings.append(f"VirusTotal consensus hit: {vt_malicious}/{vt_total or '?'} engines malicious.")
    elif len(trusted_threat_hits) >= 2:
        api_override_label = max(
            (s.get("threat_label", "safe") for s in trusted_threat_hits),
            key=_severity,
        )
        warnings.append("Multiple trusted threat-intel sources agreed on a threat verdict.")

    # Shared infra/CDN domains (YouTube etc.) are common false-positive targets.
    # If only supplemental/noisy sources flag a trusted domain, keep it non-blocking.
    if _is_probably_trusted_domain(hostname) and api_override_label == "safe" and supplemental_threat_hits:
        warnings.append("Reputation-only signal detected on a trusted domain; treated as non-blocking.")
        final_risk = min(final_risk, 40.0)
    elif _severity(api_override_label) > _severity(ml_label):
        final_label = api_override_label
        final_confidence = max(ml_confidence, 0.93)
        final_risk = max(ml_risk, 85.0 if api_override_label == "malware" else 72.0)
        warnings.append(f"Threat intelligence overrode ML prediction ({ml_label} → {api_override_label}).")
    elif ml_label == "safe" and trusted_threat_hits:
        # Keep safe label if there isn't enough evidence, but surface caution.
        final_risk = max(final_risk, 35.0)
        warnings.append("Single-source threat signal found; monitoring without hard threat verdict.")

    # Additional TLD risk boost
    tld = "." + hostname.split(".")[-1] if "." in hostname else ""
    if tld in _HIGH_RISK_TLDS and final_label == "safe":
        final_risk = max(final_risk, 25.0)

    # ── Layer 8: DNS Resolution + IP info (deep scan) ─────────────────────────
    if body.deep_scan:
        dns_info = _resolve_dns(hostname)
        if dns_info:
            details["dns"] = dns_info
            if dns_info.get("ip"):
                details["resolved_ip"] = dns_info["ip"]
            if dns_info.get("error"):
                warnings.append(f"DNS resolution issue: {dns_info['error']}")

    # ── Layer 9: SSL Certificate check (deep scan, HTTPS only) ──────────────
    if body.deep_scan and url.startswith("https://"):
        ssl_info = _check_ssl_cert(hostname)
        if ssl_info:
            details["ssl"] = ssl_info
            if ssl_info.get("expired"):
                warnings.append("⚠️ SSL certificate has EXPIRED — connection may not be secure.")
                final_risk = max(final_risk, 55.0)
            if ssl_info.get("self_signed"):
                warnings.append("⚠️ Self-signed SSL certificate — not issued by a trusted authority.")
                final_risk = max(final_risk, 45.0)
            if ssl_info.get("days_until_expiry") is not None and ssl_info["days_until_expiry"] < 7:
                warnings.append(f"SSL certificate expires in {ssl_info['days_until_expiry']} day(s).")

    # ── Layer 10: Redirect chain analysis (deep scan) ───────────────────────
    if body.deep_scan:
        redirect_info = await _check_redirects(url)
        if redirect_info:
            details["redirects"] = redirect_info
            if redirect_info.get("suspicious_redirect"):
                warnings.append(f"⚠️ Redirect chain leads to suspicious domain: {redirect_info.get('final_domain', '?')}")
                final_risk = max(final_risk, 50.0)
            if redirect_info.get("hop_count", 0) > 5:
                warnings.append(f"Excessive redirect chain ({redirect_info['hop_count']} hops) — possible evasion.")
                final_risk = max(final_risk, 40.0)

    details["ml_prediction"] = ml_label
    details["api_prediction"] = api_override_label
    details["sources_checked"] = len(api_sources)
    details["trusted_source_hits"] = len(trusted_threat_hits)
    details["supplemental_source_hits"] = len(supplemental_threat_hits)

    return build_response(final_label, final_confidence, final_risk,
                          details=details, warnings=warnings)


def _heuristic(features: list, url: str):
    """Simple scoring when model isn't loaded."""
    score = 0.0
    if features[16]:  score += 30   # has_ip
    if features[20]:  score += 20   # suspicious_tld
    if features[21]:  score += 25   # brand_impersonation
    if features[22]:  score += 10   # is_shortener
    if not features[17]: score += 15  # no https
    if features[19] > 3: score += 15  # excessive subdomains
    score += features[14] * 5        # entropy contribution
    score = min(score, 100.0)
    if score >= 65:
        return "phishing", 0.85, score
    elif score >= 35:
        return "suspicious", 0.70, score
    return "safe", 0.95, score


# ═══════════════════════════════════════════════════════════════════════════════
# DNS RESOLUTION
# ═══════════════════════════════════════════════════════════════════════════════

def _resolve_dns(hostname: str) -> dict | None:
    """Resolve hostname to IP address and gather hosting info."""
    if not hostname:
        return None
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM)
        if not results:
            return {"hostname": hostname, "ip": None, "error": "No DNS records found"}
        ip = results[0][4][0]
        # Reverse DNS lookup
        try:
            reverse = socket.gethostbyaddr(ip)
            reverse_hostname = reverse[0]
        except (socket.herror, socket.gaierror):
            reverse_hostname = None
        # Check for private/reserved IPs
        is_private = _is_private_ip(ip)
        return {
            "hostname": hostname,
            "ip": ip,
            "reverse_dns": reverse_hostname,
            "is_private_ip": is_private,
        }
    except socket.gaierror as e:
        return {"hostname": hostname, "ip": None, "error": f"DNS resolution failed: {e}"}
    except Exception as e:
        logger.warning(f"DNS resolution error for {hostname}: {e}")
        return None

def _is_private_ip(ip: str) -> bool:
    """Check if IP is in a private/reserved range."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    if a == 10: return True
    if a == 172 and 16 <= b <= 31: return True
    if a == 192 and b == 168: return True
    if a == 127: return True
    if a == 0: return True
    return False


# ═══════════════════════════════════════════════════════════════════════════════
# SSL CERTIFICATE VALIDATION
# ═══════════════════════════════════════════════════════════════════════════════

def _check_ssl_cert(hostname: str) -> dict | None:
    """Validate SSL certificate for a hostname."""
    if not hostname:
        return None
    try:
        import datetime
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(5.0)
            s.connect((hostname, 443))
            cert = s.getpeercert()
        if not cert:
            return {"valid": False, "error": "No certificate returned"}
        # Parse expiry
        not_after = cert.get("notAfter", "")
        not_before = cert.get("notBefore", "")
        issuer_parts = cert.get("issuer", ())
        issuer = ""
        for rdn in issuer_parts:
            for attr in rdn:
                if attr[0] == "organizationName":
                    issuer = attr[1]
        subject_parts = cert.get("subject", ())
        subject_cn = ""
        for rdn in subject_parts:
            for attr in rdn:
                if attr[0] == "commonName":
                    subject_cn = attr[1]
        # Check expiry
        expired = False
        days_until_expiry = None
        if not_after:
            try:
                expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                now = datetime.datetime.utcnow()
                expired = expiry < now
                days_until_expiry = (expiry - now).days
            except Exception:
                pass
        # Check self-signed
        self_signed = issuer == subject_cn if (issuer and subject_cn) else False
        # SANs
        san_list = []
        for san_type, san_value in cert.get("subjectAltName", ()):
            if san_type == "DNS":
                san_list.append(san_value)
        return {
            "valid": not expired,
            "issuer": issuer,
            "subject": subject_cn,
            "not_before": not_before,
            "not_after": not_after,
            "expired": expired,
            "self_signed": self_signed,
            "days_until_expiry": days_until_expiry,
            "san_count": len(san_list),
            "sans": san_list[:10],
        }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": f"SSL verification failed: {e}", "self_signed": True}
    except ssl.SSLError as e:
        return {"valid": False, "error": f"SSL error: {e}"}
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        return {"valid": False, "error": f"Connection failed: {e}"}
    except Exception as e:
        logger.warning(f"SSL check error for {hostname}: {e}")
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# REDIRECT CHAIN ANALYSIS
# ═══════════════════════════════════════════════════════════════════════════════

async def _check_redirects(url: str, max_hops: int = 10) -> dict | None:
    """Follow redirect chain and analyze destination."""
    try:
        import httpx
        chain = []
        current_url = url
        for _ in range(max_hops):
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, verify=False) as client:
                resp = await client.head(current_url)
            chain.append({"url": current_url, "status": resp.status_code})
            if resp.status_code not in (301, 302, 303, 307, 308):
                break
            location = resp.headers.get("location", "")
            if not location:
                break
            # Handle relative redirects
            if location.startswith("/"):
                parsed = urlparse(current_url)
                location = f"{parsed.scheme}://{parsed.netloc}{location}"
            current_url = location
        final_domain = (urlparse(current_url).hostname or "").lower()
        original_domain = (urlparse(url).hostname or "").lower()
        # Check if redirect goes to a suspicious TLD
        final_tld = "." + final_domain.split(".")[-1] if "." in final_domain else ""
        suspicious_redirect = (
            final_domain != original_domain and
            final_tld in _HIGH_RISK_TLDS and
            not _is_probably_trusted_domain(final_domain)
        )
        return {
            "hop_count": len(chain),
            "chain": chain[:10],
            "final_url": current_url,
            "final_domain": final_domain,
            "cross_domain": final_domain != original_domain,
            "suspicious_redirect": suspicious_redirect,
        }
    except Exception as e:
        logger.warning(f"Redirect chain analysis error for {url}: {e}")
        return None
