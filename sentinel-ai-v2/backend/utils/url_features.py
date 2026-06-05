"""
utils/url_features.py
Extracts numeric features from a raw URL string for the ML model.
Enhanced with 30+ features for better phishing/malware detection.
"""

import re
import math
from urllib.parse import urlparse


_SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
    ".pw", ".work", ".click", ".download", ".loan", ".stream",
    ".racing", ".review", ".win", ".bid", ".party", ".trade",
    ".webcam", ".date", ".faith", ".science", ".cricket",
    ".accountant", ".icu", ".buzz", ".monster", ".rest",
}

_BRAND_NAMES = [
    "paypal", "google", "amazon", "apple", "microsoft", "facebook",
    "netflix", "instagram", "twitter", "whatsapp", "linkedin",
    "dropbox", "ebay", "bankofamerica", "chase", "wellsfargo",
    "citibank", "usbank", "capitalone", "americanexpress", "discover",
    "venmo", "cashapp", "zelle", "coinbase", "binance",
    "steam", "epic", "roblox", "spotify", "tiktok",
    "snapchat", "telegram", "signal", "zoom", "slack",
]

_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "short.link", "rb.gy", "cutt.ly", "is.gd", "v.gd",
    "bl.ink", "buff.ly", "lnkd.in", "adf.ly", "shorte.st",
    "bc.vc", "j.mp", "tiny.cc", "soo.gd", "s.id",
}

# Suspicious path keywords often found in phishing URLs
_PHISHING_PATH_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verify-account",
    "account-update", "billing", "secure", "update", "confirm",
    "banking", "password", "credential", "auth", "authenticate",
    "webmail", "outlook", "office365", "onedrive",
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in freq.values())


def extract_url_features(url: str) -> list:
    """
    Returns a fixed-length feature vector (25 features) for the given URL.
    """
    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname  = parsed.hostname or ""
    path      = parsed.path or ""
    query     = parsed.query or ""
    full_path = path + "?" + query if query else path

    # --- Length features ---
    f_url_len      = len(url)
    f_hostname_len = len(hostname)
    f_path_len     = len(path)
    f_query_len    = len(query)
    f_num_params   = query.count("&") + (1 if query else 0)

    # --- Character ratio features ---
    f_digit_ratio  = sum(c.isdigit() for c in url) / max(len(url), 1)
    f_special_ratio = len(re.findall(r"[^a-zA-Z0-9./]", url)) / max(len(url), 1)
    f_dot_count    = url.count(".")
    f_hyphen_count = url.count("-")
    f_at_count     = url.count("@")
    f_slash_count  = url.count("/")
    f_equals_count = url.count("=")
    f_amp_count    = url.count("&")
    f_percent_count = url.count("%")

    # --- Entropy ---
    f_url_entropy      = _shannon_entropy(url)
    f_hostname_entropy = _shannon_entropy(hostname)

    # --- Structural flags ---
    f_has_ip   = 1 if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hostname) else 0
    f_has_https = 1 if parsed.scheme == "https" else 0
    f_has_port  = 1 if parsed.port else 0
    f_subdomain_count = max(len(hostname.split(".")) - 2, 0)

    # --- Suspicious TLD ---
    tld = "." + hostname.split(".")[-1] if "." in hostname else ""
    f_suspicious_tld = 1 if tld in _SUSPICIOUS_TLDS else 0

    # --- Brand impersonation ---
    hostname_lower = hostname.lower()
    f_brand_in_hostname = int(
        any(b in hostname_lower for b in _BRAND_NAMES)
        and not any(hostname_lower.endswith(f"{b}.com") or
                    hostname_lower.endswith(f"{b}.org") or
                    hostname_lower.endswith(f"{b}.net") or
                    hostname_lower == f"www.{b}.com" or
                    hostname_lower == f"{b}.com"
                    for b in _BRAND_NAMES)
    )

    # --- Shorteners ---
    f_is_shortener = 1 if hostname.lower() in _SHORTENERS else 0

    # --- Hex / obfuscation in path ---
    f_hex_in_path = len(re.findall(r"%[0-9a-fA-F]{2}", full_path))

    # --- Phishing path keywords ---
    path_lower = path.lower()
    phishing_keyword_hits = sum(1 for kw in _PHISHING_PATH_KEYWORDS if kw in path_lower)

    # --- Combined risk heuristic (25th feature) ---
    risk_heuristic = round(
        f_url_entropy * (1 + f_brand_in_hostname + f_has_ip)
        - (f_has_https * 0.5)
        + (phishing_keyword_hits * 0.3)
        + (f_subdomain_count * 0.15 if f_subdomain_count > 2 else 0),
        4
    )

    return [
        f_url_len, f_hostname_len, f_path_len, f_query_len, f_num_params,
        f_digit_ratio, f_special_ratio, f_dot_count, f_hyphen_count,
        f_at_count, f_slash_count, f_equals_count, f_amp_count,
        f_percent_count, f_url_entropy, f_hostname_entropy,
        f_has_ip, f_has_https, f_has_port, f_subdomain_count,
        f_suspicious_tld, f_brand_in_hostname, f_is_shortener,
        f_hex_in_path, risk_heuristic,
    ]
