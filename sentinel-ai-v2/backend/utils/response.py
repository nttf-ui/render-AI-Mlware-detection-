"""utils/response.py — Standardized JSON response builder."""
import time


def build_response(
    label: str,
    confidence: float,
    risk_score: float,
    details: dict | None = None,
    warnings: list | None = None,
) -> dict:
    """
    label       : "safe" | "suspicious" | "phishing" | "malware"
    confidence  : model confidence 0–1
    risk_score  : overall risk 0–100
    """
    color_map = {
        "safe":       "green",
        "suspicious": "yellow",
        "phishing":   "red",
        "malware":    "red",
    }
    return {
        "label":      label,
        "color":      color_map.get(label, "yellow"),
        "confidence": round(confidence, 4),
        "risk_score": round(risk_score, 1),
        "warnings":   warnings or [],
        "details":    details or {},
        "timestamp":  int(time.time()),
        "engine":     "Sentinel AI v2.4.0",
    }
