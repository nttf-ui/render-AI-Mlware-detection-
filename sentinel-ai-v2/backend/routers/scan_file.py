"""
routers/scan_file.py
POST /api/v1/scan-file  (multipart/form-data)

Multi-layer file scanning:
  Layer 1: Known malware hash lookup (instant)
  Layer 2: Rule-based heuristic analysis (entropy, PE, packer, strings)
  Layer 3: Real-time hash check via VirusTotal + MalwareBazaar APIs
"""

import asyncio
import logging
import os
import tempfile
import hashlib
from fastapi import APIRouter, Request, UploadFile, File, HTTPException
from pydantic import BaseModel

try:
    from ..utils.file_features import extract_file_features, rule_based_file_score, defender_scan_bytes
    from ..utils.response import build_response
except ImportError:
    from utils.file_features import extract_file_features, rule_based_file_score, defender_scan_bytes
    from utils.response import build_response

logger = logging.getLogger("sentinel_ai.scan_file")
router = APIRouter()
try:
    from ..utils.limiter import limiter
except ImportError:
    from utils.limiter import limiter

# Configurable caps:
# SCAN_FILE_MAX_BYTES default: 200 GB
# SCAN_FILE_DEEP_MAX_BYTES default: 100 MB (full in-memory deep scan)
MAX_FILE_SIZE = int(os.getenv("SCAN_FILE_MAX_BYTES", str(200 * 1024 * 1024 * 1024)))
DEEP_SCAN_MAX_BYTES = int(os.getenv("SCAN_FILE_DEEP_MAX_BYTES", str(100 * 1024 * 1024)))
CHUNK_SIZE = 4 * 1024 * 1024
HEAD_SAMPLE_BYTES = 32 * 1024 * 1024
TAIL_SAMPLE_BYTES = 32 * 1024 * 1024


def _severity(label: str) -> int:
    return {"safe": 0, "suspicious": 1, "phishing": 2, "malware": 3}.get(label, 1)


class LocalFileScanRequest(BaseModel):
    path: str
    name: str | None = None


@router.post("/scan-file")
@limiter.limit("20/minute")
async def scan_file(request: Request, file: UploadFile = File(...)):
    if file.size and file.size > MAX_FILE_SIZE:
        raise HTTPException(413, f"File exceeds limit ({MAX_FILE_SIZE} bytes).")

    filename = file.filename or "unknown"
    total_size = 0
    tmp_path = None
    sampled_mode = False

    content = b""
    content_for_scan = b""

    try:
        sha256_h = hashlib.sha256()
        md5_h = hashlib.md5()
        sha1_h = hashlib.sha1()
        head_sample = bytearray()
        tail_sample = bytearray()

        with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(filename)[1] or ".bin") as tmp:
            tmp_path = tmp.name
            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE:
                    raise HTTPException(413, f"File exceeds limit ({MAX_FILE_SIZE} bytes).")

                tmp.write(chunk)
                sha256_h.update(chunk)
                md5_h.update(chunk)
                sha1_h.update(chunk)

                if len(head_sample) < HEAD_SAMPLE_BYTES:
                    rem = HEAD_SAMPLE_BYTES - len(head_sample)
                    head_sample.extend(chunk[:rem])

                tail_sample.extend(chunk)
                if len(tail_sample) > TAIL_SAMPLE_BYTES:
                    del tail_sample[: len(tail_sample) - TAIL_SAMPLE_BYTES]

        if total_size <= DEEP_SCAN_MAX_BYTES:
            with open(tmp_path, "rb") as f:
                content = f.read()
            content_for_scan = content
        else:
            sampled_mode = True
            content_for_scan = bytes(head_sample) + b"\n__SENTINEL_SAMPLE_BOUNDARY__\n" + bytes(tail_sample)

        logger.info(f"Scanning file: {filename} ({total_size} bytes, sampled_mode={sampled_mode})")

        # Layer 1 + 2: Local feature extraction + rule-based scoring
        features = extract_file_features(content_for_scan, filename)
        # Override with full-file hashes and size for sampled scans.
        features["sha256"] = sha256_h.hexdigest()
        features["md5"] = md5_h.hexdigest()
        features["sha1"] = sha1_h.hexdigest()
        features["size_bytes"] = total_size
        features["sampled_scan"] = sampled_mode
        if sampled_mode:
            features["sample_window_bytes"] = len(content_for_scan)

        risk_score_01, heuristic_label = rule_based_file_score(features)
        risk_score = round(risk_score_01 * 100, 1)
        confidence = 0.5 + abs(risk_score_01 - 0.5)

        warnings = []
        if features["known_malware"]:
            warnings.append("Hash matches known malware signature in local database.")
        if features["has_packer"]:
            warnings.append("File appears packed/obfuscated (UPX, Themida, ASPack detected).")
        if features["embedded_pe"]:
            warnings.append("PE executable embedded inside non-executable file.")
        if features["entropy"] > 7.2:
            warnings.append(f"High entropy ({features['entropy']:.2f}) - possible encryption/packing.")
        if features["suspicious_strings"] > 0:
            warnings.append(f"{features['suspicious_strings']} suspicious string(s) found.")
        if features["risky_extension"]:
            warnings.append(f"High-risk file extension: {features['extension']}")
        if features["is_pe"]:
            warnings.append("File is a Windows PE executable.")
        if features["macro_detected"]:
            warnings.append("Office macro detected - common malware delivery vector.")
        if features["obfuscated_scripts"]:
            warnings.append("Obfuscated script content detected.")
        if features.get("malware_signatures"):
            families = ", ".join(sorted(features["malware_signatures"].keys()))
            warnings.append(f"Malware family/static signature match: {families}.")
        if features.get("download_exec_patterns", 0) > 0:
            warnings.append("Script downloads and executes remote content.")
        if features.get("autorun_patterns", 0) > 0:
            warnings.append("Persistence/autorun behavior indicators detected.")

        apk = features.get("apk_analysis") or {}
        if apk.get("is_apk"):
            warnings.append("Android APK package detected; mobile malware indicators were inspected.")
            if apk.get("suspicious_permissions"):
                warnings.append(f"APK requests high-risk permissions: {', '.join(apk['suspicious_permissions'][:5])}.")
            if apk.get("suspicious_api_hits"):
                warnings.append(f"APK contains suspicious Android API/string indicators: {', '.join(apk['suspicious_api_hits'][:5])}.")
            if apk.get("embedded_urls"):
                warnings.append(f"APK contains embedded network URLs/domains ({len(apk['embedded_urls'])} found).")

        yara_result = features.get("yara") or {}
        if yara_result.get("matches"):
            rules = ", ".join(match.get("rule", "unknown") for match in yara_result["matches"][:5])
            warnings.append(f"YARA rule match: {rules}.")
        elif yara_result.get("error"):
            warnings.append(f"YARA unavailable or incomplete: {yara_result['error']}.")

        # Local AV bridge scans deep content when available, else sample window.
        defender_target = content if content else content_for_scan
        defender_result = defender_scan_bytes(defender_target, filename)
        features["windows_defender"] = defender_result
        defender_label = "malware" if defender_result.get("detected") else "safe"
        if defender_result.get("available"):
            if defender_result.get("detected"):
                warnings.append("Windows Defender detected this file as malicious.")
            elif defender_result.get("error"):
                warnings.append(f"Windows Defender scan could not complete: {defender_result['error']}.")
            else:
                warnings.append("Windows Defender local scan completed with no detection.")
        else:
            warnings.append("Windows Defender CLI not available; relying on static analysis and hash intelligence.")

        clamav_result = features.get("clamav") or {}
        clamav_label = "malware" if clamav_result.get("detected") else "safe"
        if clamav_result.get("detected"):
            warnings.append(f"ClamAV detected malware signature: {clamav_result.get('signature', 'unknown')}.")
        elif clamav_result.get("error"):
            warnings.append(f"ClamAV unavailable or incomplete: {clamav_result['error']}.")

        pe_deep = features.get("pe_deep") or {}
        if pe_deep.get("available") and pe_deep.get("suspicious_imports"):
            warnings.append(f"PE imports suspicious APIs: {', '.join(pe_deep['suspicious_imports'][:8])}.")
        elif pe_deep.get("is_pe") and pe_deep.get("error"):
            warnings.append(f"Deep PE analysis unavailable or incomplete: {pe_deep['error']}.")

        office = features.get("office_analysis") or {}
        if office.get("has_macros"):
            warnings.append("Office deep analysis found VBA macros.")
        if office.get("suspicious_keywords"):
            keywords = ", ".join(item.get("keyword", "unknown") for item in office["suspicious_keywords"][:5])
            warnings.append(f"Office macro suspicious indicators: {keywords}.")
        elif office.get("is_office") and office.get("error"):
            warnings.append(f"Office deep analysis unavailable or incomplete: {office['error']}.")

        # Layer 3: hash reputation lookup
        api_label = "safe"
        try:
            try:
                from ..routers.threat_intel import check_hash_all_sources
            except ImportError:
                from routers.threat_intel import check_hash_all_sources

            hash_result = await asyncio.wait_for(check_hash_all_sources(features["sha256"]), timeout=8.0)

            if hash_result.get("is_known_malware"):
                api_label = "malware"
                warnings.append("File hash is flagged as malware by threat intelligence databases.")

            for src in hash_result.get("sources", []):
                src_name = src.get("source", "")
                if src_name == "virustotal" and src.get("found"):
                    mal = src.get("malicious", 0)
                    total = src.get("total_engines", 0)
                    if mal > 0:
                        warnings.append(f"VirusTotal: {mal}/{total} engines detected malware.")
                    else:
                        warnings.append(f"VirusTotal: 0/{total} detections.")
                if src_name == "malwarebazaar" and src.get("found"):
                    sig = src.get("signature", "unknown")
                    warnings.append(f"MalwareBazaar: known malware sample (signature: {sig}).")

        except asyncio.TimeoutError:
            warnings.append("Hash reputation lookup timed out; local static analysis verdict was returned.")
        except Exception as e:
            logger.warning(f"Hash lookup APIs failed: {e}")

        # Merge results: worst label wins
        final_label = heuristic_label
        final_risk = risk_score
        final_confidence = confidence

        if _severity(defender_label) > _severity(final_label):
            final_label = defender_label
            final_risk = max(final_risk, 95.0)
            final_confidence = max(final_confidence, 0.97)
            warnings.append("Local antivirus result overrode static heuristic.")

        if _severity(clamav_label) > _severity(final_label):
            final_label = clamav_label
            final_risk = max(final_risk, 96.0)
            final_confidence = max(final_confidence, 0.98)
            warnings.append("ClamAV result overrode static heuristic.")

        if _severity(api_label) > _severity(final_label):
            final_label = api_label
            final_risk = max(final_risk, 90.0)
            final_confidence = max(final_confidence, 0.95)
            warnings.append(f"Threat intelligence overrode heuristic ({heuristic_label} -> {api_label}).")

        if sampled_mode:
            warnings.append(
                "Large-file sampled mode: analyzed file head/tail plus full-file hash reputation. "
                "For maximum certainty on huge files, run an endpoint AV scan on the host machine."
            )

        if final_label == "safe":
            warnings = [
                w for w in warnings
                if any(
                    marker in w.lower()
                    for marker in (
                        "windows defender local scan completed",
                        "0/",
                        "appears clean",
                        "no detection",
                    )
                )
            ] or ["No malware payload indicators were detected."]

        return build_response(
            final_label,
            final_confidence,
            final_risk,
            details={k: (v if not isinstance(v, (bytes, bytearray)) else str(v)) for k, v in features.items()},
            warnings=warnings,
        )
    finally:
        try:
            await file.close()
        except Exception:
            pass
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass


@router.post("/scan-local-file")
@limiter.limit("30/minute")
async def scan_local_file(request: Request, body: LocalFileScanRequest):
    file_path = (body.path or "").strip()
    if not file_path:
        raise HTTPException(400, "Missing local file path.")
    if not os.path.isfile(file_path):
        raise HTTPException(404, "Local file path not found.")

    file_size = os.path.getsize(file_path)
    if file_size > MAX_FILE_SIZE:
        raise HTTPException(413, f"File exceeds limit ({MAX_FILE_SIZE} bytes).")

    filename = body.name or os.path.basename(file_path) or "download"

    sha256_h = hashlib.sha256()
    md5_h = hashlib.md5()
    sha1_h = hashlib.sha1()
    head_sample = bytearray()
    tail_sample = bytearray()

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256_h.update(chunk)
            md5_h.update(chunk)
            sha1_h.update(chunk)
            if len(head_sample) < HEAD_SAMPLE_BYTES:
                rem = HEAD_SAMPLE_BYTES - len(head_sample)
                head_sample.extend(chunk[:rem])
            tail_sample.extend(chunk)
            if len(tail_sample) > TAIL_SAMPLE_BYTES:
                del tail_sample[: len(tail_sample) - TAIL_SAMPLE_BYTES]

    sampled_mode = file_size > DEEP_SCAN_MAX_BYTES
    if sampled_mode:
        content_for_scan = bytes(head_sample) + b"\n__SENTINEL_SAMPLE_BOUNDARY__\n" + bytes(tail_sample)
    else:
        with open(file_path, "rb") as f:
            content_for_scan = f.read()

    features = extract_file_features(content_for_scan, filename)
    features["sha256"] = sha256_h.hexdigest()
    features["md5"] = md5_h.hexdigest()
    features["sha1"] = sha1_h.hexdigest()
    features["size_bytes"] = file_size
    features["sampled_scan"] = sampled_mode

    risk_score_01, heuristic_label = rule_based_file_score(features)
    risk_score = round(risk_score_01 * 100, 1)
    confidence = 0.5 + abs(risk_score_01 - 0.5)
    final_label = heuristic_label
    final_risk = risk_score
    final_confidence = confidence
    warnings = []

    defender_result = defender_scan_bytes(content_for_scan, filename)
    features["windows_defender"] = defender_result
    if defender_result.get("detected"):
        final_label = "malware"
        final_risk = max(final_risk, 95.0)
        final_confidence = max(final_confidence, 0.97)
        warnings.append("Windows Defender detected this file as malicious.")

    try:
        try:
            from ..routers.threat_intel import check_hash_all_sources
        except ImportError:
            from routers.threat_intel import check_hash_all_sources
        hash_result = await asyncio.wait_for(check_hash_all_sources(features["sha256"]), timeout=8.0)
        if hash_result.get("is_known_malware") and _severity("malware") > _severity(final_label):
            final_label = "malware"
            final_risk = max(final_risk, 90.0)
            final_confidence = max(final_confidence, 0.95)
            warnings.append("File hash is flagged by threat intelligence.")
    except Exception:
        pass

    if sampled_mode:
        warnings.append("Large-file sampled mode was used for performance.")
    if final_label == "safe" and not warnings:
        warnings = ["No malware payload indicators were detected."]

    return build_response(
        final_label,
        final_confidence,
        final_risk,
        details={k: (v if not isinstance(v, (bytes, bytearray)) else str(v)) for k, v in features.items()},
        warnings=warnings,
    )
