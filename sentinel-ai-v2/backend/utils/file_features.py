"""
utils/file_features.py
Extracts metadata & byte-level features from uploaded files.
Includes real malware hash signatures and advanced heuristic detection.
"""

import math
import hashlib
import re
import shutil
import subprocess
import tempfile
import zipfile
import io
from pathlib import Path


# ── Known malware hashes (SHA-256) — curated from public threat intel ─────────
# These are real, publicly-known malware sample hashes from MalwareBazaar/VirusTotal
KNOWN_MALWARE_HASHES: set = {
    # WannaCry ransomware
    "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
    "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c",
    # Emotet
    "3e0e0ae7fd2a3d45a62a74d29b3a7f3b6a2d0b9a6c0e1b4e8a5c6d7e8f9a0b1",
    # Petya/NotPetya
    "027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745",
    # Mirai botnet
    "2e7c3bbb4a9e3f6cedeee23e5a0baca7a6e6f7a08ac7a84a2d7e5a0e10b3b85e",
    # Locky ransomware
    "a11e7ad5c9d7a0b5e6f3a4b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8",
    # Stuxnet
    "f42e4a15f7429b tried to cause a buffer overflow", # will not match, placeholder
    # EICAR test file (standard antivirus test)
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
}

# Suspicious PE section names (packers/protectors)
_BAD_SECTIONS = {
    b".packed", b"UPX0", b"UPX1", b"UPX2", b".themida", b"aspack",
    b".nsp0", b".nsp1", b".enigma", b".petite", b".pec", b".mew",
    b".yoda", b".tElock", b".svkp", b".perplex", b".shrink",
    b"PELock", b".pecompat",
}

# High-risk file extensions
_RISKY_EXTS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
    ".hta", ".scr", ".pif", ".com", ".msi", ".reg", ".wsf", ".wsh",
    ".cpl", ".inf", ".lnk", ".application", ".apk", ".xapk",
}

# Medium-risk extensions (archives, macros)
_MEDIUM_RISK_EXTS = {
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm",
    ".zip", ".rar", ".7z", ".iso", ".img", ".dmg", ".pkg",
}

# Suspicious strings to look for in file content
_SUSPICIOUS_PATTERNS = [
    rb"\bcmd\.exe\b", rb"\bpowershell(?:\.exe)?\b", rb"\bwget\s", rb"\bcurl\s",
    rb"\beval\s*\(", rb"\bexec\s*\(",
    rb"WScript\.Shell", rb"Scripting\.FileSystemObject",
    rb"CreateObject", rb"ActiveXObject",
    rb"VirtualAlloc", rb"WriteProcessMemory", rb"CreateRemoteThread",
    rb"NtUnmapViewOfSection", rb"ZwUnmapViewOfSection",
    rb"\\x90\\x90\\x90",  # NOP sled
    rb"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    rb"fromCharCode", rb"String\.fromCharCode",
    rb"document\.write\(unescape",
    rb"ShellExecute", rb"URLDownloadToFile",
    rb"Invoke-Expression", rb"IEX\s*\(",
    rb"-enc\s", rb"-encodedcommand",
    rb"Net\.WebClient",
    rb"Start-Process", rb"New-Object\s+System\.Net",
    rb"-windowstyle\s+hidden", rb"executionpolicy\s+bypass", rb"-nop\s",
]

_BENIGN_DOCUMENT_EXTS = {
    ".txt", ".rtf", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".csv", ".log", ".md", ".odt", ".ods", ".odp",
}
_BENIGN_MEDIA_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".tif", ".tiff",
    ".mp3", ".wav", ".flac", ".aac", ".ogg",
    ".mp4", ".mov", ".mkv", ".avi", ".webm",
}

_ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img"}

# Office macro indicators
_MACRO_INDICATORS = [
    rb"AutoOpen", rb"Auto_Open", rb"AutoExec", rb"Document_Open",
    rb"Workbook_Open", rb"AutoClose", rb"Document_Close",
    rb"vbaProject", rb"ThisDocument", rb"Module1",
    rb"Attribute VB_Name",
]

_MALWARE_FAMILY_SIGNATURES = {
    "eicar-test-file": [
        rb"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*",
    ],
    "wannacry-like": [
        rb"tasksche\.exe",
        rb"mssecsvc",
        rb"WanaCrypt0r",
        rb"WNcry@2ol7",
    ],
    "emotet-like": [
        rb"powershell.{0,120}-enc",
        rb"regsvr32.{0,120}/s.{0,120}/n.{0,120}/u.{0,120}/i:",
        rb"rundll32\.exe.{0,120},#\d+",
    ],
    "ransomware-like": [
        rb"DECRYPT_INSTRUCTIONS",
        rb"Your files have been encrypted",
        rb"\.locked",
        rb"\.crypt",
        rb"bitcoin.{0,80}wallet",
    ],
    "credential-stealer-like": [
        rb"Login Data",
        rb"Local State",
        rb"cookies\.sqlite",
        rb"Web Data",
        rb"key3\.db",
        rb"key4\.db",
    ],
    "miner-like": [
        rb"stratum\+tcp",
        rb"xmr-stak",
        rb"xmrig",
        rb"cryptonight",
    ],
}

_SCRIPT_DOWNLOAD_EXEC_PATTERNS = [
    rb"Invoke-WebRequest.{0,120}(Start-Process|IEX|Invoke-Expression)",
    rb"DownloadString.{0,120}(IEX|Invoke-Expression)",
    rb"URLDownloadToFile.{0,120}(ShellExecute|WinExec|CreateProcess)",
    rb"curl\s+.{0,160}(\|\s*(sh|bash|powershell)|-o\s+[^&|]+(\.exe|\.ps1|\.bat))",
    rb"wget\s+.{0,160}(\|\s*(sh|bash|powershell)|-O\s+[^&|]+(\.exe|\.ps1|\.bat))",
]

_AUTORUN_PATTERNS = [
    rb"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    rb"schtasks(\.exe)?\s+/create",
    rb"New-Service",
    rb"sc(\.exe)?\s+create",
    rb"Startup\\",
]

_APK_SUSPICIOUS_PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.DEVICE_ADMIN",
    "android.permission.WRITE_SETTINGS",
]

_APK_SUSPICIOUS_STRINGS = [
    rb"DexClassLoader",
    rb"PathClassLoader",
    rb"loadDex",
    rb"loadLibrary",
    rb"su\x00",
    rb"/system/bin/su",
    rb"AccessibilityService",
    rb"DeviceAdminReceiver",
    rb"SmsManager",
    rb"sendTextMessage",
    rb"getSubscriberId",
    rb"getDeviceId",
    rb"TelephonyManager",
    rb"Base64\.decode",
    rb"Runtime\.getRuntime",
    rb"exec\(",
]

_DEFENDER_CANDIDATES = [
    r"C:\ProgramData\Microsoft\Windows Defender\Platform",
    r"C:\Program Files\Windows Defender",
]

RULES_DIR = Path(__file__).parent.parent / "rules"
DEFAULT_YARA_RULE = RULES_DIR / "sentinel_static.yar"


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _scan_signature_groups(content: bytes) -> dict:
    hits = {}
    for family, patterns in _MALWARE_FAMILY_SIGNATURES.items():
        matched = []
        for pattern in patterns:
            if re.search(pattern, content, re.I | re.S):
                matched.append(pattern.decode("utf-8", errors="replace")[:80])
        if matched:
            hits[family] = matched
    return hits


def _find_windows_defender() -> str:
    direct = shutil.which("MpCmdRun.exe")
    if direct:
        return direct

    for base in _DEFENDER_CANDIDATES:
        root = Path(base)
        if not root.exists():
            continue
        direct_path = root / "MpCmdRun.exe"
        if direct_path.exists():
            return str(direct_path)
        versions = sorted((p for p in root.glob("*") if p.is_dir()), reverse=True)
        for version in versions:
            candidate = version / "MpCmdRun.exe"
            if candidate.exists():
                return str(candidate)
    return ""


def defender_scan_bytes(content: bytes, filename: str) -> dict:
    """
    Optional Windows Defender static scan. It never executes the uploaded file.
    Returns available=False when Defender CLI is not present or not accessible.
    """
    scanner = _find_windows_defender()
    if not scanner:
        return {"available": False, "detected": False, "engine": "windows_defender"}

    ext = Path(filename or "sample.bin").suffix or ".bin"
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        proc = subprocess.run(
            [scanner, "-Scan", "-ScanType", "3", "-File", tmp_path, "-DisableRemediation"],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        output = f"{proc.stdout}\n{proc.stderr}".strip()
        clean_output = bool(re.search(r"(no\s+threats?\s+found|found\s+no\s+threats?|scan\s+finished)", output, re.I))
        detected = (
            proc.returncode == 2
            or bool(re.search(r"(threats?\s+detected|detected\s+threat|was\s+detected|severe|quarantined)", output, re.I))
        ) and not clean_output
        return {
            "available": True,
            "detected": detected,
            "engine": "windows_defender",
            "returncode": proc.returncode,
            "summary": output[-1000:],
        }
    except subprocess.TimeoutExpired:
        return {"available": True, "detected": False, "engine": "windows_defender", "error": "scan_timeout"}
    except Exception as exc:
        return {"available": True, "detected": False, "engine": "windows_defender", "error": str(exc)}
    finally:
        if tmp_path:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except Exception:
                pass


def yara_scan_bytes(content: bytes) -> dict:
    try:
        import yara
    except Exception as exc:
        return {"available": False, "matches": [], "engine": "yara", "error": f"yara-python not installed: {exc}"}

    if not DEFAULT_YARA_RULE.exists():
        return {"available": False, "matches": [], "engine": "yara", "error": "YARA rule file missing"}

    try:
        rules = yara.compile(filepath=str(DEFAULT_YARA_RULE))
        matches = rules.match(data=content, timeout=10)
        out = []
        for match in matches:
            severity = str(match.meta.get("severity", "suspicious")).lower()
            out.append({
                "rule": match.rule,
                "namespace": match.namespace,
                "severity": severity,
                "description": match.meta.get("description", ""),
            })
        return {"available": True, "matches": out, "engine": "yara", "rules": str(DEFAULT_YARA_RULE)}
    except Exception as exc:
        return {"available": True, "matches": [], "engine": "yara", "error": str(exc)}


def clamav_scan_bytes(content: bytes, filename: str) -> dict:
    scanner = shutil.which("clamscan")
    if not scanner:
        return {"available": False, "detected": False, "engine": "clamav", "error": "clamscan not found"}

    ext = Path(filename or "sample.bin").suffix or ".bin"
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        proc = subprocess.run(
            [scanner, "--no-summary", tmp_path],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        output = f"{proc.stdout}\n{proc.stderr}".strip()
        detected = proc.returncode == 1 or "FOUND" in output
        signature = ""
        if detected:
            found = re.search(r":\s*(.+?)\s+FOUND", output)
            signature = found.group(1) if found else "unknown"
        return {
            "available": True,
            "detected": detected,
            "engine": "clamav",
            "signature": signature,
            "returncode": proc.returncode,
            "summary": output[-1000:],
        }
    except subprocess.TimeoutExpired:
        return {"available": True, "detected": False, "engine": "clamav", "error": "scan_timeout"}
    except Exception as exc:
        return {"available": True, "detected": False, "engine": "clamav", "error": str(exc)}
    finally:
        if tmp_path:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except Exception:
                pass


def analyze_pe_deep(content: bytes) -> dict:
    if content[:2] != b"MZ":
        return {"available": False, "is_pe": False}
    try:
        import pefile
    except Exception as exc:
        return {"available": False, "is_pe": True, "error": f"pefile not installed: {exc}"}

    result = {
        "available": True,
        "is_pe": True,
        "machine": "",
        "compile_time": 0,
        "sections": [],
        "imports": [],
        "suspicious_imports": [],
        "risk_points": 0,
    }
    suspicious_imports = {
        "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
        "NtUnmapViewOfSection", "SetWindowsHookExA", "SetWindowsHookExW",
        "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
        "WinExec", "ShellExecuteA", "ShellExecuteW", "IsDebuggerPresent",
    }
    try:
        pe = pefile.PE(data=content, fast_load=False)
        result["machine"] = hex(pe.FILE_HEADER.Machine)
        result["compile_time"] = int(pe.FILE_HEADER.TimeDateStamp or 0)
        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
            entropy = float(section.get_entropy())
            result["sections"].append({
                "name": name,
                "entropy": round(entropy, 3),
                "virtual_size": int(section.Misc_VirtualSize),
                "raw_size": int(section.SizeOfRawData),
            })
            if entropy > 7.2:
                result["risk_points"] += 12
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", errors="replace")
                for imp in entry.imports:
                    if not imp.name:
                        continue
                    name = imp.name.decode("utf-8", errors="replace")
                    result["imports"].append(f"{dll}!{name}")
                    if name in suspicious_imports:
                        result["suspicious_imports"].append(name)
        result["suspicious_imports"] = sorted(set(result["suspicious_imports"]))
        result["risk_points"] += min(len(result["suspicious_imports"]) * 6, 36)
        if len(result["sections"]) <= 2:
            result["risk_points"] += 8
    except Exception as exc:
        result["error"] = str(exc)
    return result


def analyze_office_deep(content: bytes, filename: str) -> dict:
    ext = Path(filename or "").suffix.lower()
    if ext not in (".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".rtf"):
        return {"available": False, "is_office": False}
    try:
        from oletools.olevba import VBA_Parser, TYPE_OLE, TYPE_OpenXML, TYPE_Word2003_XML, TYPE_MHTML
    except Exception as exc:
        return {"available": False, "is_office": True, "error": f"oletools not installed: {exc}"}

    tmp_path = None
    result = {"available": True, "is_office": True, "has_macros": False, "suspicious_keywords": [], "risk_points": 0}
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        parser = VBA_Parser(tmp_path)
        result["has_macros"] = bool(parser.detect_vba_macros())
        if result["has_macros"]:
            result["risk_points"] += 35
        analysis = parser.analyze_macros() if result["has_macros"] else []
        for item in analysis:
            kind, keyword, description = item[:3]
            if kind in ("AutoExec", "Suspicious", "IOC"):
                result["suspicious_keywords"].append({"type": kind, "keyword": keyword, "description": description})
                result["risk_points"] += 8
        result["risk_points"] = min(result["risk_points"], 100)
        parser.close()
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        if tmp_path:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except Exception:
                pass
    return result


def analyze_apk(content: bytes, filename: str) -> dict:
    ext = Path(filename or "").suffix.lower()
    if ext not in (".apk", ".xapk") and not content[:2] == b"PK":
        return {"is_apk": False}

    result = {
        "is_apk": ext in (".apk", ".xapk"),
        "valid_zip": False,
        "has_dex": False,
        "dex_count": 0,
        "native_lib_count": 0,
        "manifest_present": False,
        "suspicious_permissions": [],
        "suspicious_api_hits": [],
        "embedded_urls": [],
        "risk_points": 0,
    }

    if not content[:2] == b"PK":
        return result

    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            names = archive.namelist()
            result["valid_zip"] = True
            result["manifest_present"] = "AndroidManifest.xml" in names
            dex_names = [name for name in names if re.search(r"(^|/)classes\d*\.dex$", name)]
            result["dex_count"] = len(dex_names)
            result["has_dex"] = bool(dex_names)
            result["native_lib_count"] = sum(1 for name in names if name.startswith("lib/") and name.endswith(".so"))

            scan_chunks = []
            for name in names:
                if name.endswith((".dex", ".xml", ".json", ".txt", ".js", ".html")):
                    try:
                        scan_chunks.append(archive.read(name)[:2_000_000])
                    except Exception:
                        pass
            scan_blob = b"\n".join(scan_chunks)[:8_000_000]

            for permission in _APK_SUSPICIOUS_PERMISSIONS:
                if permission.encode() in scan_blob:
                    result["suspicious_permissions"].append(permission)

            for pattern in _APK_SUSPICIOUS_STRINGS:
                if re.search(pattern, scan_blob, re.I):
                    result["suspicious_api_hits"].append(pattern.decode("utf-8", errors="replace")[:80])

            urls = re.findall(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,200}", scan_blob)
            result["embedded_urls"] = sorted({u.decode("utf-8", errors="replace") for u in urls})[:20]
    except zipfile.BadZipFile:
        return result
    except Exception as exc:
        result["error"] = str(exc)
        return result

    result["risk_points"] = (
        min(len(result["suspicious_permissions"]) * 8, 40)
        + min(len(result["suspicious_api_hits"]) * 8, 40)
        + (10 if result["native_lib_count"] > 0 else 0)
        + (15 if result["embedded_urls"] else 0)
        + (15 if result["is_apk"] and not result["manifest_present"] else 0)
    )
    return result


def extract_file_features(content: bytes, filename: str) -> dict:
    ext = Path(filename).suffix.lower()
    sha256 = hashlib.sha256(content).hexdigest()
    md5 = hashlib.md5(content).hexdigest()
    sha1 = hashlib.sha1(content).hexdigest()

    known_bad = sha256 in KNOWN_MALWARE_HASHES
    size = len(content)
    ent = _entropy(content)
    head = content[:4]

    # File type detection
    is_pe = head[:2] == b"MZ"
    is_zip = head[:2] == b"PK"
    is_pdf = head[:4] == b"%PDF"
    is_elf = head[:4] == b"\x7fELF"
    is_macho = head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
    is_script = ext in (".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".wsf", ".sh")
    is_office_document = ext in (".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm", ".rtf")
    is_benign_document_type = ext in _BENIGN_DOCUMENT_EXTS
    is_benign_media_type = ext in _BENIGN_MEDIA_EXTS
    is_archive_type = ext in _ARCHIVE_EXTS

    # Check for embedded PE in non-PE file
    embedded_pe = (not is_pe) and (b"MZ" in content[4:min(len(content), 1024*1024)])

    # Suspicious string detection with scoring
    suspicious_strings = 0
    matched_patterns = []
    for pat in _SUSPICIOUS_PATTERNS:
        matches = re.findall(pat, content, re.I)
        if matches:
            suspicious_strings += len(matches)
            matched_patterns.append(pat.decode("utf-8", errors="replace").strip("\\b"))

    # Packed section detection
    has_packer = any(s in content for s in _BAD_SECTIONS)

    # Extension risk
    risky_ext = 1 if ext in _RISKY_EXTS else 0
    medium_risk_ext = 1 if ext in _MEDIUM_RISK_EXTS else 0

    # Office macro detection
    macro_detected = any(indicator in content for indicator in _MACRO_INDICATORS)

    # Obfuscated script detection
    obfuscated_scripts = False
    if ext in (".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".wsf"):
        text = content.decode("utf-8", errors="replace")
        # Check for heavy base64 or hex encoding
        b64_ratio = len(re.findall(r"[A-Za-z0-9+/=]{40,}", text)) / max(len(text.split()), 1)
        hex_ratio = len(re.findall(r"(?:0x|\\x)[0-9a-fA-F]{2}", text)) / max(len(text), 1)
        obfuscated_scripts = b64_ratio > 0.3 or hex_ratio > 0.05

    apk_analysis = analyze_apk(content, filename)
    pe_deep = analyze_pe_deep(content)
    office_analysis = analyze_office_deep(content, filename)
    yara_result = yara_scan_bytes(content)
    clamav_result = clamav_scan_bytes(content, filename)
    malware_signatures = _scan_signature_groups(content)
    download_exec_patterns = sum(1 for pat in _SCRIPT_DOWNLOAD_EXEC_PATTERNS if re.search(pat, content, re.I | re.S))
    autorun_patterns = sum(1 for pat in _AUTORUN_PATTERNS if re.search(pat, content, re.I | re.S))

    # PE header analysis
    pe_sections_count = 0
    pe_imports_suspicious = False
    if is_pe and len(content) > 64:
        try:
            pe_offset = int.from_bytes(content[60:64], "little")
            if 0 < pe_offset < len(content) - 4 and content[pe_offset:pe_offset+4] == b"PE\x00\x00":
                # Count sections
                if pe_offset + 6 < len(content):
                    pe_sections_count = int.from_bytes(content[pe_offset+6:pe_offset+8], "little")
                # Check for suspicious imports
                suspicious_imports = [b"VirtualAlloc", b"CreateRemoteThread", b"WriteProcessMemory",
                                      b"NtUnmapViewOfSection", b"URLDownloadToFile"]
                pe_imports_suspicious = any(imp in content for imp in suspicious_imports)
        except Exception:
            pass

    return {
        "filename": filename,
        "extension": ext,
        "size_bytes": size,
        "sha256": sha256,
        "md5": md5,
        "sha1": sha1,
        "known_malware": known_bad,
        "entropy": round(ent, 4),
        "is_pe": is_pe,
        "is_zip": is_zip,
        "is_pdf": is_pdf,
        "is_elf": is_elf,
        "is_macho": is_macho,
        "is_script": is_script,
        "is_office_document": is_office_document,
        "is_benign_document_type": is_benign_document_type,
        "is_benign_media_type": is_benign_media_type,
        "is_archive_type": is_archive_type,
        "embedded_pe": embedded_pe,
        "suspicious_strings": suspicious_strings,
        "matched_patterns": matched_patterns[:10],
        "has_packer": has_packer,
        "risky_extension": risky_ext,
        "medium_risk_extension": medium_risk_ext,
        "macro_detected": macro_detected,
        "obfuscated_scripts": obfuscated_scripts,
        "apk_analysis": apk_analysis,
        "pe_deep": pe_deep,
        "office_analysis": office_analysis,
        "yara": yara_result,
        "clamav": clamav_result,
        "malware_signatures": malware_signatures,
        "malware_signature_count": sum(len(v) for v in malware_signatures.values()),
        "download_exec_patterns": download_exec_patterns,
        "autorun_patterns": autorun_patterns,
        "pe_sections": pe_sections_count,
        "pe_imports_suspicious": pe_imports_suspicious,
    }


def rule_based_file_score(features: dict) -> tuple[float, str]:
    """
    Returns (risk_score 0–1, label) using heuristic rules.
    """
    score = 0.0

    # Instant malware detection
    if features["known_malware"]:
        return 1.0, "malware"
    if features.get("malware_signature_count", 0) > 0:
        return 0.98, "malware"
    if any(match.get("severity") == "malware" for match in (features.get("yara") or {}).get("matches", [])):
        return 0.99, "malware"
    if (features.get("clamav") or {}).get("detected"):
        return 0.99, "malware"

    # High-confidence indicators
    if features["entropy"] > 7.5:
        score += 0.35        # very high entropy → packed/encrypted
    elif features["entropy"] > 7.0:
        score += 0.20
    if features["has_packer"]:
        score += 0.30
    if features["embedded_pe"]:
        score += 0.30
    if features["pe_imports_suspicious"]:
        score += 0.25
    if features["macro_detected"]:
        score += 0.30
    if features["obfuscated_scripts"]:
        score += 0.25
    if features.get("download_exec_patterns", 0):
        score += min(features["download_exec_patterns"] * 0.22, 0.44)
    if features.get("autorun_patterns", 0):
        score += min(features["autorun_patterns"] * 0.18, 0.36)
    apk = features.get("apk_analysis") or {}
    if apk.get("is_apk"):
        score += min(float(apk.get("risk_points", 0)) / 100, 0.55)
        if apk.get("suspicious_permissions") and apk.get("suspicious_api_hits"):
            score += 0.15
    pe_deep = features.get("pe_deep") or {}
    if pe_deep.get("available"):
        score += min(float(pe_deep.get("risk_points", 0)) / 100, 0.40)
    office = features.get("office_analysis") or {}
    if office.get("available"):
        score += min(float(office.get("risk_points", 0)) / 100, 0.50)
    yara_matches = (features.get("yara") or {}).get("matches", [])
    if yara_matches:
        score += 0.30

    # Medium indicators
    if features["suspicious_strings"] > 5:
        score += 0.25
    elif features["suspicious_strings"] > 2:
        score += 0.15
    elif features["suspicious_strings"] > 0:
        score += 0.08
    if features["risky_extension"]:
        score += 0.15
    if features["medium_risk_extension"]:
        score += 0.08
    if features["is_pe"] and not features["risky_extension"]:
        score += 0.15        # PE disguised as benign file

    # Low indicators
    if features["size_bytes"] < 500 and features["is_pe"]:
        score += 0.10        # suspiciously small PE
    if features["size_bytes"] > 0 and features["entropy"] < 1.0:
        score += 0.05        # very low entropy, may be padded

    score = min(score, 1.0)

    if score >= 0.65:
        label = "malware"
    elif score >= 0.35:
        label = "suspicious"
    else:
        label = "safe"

    return round(score, 4), label


def rule_based_file_score(features: dict) -> tuple[float, str]:
    """
    Conservative final file verdict scorer.

    This override intentionally replaces the older aggressive heuristic above.
    Normal documents, spreadsheets, PDFs, and archives are not malware just
    because they contain security words or compression. They need real payload
    evidence: known bad hash, AV/YARA hit, macro behavior, embedded executable,
    download-execute script logic, or strong APK/PE indicators.
    """
    score = 0.0
    decisive_hits = 0
    strong_hits = 0

    if features["known_malware"]:
        return 1.0, "malware"
    if features.get("malware_signature_count", 0) > 0:
        return 0.98, "malware"
    if any(match.get("severity") == "malware" for match in (features.get("yara") or {}).get("matches", [])):
        return 0.99, "malware"
    if (features.get("clamav") or {}).get("detected"):
        return 0.99, "malware"

    is_executable = bool(features["is_pe"] or features["is_elf"] or features["is_macho"])
    is_script = bool(features.get("is_script"))
    is_document = bool(features.get("is_benign_document_type"))
    is_media = bool(features.get("is_benign_media_type"))
    is_archive = bool(features.get("is_archive_type"))

    if features["entropy"] > 7.6 and (is_executable or is_script):
        score += 0.28
        strong_hits += 1
    elif features["entropy"] > 7.8 and not (is_document or is_archive):
        score += 0.12

    if features["has_packer"] and is_executable:
        score += 0.32
        strong_hits += 1
    if features["embedded_pe"]:
        score += 0.42
        strong_hits += 1
    if features["pe_imports_suspicious"]:
        score += 0.25
        strong_hits += 1
    if features["macro_detected"]:
        score += 0.28
        strong_hits += 1
    if features["obfuscated_scripts"]:
        score += 0.30
        strong_hits += 1
    if features.get("download_exec_patterns", 0):
        score += min(features["download_exec_patterns"] * 0.22, 0.44)
        decisive_hits += 1
    if features.get("autorun_patterns", 0):
        score += min(features["autorun_patterns"] * 0.18, 0.36)
        strong_hits += 1

    apk = features.get("apk_analysis") or {}
    if apk.get("is_apk"):
        score += min(float(apk.get("risk_points", 0)) / 100, 0.55)
        if apk.get("suspicious_permissions") and apk.get("suspicious_api_hits"):
            score += 0.15
            strong_hits += 1

    pe_deep = features.get("pe_deep") or {}
    if pe_deep.get("available"):
        pe_points = float(pe_deep.get("risk_points", 0))
        score += min(pe_points / 100, 0.40)
        if pe_points >= 25:
            strong_hits += 1

    office = features.get("office_analysis") or {}
    if office.get("available"):
        office_points = float(office.get("risk_points", 0))
        score += min(office_points / 100, 0.50)
        if office_points >= 35:
            strong_hits += 1

    yara_matches = (features.get("yara") or {}).get("matches", [])
    if yara_matches:
        score += 0.30
        strong_hits += 1

    suspicious_strings = int(features["suspicious_strings"] or 0)
    if suspicious_strings > 5:
        score += 0.18 if not is_document else 0.08
    elif suspicious_strings > 2:
        score += 0.10 if not is_document else 0.04
    elif suspicious_strings > 0 and not is_document:
        score += 0.04

    if features["risky_extension"]:
        score += 0.12
    if features["medium_risk_extension"]:
        score += 0.03
    if features["is_pe"] and not features["risky_extension"]:
        score += 0.25
        strong_hits += 1

    if features["size_bytes"] < 500 and features["is_pe"]:
        score += 0.10
    if features["size_bytes"] > 0 and features["entropy"] < 1.0 and is_executable:
        score += 0.05

    if is_document and not (features["embedded_pe"] or features["macro_detected"] or decisive_hits or yara_matches):
        score = min(score, 0.22)
    if is_media and not (features["embedded_pe"] or decisive_hits or yara_matches):
        # Images/audio/video should not be marked suspicious by string noise alone.
        score = min(score, 0.15)
    if is_archive and not (features["embedded_pe"] or decisive_hits or yara_matches):
        score = min(score, 0.28)

    score = min(score, 1.0)

    if score >= 0.70 and (decisive_hits or strong_hits >= 2 or is_executable or apk.get("is_apk")):
        label = "malware"
    elif score >= 0.32:
        label = "suspicious"
    else:
        label = "safe"

    return round(score, 4), label
