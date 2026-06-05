# Sentinel AI Strong Engine Setup

Use this checklist to move the project from prototype-level detection toward strong real-world malware and phishing protection.

## 1. Backend

Install Python 3.10+ and run:

```bat
start_backend.bat
```

This recreates the virtual environment, installs dependencies, trains models if needed, and starts FastAPI.

## 2. API keys

Create `backend/.env` from `backend/.env.example` and fill:

```env
GOOGLE_SAFE_BROWSING_KEY=
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
PHISHTANK_API_KEY=
IPQUALITYSCORE_API_KEY=
ALIENVAULT_OTX_KEY=
```

Priority:

1. Google Safe Browsing
2. VirusTotal
3. AbuseIPDB
4. AlienVault OTX
5. IPQualityScore
6. PhishTank or OpenPhish feed support

Restart the backend after changing `.env`.

## 3. Strong file scanning libraries

The backend now supports these optional engines:

- `yara-python`: local malware signatures in `backend/rules/sentinel_static.yar`
- `pefile`: deep Windows PE import/section analysis
- `oletools`: Office macro analysis
- Windows Defender CLI: `MpCmdRun.exe`, auto-detected on Windows
- ClamAV CLI: install `clamscan` and keep signatures updated
- APK static analysis: built-in ZIP/DEX/permission/string inspection

Install dependencies through `start_backend.bat` after Python is available.

For ClamAV on Windows, install ClamAV separately, make `clamscan.exe` available on PATH, and update signatures with `freshclam`.

## 4. Strong ad blocking

Generate EasyList + EasyPrivacy rules:

```bat
node scripts\update_adblock_rules.js
```

Then reload the extension in `chrome://extensions`.

## 5. Extension loading

1. Start backend.
2. Open `chrome://extensions`.
3. Enable Developer Mode.
4. Load unpacked extension from `extension/`.
5. Open Settings and check Threat API Status.

## 6. What still cannot be honestly 10/10

No browser extension can guarantee 10/10 detection against all real malware. For the strongest possible version, add:

- YARA rule updates from trusted malware research sources
- ClamAV signature updates
- VirusTotal + Google Safe Browsing keys
- EasyList/EasyPrivacy generated rules
- Regular test suite using EICAR, known phishing test URLs, benign files, APK samples, and ad-heavy websites
