# 🛡️ Sentinel AI — AI Powered Malware Detection Extension

Real-time browser extension + Python backend with genuine ML models for malware,
phishing, and suspicious-behaviour detection.

---

## ⚡ Quickstart (Windows)

> **IMPORTANT:** The `.pkl` model files must be trained on YOUR machine.
> scikit-learn pickle files are version-specific — pre-built ones will cause errors.

```bat
REM 1. Open a Command Prompt in the sentinel-ai/ folder, then run:
setup_and_run.bat
```

That single script will:
1. Create a Python virtual environment
2. Install all dependencies
3. **Train the ML models locally** (takes ~10 seconds)
4. Start the backend API at http://127.0.0.1:8000

---

## ⚡ Quickstart (Mac / Linux)

```bash
chmod +x setup_and_run.sh
./setup_and_run.sh
```

---

## 📁 Project Structure

```
sentinel-ai/
├── setup_and_run.bat          ← ONE-CLICK Windows setup (run this first)
├── setup_and_run.sh           ← Mac/Linux equivalent
│
├── backend/                   ← FastAPI backend
│   ├── main.py
│   ├── requirements.txt
│   ├── routers/
│   │   ├── scan_url.py        ← POST /api/v1/scan-url
│   │   ├── scan_file.py       ← POST /api/v1/scan-file
│   │   ├── scan_text.py       ← POST /api/v1/scan-text
│   │   ├── behavior.py        ← POST /api/v1/behavior-analysis
│   │   └── feedback.py        ← POST /api/v1/model-feedback
│   ├── utils/
│   │   ├── url_features.py    ← 25-feature URL extractor
│   │   ├── file_features.py   ← File entropy + PE header analysis
│   │   ├── response.py        ← Standardised JSON builder
│   │   └── model_loader.py    ← Loads .pkl models at startup
│   └── trained_models/        ← Generated after running setup script
│
├── scripts/
│   └── train_models.py        ← Trains all 3 ML models from scratch
│
└── extension/                 ← Chrome extension (Manifest V3)
    ├── manifest.json
    ├── popup.html + popup.js  ← Live popup with real scan results
    ├── background.js          ← Auto URL scanning + badge alerts
    ├── content.js             ← Page behaviour monitoring
    ├── scan.html + scan.js    ← URL / Text / File scan UI
    └── dashboard.html + more pages
```

---

## 🔌 Load the Extension

1. Start the backend first (via `setup_and_run.bat`)
2. Open Chrome → `chrome://extensions`
3. Enable **Developer Mode** (toggle, top-right)
4. Click **Load unpacked** → select the `extension/` folder
5. Pin the Sentinel AI icon in the toolbar

---

## 🤖 ML Models

| Model | Algorithm | Task |
|---|---|---|
| URL Detection | RandomForest (200 trees, 25 features) | safe / phishing / malware |
| Text Phishing | TF-IDF + GradientBoosting | normal / phishing / suspicious |
| Behaviour | Isolation Forest | normal / suspicious |

All models fall back to heuristic/rule-based detection if not loaded.

---

## 🔌 API Reference

| Endpoint | Method | Input |
|---|---|---|
| `/api/v1/scan-url` | POST | `{"url": "https://..."}` |
| `/api/v1/scan-text` | POST | `{"text": "...", "context": "email"}` |
| `/api/v1/scan-file` | POST | multipart file upload |
| `/api/v1/behavior-analysis` | POST | behaviour metadata JSON |
| `/health` | GET | — |
| `/docs` | GET | Swagger UI |

### Response format
```json
{
  "label":      "safe | suspicious | phishing | malware",
  "color":      "green | yellow | red",
  "confidence": 0.97,
  "risk_score": 12.5,
  "warnings":   ["IP address used as hostname"],
  "details":    {},
  "timestamp":  1700000000,
  "engine":     "Sentinel AI v2.4.0"
}
```

---

## 🔐 Security

- Rate limiting: 60 req/min (URL/text), 20 req/min (file)
- Pydantic v2 validation on all inputs
- 50 MB file size cap
- Async throughout

---

## ❓ Troubleshooting

| Error | Fix |
|---|---|
| `InconsistentVersionWarning` / `ValueError: not a known BitGenerator` | Run `setup_and_run.bat` — it retrains models with YOUR sklearn version |
| `Connection refused` in extension | Make sure backend is running on port 8000 |
| Extension not scanning | Check `chrome://extensions` → Sentinel AI → Errors tab |
