#!/bin/bash
set -e

echo ""
echo "============================================================"
echo "  Sentinel AI -- Local Setup & Model Training"
echo "============================================================"
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 not found. Install Python 3.9+ first."
    exit 1
fi

echo "[1/4] Creating virtual environment..."
if [ -x "venv/bin/python" ]; then
    if ! venv/bin/python -c "import sys" >/dev/null 2>&1; then
        echo "[WARN] Existing virtual environment is broken. Recreating venv..."
        rm -rf venv
    fi
fi
[ ! -x "venv/bin/python" ] && python3 -m venv venv

echo "[2/4] Installing backend dependencies..."
source venv/bin/activate
python -m pip install --upgrade pip -q
python -m pip install -r backend/requirements.txt -q

echo "[3/4] Training ML models with your local scikit-learn version..."
python scripts/train_models.py

echo "[4/4] Starting backend server..."
echo ""
echo "============================================================"
echo "  Backend running at: http://127.0.0.1:8000"
echo "  API docs at:        http://127.0.0.1:8000/docs"
echo "============================================================"
echo ""
cd backend
python -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
