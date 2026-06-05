@echo off
echo ================================================
echo  Sentinel AI - Backend Startup Script
echo ================================================
echo.

cd /d "%~dp0backend"

echo [1/3] Checking Python installation...
python --version 2>NUL
if errorlevel 1 (
    echo ERROR: Python not found! Please install Python 3.10+ from python.org
    pause
    exit /b 1
)

echo.
echo [2/4] Checking virtual environment...
cd /d "%~dp0"
if exist "venv\Scripts\python.exe" (
    venv\Scripts\python.exe -c "import sys" >NUL 2>NUL
    if errorlevel 1 (
        echo Existing virtual environment is broken. Recreating venv...
        rmdir /s /q venv
    )
)

if not exist "venv\Scripts\python.exe" (
    python -m venv venv
)

echo Installing backend dependencies...
venv\Scripts\python.exe -m pip install --upgrade pip -q
venv\Scripts\python.exe -m pip install -r backend\requirements.txt -q
if errorlevel 1 (
    echo ERROR: Dependency installation failed.
    pause
    exit /b 1
)

echo.
echo [3/4] Checking ML models...
if not exist "backend\trained_models\url_model.pkl" (
    echo Models not found. Training models...
    cd /d "%~dp0"
    venv\Scripts\python.exe scripts\train_models.py
    cd /d "%~dp0backend"
) else (
    echo Models found: url_model.pkl, text_model.pkl, behavior_model.pkl
)

echo.
echo [4/4] Starting Sentinel AI Backend on http://127.0.0.1:8000
cd /d "%~dp0backend"
echo.
echo    API Docs:   http://127.0.0.1:8000/docs
echo    Health:     http://127.0.0.1:8000/health
echo.
echo Press Ctrl+C to stop the server.
echo ================================================

..\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload

pause
