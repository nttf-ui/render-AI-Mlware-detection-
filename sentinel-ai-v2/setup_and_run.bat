@echo off
SETLOCAL ENABLEDELAYEDEXPANSION

echo.
echo ============================================================
echo   Sentinel AI -- Local Setup ^& Model Training
echo ============================================================
echo.

:: Check Python
python --version >nul 2>&1
IF %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Python not found. Install Python 3.9+ from python.org
    pause & exit /b 1
)

echo [1/4] Creating virtual environment...
IF EXIST "venv\Scripts\python.exe" (
    venv\Scripts\python.exe -c "import sys" >nul 2>&1
    IF %ERRORLEVEL% NEQ 0 (
        echo [WARN] Existing virtual environment is broken. Recreating venv...
        rmdir /s /q venv
    )
)

IF NOT EXIST "venv\Scripts\python.exe" (
    python -m venv venv
)

echo [2/4] Installing backend dependencies...
call venv\Scripts\activate.bat
venv\Scripts\python.exe -m pip install --upgrade pip -q
venv\Scripts\python.exe -m pip install -r backend\requirements.txt -q
IF %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Dependency installation failed.
    pause & exit /b 1
)

echo [3/4] Training ML models with your local scikit-learn version...
venv\Scripts\python.exe scripts\train_models.py
IF %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Model training failed. Check output above.
    pause & exit /b 1
)

echo [4/4] Starting backend server...
echo.
echo ============================================================
echo   Backend running at: http://127.0.0.1:8000
echo   API docs at:        http://127.0.0.1:8000/docs
echo   Now load extension/ in chrome://extensions (Developer Mode)
echo ============================================================
echo.
cd backend
..\venv\Scripts\python.exe -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
