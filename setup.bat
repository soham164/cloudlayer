@echo off
echo ========================================
echo   DDoS Detection Pipeline Setup
echo ========================================
echo.

REM Check if Docker is installed
docker --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Docker is not installed or not in PATH
    echo Please install Docker Desktop for Windows
    pause
    exit /b 1
)

REM Check if Docker Compose is available
docker-compose --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Docker Compose is not available
    pause
    exit /b 1
)

echo [INFO] System requirements check passed!

REM Create directories
echo [INFO] Creating directory structure...
if not exist "models" mkdir models
if not exist "logs" mkdir logs
if not exist "data" mkdir data
if not exist "templates" mkdir templates
if not exist "tests" mkdir tests
if not exist "backups" mkdir backups
if not exist "configs" mkdir configs

echo [SUCCESS] Directories created successfully!

REM Create virtual environment
if not exist "venv" (
    echo [INFO] Creating Python virtual environment...
    python -m venv venv
    echo [SUCCESS] Virtual environment created!
)

REM Activate virtual environment and install dependencies
echo [INFO] Installing Python dependencies...
call venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt

echo [SUCCESS] Python dependencies installed!

REM Train the model
echo [INFO] Training ML model...
python ml_training_notebook.py

if exist "models\ddos_model.joblib" (
    echo [SUCCESS] ML model trained successfully!
) else (
    echo [ERROR] Model training failed!
    pause
    exit /b 1
)

REM Build and start Docker containers
echo [INFO] Building Docker images...
docker-compose build

echo [INFO] Starting services...
docker-compose up -d

echo [INFO] Waiting for services to be ready...
timeout /t 30 /nobreak >nul

echo [SUCCESS] Setup completed successfully! 🎉
echo.
echo ========================================
echo   DDoS Detection Pipeline is Ready!
echo ========================================
echo.
echo 🌐 Dashboard URL: http://localhost:5000
echo 🎛️  Kafka UI:     http://localhost:8080
echo.
echo 📋 Next steps:
echo   - Open the dashboard to monitor alerts
echo   - Check service logs: docker-compose logs -f
echo   - Stop services: docker-compose down
echo.
pause