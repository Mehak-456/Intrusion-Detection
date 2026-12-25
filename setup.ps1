# RNIDS First-Time Setup Script (Windows PowerShell)
# Creates virtual environment, installs dependencies, and trains ML models if needed.

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " RNIDS - First-Time Setup" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Set-Location $ProjectRoot

# 1. Python virtual environment
if (-not (Test-Path "venv\Scripts\python.exe")) {
    Write-Host "[1/4] Creating Python virtual environment..." -ForegroundColor Yellow
    python -m venv venv
} else {
    Write-Host "[1/4] Virtual environment already exists." -ForegroundColor Green
}

$python = Join-Path $ProjectRoot "venv\Scripts\python.exe"
$pip = Join-Path $ProjectRoot "venv\Scripts\pip.exe"

# 2. Python dependencies
Write-Host "[2/4] Installing Python dependencies..." -ForegroundColor Yellow
& $pip install --upgrade pip | Out-Null
& $pip install -r requirements.txt

# 3. Train ML models if artifacts are missing
$rfModel = Join-Path $ProjectRoot "models\random_forest.pkl"
if (-not (Test-Path $rfModel)) {
    Write-Host "[3/4] Training ML models (this may take several minutes)..." -ForegroundColor Yellow
    & $python training\train_models.py
} else {
    Write-Host "[3/4] ML model artifacts found — skipping training." -ForegroundColor Green
}

# 4. Frontend dependencies
if (-not (Test-Path "frontend\node_modules")) {
    Write-Host "[4/4] Installing frontend dependencies..." -ForegroundColor Yellow
    Set-Location frontend
    npm install
    Set-Location $ProjectRoot
} else {
    Write-Host "[4/4] Frontend dependencies already installed." -ForegroundColor Green
}

Write-Host ""
Write-Host "Setup complete! Run the project with:" -ForegroundColor Green
Write-Host "  .\run.ps1" -ForegroundColor White
Write-Host "  or double-click run.bat" -ForegroundColor White
Write-Host ""
Write-Host "Set SECRET_KEY and ADMIN_PASSWORD in .env before starting." -ForegroundColor Gray
