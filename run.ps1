# RNIDS Run Script — starts backend API and React dashboard (Windows PowerShell)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

Set-Location $ProjectRoot

# Ensure setup has been run
$python = Join-Path $ProjectRoot "venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "Virtual environment not found. Running setup first..." -ForegroundColor Yellow
    & (Join-Path $ProjectRoot "setup.ps1")
}

$rfModel = Join-Path $ProjectRoot "models\random_forest.pkl"
if (-not (Test-Path $rfModel)) {
    Write-Host "ML models not found. Training models first..." -ForegroundColor Yellow
    & $python training\train_models.py
}

if (-not (Test-Path "frontend\node_modules")) {
    Write-Host "Frontend dependencies missing. Running npm install..." -ForegroundColor Yellow
    Set-Location frontend
    npm install
    Set-Location $ProjectRoot
}

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Starting RNIDS" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Backend API:  http://127.0.0.1:8000" -ForegroundColor White
Write-Host " Swagger Docs: http://127.0.0.1:8000/docs" -ForegroundColor White
Write-Host " Dashboard:    http://localhost:5173" -ForegroundColor White
Write-Host " Login:        admin / admin123" -ForegroundColor Gray
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Press Ctrl+C to stop both servers." -ForegroundColor Yellow
Write-Host ""

# Start backend in a new window
$backendCmd = "Set-Location '$ProjectRoot'; & '$python' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $backendCmd

# Give backend time to initialize
Start-Sleep -Seconds 3

# Start frontend in foreground (blocks until Ctrl+C)
Set-Location frontend
npm run dev
