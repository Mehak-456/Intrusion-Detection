# RNIDS Run Script — starts backend API and React dashboard (Windows PowerShell)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

Set-Location $ProjectRoot

# Ensure Python is available
$venvPython = Join-Path $ProjectRoot "venv\Scripts\python.exe"
if (Test-Path $venvPython) {
    $python = $venvPython
} else {
    # Check if system python has required libraries
    $hasFastAPI = & python -c "import fastapi, uvicorn; print('ok')" 2>$null
    if ($hasFastAPI -match "ok") {
        $python = "python"
        Write-Host "Using system Python 3 with verified dependencies." -ForegroundColor Green
    } else {
        Write-Host "Virtual environment or dependencies not found. Running setup first..." -ForegroundColor Yellow
        & (Join-Path $ProjectRoot "setup.ps1")
        $python = $venvPython
    }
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
Write-Host " Auth:         Set ADMIN_PASSWORD in .env" -ForegroundColor Gray
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Press Ctrl+C to stop both servers." -ForegroundColor Yellow
Write-Host ""

# Ensure SECRET_KEY is set for local dev (never hardcoded in app source)
if (-not $env:SECRET_KEY) {
    $envFile = Join-Path $ProjectRoot ".env"
    if (Test-Path $envFile) {
        Get-Content $envFile | ForEach-Object {
            if ($_ -match "^\s*SECRET_KEY\s*=\s*(.+)\s*$") {
                $env:SECRET_KEY = $Matches[1].Trim()
            }
        }
    }
}
if (-not $env:SECRET_KEY) {
    $env:SECRET_KEY = & $python -c "import secrets; print(secrets.token_urlsafe(32))"
    Write-Host "Generated ephemeral SECRET_KEY for this local session (set SECRET_KEY in .env for persistent sessions)." -ForegroundColor Yellow
}

# Start backend in a new window
$backendCmd = "Set-Location '$ProjectRoot'; `$env:SECRET_KEY='$($env:SECRET_KEY)'; & '$python' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $backendCmd

# Give backend time to initialize
Start-Sleep -Seconds 3

# Start frontend in foreground (blocks until Ctrl+C)
Set-Location frontend
npm run dev
