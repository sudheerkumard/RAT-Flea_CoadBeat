# RAT Flea CoadBeat - local installer for Windows (PowerShell 5.1+).
# Creates a Python virtual environment, installs dependencies and builds the console.
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw "python is required (3.11 or newer)." }
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw "node is required (20 or newer)." }
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "npm is required." }

& python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

Push-Location frontend
& npm ci
if ($env:SKIP_FRONTEND_BUILD -ne "1") {
    & npx tsc -b
    if ($LASTEXITCODE -ne 0) { throw "TypeScript build failed." }
    & npx vite build --configLoader runner
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed." }
}
Pop-Location

Write-Host ""
Write-Host "Install complete."
Write-Host "Start the API:      cd backend; ..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
Write-Host "Start the console:  cd frontend; npm run preview"
Write-Host "Open:               http://127.0.0.1:4173"
Write-Host "Demo mode is on only when COADBEAT_ENV=development. Never enable it for real tenant data."
