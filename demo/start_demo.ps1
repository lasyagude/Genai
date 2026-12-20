# One-command demo launcher. Run from the repository root:
#     powershell -ExecutionPolicy Bypass -File demo\start_demo.ps1
#
# It never prints or stores the key. It only maps the name your key is saved
# under onto the name the code reads, for THIS process and its children.

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

# Docker Desktop's CLI may not be on PATH in a fresh window.
$env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")

if (-not $env:GROQ_API_KEY -and $env:AGENT_TRACE_LLM_API_KEY) { $env:GROQ_API_KEY = $env:AGENT_TRACE_LLM_API_KEY }
if (-not $env:GROQ_API_KEY) {
    Write-Host "No Groq key found. Save it once with:" -ForegroundColor Yellow
    Write-Host '  [Environment]::SetEnvironmentVariable("GROQ_API_KEY", (Read-Host "Groq key" -MaskInput), "User")'
    Write-Host "then open a new PowerShell window and run this script again."
    exit 1
}
# Let the LLM read the agent's report; the verdict itself stays deterministic.
$env:AGENT_TRACE_CLAIM_EXTRACTOR = "openai-compatible"

# Free port 8765 only if an Agent Trace dashboard is holding it.
$holder = Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($holder) {
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($holder.OwningProcess)"
    if ($proc.CommandLine -match "service\.app") {
        Write-Host "Restarting the old Agent Trace dashboard (PID $($proc.ProcessId))..." -ForegroundColor Yellow
        Stop-Process -Id $proc.ProcessId -Force
        Start-Sleep -Seconds 2
    } else {
        Write-Host "Port 8765 is used by another program (PID $($proc.ProcessId), $($proc.Name)). Close it and retry." -ForegroundColor Red
        exit 1
    }
}

if (Test-Path "demo\preflight.py") {
    Write-Host "`nReadiness check:" -ForegroundColor Cyan
    py -3.14 -m demo.preflight
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "`nStarting dashboard at http://127.0.0.1:8765  (Ctrl+C to stop)" -ForegroundColor Green
Start-Job { Start-Sleep -Seconds 3; Start-Process "http://127.0.0.1:8765" } | Out-Null
py -3.14 -m service.app
