$ErrorActionPreference = "Stop"

Write-Host "=== DroidCheck Monitor Quality Gate (Windows) ==="

function Run-Step($Name, [scriptblock]$Cmd) {
    Write-Host ""
    Write-Host "--- [$Name] ---"
    & $Cmd
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAIL: $Name" -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "PASS: $Name" -ForegroundColor Green
}

Run-Step "Ruff Lint" { .\.venv\Scripts\ruff.exe check backend tests apps/desktop-forensics }
Run-Step "Ruff Format" { .\.venv\Scripts\ruff.exe format --check backend tests apps/desktop-forensics }
Run-Step "Mypy Type Check" { .\.venv\Scripts\mypy.exe backend }
Run-Step "Bandit Security Scan" { .\.venv\Scripts\bandit.exe -r backend -ll }
Run-Step "pip-audit Dependency Scan" { .\.venv\Scripts\pip-audit.exe }
Run-Step "Pytest + Coverage" { .\.venv\Scripts\coverage.exe run --source=backend -m pytest tests/test_backend_foundation.py tests/test_monitoring_alerts.py tests/test_auth.py tests/test_device_identity.py tests/test_desktop_agent.py tests/test_monitoring_scan.py tests/test_remote_sessions.py tests/test_phases_6_to_10.py tests/test_security_hardening.py -v --strict-markers --strict-config }
Run-Step "Coverage Threshold (>=85%)" { .\.venv\Scripts\coverage.exe report --fail-under=85 }

Write-Host ""
Write-Host "=== ALL MANDATORY CHECKS PASSED ===" -ForegroundColor Green
