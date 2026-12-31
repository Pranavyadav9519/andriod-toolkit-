#!/usr/bin/env bash
set -euo pipefail

echo "=== DroidCheck Monitor Quality Gate ==="

run_step() {
  local name="$1"
  shift
  echo ""
  echo "--- [$name] ---"
  if "$@"; then
    echo "PASS: $name"
  else
    echo "FAIL: $name"
    exit 1
  fi
}

run_step "Ruff Lint" ruff check backend tests apps/desktop-forensics
run_step "Ruff Format" ruff format --check backend tests apps/desktop-forensics
run_step "Mypy Type Check" mypy backend
run_step "Bandit Security Scan" bandit -r backend -ll
run_step "pip-audit Dependency Scan" pip-audit
run_step "Pytest + Coverage (>=85%)" coverage run --source=backend -m pytest tests/test_backend_foundation.py tests/test_monitoring_alerts.py tests/test_auth.py tests/test_device_identity.py tests/test_desktop_agent.py tests/test_monitoring_scan.py tests/test_remote_sessions.py tests/test_phases_6_to_10.py tests/test_security_hardening.py -v --strict-markers --strict-config
run_step "Coverage Threshold" coverage report --fail-under=85

echo ""
echo "=== ALL MANDATORY CHECKS PASSED ==="
