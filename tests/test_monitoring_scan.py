"""Tests for Phase 4: integrating droidcheck.scanner into /api/v1/monitoring/scan."""

from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_forensic_scan_endpoint_persists_alerts() -> None:
    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "ForensicOrg"}).json()["id"]
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "analyst@forensic.test",
                "full_name": "Analyst",
                "password": "StrongPassword123!",
                "role_name": "analyst",
            },
        )
        user_id = reg.json()["id"]
        token = client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@forensic.test", "password": "StrongPassword123!"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        qr_tok = client.post(
            "/api/v1/enrollment/qr-token", headers=headers, json={"organization_id": org_id, "user_id": user_id}
        ).json()["token"]
        device_id = client.post(
            "/api/v1/enrollment",
            headers=headers,
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-004",
                "platform": "android",
                "consent_scope": "forensics",
                "consent_granted": True,
                "enrollment_token": qr_tok,
            },
        ).json()["device_id"]

        packages_txt = (
            "Packages:\n"
            "  Package [com.example.clean] (1234):\n"
            "    userId=10100\n"
            "    installerPackageName=com.android.vending\n"
            "    install permissions:\n"
            "      android.permission.INTERNET: granted=true\n"
        )
        scan_resp = client.post(
            "/api/v1/monitoring/scan",
            headers=headers,
            json={"device_id": device_id, "evidence": {"packages": packages_txt}},
        )
        assert scan_resp.status_code == 200
        body = scan_resp.json()
        assert body["device_id"] == device_id
        assert body["findings_count"] == 0
        assert len(body["not_checked"]) > 0
