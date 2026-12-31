"""Tests for Phase 2: tenant-isolated device listing and revocation."""

from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_list_and_revoke_device_with_rbac() -> None:
    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "OrgOne"}).json()["id"]
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "admin@orgone.test",
                "full_name": "Admin",
                "password": "StrongPassword123!",
                "role_name": "admin",
            },
        )
        user_id = reg.json()["id"]
        token = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@orgone.test", "password": "StrongPassword123!"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        qr_tok = client.post(
            "/api/v1/enrollment/qr-token", headers=headers, json={"organization_id": org_id, "user_id": user_id}
        ).json()["token"]
        enroll = client.post(
            "/api/v1/enrollment",
            headers=headers,
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-003",
                "platform": "android",
                "consent_scope": "health",
                "consent_granted": True,
                "enrollment_token": qr_tok,
            },
        )
        device_id = enroll.json()["device_id"]

        devices = client.get("/api/v1/devices", headers=headers)
        assert devices.status_code == 200
        assert len(devices.json()) == 1
        assert devices.json()[0]["id"] == device_id

        revoked = client.post(f"/api/v1/devices/{device_id}/revoke", headers=headers)
        assert revoked.status_code == 200
        assert revoked.json() == {"device_id": device_id, "status": "revoked"}
