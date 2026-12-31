"""Tests for authorized QR enrollment, device health check-in, and alerts."""

from fastapi.testclient import TestClient

from backend.database import Base, SessionLocal, engine
from backend.main import app
from backend.models import User


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_qr_enrollment_checkin_and_alerts() -> None:
    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "SecOps"}).json()["id"]
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "ops@secops.test",
                "full_name": "Ops",
                "password": "StrongPassword123!",
                "role_name": "analyst",
            },
        )
        user_id = reg.json()["id"]
        token = client.post(
            "/api/v1/auth/login",
            json={"email": "ops@secops.test", "password": "StrongPassword123!"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        qr = client.post("/api/v1/enrollment/qr-token", headers=headers, json={"organization_id": org_id, "user_id": user_id})
        assert qr.status_code == 201
        assert qr.json()["enrollment_uri"].startswith("droidcheck://enroll?")

        enroll = client.post(
            "/api/v1/enrollment",
            headers=headers,
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-002",
                "platform": "android",
                "consent_scope": "health",
                "consent_granted": True,
                "enrollment_token": qr.json()["token"],
            },
        )
        assert enroll.status_code == 201
        device_id = enroll.json()["device_id"]
        device_token = enroll.json()["device_token"]

        checkin = client.post(
            "/api/v1/monitoring/checkin",
            headers={"X-Device-Token": device_token},
            json={
                "device_id": device_id,
                "battery_percent": 10,
                "storage_free_mb": 256,
                "os_version": "15",
            },
        )
        assert checkin.status_code == 201
        assert checkin.json()["alerts_created"] == 2

        alerts = client.get(f"/api/v1/alerts?device_id={device_id}&acknowledged=false", headers=headers)
        assert alerts.status_code == 200
        items = alerts.json()
        assert len(items) == 2

        ack = client.post(f"/api/v1/alerts/{items[0]['id']}/acknowledge", headers=headers)
        assert ack.status_code == 200
        assert ack.json()["acknowledged"] is True
