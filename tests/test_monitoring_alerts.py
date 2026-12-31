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
        with SessionLocal() as db:
            user = User(organization_id=org_id, email="ops@secops.test", full_name="Ops")
            db.add(user)
            db.commit()
            user_id = user.id

        qr = client.post("/api/v1/enrollment/qr-token", json={"organization_id": org_id, "user_id": user_id})
        assert qr.status_code == 201
        assert qr.json()["enrollment_uri"].startswith("droidcheck://enroll?")

        enroll = client.post(
            "/api/v1/enrollment",
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-002",
                "platform": "android",
                "consent_scope": "health",
                "consent_granted": True,
            },
        )
        assert enroll.status_code == 201
        device_id = enroll.json()["device_id"]

        checkin = client.post(
            "/api/v1/monitoring/checkin",
            json={
                "device_id": device_id,
                "battery_percent": 10,
                "storage_free_mb": 256,
                "os_version": "15",
            },
        )
        assert checkin.status_code == 201
        assert checkin.json()["alerts_created"] == 2

        alerts = client.get(f"/api/v1/alerts?device_id={device_id}&acknowledged=false")
        assert alerts.status_code == 200
        items = alerts.json()
        assert len(items) == 2

        ack = client.post(f"/api/v1/alerts/{items[0]['id']}/acknowledge")
        assert ack.status_code == 200
        assert ack.json()["acknowledged"] is True
