"""Tests for DroidCheck Monitor Phase 1 backend foundation."""

from fastapi.testclient import TestClient

from backend.database import Base, SessionLocal, engine
from backend.main import app
from backend.models import User


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_health_endpoint() -> None:
    with TestClient(app) as client:
        resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "droidcheck-monitor"}


def test_organization_and_authorized_device_enrollment() -> None:
    with TestClient(app) as client:
        org_resp = client.post("/api/v1/organizations", json={"name": "Acme Sec"})
        assert org_resp.status_code == 201
        org_id = org_resp.json()["id"]

        with SessionLocal() as db:
            user = User(organization_id=org_id, email="analyst@acme.test", full_name="Analyst")
            db.add(user)
            db.commit()
            user_id = user.id

        # Missing consent must be rejected
        denied = client.post(
            "/api/v1/enrollment",
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-001",
                "platform": "android",
                "consent_scope": "health,inventory",
                "consent_granted": False,
            },
        )
        assert denied.status_code == 400

        # Authorized enrollment succeeds
        ok = client.post(
            "/api/v1/enrollment",
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-001",
                "platform": "android",
                "os_version": "15",
                "model": "Pixel 9",
                "manufacturer": "Google",
                "consent_scope": "health,inventory",
                "consent_granted": True,
            },
        )
        assert ok.status_code == 201
        body = ok.json()
        assert body["status"] == "active"
        assert body["device_id"]
        assert body["enrollment_id"]
