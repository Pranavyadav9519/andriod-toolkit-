"""Tests for Phases 6 & 7: screen-share signaling and application inventory sync."""

from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_screen_share_and_application_inventory() -> None:
    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "EnterpriseOrg"}).json()["id"]
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "admin@ent.test",
                "full_name": "Ent Admin",
                "password": "StrongPassword123!",
                "role_name": "admin",
            },
        )
        user_id = reg.json()["id"]
        token = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@ent.test", "password": "StrongPassword123!"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        qr_tok = client.post(
            "/api/v1/enrollment/qr-token", headers=headers, json={"organization_id": org_id, "user_id": user_id}
        ).json()["token"]
        enroll_data = client.post(
            "/api/v1/enrollment",
            headers=headers,
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-006",
                "platform": "android",
                "consent_scope": "support,inventory",
                "consent_granted": True,
                "enrollment_token": qr_tok,
            },
        ).json()
        device_id = enroll_data["device_id"]
        device_token = enroll_data["device_token"]

        # Phase 6: Screen share requires approved session
        sess_id = client.post("/api/v1/sessions", headers=headers, json={"device_id": device_id}).json()["id"]
        assert client.post(f"/api/v1/sessions/{sess_id}/screen-share", headers=headers).status_code == 403
        client.post(f"/api/v1/sessions/{sess_id}/approve", headers={"X-Device-Token": device_token})
        share = client.post(f"/api/v1/sessions/{sess_id}/screen-share", headers=headers)
        assert share.status_code == 200
        assert share.json()["status"] == "ready"
        assert share.json()["signaling_token"]

        # Phase 7: Application inventory sync & list
        sync = client.post(
            "/api/v1/applications/sync",
            headers=headers,
            json={
                "device_id": device_id,
                "apps": [
                    {
                        "package_id": "com.example.notes",
                        "app_name": "Notes",
                        "version": "1.2.0",
                        "install_source": "com.android.vending",
                    }
                ],
            },
        )
        assert sync.status_code == 201
        assert sync.json()["synced"] == 1

        apps = client.get(f"/api/v1/applications/{device_id}", headers=headers)
        assert apps.status_code == 200
        assert len(apps.json()) == 1
        assert apps.json()[0]["package_id"] == "com.example.notes"
