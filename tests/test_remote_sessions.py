"""Tests for Phase 5: user-approved remote sessions and allowlisted diagnostic commands."""

from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_remote_session_approval_and_allowlisted_commands() -> None:
    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "SupportOrg"}).json()["id"]
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "admin@support.test",
                "full_name": "Support Admin",
                "password": "StrongPassword123!",
                "role_name": "admin",
            },
        )
        user_id = reg.json()["id"]
        token = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@support.test", "password": "StrongPassword123!"},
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
                "device_identifier": "pixel-9-005",
                "platform": "android",
                "consent_scope": "support",
                "consent_granted": True,
                "enrollment_token": qr_tok,
            },
        ).json()
        device_id = enroll_data["device_id"]
        device_token = enroll_data["device_token"]

        sess = client.post("/api/v1/sessions", headers=headers, json={"device_id": device_id})
        assert sess.status_code == 201
        session_id = sess.json()["id"]
        assert sess.json()["status"] == "pending_approval"

        # Unapproved session must reject commands
        blocked = client.post(
            f"/api/v1/sessions/{session_id}/commands",
            headers=headers,
            json={"command_name": "uptime"},
        )
        assert blocked.status_code == 403

        # Approve session using device-owner X-Device-Token
        approved = client.post(f"/api/v1/sessions/{session_id}/approve", headers={"X-Device-Token": device_token})
        assert approved.status_code == 200
        assert approved.json()["status"] == "approved"

        # Arbitrary command must be rejected
        arbitrary = client.post(
            f"/api/v1/sessions/{session_id}/commands",
            headers=headers,
            json={"command_name": "rm -rf /"},
        )
        assert arbitrary.status_code == 400

        # Allowlisted diagnostic command succeeds
        ok = client.post(
            f"/api/v1/sessions/{session_id}/commands",
            headers=headers,
            json={"command_name": "uptime"},
        )
        assert ok.status_code == 201
        assert ok.json()["status"] == "queued"

        ended = client.post(f"/api/v1/sessions/{session_id}/end", headers=headers)
        assert ended.status_code == 200
        assert ended.json()["status"] == "ended"
