"""Negative security tests for Phase 1 hardening."""

from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_security_hardening_negative_cases() -> None:
    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "HardenedOrg"}).json()["id"]
        first_admin = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "admin1@hardened.test",
                "full_name": "Admin One",
                "password": "StrongPassword123!",
                "role_name": "admin",
            },
        )
        assert first_admin.status_code == 201
        user_id = first_admin.json()["id"]

        # Second public admin registration in existing org must be blocked
        second_admin = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "admin2@hardened.test",
                "full_name": "Admin Two",
                "password": "StrongPassword123!",
                "role_name": "admin",
            },
        )
        assert second_admin.status_code == 403

        token = client.post(
            "/api/v1/auth/login",
            json={"email": "admin1@hardened.test", "password": "StrongPassword123!"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # QR token single-use replay must fail
        qr_tok = client.post(
            "/api/v1/enrollment/qr-token",
            headers=headers,
            json={"organization_id": org_id, "user_id": user_id},
        ).json()["token"]
        enroll_ok = client.post(
            "/api/v1/enrollment",
            headers=headers,
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-sec",
                "platform": "android",
                "consent_scope": "health,support",
                "consent_granted": True,
                "enrollment_token": qr_tok,
            },
        )
        assert enroll_ok.status_code == 201
        device_id = enroll_ok.json()["device_id"]
        device_token = enroll_ok.json()["device_token"]

        replay = client.post(
            "/api/v1/enrollment",
            headers=headers,
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "pixel-9-sec-2",
                "platform": "android",
                "consent_scope": "health",
                "consent_granted": True,
                "enrollment_token": qr_tok,
            },
        )
        assert replay.status_code == 400

        # Remote session approval without device X-Device-Token must fail
        sess_id = client.post("/api/v1/sessions", headers=headers, json={"device_id": device_id}).json()["id"]
        bad_approve = client.post(
            f"/api/v1/sessions/{sess_id}/approve",
            headers={"X-Device-Token": "wrong-device-token"},
        )
        assert bad_approve.status_code == 401

        # Revoked device cannot check in
        assert client.post(f"/api/v1/devices/{device_id}/revoke", headers=headers).status_code == 200
        revoked_checkin = client.post(
            "/api/v1/monitoring/checkin",
            headers={"X-Device-Token": device_token},
            json={"device_id": device_id, "battery_percent": 50},
        )
        assert revoked_checkin.status_code == 401
