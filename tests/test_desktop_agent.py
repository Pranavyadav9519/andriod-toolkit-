"""Tests for Phase 3 desktop agent telemetry collection and check-in."""

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

from backend.database import Base, SessionLocal, engine
from backend.main import app
from backend.models import User

_AGENT_PATH = Path(__file__).resolve().parent.parent / "apps" / "desktop-forensics" / "agent.py"
_SPEC = importlib.util.spec_from_file_location("desktop_agent", _AGENT_PATH)
assert _SPEC and _SPEC.loader
desktop_agent = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(desktop_agent)


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_desktop_agent_collects_and_checks_in() -> None:
    health = desktop_agent.collect_host_health()
    assert health["storage_free_mb"] >= 0
    assert health["os_version"]

    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "DesktopOrg"}).json()["id"]
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "desk@org.test",
                "full_name": "Desk User",
                "password": "StrongPassword123!",
                "role_name": "analyst",
            },
        )
        user_id = reg.json()["id"]
        token = client.post(
            "/api/v1/auth/login",
            json={"email": "desk@org.test", "password": "StrongPassword123!"},
        ).json()["access_token"]

        qr_tok = client.post(
            "/api/v1/enrollment/qr-token",
            headers={"Authorization": f"Bearer {token}"},
            json={"organization_id": org_id, "user_id": user_id},
        ).json()["token"]
        enroll = client.post(
            "/api/v1/enrollment",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "workstation-01",
                "platform": "android",
                "consent_scope": "health",
                "consent_granted": True,
                "enrollment_token": qr_tok,
            },
        ).json()

        res = desktop_agent.send_checkin("http://testserver", enroll["device_id"], enroll["device_token"], client=client)
        assert res["snapshot_id"]
