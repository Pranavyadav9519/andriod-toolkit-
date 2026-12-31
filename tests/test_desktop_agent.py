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
        with SessionLocal() as db:
            user = User(organization_id=org_id, email="desk@org.test", full_name="Desk User")
            db.add(user)
            db.commit()
            user_id = user.id

        device_id = client.post(
            "/api/v1/enrollment",
            json={
                "organization_id": org_id,
                "user_id": user_id,
                "device_identifier": "workstation-01",
                "platform": "android",
                "consent_scope": "health",
                "consent_granted": True,
            },
        ).json()["device_id"]

        res = desktop_agent.send_checkin("http://testserver", device_id, client=client)
        assert res["snapshot_id"]
