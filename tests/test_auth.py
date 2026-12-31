"""Tests for Phase 1 authentication, password hashing, and RBAC."""

from fastapi.testclient import TestClient

from backend.database import Base, engine
from backend.main import app


def setup_function() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def test_register_login_and_me() -> None:
    with TestClient(app) as client:
        org_id = client.post("/api/v1/organizations", json={"name": "AuthOrg"}).json()["id"]

        reg = client.post(
            "/api/v1/auth/register",
            json={
                "organization_id": org_id,
                "email": "admin@authorg.test",
                "full_name": "Admin User",
                "password": "StrongPassword123!",
                "role_name": "admin",
            },
        )
        assert reg.status_code == 201
        assert reg.json()["role_name"] == "admin"

        bad_login = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@authorg.test", "password": "WrongPassword"},
        )
        assert bad_login.status_code == 401

        login = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@authorg.test", "password": "StrongPassword123!"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]

        me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200
        assert me.json()["email"] == "admin@authorg.test"
        assert me.json()["role_name"] == "admin"
