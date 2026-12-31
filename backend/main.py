"""FastAPI application entrypoint for DroidCheck Monitor."""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hmac
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from droidcheck import iocs as dc_iocs
from droidcheck.scanner import scan as dc_scan

from .auth import create_access_token, get_current_user, hash_password, hash_token, require_role, verify_password
from .database import Base, engine, get_db
from .models import (
    Alert,
    ApplicationInventoryItem,
    AuditLog,
    ConsentRecord,
    Device,
    DeviceEnrollment,
    DeviceHealthSnapshot,
    EnrollmentToken,
    ManagementAction,
    Organization,
    RemoteSupportSession,
    User,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="DroidCheck Monitor API",
    version="0.1.0",
    description="Authorized mobile security monitoring and digital forensics API",
    lifespan=lifespan,
)


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class OrganizationOut(BaseModel):
    id: str
    name: str


class DeviceEnrollRequest(BaseModel):
    organization_id: str
    user_id: str
    device_identifier: str = Field(min_length=3, max_length=128)
    platform: str = Field(pattern="^(android|ios|ipados|wear_os|watchos)$")
    os_version: str = ""
    model: str = ""
    manufacturer: str = ""
    consent_scope: str = Field(min_length=1, max_length=128)
    consent_granted: bool
    enrollment_token: str = Field(min_length=1)


class DeviceEnrollResponse(BaseModel):
    device_id: str
    enrollment_id: str
    device_token: str
    status: str


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "droidcheck-monitor"}


@app.post("/api/v1/organizations", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_organization(payload: OrganizationCreate, db: Session = Depends(get_db)) -> OrganizationOut:
    existing = db.scalar(select(Organization).where(Organization.name == payload.name))
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization already exists")
    org = Organization(name=payload.name)
    db.add(org)
    db.flush()
    db.add(
        AuditLog(
            organization_id=org.id,
            action="organization.created",
            target_type="organization",
            target_id=org.id,
            details=f"name={org.name}",
        )
    )
    db.commit()
    return OrganizationOut(id=org.id, name=org.name)


@app.post("/api/v1/enrollment", response_model=DeviceEnrollResponse, status_code=status.HTTP_201_CREATED)
def enroll_device(
    payload: DeviceEnrollRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DeviceEnrollResponse:
    if payload.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-organization enrollment forbidden")
    if not payload.consent_granted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit user consent is required for device enrollment",
        )
    org = db.get(Organization, payload.organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    user = db.get(User, payload.user_id)
    if not user or user.organization_id != org.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found in organization")

    tok = db.scalar(
        select(EnrollmentToken).where(
            EnrollmentToken.token_hash == hash_token(payload.enrollment_token),
            EnrollmentToken.organization_id == org.id,
        )
    )
    now = datetime.now(timezone.utc)
    if (
        not tok
        or tok.user_id != current_user.id
        or tok.used_at is not None
        or tok.revoked_at is not None
        or tok.expires_at.replace(tzinfo=timezone.utc) < now
    ):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired enrollment token")
    res = db.execute(
        update(EnrollmentToken)
        .where(EnrollmentToken.id == tok.id, EnrollmentToken.used_at.is_(None))
        .values(used_at=now)
    )
    if res.rowcount != 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Enrollment token already used")

    raw_device_token = secrets.token_urlsafe(32)
    device = db.scalar(
        select(Device).where(
            Device.organization_id == org.id,
            Device.device_identifier == payload.device_identifier,
        )
    )
    if not device:
        device = Device(
            organization_id=org.id,
            device_identifier=payload.device_identifier,
            platform=payload.platform,
            os_version=payload.os_version,
            model=payload.model,
            manufacturer=payload.manufacturer,
            device_token_hash=hash_token(raw_device_token),
        )
        db.add(device)
        db.flush()
    else:
        device.device_token_hash = hash_token(raw_device_token)

    enrollment = DeviceEnrollment(device_id=device.id, status="active")
    db.add(enrollment)
    db.flush()

    db.add(
        ConsentRecord(
            device_id=device.id,
            user_id=user.id,
            scope=payload.consent_scope,
            granted=True,
        )
    )
    db.add(
        AuditLog(
            organization_id=org.id,
            actor_user_id=user.id,
            action="device.enrolled",
            target_type="device",
            target_id=device.id,
            details=f"platform={device.platform}",
        )
    )
    db.commit()
    return DeviceEnrollResponse(
        device_id=device.id,
        enrollment_id=enrollment.id,
        device_token=raw_device_token,
        status=enrollment.status,
    )


class QREnrollmentTokenRequest(BaseModel):
    organization_id: str
    user_id: str


class QREnrollmentTokenResponse(BaseModel):
    token: str
    enrollment_uri: str


class HealthCheckinRequest(BaseModel):
    device_id: str
    battery_percent: int | None = Field(default=None, ge=0, le=100)
    storage_free_mb: int | None = Field(default=None, ge=0)
    memory_free_mb: int | None = Field(default=None, ge=0)
    os_version: str = ""
    security_patch_level: str = ""
    connectivity: str = "online"


class HealthCheckinResponse(BaseModel):
    snapshot_id: str
    alerts_created: int


class AlertOut(BaseModel):
    id: str
    device_id: str
    category: str
    severity: str
    title: str
    details: str
    acknowledged: bool


@app.post("/api/v1/enrollment/qr-token", response_model=QREnrollmentTokenResponse, status_code=status.HTTP_201_CREATED)
def create_qr_enrollment_token(
    payload: QREnrollmentTokenRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> QREnrollmentTokenResponse:
    if payload.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-organization access forbidden")
    org = db.get(Organization, payload.organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    user = db.get(User, payload.user_id)
    if not user or user.organization_id != org.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found in organization")

    token = secrets.token_urlsafe(24)
    db.add(
        EnrollmentToken(
            token_hash=hash_token(token),
            organization_id=org.id,
            user_id=user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
        )
    )
    db.add(
        AuditLog(
            organization_id=org.id,
            actor_user_id=user.id,
            action="enrollment.qr_token_created",
            target_type="organization",
            target_id=org.id,
            details="short-lived authorized QR enrollment token generated",
        )
    )
    db.commit()
    return QREnrollmentTokenResponse(
        token=token,
        enrollment_uri=f"droidcheck://enroll?org={org.id}&token={token}",
    )


@app.post("/api/v1/monitoring/checkin", response_model=HealthCheckinResponse, status_code=status.HTTP_201_CREATED)
def device_checkin(
    payload: HealthCheckinRequest,
    x_device_token: str = Header(..., alias="X-Device-Token"),
    db: Session = Depends(get_db),
) -> HealthCheckinResponse:
    device = db.get(Device, payload.device_id)
    if not device or not device.device_token_hash or not hmac.compare_digest(
        hash_token(x_device_token), device.device_token_hash
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid device credentials")
    active_enr = db.scalar(
        select(DeviceEnrollment).where(DeviceEnrollment.device_id == device.id, DeviceEnrollment.status == "active")
    )
    if not active_enr:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Device enrollment is not active")

    snapshot = DeviceHealthSnapshot(
        device_id=device.id,
        battery_percent=payload.battery_percent,
        storage_free_mb=payload.storage_free_mb,
        memory_free_mb=payload.memory_free_mb,
        os_version=payload.os_version,
        security_patch_level=payload.security_patch_level,
        connectivity=payload.connectivity,
    )
    db.add(snapshot)
    db.flush()

    alerts_created = 0
    if payload.battery_percent is not None and payload.battery_percent < 15:
        db.add(
            Alert(
                organization_id=device.organization_id,
                device_id=device.id,
                category="device_health",
                severity="LOW",
                title="Low battery on enrolled device",
                details=f"battery_percent={payload.battery_percent}",
            )
        )
        alerts_created += 1
    if payload.storage_free_mb is not None and payload.storage_free_mb < 512:
        db.add(
            Alert(
                organization_id=device.organization_id,
                device_id=device.id,
                category="device_health",
                severity="MEDIUM",
                title="Low free storage on enrolled device",
                details=f"storage_free_mb={payload.storage_free_mb}",
            )
        )
        alerts_created += 1

    db.commit()
    return HealthCheckinResponse(snapshot_id=snapshot.id, alerts_created=alerts_created)


@app.get("/api/v1/alerts", response_model=list[AlertOut])
def list_alerts(
    device_id: str | None = Query(default=None),
    acknowledged: bool | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AlertOut]:
    stmt = select(Alert).where(Alert.organization_id == current_user.organization_id)
    if device_id is not None:
        stmt = stmt.where(Alert.device_id == device_id)
    if acknowledged is not None:
        stmt = stmt.where(Alert.acknowledged == acknowledged)
    rows = db.scalars(stmt.order_by(Alert.created_at.desc())).all()
    return [
        AlertOut(
            id=row.id,
            device_id=row.device_id,
            category=row.category,
            severity=row.severity,
            title=row.title,
            details=row.details,
            acknowledged=row.acknowledged,
        )
        for row in rows
    ]


@app.post("/api/v1/alerts/{alert_id}/acknowledge", response_model=AlertOut)
def acknowledge_alert(
    alert_id: str,
    current_user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if not alert or alert.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    alert.acknowledged = True
    db.add(
        AuditLog(
            organization_id=alert.organization_id,
            action="alert.acknowledged",
            target_type="alert",
            target_id=alert.id,
        )
    )
    db.commit()
    return AlertOut(
        id=alert.id,
        device_id=alert.device_id,
        category=alert.category,
        severity=alert.severity,
        title=alert.title,
        details=alert.details,
        acknowledged=alert.acknowledged,
    )


class RegisterRequest(BaseModel):
    organization_id: str
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    role_name: str = Field(default="analyst", pattern="^(admin|analyst|investigator|auditor)$")


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: str
    organization_id: str
    email: str
    full_name: str
    role_name: str


@app.post("/api/v1/auth/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)) -> UserOut:
    org = db.get(Organization, payload.organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    if db.scalar(select(User).where(User.email == payload.email)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")
    if payload.role_name == "admin":
        existing_user = db.scalar(select(User).where(User.organization_id == org.id))
        if existing_user is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Public registration cannot create admin users in an existing organization",
            )

    user = User(
        organization_id=org.id,
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role_name=payload.role_name,
    )
    db.add(user)
    db.flush()
    db.add(
        AuditLog(
            organization_id=org.id,
            actor_user_id=user.id,
            action="user.registered",
            target_type="user",
            target_id=user.id,
            details=f"role={user.role_name}",
        )
    )
    db.commit()
    return UserOut(
        id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        full_name=user.full_name,
        role_name=user.role_name,
    )


@app.post("/api/v1/auth/login", response_model=TokenResponse)
def login_user(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.scalar(select(User).where(User.email == payload.email))
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    token = create_access_token(user.id, user.organization_id, user.role_name)
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="user.login",
            target_type="user",
            target_id=user.id,
        )
    )
    db.commit()
    return TokenResponse(access_token=token)


@app.get("/api/v1/auth/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)) -> UserOut:
    return UserOut(
        id=current_user.id,
        organization_id=current_user.organization_id,
        email=current_user.email,
        full_name=current_user.full_name,
        role_name=current_user.role_name,
    )


class DeviceOut(BaseModel):
    id: str
    organization_id: str
    device_identifier: str
    platform: str
    os_version: str
    model: str
    manufacturer: str


@app.get("/api/v1/devices", response_model=list[DeviceOut])
def list_devices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DeviceOut]:
    rows = db.scalars(select(Device).where(Device.organization_id == current_user.organization_id)).all()
    return [
        DeviceOut(
            id=d.id,
            organization_id=d.organization_id,
            device_identifier=d.device_identifier,
            platform=d.platform,
            os_version=d.os_version,
            model=d.model,
            manufacturer=d.manufacturer,
        )
        for d in rows
    ]


@app.post("/api/v1/devices/{device_id}/revoke")
def revoke_device(
    device_id: str,
    current_user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    device = db.get(Device, device_id)
    if not device or device.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    device.device_token_hash = ""
    for enr in db.scalars(
        select(DeviceEnrollment).where(DeviceEnrollment.device_id == device.id, DeviceEnrollment.status == "active")
    ).all():
        enr.status = "revoked"
        enr.unenrolled_at = now

    for consent in db.scalars(
        select(ConsentRecord).where(ConsentRecord.device_id == device.id, ConsentRecord.granted.is_(True))
    ).all():
        consent.granted = False
        consent.revoked_at = now

    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="device.revoked",
            target_type="device",
            target_id=device.id,
        )
    )
    db.commit()
    return {"device_id": device.id, "status": "revoked"}


class ForensicScanRequest(BaseModel):
    device_id: str
    evidence: dict[str, str]


class ForensicFindingOut(BaseModel):
    check: str
    package: str
    severity: str
    reason: str


class ForensicScanResponse(BaseModel):
    device_id: str
    findings_count: int
    findings: list[ForensicFindingOut]
    not_checked: list[str]


@app.post("/api/v1/monitoring/scan", response_model=ForensicScanResponse)
def run_forensic_scan(
    payload: ForensicScanRequest,
    current_user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> ForensicScanResponse:
    device = db.get(Device, payload.device_id)
    if not device or device.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    indicators = dc_iocs.load_indicators(dc_iocs.BUNDLED)
    result = dc_scan(payload.evidence, indicators)

    out_findings: list[ForensicFindingOut] = []
    for f in result.findings:
        sev_name = f.severity.name if hasattr(f.severity, "name") else str(f.severity)
        db.add(
            Alert(
                organization_id=current_user.organization_id,
                device_id=device.id,
                category=f.check or "forensic_scan",
                severity=sev_name,
                title=f"{f.check}: {f.package}",
                details=f.reason,
            )
        )
        out_findings.append(
            ForensicFindingOut(
                check=f.check,
                package=f.package,
                severity=sev_name,
                reason=f.reason,
            )
        )

    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="monitoring.forensic_scan",
            target_type="device",
            target_id=device.id,
            details=f"findings={len(out_findings)}",
        )
    )
    db.commit()
    return ForensicScanResponse(
        device_id=device.id,
        findings_count=len(out_findings),
        findings=out_findings,
        not_checked=result.not_checked,
    )


ALLOWED_DIAGNOSTIC_COMMANDS = {"uptime", "df", "ps", "netstat", "dumpsys_battery"}


class SessionCreateRequest(BaseModel):
    device_id: str


class SessionOut(BaseModel):
    id: str
    device_id: str
    status: str


class CommandRequest(BaseModel):
    command_name: str = Field(min_length=1, max_length=64)


class CommandOut(BaseModel):
    id: str
    session_id: str
    command_name: str
    status: str


@app.post("/api/v1/sessions", response_model=SessionOut, status_code=status.HTTP_201_CREATED)
def request_remote_session(
    payload: SessionCreateRequest,
    current_user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> SessionOut:
    device = db.get(Device, payload.device_id)
    if not device or device.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    session = RemoteSupportSession(
        organization_id=current_user.organization_id,
        device_id=device.id,
        requested_by_user_id=current_user.id,
        status="pending_approval",
    )
    db.add(session)
    db.flush()
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="session.requested",
            target_type="remote_support_session",
            target_id=session.id,
        )
    )
    db.commit()
    return SessionOut(id=session.id, device_id=session.device_id, status=session.status)


@app.post("/api/v1/sessions/{session_id}/approve", response_model=SessionOut)
def approve_remote_session(
    session_id: str,
    x_device_token: str = Header(..., alias="X-Device-Token"),
    db: Session = Depends(get_db),
) -> SessionOut:
    session = db.get(RemoteSupportSession, session_id)
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    device = db.get(Device, session.device_id)
    if not device or not device.device_token_hash or not hmac.compare_digest(
        hash_token(x_device_token), device.device_token_hash
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Device-owner approval required")
    session.status = "approved"
    session.expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)
    db.add(
        AuditLog(
            organization_id=device.organization_id,
            action="session.approved_by_device",
            target_type="remote_support_session",
            target_id=session.id,
        )
    )
    db.commit()
    return SessionOut(id=session.id, device_id=session.device_id, status=session.status)


@app.post("/api/v1/sessions/{session_id}/commands", response_model=CommandOut, status_code=status.HTTP_201_CREATED)
def queue_diagnostic_command(
    session_id: str,
    payload: CommandRequest,
    current_user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> CommandOut:
    session = db.get(RemoteSupportSession, session_id)
    if not session or session.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    if session.status != "approved":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Session must be approved by user")
    if payload.command_name not in ALLOWED_DIAGNOSTIC_COMMANDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Command not in allowlist: {sorted(ALLOWED_DIAGNOSTIC_COMMANDS)}",
        )

    action = ManagementAction(
        session_id=session.id,
        device_id=session.device_id,
        command_name=payload.command_name,
        status="queued",
    )
    db.add(action)
    db.flush()
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="session.command_queued",
            target_type="management_action",
            target_id=action.id,
            details=f"command={payload.command_name}",
        )
    )
    db.commit()
    return CommandOut(id=action.id, session_id=action.session_id, command_name=action.command_name, status=action.status)


@app.post("/api/v1/sessions/{session_id}/end", response_model=SessionOut)
def end_remote_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SessionOut:
    session = db.get(RemoteSupportSession, session_id)
    if not session or session.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    from datetime import datetime, timezone

    session.status = "ended"
    session.ended_at = datetime.now(timezone.utc)
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="session.ended",
            target_type="remote_support_session",
            target_id=session.id,
        )
    )
    db.commit()
    return SessionOut(id=session.id, device_id=session.device_id, status=session.status)


class ScreenShareResponse(BaseModel):
    session_id: str
    signaling_token: str
    status: str


@app.post("/api/v1/sessions/{session_id}/screen-share", response_model=ScreenShareResponse)
def start_screen_share(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScreenShareResponse:
    session = db.get(RemoteSupportSession, session_id)
    if not session or session.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    if session.status != "approved":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Session must be approved for screen sharing")

    token = secrets.token_urlsafe(24)
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="session.screen_share_started",
            target_type="remote_support_session",
            target_id=session.id,
        )
    )
    db.commit()
    return ScreenShareResponse(session_id=session.id, signaling_token=token, status="ready")


class AppItemIn(BaseModel):
    package_id: str = Field(min_length=1, max_length=200)
    app_name: str = ""
    version: str = ""
    install_source: str = ""


class AppSyncRequest(BaseModel):
    device_id: str
    apps: list[AppItemIn]


@app.post("/api/v1/applications/sync", status_code=status.HTTP_201_CREATED)
def sync_applications(
    payload: AppSyncRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    device = db.get(Device, payload.device_id)
    if not device or device.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    for item in payload.apps:
        db.add(
            ApplicationInventoryItem(
                device_id=device.id,
                package_id=item.package_id,
                app_name=item.app_name,
                version=item.version,
                install_source=item.install_source,
            )
        )
    db.add(
        AuditLog(
            organization_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="applications.synced",
            target_type="device",
            target_id=device.id,
            details=f"count={len(payload.apps)}",
        )
    )
    db.commit()
    return {"synced": len(payload.apps)}


@app.get("/api/v1/applications/{device_id}", response_model=list[AppItemIn])
def list_applications(
    device_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AppItemIn]:
    device = db.get(Device, device_id)
    if not device or device.organization_id != current_user.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    rows = db.scalars(select(ApplicationInventoryItem).where(ApplicationInventoryItem.device_id == device.id)).all()
    return [
        AppItemIn(
            package_id=r.package_id,
            app_name=r.app_name,
            version=r.version,
            install_source=r.install_source,
        )
        for r in rows
    ]


class FirebaseLoginRequest(BaseModel):
    id_token: str = Field(min_length=10)


@app.post("/api/v1/auth/firebase", response_model=TokenResponse)
def firebase_login(payload: FirebaseLoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Exchange a verified Firebase ID token for a DroidCheck Monitor session token."""
    try:
        import firebase_admin
        from firebase_admin import auth as fb_auth
    except ImportError as exc:
        raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail="firebase-admin not installed") from exc

    if not firebase_admin._apps:
        firebase_admin.initialize_app()

    try:
        decoded = fb_auth.verify_id_token(payload.id_token)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Firebase ID token") from exc

    email = decoded.get("email")
    if not email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Firebase token missing email claim")

    user = db.scalar(select(User).where(User.email == email))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not provisioned in DroidCheck")

    token = create_access_token(user.id, user.organization_id, user.role_name)
    db.add(
        AuditLog(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            action="user.firebase_login",
            target_type="user",
            target_id=user.id,
        )
    )
    db.commit()
    return TokenResponse(access_token=token)
