import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.schemas import (
    ApiTokenCreate,
    ApiTokenCreateOut,
    ApiTokenOut,
    CiGateBlockingFindingOut,
    CiGateVerdictOut,
)
from app.core.config import get_settings
from app.core.security import require_roles
from app.db.models import (
    ApiToken,
    AuditLog,
    FindingStatus,
    ScanFinding,
    ScanJob,
    ScanJobStatus,
    ScannerType,
    SeverityLabel,
    User,
    UserRole,
)
from app.db.session import get_db
from app.services.threat_client import ThreatIntelligenceClient
from app.tasks.ingestion_tasks import process_scan_job

router = APIRouter(prefix="/tokens", tags=["api-tokens"])
ci_router = APIRouter(prefix="/ci", tags=["ci-gate"])

TOKEN_PREFIX_TAG = "avmrps_"


def hash_api_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def authenticate_api_token(
    db: Session,
    raw_token: Optional[str],
    required_scopes: tuple[str, ...] = (),
) -> ApiToken:
    if not raw_token or not raw_token.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header",
        )
    digest = hash_api_token(raw_token.strip())
    token = db.scalar(select(ApiToken).where(ApiToken.token_hash == digest))
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API token",
        )
    if token.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API token has been revoked",
        )
    now = datetime.now(timezone.utc)
    if token.expires_at is not None:
        exp = token.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= now:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token has expired",
            )

    granted = set(token.scopes or [])
    missing = [s for s in required_scopes if s not in granted]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"API token lacks required scope(s): {', '.join(missing)}",
        )

    token.last_used_at = now
    db.commit()
    return token


@router.get("", response_model=list[ApiTokenOut])
def list_api_tokens(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> list[ApiToken]:
    return list(db.scalars(select(ApiToken).order_by(ApiToken.created_at.desc())).all())


@router.post("", response_model=ApiTokenCreateOut, status_code=status.HTTP_201_CREATED)
def create_api_token(
    payload: ApiTokenCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> ApiTokenCreateOut:
    raw_token = f"{TOKEN_PREFIX_TAG}{secrets.token_urlsafe(32)}"
    token_hash = hash_api_token(raw_token)
    token_prefix = raw_token[:16]
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=int(payload.expires_in_days))
        if payload.expires_in_days
        else None
    )
    scopes = list(dict.fromkeys(payload.scopes))

    record = ApiToken(
        name=payload.name.strip(),
        token_hash=token_hash,
        token_prefix=token_prefix,
        scopes=scopes,
        created_by=current_user.id,
        expires_at=expires_at,
    )
    db.add(record)
    db.flush()
    db.add(
        AuditLog(
            ticket_id=None,
            actor_id=current_user.id,
            action="API_TOKEN_CREATED",
            state_before=None,
            state_after={
                "token_id": str(record.id),
                "name": record.name,
                "token_prefix": record.token_prefix,
                "scopes": scopes,
                "expires_at": expires_at.isoformat() if expires_at else None,
            },
        )
    )
    db.commit()
    db.refresh(record)

    return ApiTokenCreateOut(
        id=record.id,
        name=record.name,
        token_prefix=record.token_prefix,
        scopes=list(record.scopes or []),
        created_by=record.created_by,
        expires_at=record.expires_at,
        last_used_at=record.last_used_at,
        revoked_at=record.revoked_at,
        created_at=record.created_at,
        token=raw_token,
    )


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_api_token(
    token_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> Response:
    record = db.scalar(select(ApiToken).where(ApiToken.id == token_id))
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API token not found")

    if record.revoked_at is None:
        record.revoked_at = datetime.now(timezone.utc)
        db.add(
            AuditLog(
                ticket_id=None,
                actor_id=current_user.id,
                action="API_TOKEN_REVOKED",
                state_before={"token_id": str(record.id), "revoked": False},
                state_after={
                    "token_id": str(record.id),
                    "name": record.name,
                    "token_prefix": record.token_prefix,
                    "revoked": True,
                },
            )
        )
        db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _build_ci_threat_client(offline_threat_mode: bool) -> Optional[ThreatIntelligenceClient]:
    if not offline_threat_mode:
        return None
    import httpx

    transport = httpx.MockTransport(lambda _req: httpx.Response(503))
    return ThreatIntelligenceClient(http_client=httpx.Client(transport=transport))


@ci_router.post("/gate", response_model=CiGateVerdictOut)
async def ci_policy_gate(
    file: UploadFile = File(...),
    scanner_type: Literal["TRIVY", "NUCLEI"] = Form(default="TRIVY"),
    target_hostname: Optional[str] = Form(default=None),
    fail_on_severities: str = Form(default="Critical"),
    fail_on_kev: bool = Form(default=True),
    fail_on_epss_gte: Optional[float] = Form(default=0.70),
    offline_threat_mode: bool = Form(default=False),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> CiGateVerdictOut:
    """Ingest a CI/CD Trivy or Nuclei report via X-API-Key and return a PASS/FAIL security gate verdict."""
    token = authenticate_api_token(
        db,
        x_api_key,
        required_scopes=("scans:upload", "policy:check"),
    )

    settings = get_settings()
    safe_name = Path(file.filename or "ci-scan-report").name
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded CI scan file is empty",
        )
    if len(raw_bytes) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Uploaded CI scan file exceeds maximum allowed size",
        )

    scanner = ScannerType(scanner_type)
    job = ScanJob(
        user_id=token.created_by,
        original_filename=f"ci:{safe_name}"[:512],
        scanner_type=scanner.value,
        target_hostname=target_hostname.strip() if target_hostname and target_hostname.strip() else None,
        status=ScanJobStatus.QUEUED.value,
        total_findings=0,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    upload_root = Path(settings.UPLOAD_DIR).resolve()
    upload_root.mkdir(parents=True, exist_ok=True)
    dest_path = (upload_root / f"{job.id}.raw").resolve()
    if upload_root not in dest_path.parents:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid upload path")
    dest_path.write_bytes(raw_bytes)

    threat_client = _build_ci_threat_client(offline_threat_mode)
    processed_job = process_scan_job(db, job.id, threat_client=threat_client)
    if processed_job.status == ScanJobStatus.FAILED.value:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=processed_job.error_message or "Failed to parse uploaded CI scan report",
        )

    findings = list(
        db.scalars(
            select(ScanFinding)
            .options(joinedload(ScanFinding.asset), joinedload(ScanFinding.vulnerability))
            .where(ScanFinding.scan_job_id == processed_job.id)
            .order_by(ScanFinding.calculated_risk.desc())
        ).all()
    )

    parsed_sevs = {
        s.strip().lower() for s in (fail_on_severities or "").split(",") if s.strip()
    }
    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "kev_count": 0,
        "high_epss_count": 0,
    }
    blocking: list[CiGateBlockingFindingOut] = []

    for f in findings:
        sev = (f.severity_label or SeverityLabel.LOW.value).lower()
        if sev in summary:
            summary[sev] += 1
        vuln = f.vulnerability
        if vuln.in_cisa_kev:
            summary["kev_count"] += 1
        if fail_on_epss_gte is not None and vuln.epss_probability is not None and vuln.epss_probability >= fail_on_epss_gte:
            summary["high_epss_count"] += 1

        # Approved ACCEPTED_RISK or REMEDIATED findings do not block CI pipelines
        if f.status in (FindingStatus.ACCEPTED_RISK.value, FindingStatus.REMEDIATED.value):
            continue

        reasons: list[str] = []
        if sev in parsed_sevs:
            reasons.append(f"Severity {f.severity_label} violates gate policy")
        if fail_on_kev and vuln.in_cisa_kev:
            reasons.append("CVE is listed in CISA KEV (actively exploited)")
        if (
            fail_on_epss_gte is not None
            and vuln.epss_probability is not None
            and vuln.epss_probability >= fail_on_epss_gte
        ):
            reasons.append(f"EPSS {vuln.epss_probability:.2f} >= {fail_on_epss_gte:.2f}")

        if reasons:
            blocking.append(
                CiGateBlockingFindingOut(
                    finding_id=f.id,
                    cve_id=vuln.cve_id,
                    title=vuln.title,
                    asset=f.asset.hostname if f.asset else "",
                    severity_label=f.severity_label,
                    calculated_risk=f.calculated_risk,
                    cvss_base_score=vuln.cvss_base_score,
                    in_cisa_kev=bool(vuln.in_cisa_kev),
                    epss_probability=vuln.epss_probability,
                    reasons=reasons,
                )
            )

    passed = len(blocking) == 0
    return CiGateVerdictOut(
        passed=passed,
        verdict="PASS" if passed else "FAIL",
        scan_job_id=processed_job.id,
        scanner_type=processed_job.scanner_type,
        total_findings=len(findings),
        blocking_count=len(blocking),
        policy={
            "fail_on_severities": sorted(parsed_sevs),
            "fail_on_kev": bool(fail_on_kev),
            "fail_on_epss_gte": fail_on_epss_gte,
        },
        summary=summary,
        blocking_findings=blocking,
    )
