import ipaddress
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.schemas import (
    AssetCreate,
    AssetDetailOut,
    AssetDiffOut,
    AssetDiffSummary,
    AssetFindingsSummaryOut,
    AssetOut,
    AssetRecentScanOut,
    AssetUpdate,
    DiffCveItem,
    DiffPortItem,
    DiffScanSummary,
    DiffTechUpgradeItem,
)
from app.core.scoping import accessible_finding_ids_subquery, is_scoped_developer
from app.core.security import get_current_user, require_roles
from app.db.models import (
    Asset,
    AssetEnvironment,
    FindingStatus,
    ScanFinding,
    ScanJob,
    ScanJobStatus,
    ScannerType,
    SeverityLabel,
    User,
    UserRole,
    Vulnerability,
)
from app.db.session import get_db
from app.services.eol_checker import annotate_technologies_with_eol, evaluate_technology_eol
from app.services.risk_engine import (
    infer_asset_exposure,
    normalize_compensating_controls,
    recalculate_asset_findings,
)

router = APIRouter(prefix="/assets", tags=["assets"])


def _validate_optional_ip(raw_ip: Optional[str]) -> Optional[str]:
    if raw_ip is None or not raw_ip.strip():
        return None
    candidate = raw_ip.strip().split("/")[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid IP address: {raw_ip}",
        ) from exc


def _normalize_db_ip(val: Optional[str]) -> Optional[str]:
    if val is None:
        return None
    return str(val).split("/")[0]


def _serialize_asset(
    asset: Asset,
    open_count: int = 0,
    crit_count: int = 0,
    max_risk: float = 0.0,
    recalculated: int = 0,
) -> AssetOut:
    ip_str = _normalize_db_ip(asset.ip_address)
    return AssetOut(
        id=asset.id,
        hostname=asset.hostname,
        ip_address=ip_str,
        operating_system=asset.operating_system,
        criticality_tier=asset.criticality_tier,
        environment=asset.environment or AssetEnvironment.LAB.value,
        project_name=asset.project_name,
        exposure=infer_asset_exposure(ip_str, asset.exposure),
        compensating_controls=normalize_compensating_controls(asset.compensating_controls),
        owner_email=asset.owner_email,
        detected_technologies=annotate_technologies_with_eol(asset.detected_technologies or []),
        created_at=asset.created_at,
        updated_at=asset.updated_at,
        open_findings_count=open_count,
        critical_count=crit_count,
        max_risk_score=round(float(max_risk or 0.0), 2),
        recalculated_findings=recalculated,
    )


@router.get("", response_model=list[AssetOut])
def list_assets(
    tier: Optional[int] = Query(default=None, ge=1, le=5),
    environment: Optional[str] = Query(default=None, max_length=32),
    project_name: Optional[str] = Query(default=None, max_length=128),
    search: Optional[str] = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[AssetOut]:
    active_statuses = (
        FindingStatus.OPEN.value,
        FindingStatus.IN_PROGRESS.value,
        FindingStatus.UNDER_VERIFICATION.value,
    )
    open_case = case((ScanFinding.status.in_(active_statuses), 1), else_=0)
    crit_case = case(
        (
            (ScanFinding.status.in_(active_statuses))
            & (ScanFinding.severity_label == SeverityLabel.CRITICAL.value),
            1,
        ),
        else_=0,
    )
    max_risk_case = case(
        (ScanFinding.status.in_(active_statuses), ScanFinding.calculated_risk),
        else_=0.0,
    )

    if is_scoped_developer(current_user):
        allowed_ids = accessible_finding_ids_subquery(current_user.id)
        stmt = (
            select(
                Asset,
                func.coalesce(func.sum(open_case), 0).label("open_count"),
                func.coalesce(func.sum(crit_case), 0).label("crit_count"),
                func.coalesce(func.max(max_risk_case), 0.0).label("max_risk"),
            )
            .join(ScanFinding, ScanFinding.asset_id == Asset.id)
            .where(ScanFinding.id.in_(allowed_ids))
            .group_by(Asset.id)
            .order_by(Asset.criticality_tier.desc(), Asset.hostname.asc())
        )
    else:
        stmt = (
            select(
                Asset,
                func.coalesce(func.sum(open_case), 0).label("open_count"),
                func.coalesce(func.sum(crit_case), 0).label("crit_count"),
                func.coalesce(func.max(max_risk_case), 0.0).label("max_risk"),
            )
            .outerjoin(ScanFinding, ScanFinding.asset_id == Asset.id)
            .group_by(Asset.id)
            .order_by(Asset.criticality_tier.desc(), Asset.hostname.asc())
        )
    if tier is not None:
        stmt = stmt.where(Asset.criticality_tier == tier)
    if environment and environment.strip():
        stmt = stmt.where(func.lower(Asset.environment) == environment.strip().lower())
    if project_name and project_name.strip():
        stmt = stmt.where(func.lower(Asset.project_name) == project_name.strip().lower())
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Asset.hostname.ilike(pattern),
                Asset.project_name.ilike(pattern),
            )
        )

    rows = db.execute(stmt).all()
    return [
        _serialize_asset(row[0], int(row[1]), int(row[2]), float(row[3]))
        for row in rows
    ]


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> AssetOut:
    ip_addr = _validate_optional_ip(payload.ip_address)
    hostname = payload.hostname.strip()

    if ip_addr is None:
        existing = db.scalar(
            select(Asset).where(Asset.ip_address.is_(None), Asset.hostname == hostname)
        )
    else:
        existing = db.scalar(
            select(Asset).where(Asset.ip_address == ip_addr, Asset.hostname == hostname)
        )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Asset with this IP address and hostname already exists",
        )

    asset = Asset(
        hostname=hostname,
        ip_address=ip_addr,
        operating_system=payload.operating_system.strip() if payload.operating_system else None,
        criticality_tier=payload.criticality_tier,
        environment=payload.environment or AssetEnvironment.LAB.value,
        project_name=payload.project_name.strip() if payload.project_name and payload.project_name.strip() else None,
        exposure=payload.exposure,
        compensating_controls=normalize_compensating_controls(payload.compensating_controls),
        owner_email=str(payload.owner_email).lower() if payload.owner_email else None,
    )
    db.add(asset)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Asset with this IP address and hostname already exists",
        ) from exc
    db.refresh(asset)
    return _serialize_asset(asset)


def _infer_asset_exposure(ip_str: Optional[str]) -> str:
    if not ip_str:
        return "Internal"
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return "Internal"
        return "External"
    except ValueError:
        return "Internal"


def _infer_asset_type(
    asset: Asset,
    findings: list[ScanFinding],
    recent_scans: list[ScanJob],
) -> str:
    scanner_types = {j.scanner_type for j in recent_scans}
    if any(f.endpoint_url for f in findings) or (
        scanner_types & {ScannerType.NUCLEI.value, ScannerType.STRIX.value}
    ):
        return "Web App"
    if asset.ip_address is None and (
        ":" in asset.hostname
        or "/" in asset.hostname
        or ScannerType.TRIVY.value in scanner_types
        or any(
            kw in (asset.operating_system or "").lower()
            for kw in ("alpine", "debian", "ubuntu", "distroless")
        )
    ):
        return "Container"
    if asset.ip_address is None and asset.hostname.startswith("/"):
        return "Web App"
    if asset.ip_address is None:
        return "Container"
    return "Host"


@router.get("/{asset_id}", response_model=AssetDetailOut)
def get_asset_detail(
    asset_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetDetailOut:
    asset = db.scalar(select(Asset).where(Asset.id == asset_id))
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    finding_stmt = select(ScanFinding).where(ScanFinding.asset_id == asset.id)
    if is_scoped_developer(current_user):
        allowed_ids = accessible_finding_ids_subquery(current_user.id)
        finding_stmt = finding_stmt.where(ScanFinding.id.in_(allowed_ids))

    findings = list(db.scalars(finding_stmt).all())
    if is_scoped_developer(current_user) and not findings:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this asset",
        )

    active_statuses = {
        FindingStatus.OPEN.value,
        FindingStatus.IN_PROGRESS.value,
        FindingStatus.UNDER_VERIFICATION.value,
    }
    crit = high = med = low = open_count = rem_count = 0
    peak_risk = 0.0
    job_ids: set[UUID] = set()
    last_seen = None

    for f in findings:
        if f.scan_job_id:
            job_ids.add(f.scan_job_id)
        if last_seen is None or (f.last_seen_at and f.last_seen_at > last_seen):
            last_seen = f.last_seen_at
        peak_risk = max(peak_risk, float(f.calculated_risk or 0.0))

        if f.severity_label == SeverityLabel.CRITICAL.value:
            crit += 1
        elif f.severity_label == SeverityLabel.HIGH.value:
            high += 1
        elif f.severity_label == SeverityLabel.MEDIUM.value:
            med += 1
        else:
            low += 1

        if f.status in active_statuses:
            open_count += 1
        elif f.status == FindingStatus.REMEDIATED.value:
            rem_count += 1

    ip_str = _normalize_db_ip(asset.ip_address)
    if is_scoped_developer(current_user):
        recent_jobs = (
            list(
                db.scalars(
                    select(ScanJob)
                    .where(ScanJob.id.in_(job_ids))
                    .order_by(ScanJob.created_at.desc())
                    .limit(5)
                ).all()
            )
            if job_ids
            else []
        )
    else:
        job_filters = [
            ScanJob.target_hostname == asset.hostname,
            ScanJob.target == asset.hostname,
            ScanJob.target.ilike(f"%://{asset.hostname}%"),
        ]
        if ip_str:
            job_filters.append(ScanJob.target == ip_str)
            job_filters.append(ScanJob.target.ilike(f"%://{ip_str}%"))
        if job_ids:
            job_filters.append(ScanJob.id.in_(job_ids))
        recent_jobs = list(
            db.scalars(
                select(ScanJob)
                .where(or_(*job_filters))
                .order_by(ScanJob.created_at.desc())
                .limit(5)
            ).all()
        )

    last_scanned_at = recent_jobs[0].created_at if recent_jobs else last_seen
    asset_type = _infer_asset_type(asset, findings, recent_jobs)
    exposure = infer_asset_exposure(ip_str, asset.exposure)

    return AssetDetailOut(
        id=asset.id,
        hostname=asset.hostname,
        ip_address=ip_str,
        asset_type=asset_type,
        operating_system=asset.operating_system,
        os=asset.operating_system,
        environment=asset.environment or AssetEnvironment.LAB.value,
        project_name=asset.project_name,
        exposure=exposure,
        compensating_controls=normalize_compensating_controls(asset.compensating_controls),
        criticality_tier=asset.criticality_tier,
        tier=asset.criticality_tier,
        owner_email=asset.owner_email,
        created_at=asset.created_at,
        updated_at=asset.updated_at,
        last_scanned_at=last_scanned_at,
        detected_technologies=annotate_technologies_with_eol(asset.detected_technologies or []),
        findings_summary=AssetFindingsSummaryOut(
            total=len(findings),
            critical=crit,
            high=high,
            medium=med,
            low=low,
            peak_risk_score=round(peak_risk, 2),
            open_count=open_count,
            remediated_count=rem_count,
        ),
        recent_scans=[
            AssetRecentScanOut(
                id=j.id,
                original_filename=j.original_filename,
                scanner_type=j.scanner_type,
                scan_mode=j.scan_mode or "SAFE",
                target=j.target,
                status=j.status,
                total_findings=j.total_findings,
                created_at=j.created_at,
            )
            for j in recent_jobs
        ],
    )


def _extract_scan_asset_state(
    db: Session,
    asset: Asset,
    scan_job: ScanJob,
    allowed_finding_ids_subq=None,
) -> tuple[set[tuple[int, str]], dict[str, dict], dict[str, dict]]:
    """Extract (ports, technologies_by_name, cves_by_id) for an asset in a given scan job."""
    ports: set[tuple[int, str]] = set()
    techs: dict[str, dict] = {}
    cves: dict[str, dict] = {}

    snapshot = scan_job.scan_snapshot if isinstance(scan_job.scan_snapshot, dict) else {}
    snap_assets = snapshot.get("assets") if isinstance(snapshot.get("assets"), dict) else {}
    asset_snap = snap_assets.get(str(asset.id)) if isinstance(snap_assets, dict) else None

    if asset_snap is None and isinstance(snap_assets, dict):
        for candidate in snap_assets.values():
            if (
                isinstance(candidate, dict)
                and str(candidate.get("hostname") or "").lower() == asset.hostname.lower()
            ):
                asset_snap = candidate
                break

    if isinstance(asset_snap, dict) and allowed_finding_ids_subq is None:
        for p in asset_snap.get("ports") or []:
            if isinstance(p, dict) and int(p.get("port") or 0) > 0:
                ports.add((int(p["port"]), str(p.get("protocol") or "tcp").lower()))
        for t in asset_snap.get("technologies") or []:
            if isinstance(t, dict) and t.get("name"):
                key = str(t["name"]).strip().lower()
                techs[key] = dict(t)
        for c in asset_snap.get("cves") or []:
            if isinstance(c, dict) and c.get("cve_id"):
                cid = str(c["cve_id"]).upper()
                cves[cid] = {
                    "cve_id": str(c["cve_id"]),
                    "title": str(c.get("title") or c["cve_id"]),
                    "cvss_base_score": float(c.get("cvss_base_score") or 0.0),
                    "port": int(c.get("port") or 0),
                    "protocol": str(c.get("protocol") or "tcp").lower(),
                }
        return ports, techs, cves

    stmt = (
        select(ScanFinding, Vulnerability)
        .join(Vulnerability, ScanFinding.vuln_id == Vulnerability.id)
        .where(
            ScanFinding.asset_id == asset.id,
            ScanFinding.scan_job_id == scan_job.id,
        )
    )
    if allowed_finding_ids_subq is not None:
        stmt = stmt.where(ScanFinding.id.in_(allowed_finding_ids_subq))

    for f, v in db.execute(stmt).all():
        if f.port and int(f.port) > 0:
            ports.add((int(f.port), str(f.protocol or "tcp").lower()))
        cid = v.cve_id.upper()
        if cid not in cves:
            cves[cid] = {
                "cve_id": v.cve_id,
                "title": v.title,
                "cvss_base_score": float(v.cvss_base_score or 0.0),
                "port": int(f.port or 0),
                "protocol": str(f.protocol or "tcp").lower(),
            }

    for t in (scan_job.detected_technologies or []):
        if isinstance(t, dict) and t.get("name"):
            key = str(t["name"]).strip().lower()
            techs[key] = dict(t)

    return ports, techs, cves


@router.get("/{asset_id}/diff", response_model=AssetDiffOut)
def get_asset_attack_surface_diff(
    asset_id: UUID,
    base_scan_id: Optional[UUID] = Query(default=None),
    compare_scan_id: Optional[UUID] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetDiffOut:
    """Compare two scans on an asset: new ports, new/upgraded technologies, new CVEs, and fixed CVEs."""
    asset = db.scalar(select(Asset).where(Asset.id == asset_id))
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    scoped_dev = is_scoped_developer(current_user)
    allowed_subq = accessible_finding_ids_subquery(current_user.id) if scoped_dev else None

    if scoped_dev:
        has_any = db.scalar(
            select(ScanFinding.id)
            .where(ScanFinding.asset_id == asset.id, ScanFinding.id.in_(allowed_subq))
            .limit(1)
        )
        if has_any is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have access to this asset",
            )

    ip_str = _normalize_db_ip(asset.ip_address)

    def _recent_completed_jobs() -> list[ScanJob]:
        finding_job_ids = set(
            db.scalars(
                select(ScanFinding.scan_job_id).where(ScanFinding.asset_id == asset.id)
            ).all()
        )
        if scoped_dev:
            return (
                list(
                    db.scalars(
                        select(ScanJob)
                        .where(
                            ScanJob.id.in_(finding_job_ids),
                            ScanJob.status == ScanJobStatus.COMPLETED.value,
                        )
                        .order_by(ScanJob.created_at.desc())
                        .limit(10)
                    ).all()
                )
                if finding_job_ids
                else []
            )
        job_filters = [
            ScanJob.target_hostname == asset.hostname,
            ScanJob.target == asset.hostname,
            ScanJob.target.ilike(f"%://{asset.hostname}%"),
        ]
        if ip_str:
            job_filters.append(ScanJob.target == ip_str)
            job_filters.append(ScanJob.target.ilike(f"%://{ip_str}%"))
        if finding_job_ids:
            job_filters.append(ScanJob.id.in_(finding_job_ids))
        return list(
            db.scalars(
                select(ScanJob)
                .where(
                    or_(*job_filters),
                    ScanJob.status == ScanJobStatus.COMPLETED.value,
                )
                .order_by(ScanJob.created_at.desc())
                .limit(10)
            ).all()
        )

    base_job: Optional[ScanJob] = None
    compare_job: Optional[ScanJob] = None

    if base_scan_id and compare_scan_id:
        base_job = db.scalar(select(ScanJob).where(ScanJob.id == base_scan_id))
        compare_job = db.scalar(select(ScanJob).where(ScanJob.id == compare_scan_id))
        if base_job is None or compare_job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="One or both scan jobs were not found",
            )
    else:
        recent = _recent_completed_jobs()
        if len(recent) >= 2:
            compare_job = (
                db.scalar(select(ScanJob).where(ScanJob.id == compare_scan_id))
                if compare_scan_id
                else recent[0]
            )
            base_job = (
                db.scalar(select(ScanJob).where(ScanJob.id == base_scan_id))
                if base_scan_id
                else recent[1]
            )
        elif len(recent) == 1:
            compare_job = recent[0]
            base_job = None

    if base_job is None or compare_job is None:
        return AssetDiffOut(
            asset_id=asset.id,
            hostname=asset.hostname,
            base_scan=(
                DiffScanSummary(
                    id=base_job.id,
                    scanner_type=base_job.scanner_type,
                    original_filename=base_job.original_filename,
                    status=base_job.status,
                    created_at=base_job.created_at,
                )
                if base_job
                else None
            ),
            compare_scan=(
                DiffScanSummary(
                    id=compare_job.id,
                    scanner_type=compare_job.scanner_type,
                    original_filename=compare_job.original_filename,
                    status=compare_job.status,
                    created_at=compare_job.created_at,
                )
                if compare_job
                else None
            ),
            summary=AssetDiffSummary(),
        )

    base_ports, base_techs, base_cves = _extract_scan_asset_state(
        db, asset, base_job, allowed_finding_ids_subq=allowed_subq
    )
    comp_ports, comp_techs, comp_cves = _extract_scan_asset_state(
        db, asset, compare_job, allowed_finding_ids_subq=allowed_subq
    )

    new_ports = [
        DiffPortItem(port=p, protocol=proto, label=f"{p}/{proto}")
        for p, proto in sorted(comp_ports - base_ports)
    ]
    removed_ports = [
        DiffPortItem(port=p, protocol=proto, label=f"{p}/{proto}")
        for p, proto in sorted(base_ports - comp_ports)
    ]

    new_tech_raw: list[dict] = []
    upgraded_techs: list[DiffTechUpgradeItem] = []
    for key, comp_t in sorted(comp_techs.items()):
        if key not in base_techs:
            new_tech_raw.append(comp_t)
        else:
            prev_ver = (base_techs[key].get("version") or "").strip() or None
            curr_ver = (comp_t.get("version") or "").strip() or None
            if prev_ver != curr_ver and (prev_ver is not None or curr_ver is not None):
                eol = evaluate_technology_eol(str(comp_t.get("name") or ""), curr_ver)
                upgraded_techs.append(
                    DiffTechUpgradeItem(
                        name=str(comp_t.get("name") or key),
                        category=str(comp_t.get("category") or "Technology"),
                        from_version=prev_ver,
                        to_version=curr_ver,
                        eol_status=eol.get("eol_status"),
                        eol_date=eol.get("eol_date"),
                        eol_message=eol.get("eol_message"),
                    )
                )

    new_technologies = annotate_technologies_with_eol(new_tech_raw)

    new_cves = [
        DiffCveItem(**comp_cves[cid])
        for cid in sorted(set(comp_cves.keys()) - set(base_cves.keys()))
    ]
    fixed_cves = [
        DiffCveItem(**base_cves[cid])
        for cid in sorted(set(base_cves.keys()) - set(comp_cves.keys()))
    ]

    return AssetDiffOut(
        asset_id=asset.id,
        hostname=asset.hostname,
        base_scan=DiffScanSummary(
            id=base_job.id,
            scanner_type=base_job.scanner_type,
            original_filename=base_job.original_filename,
            status=base_job.status,
            created_at=base_job.created_at,
        ),
        compare_scan=DiffScanSummary(
            id=compare_job.id,
            scanner_type=compare_job.scanner_type,
            original_filename=compare_job.original_filename,
            status=compare_job.status,
            created_at=compare_job.created_at,
        ),
        new_ports=new_ports,
        removed_ports=removed_ports,
        new_technologies=new_technologies,
        upgraded_technologies=upgraded_techs,
        new_cves=new_cves,
        fixed_cves=fixed_cves,
        summary=AssetDiffSummary(
            new_ports_count=len(new_ports),
            removed_ports_count=len(removed_ports),
            new_technologies_count=len(new_technologies),
            upgraded_technologies_count=len(upgraded_techs),
            new_cves_count=len(new_cves),
            fixed_cves_count=len(fixed_cves),
        ),
    )


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(
    asset_id: UUID,
    payload: AssetUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECOPS)),
) -> AssetOut:
    asset = db.scalar(select(Asset).where(Asset.id == asset_id))
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    risk_inputs_changed = False
    if payload.hostname is not None:
        asset.hostname = payload.hostname.strip()
    if "ip_address" in payload.model_fields_set:
        new_ip = _validate_optional_ip(payload.ip_address)
        if _normalize_db_ip(asset.ip_address) != new_ip:
            asset.ip_address = new_ip
            risk_inputs_changed = True
    if payload.operating_system is not None:
        asset.operating_system = payload.operating_system.strip() or None
    if payload.environment is not None:
        asset.environment = payload.environment
    if "project_name" in payload.model_fields_set:
        asset.project_name = (
            payload.project_name.strip()
            if payload.project_name and payload.project_name.strip()
            else None
        )
    if payload.owner_email is not None:
        asset.owner_email = str(payload.owner_email).lower()
    if "exposure" in payload.model_fields_set and payload.exposure != asset.exposure:
        asset.exposure = payload.exposure
        risk_inputs_changed = True
    if payload.compensating_controls is not None:
        norm_controls = normalize_compensating_controls(payload.compensating_controls)
        if norm_controls != normalize_compensating_controls(asset.compensating_controls):
            asset.compensating_controls = norm_controls
            risk_inputs_changed = True

    recalculated = 0
    if payload.criticality_tier is not None and payload.criticality_tier != asset.criticality_tier:
        asset.criticality_tier = payload.criticality_tier
        risk_inputs_changed = True
    if risk_inputs_changed:
        db.flush()
        recalculated = recalculate_asset_findings(db, asset, actor_id=current_user.id)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Asset with this IP address and hostname already exists",
        ) from exc
    db.refresh(asset)

    active_statuses = (
        FindingStatus.OPEN.value,
        FindingStatus.IN_PROGRESS.value,
        FindingStatus.UNDER_VERIFICATION.value,
    )
    findings = db.scalars(
        select(ScanFinding).where(
            ScanFinding.asset_id == asset.id,
            ScanFinding.status.in_(active_statuses),
        )
    ).all()
    open_count = len(findings)
    crit_count = sum(1 for f in findings if f.severity_label == SeverityLabel.CRITICAL.value)
    max_risk = max((f.calculated_risk for f in findings), default=0.0)
    return _serialize_asset(asset, open_count, crit_count, max_risk, recalculated)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: UUID,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> Response:
    asset = db.scalar(select(Asset).where(Asset.id == asset_id))
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    db.delete(asset)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
