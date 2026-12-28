import hashlib
import json
import re
from typing import Any, Optional
from urllib.parse import urlparse

from app.services.parser import (
    ParsedAsset,
    ParsedFinding,
    ParseResult,
    _deduplicate_result,
    _normalize_ip,
    _register_asset,
    _safe_float,
)
from app.services.tech_detector import VERSION_TOKEN_RE, normalize_tech_item

STRIX_SEVERITY_TO_CVSS = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.0,
    "informational": 0.0,
}

CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
VALID_CONFIDENCE = {"CONFIRMED", "HIGH", "MEDIUM", "LOW"}


def _extract_cwe(raw: Any) -> Optional[str]:
    if not raw:
        return None
    match = CWE_RE.search(str(raw))
    return match.group(0).upper() if match else str(raw).strip().upper()[:64]


def _extract_cve_or_id(item: dict[str, Any], title: str, endpoint: str, cwe_id: Optional[str]) -> str:
    raw_cve = item.get("cve_id") or item.get("cve")
    if raw_cve:
        match = CVE_RE.search(str(raw_cve))
        if match:
            return match.group(0).upper()
    explicit_id = item.get("id") or item.get("finding_id")
    if explicit_id and re.fullmatch(r"[A-Za-z0-9._-]{3,48}", str(explicit_id)):
        return f"STRIX-{str(explicit_id).upper()}"[:64]
    digest = hashlib.sha1(
        f"{title}|{endpoint}|{cwe_id or ''}".encode("utf-8")
    ).hexdigest()[:10].upper()
    return f"STRIX-{digest}"


def _parse_url(url_str: str) -> tuple[str, Optional[str], int, str]:
    if "://" in url_str:
        parsed = urlparse(url_str)
        host = (parsed.hostname or "unknown-target").strip()
        ip_addr = _normalize_ip(host)
        scheme = (parsed.scheme or "http").lower()
        port = parsed.port or (443 if scheme == "https" else 80 if scheme == "http" else 0)
        return host, ip_addr, port, scheme[:32]
    ip_addr = _normalize_ip(url_str)
    host = url_str.split(":")[0].strip() or ip_addr or "unknown-target"
    return host, ip_addr, 0, "tcp"


def _build_strix_evidence(item: dict[str, Any]) -> Optional[str]:
    parts: list[str] = []
    for key, label in (
        ("poc", "PoC"),
        ("proof_of_concept", "PoC"),
        ("poc_description", "PoC"),
        ("poc_script_code", "PoC Script"),
        ("evidence", "Evidence"),
        ("request", "Request"),
        ("response_snippet", "Response"),
    ):
        val = item.get(key)
        if val:
            text = json.dumps(val) if isinstance(val, (dict, list)) else str(val).strip()
            if text:
                parts.append(f"{label}: {text}")
    return "\n".join(parts) if parts else None


def parse_strix(raw_bytes: bytes) -> ParseResult:
    """Parse Strix headless pentest JSON/JSONL artifacts into normalized DAST findings."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return ParseResult()

    root_target = ""
    items: list[dict[str, Any]] = []
    detected_techs: list[dict[str, Any]] = []

    try:
        loaded = json.loads(text)
    except json.JSONDecodeError:
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except Exception as exc:
                raise ValueError(f"Malformed Strix JSON output at line {idx}: {exc}") from exc
            if isinstance(obj, dict):
                items.append(obj)
    else:
        if isinstance(loaded, dict):
            root_target = str(loaded.get("target") or loaded.get("target_url") or "").strip()
            raw_techs = (
                loaded.get("detected_technologies")
                or loaded.get("technologies")
                or loaded.get("tech_stack")
                or (loaded.get("metadata") or {}).get("technologies")
                if isinstance(loaded.get("metadata"), dict)
                else loaded.get("detected_technologies")
                or loaded.get("technologies")
                or loaded.get("tech_stack")
            )
            if isinstance(raw_techs, list):
                for entry in raw_techs:
                    if isinstance(entry, dict) and entry.get("name"):
                        t_item = normalize_tech_item(
                            name=str(entry.get("name")),
                            version=entry.get("version"),
                            category=entry.get("category"),
                            source=str(entry.get("source") or "STRIX"),
                            confidence=str(entry.get("confidence") or "HIGH"),
                            evidence=entry.get("evidence") or "Strix reconnaissance metadata",
                        )
                        if t_item:
                            detected_techs.append(t_item)
                    elif isinstance(entry, str) and entry.strip():
                        ver_m = VERSION_TOKEN_RE.search(entry)
                        base_name = entry.split("/")[0].split()[0]
                        t_item = normalize_tech_item(
                            name=base_name,
                            version=ver_m.group(1) if ver_m else None,
                            source="STRIX",
                            confidence="MEDIUM",
                            evidence=f"Strix tech_stack: {entry.strip()}",
                        )
                        if t_item:
                            detected_techs.append(t_item)
            raw_list = (
                loaded.get("findings")
                or loaded.get("vulnerabilities")
                or loaded.get("results")
            )
            if isinstance(raw_list, list):
                items = [i for i in raw_list if isinstance(i, dict)]
            elif loaded.get("title") or loaded.get("name") or loaded.get("vulnerability"):
                items = [loaded]
        elif isinstance(loaded, list):
            items = [i for i in loaded if isinstance(i, dict)]
        else:
            raise ValueError("Invalid Strix JSON format")

    assets_map: dict[tuple[Optional[str], str], ParsedAsset] = {}
    findings: list[ParsedFinding] = []

    if root_target:
        host, ip_addr, _, _ = _parse_url(root_target)
        _register_asset(assets_map, host, ip_addr, None)

    for item in items:
        title = str(
            item.get("title") or item.get("name") or item.get("vulnerability") or "Strix Finding"
        ).strip()[:512]
        endpoint = str(
            item.get("endpoint")
            or item.get("endpoint_url")
            or item.get("url")
            or item.get("target")
            or root_target
            or ""
        ).strip()
        cwe_id = _extract_cwe(item.get("cwe_id") or item.get("cwe"))
        cve_id = _extract_cve_or_id(item, title, endpoint, cwe_id)

        severity = str(item.get("severity") or "medium").strip().lower()
        cvss_score = _safe_float(
            item.get("cvss_base_score") or item.get("cvss_score") or item.get("cvss")
        )
        if cvss_score is None:
            cvss_score = STRIX_SEVERITY_TO_CVSS.get(severity, 5.0)

        desc = str(item.get("description") or title).strip()
        impact = str(item.get("impact") or "").strip()
        remediation = str(
            item.get("remediation_steps")
            or item.get("remediation")
            or item.get("recommendation")
            or ""
        ).strip()
        desc_parts = [desc]
        if impact:
            desc_parts.append(f"Impact: {impact}")
        if remediation:
            desc_parts.append(f"Remediation: {remediation}")
        full_description = "\n\n".join(desc_parts)

        evidence = _build_strix_evidence(item)
        raw_conf = str(item.get("confidence") or "").strip().upper()
        if raw_conf in VALID_CONFIDENCE:
            confidence = raw_conf
        elif evidence or item.get("validated") or item.get("verified"):
            confidence = "CONFIRMED"
        else:
            confidence = "HIGH"

        host, ip_addr, port, protocol = _parse_url(endpoint or root_target or "unknown-target")
        _register_asset(assets_map, host, ip_addr, None)

        http_method = (
            str(item.get("http_method") or item.get("method")).strip().upper()[:16]
            if (item.get("http_method") or item.get("method"))
            else None
        )
        param = (
            str(item.get("parameter") or item.get("param")).strip()[:255]
            if (item.get("parameter") or item.get("param"))
            else None
        )

        findings.append(
            ParsedFinding(
                hostname=host,
                ip_address=ip_addr,
                operating_system=None,
                cve_id=cve_id,
                title=title,
                description=full_description,
                cvss_base_score=cvss_score,
                cvss_vector=(
                    str(item.get("cvss_vector")).strip() if item.get("cvss_vector") else None
                ),
                port=port,
                protocol=protocol,
                cwe_id=cwe_id,
                endpoint_url=endpoint[:1024] if endpoint else None,
                http_method=http_method,
                parameter=param,
                evidence=evidence,
                confidence=confidence,
            )
        )

    return _deduplicate_result(assets_map, findings, detected_techs)
