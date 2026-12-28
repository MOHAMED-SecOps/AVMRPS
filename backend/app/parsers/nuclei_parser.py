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

NUCLEI_SEVERITY_TO_CVSS = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.0,
    "unknown": 0.0,
}

HTTP_METHOD_LINE_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b")
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _extract_cwe(raw_cwe: Any) -> Optional[str]:
    if isinstance(raw_cwe, list) and raw_cwe:
        raw_cwe = raw_cwe[0]
    if not raw_cwe:
        return None
    match = CWE_RE.search(str(raw_cwe))
    return match.group(0).upper() if match else str(raw_cwe).strip().upper()[:64]


def _extract_cves(raw_cve: Any, template_id: str) -> list[str]:
    items: list[str] = []
    if isinstance(raw_cve, list):
        items = [str(c).strip().upper() for c in raw_cve if c and str(c).strip()]
    elif isinstance(raw_cve, str) and raw_cve.strip():
        items = [c.strip().upper() for c in raw_cve.split(",") if c.strip()]
    items = [c for c in items if c.startswith("CVE-")]
    if items:
        return list(dict.fromkeys(items))
    clean_tpl = re.sub(r"[^A-Za-z0-9._-]", "-", template_id).strip("-") or "template"
    return [f"NUCLEI-{clean_tpl.upper()}"[:64]]


def _parse_endpoint_details(
    matched_at: str, fallback_ip: Optional[str]
) -> tuple[str, Optional[str], int, str]:
    if "://" in matched_at:
        parsed = urlparse(matched_at)
        host = (parsed.hostname or "unknown-target").strip()
        ip_addr = fallback_ip or _normalize_ip(host)
        scheme = (parsed.scheme or "http").lower()
        port = parsed.port or (443 if scheme == "https" else 80 if scheme == "http" else 0)
        return host, ip_addr, port, scheme[:32]
    ip_addr = fallback_ip or _normalize_ip(matched_at)
    host = matched_at.split(":")[0].strip() or ip_addr or "unknown-target"
    return host, ip_addr, 0, "tcp"


def _extract_http_method(entry: dict[str, Any]) -> Optional[str]:
    explicit = entry.get("method") or entry.get("http_method")
    if explicit:
        return str(explicit).strip().upper()[:16]
    req = str(entry.get("request") or "").lstrip()
    match = HTTP_METHOD_LINE_RE.match(req)
    return match.group(1) if match else None


def _build_evidence(entry: dict[str, Any]) -> Optional[str]:
    parts: list[str] = []
    matcher_name = entry.get("matcher-name")
    if matcher_name:
        parts.append(f"Matcher: {matcher_name}")
    extracted = entry.get("extracted-results")
    if isinstance(extracted, list) and extracted:
        parts.append("Extracted: " + ", ".join(str(x) for x in extracted[:10]))
    elif isinstance(extracted, str) and extracted.strip():
        parts.append(f"Extracted: {extracted.strip()}")
    curl_cmd = entry.get("curl-command")
    if curl_cmd:
        parts.append(f"Command: {str(curl_cmd).strip()}")
    return "\n".join(parts) if parts else None


def parse_nuclei(raw_bytes: bytes) -> ParseResult:
    """Parse Nuclei JSONL (-jsonl) or JSON list output into normalized findings."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return ParseResult()

    records: list[dict[str, Any]] = []
    if text.startswith("["):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, list):
                records = [r for r in loaded if isinstance(r, dict)]
        except Exception as exc:
            raise ValueError(f"Malformed Nuclei JSON array: {exc}") from exc
    else:
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except Exception as exc:
                raise ValueError(f"Malformed Nuclei JSONL line {idx}: {exc}") from exc
            if isinstance(obj, dict):
                records.append(obj)

    assets_map: dict[tuple[Optional[str], str], ParsedAsset] = {}
    findings: list[ParsedFinding] = []
    detected_techs: list[dict[str, Any]] = []

    for entry in records:
        template_id = str(
            entry.get("template-id") or entry.get("templateID") or "unknown"
        ).strip()
        info = entry.get("info") if isinstance(entry.get("info"), dict) else {}
        title = str(info.get("name") or template_id).strip()[:512]
        description = str(info.get("description") or title).strip()
        severity = str(info.get("severity") or "info").strip().lower()

        classification = (
            info.get("classification") if isinstance(info.get("classification"), dict) else {}
        )
        raw_tags = info.get("tags") or []
        if isinstance(raw_tags, str):
            tag_set = {t.strip().lower() for t in raw_tags.split(",") if t.strip()}
        elif isinstance(raw_tags, list):
            tag_set = {str(t).strip().lower() for t in raw_tags if t}
        else:
            tag_set = set()

        matched_at = str(
            entry.get("matched-at") or entry.get("url") or entry.get("host") or ""
        ).strip()
        raw_ip = _normalize_ip(entry.get("ip"))
        hostname, ip_address, port, protocol = _parse_endpoint_details(matched_at, raw_ip)
        _register_asset(assets_map, hostname, ip_address, None)

        is_tech_template = (
            "tech" in tag_set
            or "detect" in tag_set
            or "fingerprint" in tag_set
            or "tech-detect" in template_id.lower()
            or "waf-detect" in template_id.lower()
            or template_id.lower().endswith("-detect")
        )
        if is_tech_template:
            matcher_name = str(entry.get("matcher-name") or "").strip()
            extracted = entry.get("extracted-results")
            ext_str = (
                ", ".join(str(x) for x in extracted[:5])
                if isinstance(extracted, list)
                else str(extracted or "").strip()
            )
            tech_name = matcher_name or re.sub(
                r"\s*[-:]?\s*(Detect|Detection|Technology|Version).*$",
                "",
                title,
                flags=re.IGNORECASE,
            ).strip() or template_id
            ver_m = VERSION_TOKEN_RE.search(f"{ext_str} {matcher_name} {title}")
            t_item = normalize_tech_item(
                name=tech_name,
                version=ver_m.group(1) if ver_m else None,
                source="NUCLEI",
                confidence="HIGH" if ext_str else "MEDIUM",
                evidence=f"Nuclei {template_id}" + (f" ({ext_str})" if ext_str else f" ({matcher_name})" if matcher_name else ""),
            )
            if t_item:
                detected_techs.append(t_item)
            has_cve_or_cwe = bool(classification.get("cve-id") or classification.get("cwe-id"))
            if severity == "info" and not has_cve_or_cwe:
                continue

        cves = _extract_cves(classification.get("cve-id"), template_id)
        cwe_id = _extract_cwe(classification.get("cwe-id"))
        cvss_score = _safe_float(classification.get("cvss-score"))
        if cvss_score is None:
            cvss_score = NUCLEI_SEVERITY_TO_CVSS.get(severity, 0.0)
        cvss_vector = classification.get("cvss-metrics")

        evidence = _build_evidence(entry)
        confidence = (
            "HIGH"
            if (entry.get("extracted-results") or entry.get("curl-command"))
            else "MEDIUM"
        )
        http_method = _extract_http_method(entry)
        parameter = str(entry.get("parameter")).strip()[:255] if entry.get("parameter") else None

        for cve_id in cves:
            findings.append(
                ParsedFinding(
                    hostname=hostname,
                    ip_address=ip_address,
                    operating_system=None,
                    cve_id=cve_id,
                    title=title,
                    description=description,
                    cvss_base_score=cvss_score,
                    cvss_vector=str(cvss_vector).strip() if cvss_vector else None,
                    port=port,
                    protocol=protocol,
                    cwe_id=cwe_id,
                    endpoint_url=matched_at[:1024] if matched_at else None,
                    http_method=http_method,
                    parameter=parameter,
                    evidence=evidence,
                    confidence=confidence,
                )
            )

    return _deduplicate_result(assets_map, findings, detected_techs)
