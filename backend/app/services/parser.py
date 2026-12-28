import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from app.db.models import ScannerType
from app.services.tech_detector import (
    extract_tech_from_os_string,
    extract_tech_from_trivy_package,
    merge_technologies,
    normalize_tech_item,
)

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
VULNERS_LINE_PATTERN = re.compile(
    r"(CVE-\d{4}-\d{4,7})\s+([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE
)

NESSUS_SEVERITY_TO_CVSS = {4: 9.5, 3: 7.5, 2: 5.0, 1: 2.5, 0: 0.0}
TRIVY_SEVERITY_TO_CVSS = {
    "CRITICAL": 9.5,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 2.5,
    "UNKNOWN": 0.0,
}


@dataclass(frozen=True)
class ParsedAsset:
    hostname: str
    ip_address: Optional[str] = None
    operating_system: Optional[str] = None


@dataclass
class ParsedFinding:
    hostname: str
    ip_address: Optional[str]
    operating_system: Optional[str]
    cve_id: str
    title: str
    description: str
    cvss_base_score: Optional[float]
    cvss_vector: Optional[str]
    port: int = 0
    protocol: str = "tcp"
    cwe_id: Optional[str] = None
    endpoint_url: Optional[str] = None
    http_method: Optional[str] = None
    parameter: Optional[str] = None
    evidence: Optional[str] = None
    confidence: Optional[str] = None


@dataclass
class ParseResult:
    scanned_assets: list[ParsedAsset] = field(default_factory=list)
    findings: list[ParsedFinding] = field(default_factory=list)
    detected_technologies: list[dict[str, Any]] = field(default_factory=list)


def _normalize_ip(raw_ip: Optional[str]) -> Optional[str]:
    if not raw_ip:
        return None
    candidate = raw_ip.strip().split("/")[0]
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _safe_float(raw: Optional[str | float | int]) -> Optional[float]:
    if raw is None or raw == "":
        return None
    try:
        val = float(raw)
        return max(0.0, min(10.0, val))
    except (TypeError, ValueError):
        return None


def _safe_port(raw_port: Optional[str | int]) -> int:
    if raw_port is None:
        return 0
    try:
        val = int(str(raw_port).strip())
        return max(0, min(65535, val))
    except ValueError:
        return 0


def _deduplicate_result(
    assets_map: dict[tuple[Optional[str], str], ParsedAsset],
    findings: list[ParsedFinding],
    detected_technologies: Optional[list[dict[str, Any]]] = None,
) -> ParseResult:
    finding_map: dict[tuple[Optional[str], str, str, int, str], ParsedFinding] = {}
    for f in findings:
        key = (f.ip_address, f.hostname, f.cve_id, f.port, f.protocol)
        existing = finding_map.get(key)
        if existing is None:
            finding_map[key] = f
        else:
            existing_score = existing.cvss_base_score or 0.0
            new_score = f.cvss_base_score or 0.0
            if new_score > existing_score:
                finding_map[key] = f
    return ParseResult(
        scanned_assets=list(assets_map.values()),
        findings=list(finding_map.values()),
        detected_technologies=merge_technologies([], detected_technologies),
    )


def _register_asset(
    assets_map: dict[tuple[Optional[str], str], ParsedAsset],
    hostname: str,
    ip_address: Optional[str],
    operating_system: Optional[str],
) -> None:
    key = (ip_address, hostname)
    existing = assets_map.get(key)
    if existing is None:
        assets_map[key] = ParsedAsset(
            hostname=hostname,
            ip_address=ip_address,
            operating_system=operating_system,
        )
    elif not existing.operating_system and operating_system:
        assets_map[key] = ParsedAsset(
            hostname=hostname,
            ip_address=ip_address,
            operating_system=operating_system,
        )


def _parse_xml_root(raw_bytes: bytes):
    try:
        return ET.fromstring(raw_bytes)
    except DefusedXmlException as exc:
        raise ValueError(f"Unsafe XML content rejected: {exc}") from exc
    except Exception as exc:
        raise ValueError(f"Malformed XML scan report: {exc}") from exc


def parse_nessus(raw_bytes: bytes) -> ParseResult:
    root = _parse_xml_root(raw_bytes)
    assets_map: dict[tuple[Optional[str], str], ParsedAsset] = {}
    findings: list[ParsedFinding] = []

    for report_host in root.findall(".//ReportHost"):
        host_name_attr = (report_host.get("name") or "").strip()
        tags: dict[str, str] = {}
        for tag in report_host.findall("./HostProperties/tag"):
            tag_name = tag.get("name")
            if tag_name and tag.text:
                tags[tag_name] = tag.text.strip()

        ip_address = _normalize_ip(tags.get("host-ip") or host_name_attr)
        hostname = (
            tags.get("host-fqdn")
            or tags.get("netbios-name")
            or host_name_attr
            or ip_address
            or "unknown-host"
        )
        os_name = tags.get("operating-system")
        _register_asset(assets_map, hostname, ip_address, os_name)

        for item in report_host.findall("./ReportItem"):
            port = _safe_port(item.get("port"))
            protocol = (item.get("protocol") or "tcp").lower()
            plugin_id = (item.get("pluginID") or "0").strip()
            plugin_name = (item.get("pluginName") or f"Nessus Plugin {plugin_id}").strip()
            try:
                severity = int(item.get("severity") or 0)
            except ValueError:
                severity = 0

            cves = [
                c.text.strip().upper()
                for c in item.findall("./cve")
                if c.text and c.text.strip()
            ]
            if not cves and severity == 0:
                continue
            if not cves:
                cves = [f"NESSUS-{plugin_id}"]

            cvss_score = _safe_float(item.findtext("cvss3_base_score"))
            if cvss_score is None:
                cvss_score = _safe_float(item.findtext("cvss_base_score"))
            if cvss_score is None:
                cvss_score = NESSUS_SEVERITY_TO_CVSS.get(severity, 0.0)

            cvss_vector = (
                item.findtext("cvss3_vector")
                or item.findtext("cvss_vector")
                or None
            )
            description = (
                item.findtext("description")
                or item.findtext("synopsis")
                or plugin_name
            ).strip()

            for cve_id in cves:
                findings.append(
                    ParsedFinding(
                        hostname=hostname,
                        ip_address=ip_address,
                        operating_system=os_name,
                        cve_id=cve_id,
                        title=plugin_name,
                        description=description,
                        cvss_base_score=cvss_score,
                        cvss_vector=cvss_vector.strip() if cvss_vector else None,
                        port=port,
                        protocol=protocol,
                    )
                )

    return _deduplicate_result(assets_map, findings)


def _split_openvas_port(raw_port: Optional[str]) -> tuple[int, str]:
    if not raw_port:
        return 0, "tcp"
    cleaned = raw_port.strip()
    if "/" in cleaned:
        port_part, proto_part = cleaned.split("/", 1)
        return _safe_port(port_part), (proto_part.strip().lower() or "tcp")
    return _safe_port(cleaned), "tcp"


def _parse_openvas_tags(raw_tags: Optional[str]) -> dict[str, str]:
    tags: dict[str, str] = {}
    if not raw_tags:
        return tags
    for part in raw_tags.split("|"):
        if "=" in part:
            k, v = part.split("=", 1)
            k_clean = k.strip().lower()
            v_clean = v.strip()
            if k_clean and v_clean:
                tags[k_clean] = v_clean
    return tags


def _qod_to_confidence(raw_qod: Optional[str]) -> Optional[str]:
    if not raw_qod:
        return None
    try:
        qod_val = int(float(raw_qod.strip()))
    except ValueError:
        return None
    if qod_val >= 80:
        return "HIGH"
    if qod_val >= 50:
        return "MEDIUM"
    return "LOW"


def parse_openvas(raw_bytes: bytes) -> ParseResult:
    root = _parse_xml_root(raw_bytes)
    assets_map: dict[tuple[Optional[str], str], ParsedAsset] = {}
    findings: list[ParsedFinding] = []
    detected_techs: list[dict[str, Any]] = []
    cpe_pattern = re.compile(
        r"cpe:/([ao]):([A-Za-z0-9._-]+):([A-Za-z0-9._-]+)(?::([A-Za-z0-9._+-]+))?",
        re.IGNORECASE,
    )
    server_banner_re = re.compile(r"(?:Server:\s*|banner:\s*)([^\r\n]+)", re.IGNORECASE)
    noisy_nvt_titles = {
        "cpe inventory",
        "hostname determination reporting",
        "services",
        "unknown os and service banner reporting",
        "http server banner enumeration",
        "http server type and version",
        "os detection consolidation and reporting",
        "traceroute",
        "ping host",
    }

    # Collect scanned hosts even when <results> is empty (e.g., clean verification rescan)
    for host_node in root.findall(".//host"):
        ip_candidate = _normalize_ip(host_node.findtext("ip") or host_node.text)
        hostname_candidate = (host_node.findtext("hostname") or "").strip() or ip_candidate
        if hostname_candidate:
            _register_asset(assets_map, hostname_candidate, ip_candidate, None)

    for host_start in root.findall(".//host_start"):
        host_elem = host_start.find("host")
        raw_val = (host_elem.text if host_elem is not None else host_start.text) or ""
        raw_val = raw_val.strip()
        if raw_val:
            ip_val = _normalize_ip(raw_val)
            _register_asset(assets_map, raw_val, ip_val, None)

    for result in root.findall(".//results/result"):
        host_node = result.find("host")
        raw_host_text = (host_node.text or "").strip() if host_node is not None else ""
        host_ip_sub = host_node.findtext("ip") if host_node is not None else None
        host_name_sub = host_node.findtext("hostname") if host_node is not None else None

        ip_address = _normalize_ip(host_ip_sub or raw_host_text)
        hostname = (host_name_sub or raw_host_text or ip_address or "unknown-host").strip()
        _register_asset(assets_map, hostname, ip_address, None)

        port, protocol = _split_openvas_port(result.findtext("port"))
        nvt = result.find("nvt")
        oid = nvt.get("oid", "0") if nvt is not None else "0"
        nvt_tags = _parse_openvas_tags(nvt.findtext("tags") if nvt is not None else None)
        title = (
            (nvt.findtext("name") if nvt is not None else None)
            or result.findtext("name")
            or f"OpenVAS NVT {oid}"
        ).strip()

        base_desc = (
            result.findtext("description")
            or (nvt.findtext("summary") if nvt is not None else None)
            or nvt_tags.get("summary")
            or title
        ).strip()
        impact_text = nvt_tags.get("impact")
        solution_text = (
            (nvt.findtext("solution") if nvt is not None else None)
            or nvt_tags.get("solution")
            or ""
        ).strip()
        desc_parts = [base_desc]
        if impact_text and impact_text not in base_desc:
            desc_parts.append(f"Impact: {impact_text}")
        if solution_text and solution_text not in base_desc:
            desc_parts.append(f"Remediation: {solution_text}")
        description = "\n\n".join(p for p in desc_parts if p)

        cvss_score = _safe_float(
            (nvt.findtext("cvss_base") if nvt is not None else None)
            or result.findtext("severity")
        )
        if cvss_score is None:
            cvss_score = 0.0

        cvss_vector = (
            (nvt.findtext("severities/severity/value") if nvt is not None else None)
            or nvt_tags.get("cvss_base_vector")
            or None
        )
        if cvss_vector:
            cvss_vector = cvss_vector.strip()

        qod_raw = result.findtext("qod/value")
        confidence = _qod_to_confidence(qod_raw)

        cves: list[str] = []
        cwe_id: Optional[str] = None
        if nvt is not None:
            for ref in nvt.findall(".//refs/ref"):
                ref_type = (ref.get("type") or "").lower()
                ref_id = (ref.get("id") or "").strip()
                if ref_type == "cve" and ref_id:
                    cves.append(ref_id.upper())
                elif ref_type == "cwe" and ref_id and not cwe_id:
                    cwe_id = ref_id.upper() if ref_id.upper().startswith("CWE-") else f"CWE-{ref_id}"
            legacy_cve = (nvt.findtext("cve") or "").strip()
            if legacy_cve and legacy_cve.upper() != "NOCVE":
                for token in legacy_cve.split(","):
                    cleaned = token.strip().upper()
                    if cleaned and cleaned != "NOCVE":
                        cves.append(cleaned)

        # Extract clean technology / product version hints from OpenVAS CPEs, HTTP banners, or product NVTs
        nvt_family = (nvt.findtext("family") or "").strip().lower() if nvt is not None else ""
        tags_raw = (nvt.findtext("tags") or "") if nvt is not None else ""
        for cpe_m in cpe_pattern.finditer(f"{tags_raw}\n{base_desc}"):
            cpe_part, vendor, product, ver = (
                cpe_m.group(1).lower(),
                cpe_m.group(2),
                cpe_m.group(3),
                cpe_m.group(4),
            )
            prod_clean = product.replace("_", " ").strip()
            if prod_clean.lower() == "kernel" and vendor.lower() == "linux":
                prod_clean = "Linux Kernel"
            ver_clean = ver.strip() if ver and ver not in ("*", "-") else None
            cat_hint = "OS / Base Image" if cpe_part == "o" else None
            t_item = normalize_tech_item(
                name=prod_clean,
                version=ver_clean,
                category=cat_hint,
                source="OPENVAS",
                confidence="HIGH" if ver_clean else "MEDIUM",
                evidence=f"OpenVAS CPE ({vendor}:{product})",
            )
            if t_item:
                detected_techs.append(t_item)

        # Extract Server headers from HTTP banner NVTs (e.g., Werkzeug/3.1.9 Python/3.12.16)
        if "http" in title.lower() or "banner" in title.lower():
            from app.services.tech_detector import fingerprint_http_response

            for banner_m in server_banner_re.finditer(base_desc):
                banner_val = banner_m.group(1).strip()
                if banner_val:
                    detected_techs.extend(
                        fingerprint_http_response(
                            {"Server": banner_val}, source="OPENVAS"
                        )
                    )

        if (
            ("product detection" in nvt_family or "service detection" in nvt_family)
            and title.lower() not in noisy_nvt_titles
            and "reporting" not in title.lower()
            and "enumeration" not in title.lower()
        ):
            clean_prod = re.sub(
                r"\s+(Detection|Version|Consolidation).*$",
                "",
                title,
                flags=re.IGNORECASE,
            ).strip()
            if clean_prod and clean_prod.lower() not in ("os", "http server", "http server type and"):
                ver_m = re.search(
                    r"(?:Detected version|Version)\s*[:=]\s*([0-9][0-9A-Za-z._-]{0,30})",
                    base_desc,
                    re.IGNORECASE,
                )
                t_item = normalize_tech_item(
                    name=clean_prod,
                    version=ver_m.group(1) if ver_m else None,
                    source="OPENVAS",
                    confidence="HIGH" if ver_m else "MEDIUM",
                    evidence=f"OpenVAS {nvt_family}: {title}",
                )
                if t_item:
                    detected_techs.append(t_item)

        # Deduplicate CVE list preserving order
        cves = list(dict.fromkeys(cves))
        if not cves:
            if cvss_score == 0.0:
                continue
            cves = [f"OPENVAS-{oid}"]

        evidence_parts: list[str] = []
        if oid and oid != "0":
            evidence_parts.append(f"NVT OID: {oid}")
        if qod_raw and qod_raw.strip():
            evidence_parts.append(f"QoD: {qod_raw.strip()}%")
        evidence = " | ".join(evidence_parts) if evidence_parts else None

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
                    cvss_vector=cvss_vector,
                    port=port,
                    protocol=protocol,
                    cwe_id=cwe_id,
                    evidence=evidence,
                    confidence=confidence,
                )
            )

    return _deduplicate_result(assets_map, findings, detected_techs)


def _extract_trivy_cvss(vuln: dict) -> tuple[float, Optional[str]]:
    cvss_map = vuln.get("CVSS")
    if isinstance(cvss_map, dict):
        for preferred in ("nvd", "redhat", "ghsa", *cvss_map.keys()):
            entry = cvss_map.get(preferred)
            if isinstance(entry, dict):
                score = _safe_float(entry.get("V3Score") or entry.get("V2Score"))
                vector = entry.get("V3Vector") or entry.get("V2Vector")
                if score is not None:
                    return score, vector
    severity = str(vuln.get("Severity") or "UNKNOWN").upper()
    return TRIVY_SEVERITY_TO_CVSS.get(severity, 0.0), None


def parse_trivy(raw_bytes: bytes) -> ParseResult:
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Malformed Trivy JSON report: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Invalid Trivy JSON root: expected object")

    assets_map: dict[tuple[Optional[str], str], ParsedAsset] = {}
    findings: list[ParsedFinding] = []
    detected_techs: list[dict[str, Any]] = []

    artifact_name = str(payload.get("ArtifactName") or "").strip()
    metadata = payload.get("Metadata") or {}
    os_info = metadata.get("OS") if isinstance(metadata, dict) else None
    os_name: Optional[str] = None
    if isinstance(os_info, dict):
        os_name = " ".join(
            p for p in (str(os_info.get("Family") or ""), str(os_info.get("Name") or "")) if p
        ).strip() or None
        os_tech = extract_tech_from_os_string(os_name, source="TRIVY", evidence=f"Trivy Metadata.OS ({os_name})")
        if os_tech:
            detected_techs.append(os_tech)

    results = payload.get("Results")
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ValueError("Invalid Trivy JSON: 'Results' must be a list")

    if artifact_name:
        _register_asset(assets_map, artifact_name, None, os_name)

    for res in results:
        if not isinstance(res, dict):
            continue
        target = str(res.get("Target") or artifact_name or "trivy-target").strip()
        hostname = artifact_name or target
        _register_asset(assets_map, hostname, None, os_name)

        proto = str(res.get("Type") or "pkg").strip().lower()[:32] or "pkg"
        pkgs = res.get("Packages") or []
        if isinstance(pkgs, list):
            for pkg in pkgs:
                if not isinstance(pkg, dict):
                    continue
                t_item = extract_tech_from_trivy_package(
                    str(pkg.get("Name") or ""),
                    str(pkg.get("Version") or ""),
                    ecosystem=proto,
                    source="TRIVY",
                )
                if t_item:
                    detected_techs.append(t_item)

        vulns = res.get("Vulnerabilities") or []
        if not isinstance(vulns, list):
            continue

        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "").strip().upper()
            if not vuln_id:
                continue
            pkg_name = str(vuln.get("PkgName") or "").strip()
            installed_ver = str(vuln.get("InstalledVersion") or "").strip()
            t_item = extract_tech_from_trivy_package(
                pkg_name, installed_ver, ecosystem=proto, source="TRIVY"
            )
            if t_item:
                detected_techs.append(t_item)
            raw_title = str(vuln.get("Title") or vuln_id).strip()
            title = f"{pkg_name}: {raw_title}" if pkg_name and pkg_name not in raw_title else raw_title
            description = str(vuln.get("Description") or title).strip()
            cvss_score, cvss_vector = _extract_trivy_cvss(vuln)

            findings.append(
                ParsedFinding(
                    hostname=hostname,
                    ip_address=None,
                    operating_system=os_name,
                    cve_id=vuln_id,
                    title=title[:512],
                    description=description,
                    cvss_base_score=cvss_score,
                    cvss_vector=cvss_vector,
                    port=0,
                    protocol=proto,
                )
            )

    return _deduplicate_result(assets_map, findings, detected_techs)


def _extract_nmap_vulners_from_script(script_elem) -> list[tuple[str, Optional[float]]]:
    extracted: list[tuple[str, Optional[float]]] = []

    # Format 1: structured <table><elem key="id">CVE-...</elem><elem key="cvss">...</elem></table>
    for table in script_elem.findall(".//table"):
        elems = {
            (e.get("key") or "").lower(): (e.text or "").strip()
            for e in table.findall("./elem")
        }
        cand_id = elems.get("id", "")
        if CVE_PATTERN.fullmatch(cand_id):
            extracted.append((cand_id.upper(), _safe_float(elems.get("cvss"))))

    # Format 2: plain output string lines like "CVE-2021-44228  10.0  https://vulners.com/..."
    if not extracted:
        output = script_elem.get("output") or ""
        for match in VULNERS_LINE_PATTERN.finditer(output):
            extracted.append((match.group(1).upper(), _safe_float(match.group(2))))

    # Format 3: generic CVE extraction if no CVSS score inline
    if not extracted:
        output = script_elem.get("output") or ""
        for match in CVE_PATTERN.finditer(output):
            extracted.append((match.group(0).upper(), None))

    return extracted


def parse_nmap_vulners(raw_bytes: bytes) -> ParseResult:
    root = _parse_xml_root(raw_bytes)
    assets_map: dict[tuple[Optional[str], str], ParsedAsset] = {}
    findings: list[ParsedFinding] = []
    detected_techs: list[dict[str, Any]] = []

    for host in root.findall("./host"):
        ip_address: Optional[str] = None
        for addr in host.findall("./address"):
            if addr.get("addrtype") in ("ipv4", "ipv6", None):
                ip_address = _normalize_ip(addr.get("addr"))
                if ip_address:
                    break

        hostname_elem = host.find("./hostnames/hostname")
        hostname = (
            (hostname_elem.get("name") if hostname_elem is not None else None)
            or ip_address
            or "unknown-host"
        ).strip()

        os_match = host.find("./os/osmatch")
        os_name = os_match.get("name").strip() if os_match is not None and os_match.get("name") else None
        _register_asset(assets_map, hostname, ip_address, os_name)
        if os_name:
            os_tech = extract_tech_from_os_string(os_name, source="NMAP_VULNERS", evidence=f"Nmap OS match: {os_name}")
            if os_tech:
                detected_techs.append(os_tech)

        for port_elem in host.findall("./ports/port"):
            port = _safe_port(port_elem.get("portid"))
            protocol = (port_elem.get("protocol") or "tcp").lower()
            service_elem = port_elem.find("service")
            service_name = service_elem.get("name") if service_elem is not None else "service"
            if service_elem is not None:
                product = (service_elem.get("product") or "").strip()
                svc_version = (service_elem.get("version") or "").strip() or None
                extrainfo = (service_elem.get("extrainfo") or "").strip()
                tech_label = product or (service_name or "").strip()
                if tech_label and tech_label.lower() not in ("unknown", "tcpwrapped", "service"):
                    ev = (
                        f"Nmap -sV port {port}/{protocol}: {tech_label}"
                        + (f" {svc_version}" if svc_version else "")
                        + (f" ({extrainfo})" if extrainfo else "")
                    )
                    t_item = normalize_tech_item(
                        name=tech_label,
                        version=svc_version,
                        source="NMAP_VULNERS",
                        confidence="HIGH" if (product and svc_version) else "MEDIUM",
                        evidence=ev,
                    )
                    if t_item:
                        detected_techs.append(t_item)

            for script_elem in port_elem.findall("./script"):
                script_id = (script_elem.get("id") or "").lower()
                if "vuln" not in script_id:
                    continue
                for cve_id, cvss_score in _extract_nmap_vulners_from_script(script_elem):
                    findings.append(
                        ParsedFinding(
                            hostname=hostname,
                            ip_address=ip_address,
                            operating_system=os_name,
                            cve_id=cve_id,
                            title=f"{cve_id} detected on {service_name} ({port}/{protocol})",
                            description=(script_elem.get("output") or "").strip() or f"Nmap {script_id} detection",
                            cvss_base_score=cvss_score,
                            cvss_vector=None,
                            port=port,
                            protocol=protocol,
                        )
                    )

        # Also support host-level <hostscript><script id="...vuln...">
        for script_elem in host.findall("./hostscript/script"):
            script_id = (script_elem.get("id") or "").lower()
            if "vuln" not in script_id:
                continue
            for cve_id, cvss_score in _extract_nmap_vulners_from_script(script_elem):
                findings.append(
                    ParsedFinding(
                        hostname=hostname,
                        ip_address=ip_address,
                        operating_system=os_name,
                        cve_id=cve_id,
                        title=f"{cve_id} detected on host",
                        description=(script_elem.get("output") or "").strip() or f"Nmap {script_id} detection",
                        cvss_base_score=cvss_score,
                        cvss_vector=None,
                        port=0,
                        protocol="tcp",
                    )
                )

    return _deduplicate_result(assets_map, findings, detected_techs)


def parse_scan_report(scanner_type: ScannerType | str, raw_bytes: bytes) -> ParseResult:
    """Dispatch scan bytes to the appropriate XXE-safe parser."""
    normalized = ScannerType(scanner_type)
    if normalized == ScannerType.NESSUS:
        return parse_nessus(raw_bytes)
    if normalized == ScannerType.OPENVAS:
        return parse_openvas(raw_bytes)
    if normalized == ScannerType.TRIVY:
        return parse_trivy(raw_bytes)
    if normalized == ScannerType.NMAP_VULNERS:
        return parse_nmap_vulners(raw_bytes)
    if normalized == ScannerType.NUCLEI:
        from app.parsers.nuclei_parser import parse_nuclei

        return parse_nuclei(raw_bytes)
    if normalized == ScannerType.STRIX:
        from app.parsers.strix_parser import parse_strix

        return parse_strix(raw_bytes)
    raise ValueError(f"Unsupported scanner type: {scanner_type}")
