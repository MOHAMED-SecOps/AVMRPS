import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

from app.core.config import get_settings
from app.db.models import ScannerType

TRIVY_IMAGE_RE = re.compile(
    r"^[a-zA-Z0-9][a-zA-Z0-9._/-]*(?::[a-zA-Z0-9._-]+)?(?:@sha256:[a-fA-F0-9]{64})?$"
)
HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
DISALLOWED_CHARS_RE = re.compile(r"[;&|`$()<>\\'\"\s]")
LOCAL_SUFFIXES = (".local", ".internal", ".lan", ".home.arpa", ".test")


def _parse_allowed_cidrs() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = get_settings().ALLOWED_SCAN_CIDRS
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw.split(","):
        cleaned = item.strip()
        if cleaned:
            nets.append(ipaddress.ip_network(cleaned, strict=False))
    return nets


def _parse_allowed_hosts() -> set[str]:
    raw = get_settings().ALLOWED_SCAN_HOSTS
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _is_authorized_network_target(target: str) -> bool:
    """Allow private/loopback lab IPs/CIDRs and local/allowlisted hostnames only."""
    allowed_cidrs = _parse_allowed_cidrs()

    if "/" in target:
        net = ipaddress.ip_network(target, strict=False)
        if net.version == 4 and net.prefixlen < 24:
            raise ValueError("IPv4 CIDR scans are restricted to /24 or smaller ranges")
        if net.version == 6 and net.prefixlen < 120:
            raise ValueError("IPv6 CIDR scans are restricted to /120 or smaller ranges")
        return (
            net.is_private
            or net.is_loopback
            or net.is_link_local
            or any(net.subnet_of(allowed) for allowed in allowed_cidrs if allowed.version == net.version)
        )

    try:
        ip_obj = ipaddress.ip_address(target)
        # Explicitly block cloud metadata link-local 169.254.169.254
        if str(ip_obj) == "169.254.169.254":
            return False
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or any(ip_obj in allowed for allowed in allowed_cidrs if allowed.version == ip_obj.version)
        )
    except ValueError:
        pass

    lowered = target.lower()
    if lowered == "localhost" or "." not in lowered:
        return True
    if lowered.endswith(LOCAL_SUFFIXES):
        return True
    return lowered in _parse_allowed_hosts()


def validate_active_scan_target(scanner_type: ScannerType | str, target: str) -> str:
    """Strictly validate active scan targets against shell/flag injection and unauthorized public hosts."""
    scanner = ScannerType(scanner_type)
    if scanner not in (
        ScannerType.TRIVY,
        ScannerType.NMAP_VULNERS,
        ScannerType.OPENVAS,
        ScannerType.NUCLEI,
        ScannerType.STRIX,
    ):
        raise ValueError(
            "Active scans only support TRIVY, NMAP_VULNERS, OPENVAS, NUCLEI, or STRIX"
        )

    cleaned = target.strip()
    if not cleaned or len(cleaned) > 512:
        raise ValueError("Target must be between 1 and 512 characters")
    if cleaned.startswith("-") or cleaned.startswith("/"):
        raise ValueError("Target cannot begin with '-' or '/'")
    if ".." in cleaned or DISALLOWED_CHARS_RE.search(cleaned):
        raise ValueError("Target contains disallowed characters")

    if scanner == ScannerType.TRIVY:
        if len(cleaned) > 255 or not TRIVY_IMAGE_RE.fullmatch(cleaned):
            raise ValueError("Invalid container image reference for Trivy")
        return cleaned

    if scanner in (ScannerType.NUCLEI, ScannerType.STRIX):
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Web/API scans require a valid http:// or https:// URL")
        if parsed.username or parsed.password:
            raise ValueError("Target URL must not contain embedded credentials")
        host = parsed.hostname
        if not HOSTNAME_RE.fullmatch(host):
            try:
                ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError("Invalid hostname or IP in target URL") from exc
        if not _is_authorized_network_target(host):
            raise ValueError(
                "Target URL host is outside authorized lab networks (RFC1918/loopback/local domains). "
                "Add explicit entries to ALLOWED_SCAN_CIDRS or ALLOWED_SCAN_HOSTS to permit."
            )
        return cleaned

    # NMAP_VULNERS & OPENVAS: normalize accidental URL/port input for OPENVAS, then validate lab allowlist
    if scanner == ScannerType.OPENVAS:
        if cleaned.lower().startswith(("http://", "https://")):
            parsed = urlparse(cleaned)
            if parsed.username or parsed.password:
                raise ValueError("Target must not contain embedded credentials")
            if not parsed.hostname:
                raise ValueError("Use a hostname, IP, or CIDR without http:// or :port")
            cleaned = parsed.hostname.strip()
        elif ":" in cleaned and "/" not in cleaned:
            # Strip trailing :port on host:port or ipv4:port (while leaving valid IPv6 addresses intact)
            try:
                ipaddress.ip_address(cleaned)
            except ValueError:
                host_part, port_part = cleaned.rsplit(":", 1)
                if port_part.isdigit() and host_part.strip():
                    cleaned = host_part.strip()

    try:
        if "/" in cleaned:
            ipaddress.ip_network(cleaned, strict=False)
        else:
            ipaddress.ip_address(cleaned)
    except ValueError:
        if not HOSTNAME_RE.fullmatch(cleaned):
            if scanner == ScannerType.OPENVAS:
                raise ValueError(
                    "Invalid OpenVAS target. Use a hostname, IP, or CIDR without http:// or :port"
                )
            raise ValueError("Invalid IP, CIDR, or hostname for Nmap scan")

    if not _is_authorized_network_target(cleaned):
        raise ValueError(
            "Target is outside authorized lab networks (RFC1918/loopback/local domains). "
            "Add explicit entries to ALLOWED_SCAN_CIDRS or ALLOWED_SCAN_HOSTS to permit."
        )
    return cleaned


def build_active_scan_command(
    scanner_type: ScannerType | str,
    target: str,
    output_path: Path,
) -> list[str]:
    """Construct shell=False subprocess argv list for supported active scanners."""
    scanner = ScannerType(scanner_type)
    validated_target = validate_active_scan_target(scanner, target)

    if scanner == ScannerType.TRIVY:
        return [
            "trivy",
            "image",
            "--format",
            "json",
            "-o",
            str(output_path),
            validated_target,
        ]
    if scanner == ScannerType.NMAP_VULNERS:
        return [
            "nmap",
            "-sV",
            "--script",
            "vulners",
            "-oX",
            str(output_path),
            validated_target,
        ]
    if scanner == ScannerType.NUCLEI:
        return [
            "nuclei",
            "-u",
            validated_target,
            "-t",
            "http/vulnerabilities",
            "-t",
            "http/misconfiguration",
            "-t",
            "http/exposures",
            "-t",
            "http/default-logins",
            "-t",
            "ssl",
            "-severity",
            "critical,high,medium,low",
            "-etags",
            "dos,fuzz",
            "-ni",
            "-duc",
            "-rl",
            "100",
            "-c",
            "25",
            "-timeout",
            "5",
            "-retries",
            "1",
            "-jsonl",
            "-o",
            str(output_path),
        ]
    if scanner == ScannerType.STRIX:
        return [
            "strix",
            "-n",
            "--target",
            validated_target,
        ]
    raise ValueError(f"Unsupported active scanner type: {scanner_type}")
