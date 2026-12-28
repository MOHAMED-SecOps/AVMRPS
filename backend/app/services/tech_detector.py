"""Technology stack detection, passive HTTP fingerprinting, and normalization for AVMRPS."""

from __future__ import annotations

import logging
import re
from typing import Any, Iterable, Optional

import httpx

from app.db.models import ScannerType
from app.services.active_scanner import validate_active_scan_target

logger = logging.getLogger(__name__)

CONFIDENCE_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Canonical display names and categories for well-known web/server/runtime technologies
KNOWN_TECH_META: dict[str, tuple[str, str]] = {
    "nginx": ("Nginx", "Web Server"),
    "apache": ("Apache httpd", "Web Server"),
    "apache httpd": ("Apache httpd", "Web Server"),
    "apache2": ("Apache httpd", "Web Server"),
    "httpd": ("Apache httpd", "Web Server"),
    "microsoft-iis": ("Microsoft IIS", "Web Server"),
    "iis": ("Microsoft IIS", "Web Server"),
    "caddy": ("Caddy", "Web Server"),
    "openresty": ("OpenResty", "Web Server"),
    "litespeed": ("LiteSpeed", "Web Server"),
    "gunicorn": ("Gunicorn", "Web Server"),
    "uvicorn": ("Uvicorn", "Web Server"),
    "werkzeug": ("Werkzeug", "Web Server"),
    "tomcat": ("Apache Tomcat", "Web Server"),
    "apache tomcat": ("Apache Tomcat", "Web Server"),
    "jetty": ("Eclipse Jetty", "Web Server"),
    "haproxy": ("HAProxy", "Proxy / WAF"),
    "envoy": ("Envoy", "Proxy / WAF"),
    "cloudflare": ("Cloudflare", "Proxy / WAF"),
    "laravel": ("Laravel", "Framework"),
    "laravel/framework": ("Laravel", "Framework"),
    "symfony": ("Symfony", "Framework"),
    "codeigniter": ("CodeIgniter", "Framework"),
    "flask": ("Flask", "Framework"),
    "django": ("Django", "Framework"),
    "fastapi": ("FastAPI", "Framework"),
    "express": ("Express", "Framework"),
    "next.js": ("Next.js", "Framework"),
    "nextjs": ("Next.js", "Framework"),
    "next": ("Next.js", "Framework"),
    "nuxt": ("Nuxt.js", "Framework"),
    "nuxt.js": ("Nuxt.js", "Framework"),
    "spring": ("Spring Framework", "Framework"),
    "spring-core": ("Spring Framework", "Framework"),
    "spring framework": ("Spring Framework", "Framework"),
    "ruby on rails": ("Ruby on Rails", "Framework"),
    "rails": ("Ruby on Rails", "Framework"),
    "asp.net": ("ASP.NET", "Framework"),
    "wordpress": ("WordPress", "CMS"),
    "drupal": ("Drupal", "CMS"),
    "joomla": ("Joomla", "CMS"),
    "react": ("React", "Frontend / JS"),
    "react-dom": ("React", "Frontend / JS"),
    "vue": ("Vue.js", "Frontend / JS"),
    "vue.js": ("Vue.js", "Frontend / JS"),
    "angular": ("Angular", "Frontend / JS"),
    "jquery": ("jQuery", "Frontend / JS"),
    "bootstrap": ("Bootstrap", "Frontend / JS"),
    "php": ("PHP", "Language / Runtime"),
    "python": ("Python", "Language / Runtime"),
    "python3": ("Python", "Language / Runtime"),
    "node": ("Node.js", "Language / Runtime"),
    "nodejs": ("Node.js", "Language / Runtime"),
    "node.js": ("Node.js", "Language / Runtime"),
    "java": ("Java", "Language / Runtime"),
    "openjdk": ("OpenJDK", "Language / Runtime"),
    "go": ("Go", "Language / Runtime"),
    "golang": ("Go", "Language / Runtime"),
    "ruby": ("Ruby", "Language / Runtime"),
    "openssl": ("OpenSSL", "TLS / Crypto"),
    "libssl": ("OpenSSL", "TLS / Crypto"),
    "libcrypto": ("OpenSSL", "TLS / Crypto"),
    "openssh": ("OpenSSH", "Service / Daemon"),
    "ssh": ("OpenSSH", "Service / Daemon"),
    "postgresql": ("PostgreSQL", "Database"),
    "postgres": ("PostgreSQL", "Database"),
    "mysql": ("MySQL", "Database"),
    "mariadb": ("MariaDB", "Database"),
    "redis": ("Redis", "Database"),
    "sqlite": ("SQLite", "Database"),
    "sqlite3": ("SQLite", "Database"),
    "mongodb": ("MongoDB", "Database"),
    "curl": ("cURL", "Library / Package"),
    "libcurl": ("cURL", "Library / Package"),
    "log4j": ("Apache Log4j2", "Library / Package"),
    "log4j-core": ("Apache Log4j2", "Library / Package"),
    "glibc": ("GNU libc", "OS / Base Image"),
    "musl": ("musl libc", "OS / Base Image"),
    "busybox": ("BusyBox", "OS / Base Image"),
    "alpine": ("Alpine Linux", "OS / Base Image"),
    "debian": ("Debian Linux", "OS / Base Image"),
    "ubuntu": ("Ubuntu Linux", "OS / Base Image"),
    "rhel": ("Red Hat Enterprise Linux", "OS / Base Image"),
    "centos": ("CentOS", "OS / Base Image"),
}

SERVER_TOKEN_RE = re.compile(r"([A-Za-z][A-Za-z0-9._-]{1,40})(?:/([0-9][0-9A-Za-z._-]{0,30}))?")
META_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{2,100})["']|<meta[^>]+content=["']([^"']{2,100})["'][^>]+name=["']generator["']""",
    re.IGNORECASE,
)
VERSION_TOKEN_RE = re.compile(r"\b(\d+(?:\.\d+){1,3}(?:[a-z]\d*|p\d+)?)\b", re.IGNORECASE)
NG_VERSION_RE = re.compile(r"""ng-version=["']([0-9][0-9A-Za-z._-]{0,24})["']""", re.IGNORECASE)
JQUERY_VER_RE = re.compile(r"jquery[-/.@v]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
BOOTSTRAP_VER_RE = re.compile(r"bootstrap[-/.@v]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
REACT_VER_RE = re.compile(r"react(?:-dom)?[-/.@v]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
VUE_VER_RE = re.compile(r"vue(?:\.runtime)?[-/.@v]?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)

IGNORED_SERVER_TOKENS = {
    "unix",
    "linux",
    "debian",
    "ubuntu",
    "win32",
    "win64",
    "dav",
    "svn",
    "mod_ssl",
    "mod_fcgid",
    "mod_wsgi",
    "mod_perl",
}


def canonicalize_tech_name_and_category(
    raw_name: str, fallback_category: str = "Technology"
) -> tuple[str, str]:
    cleaned = (raw_name or "").strip()
    lower = cleaned.lower()
    if lower in KNOWN_TECH_META:
        return KNOWN_TECH_META[lower]
    for key, meta in KNOWN_TECH_META.items():
        if len(key) >= 4 and (lower.startswith(f"{key} ") or lower.startswith(f"{key}-")):
            return meta
    return cleaned[:80], fallback_category


def normalize_tech_item(
    *,
    name: str,
    version: Optional[str] = None,
    category: Optional[str] = None,
    source: str = "HTTP_PROBE",
    confidence: str = "MEDIUM",
    evidence: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    raw_name = (name or "").strip()
    if not raw_name:
        return None
    canon_name, default_cat = canonicalize_tech_name_and_category(
        raw_name, fallback_category=category or "Technology"
    )
    clean_version = (version or "").strip() or None
    if clean_version:
        clean_version = clean_version.lstrip("vV")[:64] or None
    clean_conf = (confidence or "MEDIUM").strip().upper()
    if clean_conf not in CONFIDENCE_RANK:
        clean_conf = "MEDIUM"
    clean_source = (source or "HTTP_PROBE").strip().upper()[:32]
    clean_cat = (category or default_cat or "Technology").strip()[:64]
    clean_evidence = (evidence or "").strip()[:240] or None
    return {
        "name": canon_name,
        "version": clean_version,
        "category": clean_cat,
        "source": clean_source,
        "confidence": clean_conf,
        "evidence": clean_evidence,
    }


def merge_technologies(
    existing: Optional[Iterable[dict[str, Any]]],
    incoming: Optional[Iterable[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Deduplicate and merge technology fingerprints, preferring entries with versions and higher confidence."""
    merged: dict[str, dict[str, Any]] = {}

    for group in (existing or [], incoming or []):
        for raw in group:
            if not isinstance(raw, dict):
                continue
            item = normalize_tech_item(
                name=str(raw.get("name") or ""),
                version=raw.get("version"),
                category=raw.get("category"),
                source=str(raw.get("source") or "HTTP_PROBE"),
                confidence=str(raw.get("confidence") or "MEDIUM"),
                evidence=raw.get("evidence"),
            )
            if item is None:
                continue
            key = item["name"].lower()
            prev = merged.get(key)
            if prev is None:
                merged[key] = item
                continue

            # Prefer explicit version over missing version; prefer longer/more specific version
            prev_ver = prev.get("version") or ""
            new_ver = item.get("version") or ""
            best_ver = prev_ver or new_ver or None
            if prev_ver and new_ver and len(new_ver) > len(prev_ver):
                best_ver = new_ver

            prev_rank = CONFIDENCE_RANK.get(str(prev.get("confidence") or "LOW"), 1)
            new_rank = CONFIDENCE_RANK.get(str(item.get("confidence") or "LOW"), 1)
            best_conf = item["confidence"] if new_rank >= prev_rank else prev["confidence"]
            best_source = item["source"] if (new_ver and not prev_ver) or new_rank > prev_rank else prev["source"]
            best_cat = prev["category"] if prev["category"] != "Technology" else item["category"]

            ev_parts: list[str] = []
            for ev in (prev.get("evidence"), item.get("evidence")):
                if ev and ev not in ev_parts:
                    ev_parts.append(ev)
            best_ev = " | ".join(ev_parts)[:240] if ev_parts else None

            merged[key] = {
                "name": prev["name"],
                "version": best_ver,
                "category": best_cat,
                "source": best_source,
                "confidence": best_conf,
                "evidence": best_ev,
            }

    return sorted(
        merged.values(),
        key=lambda t: (
            t.get("category", "ZZZ"),
            t.get("name", "").lower(),
        ),
    )


def extract_tech_from_trivy_package(
    pkg_name: str,
    installed_version: Optional[str],
    ecosystem: Optional[str] = None,
    source: str = "TRIVY",
) -> Optional[dict[str, Any]]:
    """Capture high-signal server, framework, runtime, DB, and crypto packages from Trivy scans."""
    cleaned = (pkg_name or "").strip().lower()
    if not cleaned:
        return None
    # Strip Debian/Alpine version suffixes like php8.2-cli or python3.12
    base_key = cleaned
    if cleaned in KNOWN_TECH_META:
        base_key = cleaned
    else:
        for candidate in (
            "laravel/framework",
            "nginx",
            "apache2",
            "httpd",
            "openssl",
            "libssl",
            "openssh",
            "python3",
            "python",
            "php",
            "nodejs",
            "flask",
            "werkzeug",
            "django",
            "fastapi",
            "express",
            "react",
            "next",
            "vue",
            "angular",
            "redis",
            "postgresql",
            "mysql",
            "mariadb",
            "sqlite",
            "curl",
            "log4j",
            "spring-core",
            "tomcat",
            "haproxy",
            "busybox",
            "musl",
            "glibc",
        ):
            if cleaned == candidate or cleaned.startswith(f"{candidate}-") or cleaned.startswith(f"{candidate}_"):
                base_key = candidate
                break
        else:
            return None

    name, category = KNOWN_TECH_META[base_key]
    ver = (installed_version or "").strip() or None
    ev = f"Trivy package {pkg_name}" + (f" ({ecosystem})" if ecosystem else "")
    return normalize_tech_item(
        name=name,
        version=ver,
        category=category,
        source=source,
        confidence="HIGH" if ver else "MEDIUM",
        evidence=ev,
    )


def extract_tech_from_os_string(
    os_name: Optional[str],
    source: str = "TRIVY",
    evidence: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    if not os_name or not os_name.strip():
        return None
    cleaned = os_name.strip()
    parts = cleaned.split()
    first = parts[0].lower()
    ver_match = VERSION_TOKEN_RE.search(cleaned)
    version = ver_match.group(1) if ver_match else None
    if first in KNOWN_TECH_META:
        name, cat = KNOWN_TECH_META[first]
    else:
        name = cleaned[:60]
        cat = "OS / Base Image"
    return normalize_tech_item(
        name=name,
        version=version,
        category=cat,
        source=source,
        confidence="HIGH",
        evidence=evidence or f"OS fingerprint: {cleaned}",
    )


def fingerprint_http_response(
    headers: dict[str, str] | Iterable[tuple[str, str]],
    body: str = "",
    url: str = "",
    source: str = "HTTP_PROBE",
) -> list[dict[str, Any]]:
    """Extract technology names and versions from passive HTTP response headers, cookies, and HTML."""
    detected: list[dict[str, Any]] = []
    header_pairs: list[tuple[str, str]] = (
        list(headers.items()) if isinstance(headers, dict) else list(headers)
    )
    headers_lower: dict[str, list[str]] = {}
    for k, v in header_pairs:
        headers_lower.setdefault(k.strip().lower(), []).append(str(v).strip())

    def _add(name: str, version: Optional[str], category: Optional[str], conf: str, ev: str) -> None:
        item = normalize_tech_item(
            name=name,
            version=version,
            category=category,
            source=source,
            confidence=conf,
            evidence=ev,
        )
        if item:
            detected.append(item)

    # 1. Server header (e.g., "Werkzeug/3.1.3 Python/3.12.16", "nginx/1.24.0", "Apache/2.4.58 (Debian) OpenSSL/3.0.11")
    for server_val in headers_lower.get("server", []):
        for match in SERVER_TOKEN_RE.finditer(server_val):
            tok_name, tok_ver = match.group(1), match.group(2)
            if tok_name.lower() in IGNORED_SERVER_TOKENS:
                continue
            if tok_name.lower() in KNOWN_TECH_META or tok_ver:
                _add(tok_name, tok_ver, None, "HIGH", f"Server: {server_val}")
        if "werkzeug" in server_val.lower():
            _add("Flask", None, "Framework", "MEDIUM", f"Server header indicates Werkzeug/Flask ({server_val})")

    # 2. X-Powered-By / X-Generator / X-AspNet-Version headers
    for powered in headers_lower.get("x-powered-by", []):
        matched_any = False
        for match in SERVER_TOKEN_RE.finditer(powered):
            tok_name, tok_ver = match.group(1), match.group(2)
            if tok_name.lower() in KNOWN_TECH_META or tok_ver:
                _add(tok_name, tok_ver, None, "HIGH", f"X-Powered-By: {powered}")
                matched_any = True
        if not matched_any and powered:
            _add(powered, None, "Framework", "MEDIUM", f"X-Powered-By: {powered}")

    for aspnet_ver in headers_lower.get("x-aspnet-version", []):
        _add("ASP.NET", aspnet_ver, "Framework", "HIGH", f"X-AspNet-Version: {aspnet_ver}")

    for gen_hdr in headers_lower.get("x-generator", []):
        ver_m = VERSION_TOKEN_RE.search(gen_hdr)
        base = gen_hdr.split()[0]
        _add(base, ver_m.group(1) if ver_m else None, None, "HIGH", f"X-Generator: {gen_hdr}")

    if "cf-ray" in headers_lower:
        _add("Cloudflare", None, "Proxy / WAF", "HIGH", "CF-Ray response header")
    if "x-drupal-cache" in headers_lower or "x-drupal-dynamic-cache" in headers_lower:
        _add("Drupal", None, "CMS", "HIGH", "X-Drupal-Cache header")

    # 3. Set-Cookie framework & runtime signals
    all_cookies = "; ".join(headers_lower.get("set-cookie", []))
    cookies_low = all_cookies.lower()
    cookie_rules = [
        ("laravel_session", "Laravel", "Framework", "HIGH", "Set-Cookie: laravel_session"),
        ("xsrf-token", "Laravel", "Framework", "LOW", "Set-Cookie: XSRF-TOKEN"),
        ("phpsessid", "PHP", "Language / Runtime", "HIGH", "Set-Cookie: PHPSESSID"),
        ("jsessionid", "Java", "Language / Runtime", "MEDIUM", "Set-Cookie: JSESSIONID"),
        ("csrftoken", "Django", "Framework", "MEDIUM", "Set-Cookie: csrftoken"),
        ("connect.sid", "Express", "Framework", "HIGH", "Set-Cookie: connect.sid"),
        ("asp.net_sessionid", "ASP.NET", "Framework", "HIGH", "Set-Cookie: ASP.NET_SessionId"),
        ("ci_session", "CodeIgniter", "Framework", "HIGH", "Set-Cookie: ci_session"),
    ]
    for needle, tech_name, cat, conf, ev in cookie_rules:
        if needle in cookies_low:
            # Only treat XSRF-TOKEN as Laravel when laravel_session or PHP/Laravel hint is present
            if needle == "xsrf-token" and "laravel" not in cookies_low and "laravel" not in body.lower():
                continue
            _add(tech_name, None, cat, conf, ev)

    # 4. Passive HTML meta/script/body fingerprints
    if body:
        snippet = body[:100_000]
        snippet_low = snippet.lower()

        for m in META_GENERATOR_RE.finditer(snippet):
            gen_val = (m.group(1) or m.group(2) or "").strip()
            if gen_val:
                ver_m = VERSION_TOKEN_RE.search(gen_val)
                name_part = gen_val.split()[0]
                _add(
                    name_part,
                    ver_m.group(1) if ver_m else None,
                    None,
                    "HIGH",
                    f'<meta name="generator" content="{gen_val}">',
                )

        if "__next_data__" in snippet_low or "/_next/static/" in snippet_low:
            _add("Next.js", None, "Framework", "HIGH", "HTML contains __NEXT_DATA__ / _next/static")
        if "__nuxt__" in snippet_low or "/_nuxt/" in snippet_low:
            _add("Nuxt.js", None, "Framework", "HIGH", "HTML contains __NUXT__ / _nuxt")

        ng_m = NG_VERSION_RE.search(snippet)
        if ng_m:
            _add("Angular", ng_m.group(1), "Frontend / JS", "HIGH", f'ng-version="{ng_m.group(1)}"')

        if "data-reactroot" in snippet_low or "react-dom" in snippet_low or "__react_devtools" in snippet_low:
            r_ver = REACT_VER_RE.search(snippet)
            _add("React", r_ver.group(1) if r_ver else None, "Frontend / JS", "MEDIUM", "HTML/script React markers")

        if "__vue__" in snippet_low or "data-v-" in snippet_low or "vue.runtime" in snippet_low:
            v_ver = VUE_VER_RE.search(snippet)
            _add("Vue.js", v_ver.group(1) if v_ver else None, "Frontend / JS", "MEDIUM", "HTML/script Vue.js markers")

        jq_m = JQUERY_VER_RE.search(snippet)
        if jq_m:
            _add("jQuery", jq_m.group(1), "Frontend / JS", "MEDIUM", f"Script asset {jq_m.group(0)}")

        bs_m = BOOTSTRAP_VER_RE.search(snippet)
        if bs_m:
            _add("Bootstrap", bs_m.group(1), "Frontend / JS", "MEDIUM", f"Asset {bs_m.group(0)}")

        if "wp-content/" in snippet_low or "wp-includes/" in snippet_low:
            _add("WordPress", None, "CMS", "HIGH", "HTML references wp-content / wp-includes")

        if "laravel" in snippet_low and ("csrf-token" in snippet_low or "mix-manifest" in snippet_low or "ignition" in snippet_low):
            _add("Laravel", None, "Framework", "MEDIUM", "HTML Laravel CSRF/asset signature")

    return merge_technologies([], detected)


def fingerprint_http_target(
    url: str,
    source: str = "HTTP_PROBE",
    timeout: float = 5.0,
) -> list[dict[str, Any]]:
    """Perform a single safe, read-only passive HTTP GET against an authorized lab URL."""
    try:
        validated = validate_active_scan_target(ScannerType.NUCLEI, url)
    except ValueError:
        return []

    try:
        with httpx.Client(follow_redirects=True, verify=False, timeout=timeout) as client:
            resp = client.get(validated, headers={"User-Agent": "AVMRPS-TechFingerprinter/1.0"})
            header_pairs = list(resp.headers.multi_items())
            content_type = resp.headers.get("content-type", "").lower()
            body = resp.text[:100_000] if ("html" in content_type or "json" in content_type or "text" in content_type) else ""
            return fingerprint_http_response(header_pairs, body=body, url=str(resp.url), source=source)
    except Exception as exc:
        logger.debug("Passive HTTP tech fingerprint skipped for %s: %s", validated, exc)
        return []
