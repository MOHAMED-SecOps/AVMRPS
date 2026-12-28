import pytest

from app.db.models import ScannerType
from app.services.parser import parse_scan_report
from tests.conftest import FIXTURES_DIR


def test_parse_nessus_initial_and_clean_followup():
    raw = (FIXTURES_DIR / "nessus_initial.nessus").read_bytes()
    result = parse_scan_report(ScannerType.NESSUS, raw)

    assert len(result.scanned_assets) == 2
    assert len(result.findings) == 4
    cves = {f.cve_id for f in result.findings}
    assert cves == {"CVE-2024-3094", "CVE-2023-44487", "CVE-2024-6387", "CVE-2024-0985"}

    clean_raw = (FIXTURES_DIR / "nessus_followup_clean.nessus").read_bytes()
    clean_result = parse_scan_report(ScannerType.NESSUS, clean_raw)
    assert len(clean_result.scanned_assets) == 2
    assert clean_result.findings == []


def test_parse_openvas_initial_and_clean_followup():
    raw = (FIXTURES_DIR / "openvas_initial.xml").read_bytes()
    result = parse_scan_report(ScannerType.OPENVAS, raw)

    assert len(result.scanned_assets) == 1
    assert result.scanned_assets[0].ip_address == "10.10.2.15"
    assert len(result.findings) == 2
    assert {f.cve_id for f in result.findings} == {"CVE-2021-44228", "CVE-2022-22965"}

    clean_raw = (FIXTURES_DIR / "openvas_followup_clean.xml").read_bytes()
    clean_result = parse_scan_report(ScannerType.OPENVAS, clean_raw)
    assert len(clean_result.scanned_assets) == 1
    assert clean_result.scanned_assets[0].ip_address == "10.10.2.15"
    assert clean_result.findings == []


def test_parse_trivy_initial_and_clean_followup():
    raw = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    result = parse_scan_report(ScannerType.TRIVY, raw)

    assert len(result.scanned_assets) == 1
    asset = result.scanned_assets[0]
    assert asset.hostname == "ghcr.io/acme/checkout-api:1.4.0"
    assert asset.ip_address is None
    assert asset.operating_system == "alpine 3.19.1"
    assert len(result.findings) == 3

    clean_raw = (FIXTURES_DIR / "trivy_followup_clean.json").read_bytes()
    clean_result = parse_scan_report(ScannerType.TRIVY, clean_raw)
    assert len(clean_result.scanned_assets) == 1
    assert clean_result.findings == []


def test_parse_nmap_vulners():
    raw = (FIXTURES_DIR / "nmap_vulners_initial.xml").read_bytes()
    result = parse_scan_report(ScannerType.NMAP_VULNERS, raw)

    assert len(result.scanned_assets) == 1
    assert result.scanned_assets[0].hostname == "legacy-bastion.internal"
    assert result.scanned_assets[0].ip_address == "10.10.3.30"
    assert len(result.findings) == 2
    ports = {(f.cve_id, f.port, f.protocol) for f in result.findings}
    assert ports == {("CVE-2023-38408", 22, "tcp"), ("CVE-2021-41773", 8080, "tcp")}


def test_xxe_payload_is_blocked_by_defusedxml():
    xxe_payload = b"""<?xml version="1.0"?>
    <!DOCTYPE foo [
      <!ENTITY xxe SYSTEM "file:///etc/passwd">
    ]>
    <NessusClientData_v2>
      <Report name="evil">
        <ReportHost name="10.0.0.1">
          <ReportItem port="80" protocol="tcp" severity="3" pluginID="1" pluginName="&xxe;">
            <cve>CVE-2024-0001</cve>
          </ReportItem>
        </ReportHost>
      </Report>
    </NessusClientData_v2>
    """
    with pytest.raises(ValueError, match="Unsafe XML content rejected"):
        parse_scan_report(ScannerType.NESSUS, xxe_payload)


def test_parse_nuclei_jsonl_and_empty_clean():
    jsonl = "\n".join(
        [
            '{"template-id":"CVE-2023-44487","info":{"name":"HTTP/2 Rapid Reset","severity":"high","description":"HTTP/2 stream cancellation DoS.","classification":{"cve-id":["CVE-2023-44487"],"cwe-id":["CWE-400"],"cvss-score":7.5,"cvss-metrics":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},"matched-at":"http://127.0.0.1:8080/api/v1/health","ip":"127.0.0.1","request":"GET /api/v1/health HTTP/1.1\\r\\nHost: 127.0.0.1:8080","matcher-name":"http2-reset","extracted-results":["h2c-enabled"],"curl-command":"curl -X GET http://127.0.0.1:8080/api/v1/health"}',
            '{"template-id":"exposed-env","info":{"name":"Exposed DotEnv File","severity":"high","classification":{"cwe-id":"CWE-200"}},"matched-at":"http://lab-web.local/.env","parameter":"path"}',
        ]
    ).encode("utf-8")

    result = parse_scan_report(ScannerType.NUCLEI, jsonl)
    assert len(result.scanned_assets) == 2
    assert len(result.findings) == 2

    cve_finding = next(f for f in result.findings if f.cve_id == "CVE-2023-44487")
    assert cve_finding.hostname == "127.0.0.1"
    assert cve_finding.ip_address == "127.0.0.1"
    assert cve_finding.port == 8080
    assert cve_finding.protocol == "http"
    assert cve_finding.cwe_id == "CWE-400"
    assert cve_finding.cvss_base_score == 7.5
    assert cve_finding.endpoint_url == "http://127.0.0.1:8080/api/v1/health"
    assert cve_finding.http_method == "GET"
    assert cve_finding.confidence == "HIGH"
    assert cve_finding.evidence is not None
    assert "h2c-enabled" in cve_finding.evidence
    assert "curl -X GET" in cve_finding.evidence

    env_finding = next(f for f in result.findings if f.cve_id == "NUCLEI-EXPOSED-ENV")
    assert env_finding.cwe_id == "CWE-200"
    assert env_finding.parameter == "path"
    assert env_finding.confidence == "MEDIUM"

    clean_result = parse_scan_report(ScannerType.NUCLEI, b"")
    assert clean_result.scanned_assets == []
    assert clean_result.findings == []


def test_parse_strix_with_poc_confirmed():
    strix_payload = """{
      "target": "http://127.0.0.1:8080",
      "findings": [
        {
          "title": "SQL Injection in Login Endpoint",
          "severity": "critical",
          "cvss_score": 9.8,
          "cwe_id": "CWE-89",
          "endpoint": "http://127.0.0.1:8080/api/auth/login",
          "http_method": "POST",
          "parameter": "username",
          "description": "Unsanitized username parameter reaches SQL query.",
          "remediation": "Use parameterized SQL queries.",
          "poc": "POST /api/auth/login body={\\"username\\":\\"' OR 1=1--\\"} returned HTTP 200 admin token",
          "validated": true
        }
      ]
    }""".encode("utf-8")

    result = parse_scan_report(ScannerType.STRIX, strix_payload)
    assert len(result.scanned_assets) == 1
    assert result.scanned_assets[0].hostname == "127.0.0.1"
    assert len(result.findings) == 1

    finding = result.findings[0]
    assert finding.cve_id.startswith("STRIX-")
    assert finding.cvss_base_score == 9.8
    assert finding.cwe_id == "CWE-89"
    assert finding.endpoint_url == "http://127.0.0.1:8080/api/auth/login"
    assert finding.http_method == "POST"
    assert finding.parameter == "username"
    assert finding.confidence == "CONFIRMED"
    assert finding.evidence is not None
    assert "OR 1=1--" in finding.evidence
    assert "Remediation: Use parameterized SQL queries." in finding.description


def test_parse_strix_vulnerabilities_json_list_schema():
    strix_v1_list = """[
      {
        "id": "vuln-0001",
        "title": "SQL Injection on /search",
        "severity": "critical",
        "target": "http://lab-sqli-web:5000",
        "endpoint": "http://lab-sqli-web:5000/search?q=alice",
        "method": "GET",
        "cwe": "CWE-89",
        "cvss": 9.8,
        "description": "Unsanitized q parameter interpolated directly into SQLite query.",
        "impact": "Full database extraction.",
        "poc_description": "Payload ' UNION SELECT 1,username,password,4 FROM users-- dumped users.",
        "poc_script_code": "```python\\nimport requests\\nprint(requests.get('http://lab-sqli-web:5000/search?q=%27').status_code)\\n```",
        "remediation_steps": "Bind parameters via sqlite3 placeholders."
      }
    ]""".encode("utf-8")

    result = parse_scan_report(ScannerType.STRIX, strix_v1_list)
    assert len(result.scanned_assets) == 1
    assert result.scanned_assets[0].hostname == "lab-sqli-web"
    assert len(result.findings) == 1

    f = result.findings[0]
    assert f.cve_id == "STRIX-VULN-0001"
    assert f.cwe_id == "CWE-89"
    assert f.port == 5000
    assert f.protocol == "http"
    assert f.http_method == "GET"
    assert f.confidence == "CONFIRMED"
    assert "UNION SELECT" in f.evidence
    assert "PoC Script:" in f.evidence
    assert "Impact: Full database extraction." in f.description
    assert "Remediation: Bind parameters via sqlite3 placeholders." in f.description


def test_parse_openvas_extracts_solution_qod_tags_and_cwe():
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <report id="openvas-gmp-01">
      <results>
        <result id="res-10">
          <name>OpenSSH Outdated Server</name>
          <host>192.168.1.50<hostname>vm-app-01.local</hostname></host>
          <port>22/tcp</port>
          <qod><value>95</value></qod>
          <nvt oid="1.3.6.1.4.1.25623.1.0.109999">
            <name>OpenSSH Remote Vulnerability</name>
            <cvss_base>8.1</cvss_base>
            <tags>summary=OpenSSH version vulnerable to race condition.|impact=Remote code execution as root.|solution=Upgrade OpenSSH to 9.8p1 or later.|cvss_base_vector=CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H</tags>
            <refs>
              <ref type="cve" id="CVE-2024-6387"/>
              <ref type="cwe" id="CWE-362"/>
            </refs>
          </nvt>
          <description>Banner detected OpenSSH 9.2p1.</description>
        </result>
      </results>
    </report>
    """
    result = parse_scan_report(ScannerType.OPENVAS, xml_bytes)
    assert len(result.scanned_assets) == 1
    assert result.scanned_assets[0].ip_address == "192.168.1.50"
    assert len(result.findings) == 1

    f = result.findings[0]
    assert f.cve_id == "CVE-2024-6387"
    assert f.cwe_id == "CWE-362"
    assert f.port == 22
    assert f.protocol == "tcp"
    assert f.cvss_base_score == 8.1
    assert f.cvss_vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert f.confidence == "HIGH"
    assert f.evidence is not None and "QoD: 95%" in f.evidence
    assert "Impact: Remote code execution as root." in f.description
    assert "Remediation: Upgrade OpenSSH to 9.8p1 or later." in f.description


def test_http_tech_fingerprinter_detects_laravel_php_nginx_and_react():
    from app.services.tech_detector import fingerprint_http_response, merge_technologies

    headers = [
        ("Server", "nginx/1.24.0"),
        ("X-Powered-By", "PHP/8.2.15"),
        ("Set-Cookie", "laravel_session=eyJpdiI6IjEyMyJ9; Path=/; HttpOnly"),
        ("Set-Cookie", "PHPSESSID=abc123; Path=/"),
    ]
    body = """
    <html>
      <head>
        <meta name="generator" content="WordPress 6.5.2" />
        <script src="/static/react-dom-18.2.0.min.js"></script>
      </head>
      <body><div id="root" data-reactroot=""></div></body>
    </html>
    """
    techs = fingerprint_http_response(headers, body=body, url="http://127.0.0.1:8080", source="NUCLEI")
    by_name = {t["name"]: t for t in techs}
    assert by_name["Nginx"]["version"] == "1.24.0"
    assert by_name["Nginx"]["category"] == "Web Server"
    assert by_name["PHP"]["version"] == "8.2.15"
    assert by_name["PHP"]["category"] == "Language / Runtime"
    assert by_name["Laravel"]["category"] == "Framework"
    assert by_name["React"]["version"] == "18.2.0"
    assert by_name["WordPress"]["version"] == "6.5.2"

    # Merging enriches Laravel with a version from another source without duplicating
    merged = merge_technologies(
        techs,
        [
            {
                "name": "Laravel",
                "version": "10.1",
                "category": "Framework",
                "source": "TRIVY",
                "confidence": "HIGH",
                "evidence": "composer.lock",
            }
        ],
    )
    laravel_entries = [t for t in merged if t["name"] == "Laravel"]
    assert len(laravel_entries) == 1
    assert laravel_entries[0]["version"] == "10.1"


def test_parsers_extract_detected_technologies_across_engines():
    # 1. Nuclei info tech-detect populates detected_technologies without creating noisy vuln rows
    nuclei_jsonl = "\n".join(
        [
            '{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","severity":"info","tags":["tech","detect"]},"matcher-name":"nginx","extracted-results":["1.24.0"],"matched-at":"http://127.0.0.1:8080"}',
            '{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","severity":"info","tags":["tech"]},"matcher-name":"laravel","extracted-results":["10.1"],"matched-at":"http://127.0.0.1:8080"}',
        ]
    ).encode("utf-8")
    nuc_res = parse_scan_report(ScannerType.NUCLEI, nuclei_jsonl)
    assert nuc_res.findings == []
    nuc_techs = {t["name"]: t for t in nuc_res.detected_technologies}
    assert nuc_techs["Nginx"]["version"] == "1.24.0"
    assert nuc_techs["Laravel"]["version"] == "10.1"
    assert nuc_techs["Laravel"]["source"] == "NUCLEI"

    # 2. Nmap -sV XML captures product & version from <service>
    nmap_xml = (FIXTURES_DIR / "nmap_vulners_initial.xml").read_bytes()
    nmap_res = parse_scan_report(ScannerType.NMAP_VULNERS, nmap_xml)
    assert len(nmap_res.detected_technologies) >= 1
    assert any(t["source"] == "NMAP_VULNERS" for t in nmap_res.detected_technologies)

    # 3. Trivy JSON captures OS and high-signal packages
    trivy_json = (FIXTURES_DIR / "trivy_initial.json").read_bytes()
    trivy_res = parse_scan_report(ScannerType.TRIVY, trivy_json)
    trivy_names = {t["name"] for t in trivy_res.detected_technologies}
    assert "Alpine Linux" in trivy_names

    # 4. Strix JSON captures tech_stack metadata
    strix_json = """{
      "target": "http://lab-sqli-web:5000",
      "technologies": [{"name": "Flask", "version": "3.0.3", "category": "Framework"}],
      "findings": []
    }""".encode("utf-8")
    strix_res = parse_scan_report(ScannerType.STRIX, strix_json)
    assert any(t["name"] == "Flask" and t["version"] == "3.0.3" for t in strix_res.detected_technologies)
