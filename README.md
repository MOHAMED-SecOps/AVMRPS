# Automated Vulnerability Management & Risk Prioritization System ( AVMRPS )

**AVMRPS** is a full-stack, self-hosted cybersecurity platform running locally via Docker Compose. It orchestrates five complementary vulnerability scanning engines, enriches CVEs with real-world threat intelligence (**NIST NVD 2.0**, **CISA KEV**, **FIRST.org EPSS**), scores contextual business risk, tracks remediation SLAs, and automatically verifies fixes on follow-up scans.

For a full technical deep dive, architecture diagrams, data flows, and production scaling roadmap, see **[ARCHITECTURE.md](ARCHITECTURE.md)**.

 <img width="2834" height="1800" alt="image" src="https://github.com/user-attachments/assets/c7fc0544-1bbb-450e-8531-7698c72ca495" />

---

## Integrated Scanning Engines

| Engine | Scope | Mode |
| --- | --- | --- |
| **Trivy** | Container images & OCI filesystems (OS/library CVEs + base image detection) | Active & Upload |
| **Nmap Vulners** | Network ports, service banners & NSE vulnerability scripts | Active & Upload |
| **OpenVAS (Greenbone CE)** | Deep server, VM & network infrastructure CVE scanning via `python-gvm` / GMP | Opt-In Active & XML Upload |
| **Nuclei** | Fast, safe-by-default HTTP/API templates & technology fingerprinting | Active & Upload |
| **Strix (Opt-In)** | Autonomous AI-assisted active web penetration testing (BYOK LLM) | Opt-In Authorized Active |

---

## Key Capabilities

- **Contextual Risk Scoring & SLAs:** `Risk Score = CVSS * Asset Weight (1.0x–2.0x) * Threat Multiplier (1.5x KEV or EPSS >= 0.70)` with automated 48h / 14d / 30d / 90d SLA deadlines.
- **Technology Stack Detection & Asset Drawer:** Automatically captures detected frameworks, runtimes, web servers, and OS versions per asset and scan, displayed in an interactive **Asset Detail Slide-Over Drawer**.
- **Active Scan Cancellation & Process Control:** Real-time `Stop Scan` control across all 5 engines (Redis cancellation flags, worker process-group termination, and OpenVAS GMP `stop_task`).
- **RBAC, Developer Scoping & TOTP MFA:** `Admin`, `SecOps`, `Developer`, and `Auditor` roles with finding-scoped developer authorization, **Microsoft Authenticator (TOTP)** enrollment/enforcement, and SMTP password reset flows.
- **Collaboration & 6-Section PDF Reports:** Per-finding `@mention` comment threads with file attachments, Gmail STARTTLS notifications, and executive/engineering PDF & CSV reports with finding-specific remediation playbooks.

---

## Quick Start

### 1. Core Stack (Trivy, Nmap Vulners, Nuclei, Strix Opt-In)
```bash
cp .env.example .env
# Edit .env to set strong POSTGRES_PASSWORD and JWT_SECRET_KEY (plus optional SMTP / NVD_API_KEY)
docker compose up -d --build
```
- **Web Dashboard:** `http://localhost:3000` (register the initial **Admin** account on first launch)
- **FastAPI Swagger UI:** `http://localhost:8000/docs`
- **Sample Scans:** Upload sample reports from `sample-scans/` or launch active scans against authorized local targets (`lab-sqli-web` is bundled on `127.0.0.1:8088` / `http://lab-sqli-web:5000` for safe local testing).

### 2. Optional: Enable OpenVAS (Greenbone Community Edition)
```bash
# In .env, set OPENVAS_ENABLED=true and OPENVAS_PASSWORD=<strong-password>
docker compose -f docker-compose.openvas.yml up -d
docker compose up -d backend worker
```
*(Initial Greenbone NVT/SCAP/CERT feed extraction and import takes ~10–20 minutes on first startup; check status in **Scans & Audit → Run Scan → OpenVAS** or `GET /api/v1/scans/openvas/health`.)*

---

## Development & CI

```bash
# Backend unit & integration tests
docker compose exec -T backend pytest -v

# Frontend typecheck & production build
cd frontend && npm ci && npx tsc -b && npx vite build

# Validate Docker Compose manifests
docker compose -f docker-compose.yml config -q
docker compose -f docker-compose.openvas.yml config -q
```

Continuous integration is defined in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`backend-test`, `frontend-build`, `compose-validate`, and `trivy-scan`).
