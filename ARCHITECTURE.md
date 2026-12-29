# AVMRPS — Project Explanation, Architecture Overview & Scaling Roadmap

> **Repository:** `C:\Users\Mohamed\.gemini\antigravity\scratch\vulnerability-management-system`  
> **Stack:** React 19 + TypeScript + Tailwind CSS · FastAPI + SQLAlchemy 2.0 + Alembic · Celery + Redis · PostgreSQL 16 · Trivy, Nmap Vulners, OpenVAS (Greenbone), Nuclei, Strix AI

---

## 1. Project Overview & Core Value

**AVMRPS (Automated Vulnerability Management and Risk Prioritization System)** is a self-hosted, full-stack vulnerability management and remediation control plane designed to run locally via Docker Compose with zero mandatory cloud dependencies.

### The Problem It Solves
Standalone scanners (Trivy, Nmap, OpenVAS, Nuclei, AI pentesters) each output raw findings in different schemas (`JSON`, `XML`, `JSONL`, `.nessus`) ranked purely by generic severity or static CVSS scores. Engineering teams drown in alert fatigue, duplicate alerts across rescans, untracked spreadsheets, and unverified "fixed" tickets.

### How AVMRPS Differs from Standalone Scanners
AVMRPS turns heterogeneous scan outputs into a **closed-loop remediation pipeline**:

`Asset Inventory → Active Scan / Upload → XXE-Safe Parse & Normalize → Threat Intel Enrichment (NVD / CISA KEV / EPSS) → Contextual Risk Scoring → Ticket & SLA Assignment → Scoped Collaboration → Rescan Auto-Verification → Executive PDF/CSV Reporting`

- **Contextual Risk Engine (`backend/app/services/risk_engine.py`):**
  - `Risk Score = CVSS Base Score × Asset Weight × Threat Multiplier`
  - `Asset Weight = 1.0 + (tier - 1) × 0.25` (Tier 1 `1.0×` → Tier 5 `2.0×`)
  - `Threat Multiplier = 1.5` when the CVE appears in **CISA KEV** or has **EPSS ≥ 0.70**, else `1.0`
  - Continuous priority bands & automated SLAs: **Critical (`≥ 15.0`, 48h)**, **High (`10.0–<15.0`, 14d)**, **Medium (`5.0–<10.0`, 30d)**, **Low (`< 5.0`, 90d)**.
  - Changing an asset's criticality tier automatically recalculates all non-remediated findings and SLA deadlines (`RISK_RECALCULATED` audit entry).
- **Idempotent Deduplication & Rescan Auto-Verification (`backend/app/services/verification.py`):**
  - Findings are uniquely keyed by `(asset_id, vuln_id, port, protocol)`.
  - Follow-up scans scoped to the same `(asset_id, scanner_type)` automatically close missing findings (`AUTO_REMEDIATED`, sets `resolved_at` and closes the ticket), preserve `ACCEPTED_RISK` exceptions, and reopen regressions (`REGRESSION_REOPENED`) if a patched CVE reappears.

### Implemented Platform Capabilities
| Area | Implementation |
| --- | --- |
| **Authentication & Sessions** | JWT Bearer tokens (`HS256`, `python-jose`, `bcrypt` via `passlib`), first-run Admin bootstrap (`GET /api/v1/auth/setup-status`), and active-user checks (`backend/app/core/security.py`). |
| **TOTP MFA (Microsoft Authenticator)** | RFC 6238 TOTP (`pyotp` + `qrcode[pil]`), QR + manual key setup, 8 single-use keyed-SHA-256 recovery codes, per-user `mfa_required` and global `enforce_mfa_for_admins` / `enforce_mfa_for_all` policies (`app_settings`), forced enrollment during login, and cross-Admin lockout recovery (`backend/app/core/mfa.py`, `backend/app/api/v1/users.py`). |
| **SMTP Password Reset** | Self-service `Forgot password?` flow (`/api/v1/auth/forgot-password` → `/reset-password?token=...`) storing only SHA-256 hashes in `password_reset_tokens` (30-min TTL, single-use, invalidates older tokens), plus Admin-triggered reset links and temporary passwords (`backend/app/api/v1/auth.py`, `frontend/src/components/ResetPasswordPage.tsx`). |
| **Access & Users + Developer Scoping** | Dedicated Admin-only **Access & Users** console (`frontend/src/components/AccessUsersView.tsx`) supporting 5 roles (`Admin`, `SecOps`, `Developer`, `DevOps_Lead`, `Auditor`). Server-side scoping (`backend/app/core/scoping.py`) strictly restricts `Developer` accounts across findings, KPIs, comments, and reports to assigned tickets (`remediation_tickets.assigned_user_id`) or explicit grants (`finding_access`), returning `403 Forbidden` on unauthorized IDs. |
| **Collaboration (`@mentions` & Attachments)** | Per-finding threaded comments (`vulnerability_comments`, `comment_attachments`) with Markdown toolbar, `@mention` user autocomplete (`/api/v1/users/mentionable`), validated file uploads (max 10 MB, extension allowlist), authenticated downloads, audit trail (`FINDING_COMMENT_ADDED`), and async Gmail SMTP notifications (`backend/app/api/v1/comments.py`, `frontend/src/components/FindingConversation.tsx`). |
| **6-Section Executive PDF & CSV Reports** | ReportLab PDF & CSV generator (`backend/app/services/report_generator.py`, `backend/app/api/reports.py`) with Executive Summary, Scope & Methodology, Prioritized Findings Table, Technical Detail & Tailored Remediation Cards (CWE/package-specific playbooks), Exceptions Log, and Verification & Closure Log — downloadable directly or emailed asynchronously via Celery (`POST /api/v1/reports/send`). |

---

## 2. Current System Architecture

```mermaid
flowchart LR
    User["Security / Dev User Browser"] -->|"HTTP :3000"| Nginx["avmrps_frontend\nNginx 1.27 + React 19 SPA"]

    Nginx -->|"/api/* proxy\n(Docker DNS 127.0.0.11)"| API["avmrps_backend\nFastAPI + Uvicorn :8000"]

    API -->|"SQLAlchemy 2.0\npsycopg2"| PG[("avmrps_db\nPostgreSQL 16\npgdata volume")]
    API -->|"Enqueue tasks"| Redis[("avmrps_redis\nRedis 7 :6379")]
    API -->|"Read/Write uploads\n& attachments"| VolUploads[("scan_uploads\n/data/uploads")]
    API -.->|"Health check\n/run/gvmd/gvmd.sock"| GvmdSock

    Redis -->|"Broker & Result Backend\n(1 default queue)"| Worker["avmrps_worker\nCelery Worker (-c 2)"]
    Worker -->|"Persist findings,\ntickets, audit logs"| PG
    Worker -->|"Write raw outputs\n& read reports"| VolUploads

    subgraph Scanners["5 Integrated Scanning Pipelines"]
        direction TB
        Trivy["1. Trivy CLI\n(Container / OCI SCA)\ntrivy_cache vol"]
        Nmap["2. Nmap + vulners.nse\n(Network / Services)"]
        Nuclei["3. Nuclei CLI\n(Web / API Templates)"]
        Strix["4. Strix AI Agent\n(/opt/strix-venv)\nstrix_runs vol + docker.sock"]
        OpenVAS["5. OpenVAS / Greenbone\n(docker-compose.openvas.yml)\ngvmd + ospd-openvas + openvasd + pg-gvm"]
    end

    Worker -->|"subprocess shell=False"| Trivy
    Worker -->|"subprocess shell=False"| Nmap
    Worker -->|"subprocess shell=False"| Nuclei
    Worker -->|"subprocess + /var/run/docker.sock"| Strix
    Worker -->|"python-gvm GMP\nUnixSocket / TLS"| GvmdSock[("avmrps_gvmd_socket\n/run/gvmd")]
    GvmdSock --> OpenVAS

    subgraph External["External Services (Graceful Fallback)"]
        Threat["NIST NVD 2.0\nCISA KEV JSON\nFIRST.org EPSS"]
        SMTP["Gmail SMTP\nSTARTTLS :587"]
        LLM["OpenRouter LLM API\n(BYOK for Strix)"]
    end

    Worker -->|"HTTPS enrichment\n(24h DB cache)"| Threat
    Worker -->|"smtplib STARTTLS"| SMTP
    Strix -->|"HTTPS tool-calling"| LLM
    Scanners -.->|"Lab target on avmrps_net"| Lab["avmrps_lab_sqli_web\nFlask+SQLite :8088 (127.0.0.1)"]
```

### Component Breakdown
- **Frontend (`frontend/`):**
  - Built with **React 19**, **TypeScript 5.7**, **Vite 6**, **Tailwind CSS 3.4**, **Lucide Icons**, and **Recharts**, served via Nginx (`frontend/nginx.conf`, dynamic resolver `127.0.0.11`, `client_max_body_size 55M`, `proxy_read_timeout 120s`).
  - **Dark Electric Blue** UI (`#0B0F19` canvas, `#111827` flat surfaces, `#172033` drawers/elevated cards, `#3B82F6` Electric Blue accents, `#1E293B` 1px borders).
  - Centralized API client (`frontend/src/services/api.ts`) using Axios with Bearer interceptor and `avmrps:unauthorized` logout event handling.
  - Views/Components: `Dashboard.tsx` (Overview + Scanner Freshness & Health), `AssetList.tsx`, `FindingsTable.tsx` (grouped collapsible triage + slide-over detail drawer), `FindingConversation.tsx`, `IngestionModal.tsx` (Run Scan & Upload Scan), `ReportsView.tsx`, `AccessUsersView.tsx`, `SecuritySettingsModal.tsx`, and `ResetPasswordPage.tsx`.
- **Backend API (`backend/app/`):**
  - **FastAPI** app (`main.py`) mounting 8 routers under `/api/v1` (`api/v1/router.py`): `auth`, `users`, `assets`, `scans`, `findings`, `comments`, `analytics`, and `reports`.
  - Strict Pydantic v2 schemas (`api/v1/schemas.py`), target allowlist validation (`services/active_scanner.py` — rejects shell metacharacters, public IPs, cloud metadata `169.254.169.254`, and CIDRs broader than `/24`), and RBAC dependencies (`require_roles`).
- **Async Worker & Queue (`backend/app/core/celery_app.py`, `backend/app/tasks/`):**
  - **Redis 7** acts as both Celery broker and result backend.
  - **Celery worker** (`-c 2`, `worker_prefetch_multiplier=1`) executes:
    - Ingestion & active scans (`ingestion_tasks.py`): `ingest_scan_task`, `run_active_scan_task`, `run_openvas_scan`.
    - Email & SLA tasks (`notification_tasks.py`): `send_remediation_email_task`, `send_critical_batch_email_task`, `send_report_email_task`, `send_comment_notification_email_task`, `send_password_reset_email_task`, `check_overdue_slas_task`.
- **Database (`backend/app/db/models.py`, Alembic `0001`–`0007`):**
  - **PostgreSQL 16** with UUID primary keys, native `INET` for IP addresses, and `JSONB` for audit state diffs, recovery codes, mentions, and app settings.
  - **12 tables:** `users`, `assets`, `vulnerabilities`, `scan_jobs`, `scan_findings`, `remediation_tickets`, `audit_logs`, `vulnerability_comments`, `comment_attachments`, `finding_access`, `app_settings`, `password_reset_tokens`.
- **5 Integrated Scanning Engines:**
  1. **Trivy (`SAFE`):** Installed in `backend/Dockerfile`, executes `trivy image --format json -o <path> <image>` using cached DB in `trivy_cache`.
  2. **Nmap Vulners (`SAFE`):** Installed with `vulners.nse`, executes `nmap -sV --script vulners -oX <path> <target>` on authorized RFC1918/loopback/local hosts.
  3. **OpenVAS / Greenbone (`INFRA`):** Opt-in stack (`docker-compose.openvas.yml`: `gvmd`, `ospd-openvas`, `openvasd`, `pg-gvm`, `redis-server`, feed containers) driven by `python-gvm` (`backend/app/scanners/openvas_scanner.py`) over `/run/gvmd/gvmd.sock` (or TLS fallback) with XML upload fallback.
  4. **Nuclei (`SAFE`):** Installed in `backend/Dockerfile`, executes curated fast web/API templates (`http/vulnerabilities`, `http/misconfiguration`, `http/exposures`, `http/default-logins`, `ssl`, `-etags dos,fuzz -ni -rl 100 -c 25 -jsonl`).
  5. **Strix (`ACTIVE` / Opt-In):** Installed in `/opt/strix-venv`, runs `strix -n --target <url>` using BYOK OpenRouter LLM credentials (`STRIX_LLM`, `LLM_API_KEY`) and spawns sandbox containers via mounted `/var/run/docker.sock` on `avmrps_net`.

---

## 3. End-to-End Data Flows

### Flow 1 — Scan Orchestration, Enrichment & Prioritization
1. **Trigger (UI → FastAPI):** An `Admin` or `SecOps` user submits **Run Scan** (`POST /api/v1/scans/run`) or **Upload Scan** (`POST /api/v1/scans/upload`). Pydantic's `ActiveScanRequest` runs `validate_active_scan_target()` (blocking injection, public IPs, and unauthorized `STRIX`/`ACTIVE` runs without `authorized=true`).
2. **Job Creation & Queueing:** FastAPI inserts a `ScanJob` (`status=QUEUED`), logs `ACTIVE_SCAN_AUTHORIZED` for active scans, and enqueues `run_active_scan_task`, `run_openvas_scan`, or `ingest_scan_task` in Redis (`202 Accepted`).
3. **Execution (Celery Worker):** Worker marks the job `RUNNING`, executes the CLI via `subprocess.run(..., shell=False)` or `python-gvm` GMP, and writes raw output to `/data/uploads/{job_id}.raw`.
4. **Parsing & Normalization (`parser.py`, `parsers/nuclei_parser.py`, `parsers/strix_parser.py`):** `process_scan_job()` marks the job `PROCESSING`, parses XML strictly via `defusedxml` (blocking XXE) or JSON/JSONL, applies optional `target_hostname` overrides, and auto-registers unknown assets at Tier 3.
5. **Threat Enrichment & Risk Scoring:** `ThreatIntelligenceClient` enriches CVEs against NVD 2.0, CISA KEV, and FIRST.org EPSS (cached 24h in `vulnerabilities`, graceful offline fallback). `compute_risk_score()` and `classify_priority()` compute contextual risk and SLA deadlines.
6. **Deduplication, Ticketing & Alerts:** Each `(asset_id, vuln_id, port, protocol)` is upserted in `scan_findings` with a 1:1 `remediation_tickets` record and `TICKET_CREATED` audit entry. `auto_verify_remediations()` closes resolved findings for that `(asset, scanner_type)`. Critical findings trigger consolidated Gmail SMTP alerts to `asset.owner_email`.
7. **Live UI Polling:** `IngestionModal.tsx` polls `GET /api/v1/scans/{job_id}` every 1.5s; on `COMPLETED`, it fetches `GET /api/v1/findings?scan_job_id=...` and displays the inline findings table + report prompt.

### Flow 2 — Authentication, TOTP MFA & Scoped Developer Access
1. **Password Check (`POST /api/v1/auth/login`):** Verifies `bcrypt` hash and `is_active`. Evaluates `is_mfa_effectively_required(user, global_policy)`.
   - If `mfa_enabled == True` → issues a 5-min `mfa_challenge` JWT (`mfa_required: true`) → client submits 6-digit TOTP or recovery code to `POST /api/v1/auth/login/mfa`.
   - If `mfa_enabled == False` and MFA is required (user flag or global Admin/All policy) → generates secret/QR, issues a 10-min `mfa_setup` JWT (`mfa_setup_required: true`) → client verifies first 6-digit code via `POST /api/v1/auth/login/mfa-setup/verify` and receives 8 recovery codes.
   - Otherwise → issues an 8-hour `access` JWT (`purpose="access"`).
2. **Request Authorization (`get_current_user`):** Rejects `mfa_challenge` / `mfa_setup` tokens on regular API routes and checks `user.is_active` on every request.
3. **Server-Side `Developer` Scoping (`backend/app/core/scoping.py`):**
   - `GET /api/v1/findings`, `/api/v1/analytics/*`, and `/api/v1/reports/*` intersect queries with `accessible_finding_ids_subquery(user.id)` (`RemediationTicket.assigned_user_id == user.id OR FindingAccess.user_id == user.id`).
   - Direct access to `/api/v1/findings/{id}`, comments, or attachments invokes `assert_finding_access()`, returning **`403 Forbidden`** if the finding is outside the developer's scope.

### Flow 3 — Remediation, Collaboration & Verified Closure
1. **Triage & Collaboration:** Clicking any row in **Vulnerabilities** opens the slide-over drawer (`FindingsTable.tsx`) with `Details`, `Evidence / PoC`, `Fix / Runbook`, and `Conversation (N)`.
2. **`@mention` & Attachments (`POST /api/v1/findings/{id}/comments`):** Saves Markdown body, `mentioned_user_ids`, and validated attachments under `/data/uploads/comments/`, writes `FINDING_COMMENT_ADDED` to `audit_logs`, and enqueues Gmail notifications to all `@mentioned` users plus the ticket assignee.
3. **Ticket Transition & Re-Scan:** Engineer moves status `OPEN` → `IN_PROGRESS` → `UNDER_VERIFICATION` (`PATCH /api/v1/findings/{id}`, logged to `audit_logs`), then triggers **Request Re-Scan** (pre-fills scanner, target, and `target_hostname`).
4. **Auto-Verification & Reporting:** When the rescan completes without the vulnerability, `auto_verify_remediations()` transitions the finding & ticket to `REMEDIATED`, sets `resolved_at`/`closed_at`, records `AUTO_REMEDIATED` with `verified_by_scan_job_id`, and populates **Section 6 (Verification & Closure Log)** in the 6-section PDF report (`GET /api/v1/reports/export` or `POST /api/v1/reports/send`).

---

## 4. Current Bottlenecks & Limitations

Grounded directly in the current configuration and codebase:

1. **Single Celery Queue & Low Concurrency (`docker-compose.yml`, `celery_app.py`):** All tasks share one default Redis queue with `-c 2`. Two concurrent long-running scans (OpenVAS up to `1800s` or Strix up to `900s`) starve fast interactive jobs like password reset emails, `@mention` notifications, and report emails.
2. **Celery Beat Scheduler Not Running:** `celery_app.py` defines `check-overdue-slas-every-15-minutes`, but `docker-compose.yml` does not run a `celery beat` container, so periodic overdue SLA alerts do not fire automatically.
3. **Synchronous Report Generation on Single-Process Dev Uvicorn:** `GET /api/v1/reports/export` builds ReportLab PDFs inline during the HTTP request while `avmrps_backend` runs single-process `uvicorn --reload`. Large reports (thousands of findings) can block API responses or hit Nginx's `120s` read timeout.
4. **Local Docker Named Volumes & Single-Host Storage:** `scan_uploads` (`/data/uploads`), comment attachments (`/data/uploads/comments`), `trivy_cache`, and `strix_runs` reside on local host volumes, preventing multi-host scaling and lacking automated retention/cleanup.
5. **High Disk & RAM Footprint for Local OpenVAS:** Greenbone's feed containers (`vulnerability-tests`, `scap-data`, `notus-data`, `pg-gvm`) unpack 100,000+ `.nasl` files (~6–10 GB disk, 4–8 GB RAM), which can exhaust laptop WSL2 VHDX space when co-located with the core stack.
6. **Single-Node Network Reachability:** Scanners execute from `avmrps_worker` on one Docker bridge (`avmrps_net`), so AVMRPS cannot scan isolated VPCs, private data-center VLANs, or air-gapped subnets without routing/VPN tunnels or distributed agents.
7. **Shared Unpooled Database & Auto-Migrations on Boot:** `build_engine()` uses default SQLAlchemy pooling (`5 + 10`) without PgBouncer, and `avmrps_backend` runs `alembic upgrade head` inside its startup command (race condition if scaling >1 backend replica).
8. **Docker Socket Exposure on Worker:** Mounting `/var/run/docker.sock` into `avmrps_worker` for Strix grants host-level container privileges to the same process that parses untrusted scan files.
9. **Coupled MFA Key & LocalStorage JWT:** `mfa.py` derives the Fernet key from `JWT_SECRET_KEY` (rotating JWT keys breaks all stored TOTP secrets), and the frontend stores JWTs in `localStorage` without refresh tokens or server-side revocation.

---

## 5. Scaling Roadmap (Single Host → Enterprise)

### Stage 1 — Small Team / Multi-User (Single Server Optimization)
*Target: 5–25 users, dedicated Linux VM (8 vCPU, 16–32 GB RAM, 100+ GB SSD).*
- **Split Celery Queues & Add Beat:** Route tasks across 3 queues (`notifications`, `scans_fast` for Trivy/Nuclei/Nmap/ingestion, `scans_heavy` for OpenVAS/Strix) with dedicated worker containers and add a `celery-beat` service so `check_overdue_slas_task` and nightly feed refreshes run reliably.
- **Production ASGI Server & Separate Migration Step:** Replace `uvicorn --reload` with `gunicorn -k uvicorn.workers.UvicornWorker -w 4` and run `alembic upgrade head` as a one-shot release/init command rather than inside each API container boot.
- **Object Storage (MinIO / S3):** Move raw scan uploads, comment attachments, and generated PDF reports out of `/data/uploads` into S3-compatible storage with lifecycle expiration rules and presigned downloads.
- **Async Large Report Exports:** Add a `POST /api/v1/reports/jobs` async export endpoint for large PDFs so heavy ReportLab builds run in Celery instead of blocking FastAPI workers.
- **TLS Reverse Proxy:** Place Caddy/Traefik/Nginx in front with Let's Encrypt/internal PKI TLS, set `FRONTEND_URL=https://avmrps.company.internal`, and remove host port bindings on PostgreSQL (`5432`) and Redis (`6379`).
- **Scheduled Feed Syncs:** Automate periodic Trivy DB, Nuclei templates, NVD/KEV/EPSS cache warming, and Greenbone feed sync timers during off-peak hours.

### Stage 2 — Medium Organization (Multi-Worker & High Availability)
*Target: 25–250 users, multi-VLAN/VPC infrastructure, HA SLAs.*
- **Managed / HA Data Tier:** Move to managed PostgreSQL (primary + read replica for analytics/reporting) behind **PgBouncer**, and HA Redis (Sentinel or Cluster) for broker + rate-limit + token-revocation state.
- **Distributed Remote Scanner Satellites (Network-Segmented Workers):** Deploy lightweight remote Celery workers (or pull-based scanner agents) inside each private VPC / DMZ / VLAN subscribed to zone-specific queues (e.g., `zone.prod-eu`, `zone.corp-lan`), returning signed scan artifacts over mTLS to the central control plane — eliminating firewall punch-throughs and keeping OpenVAS/Strix isolated from the core API.
- **Dedicated Greenbone Appliance:** Host OpenVAS (`gvmd` + `ospd-openvas`) on its own dedicated server/VM and connect `avmrps_worker` via `TLSConnection` (`OPENVAS_HOST` / `OPENVAS_PORT=9390`).
- **Observability Stack:** Export FastAPI/Celery metrics to **Prometheus + Grafana** (queue depth, scan duration, SLA breach rate, SMTP failures), emit structured JSON logs (Loki/ELK), and track exceptions in **Sentry**.

### Stage 3 — Enterprise Scale (Kubernetes & Multi-Tenant)
*Target: 250+ users, multiple business units/clients, strict compliance (SOC 2 / ISO 27001).*
- **Kubernetes + Helm + Autoscaling:** Package API, Beat, and queue-specific worker Deployments with **HPA** (CPU/request latency for API) and **KEDA** (scaling Celery workers from 0→N based on Redis queue depth).
- **Multi-Tenancy:** Introduce `organizations` / `workspaces` (`org_id` FK + PostgreSQL Row-Level Security policies) isolating assets, findings, scan jobs, SMTP/LLM configs, and audit trails per tenant.
- **Enterprise Identity (OIDC / SAML 2.0):** Integrate Okta / Microsoft Entra ID / Keycloak SSO with SCIM group-to-role mapping (`Admin`, `SecOps`, `Developer`, `Auditor`) alongside existing local MFA fallback.
- **Isolated Ephemeral Sandboxes for Strix:** Replace `/var/run/docker.sock` with rootless DinD, Kubernetes ephemeral Job pods, or Firecracker/gVisor microVMs with strict NetworkPolicies and LLM budget guardrails per tenant.
- **Secrets Management & Ecosystem Integrations:** Migrate `.env` secrets to **HashiCorp Vault** or cloud KMS (External Secrets Operator), and add bidirectional **CI/CD & ITSM integrations** (GitHub Actions / GitLab CI Trivy gates, Jira/ServiceNow ticket sync, Slack/Teams webhooks).

---

## 6. Security & Production Hardening Checklist

Complete these items before exposing AVMRPS beyond `localhost`:

1. **Enforce HTTPS/TLS Everywhere & Remove Dev Flags:** Terminate TLS 1.2/1.3 at the edge proxy with HSTS (`Strict-Transport-Security`), set `FRONTEND_URL` to `https://...`, disable `uvicorn --reload`, and remove public host port mappings (`5432`, `6379`, `8000`) so only the TLS proxy is reachable.
2. **Decouple & Rotate `MFA_ENCRYPTION_KEY` at Rest:** Update `backend/app/core/mfa.py` to encrypt `users.mfa_secret` using a dedicated `MFA_ENCRYPTION_KEY` (with `MultiFernet` for zero-downtime rotation) instead of deriving it from `JWT_SECRET_KEY`.
3. **Add Rate Limiting & Account Lockout on Auth Endpoints:** Protect `POST /api/v1/auth/login`, `/login/mfa`, `/login/mfa-setup/verify`, `/forgot-password`, and `/reset-password` with Redis-backed rate limiting (e.g., 5 req/min per IP+email) to stop credential stuffing, TOTP brute-force, and SMTP flooding.
4. **Move Session Tokens from `localStorage` to `HttpOnly` Cookies + Refresh/Revocation:** Switch JWT delivery to `HttpOnly; Secure; SameSite=Lax` cookies with short-lived access tokens (15 min), rotating refresh tokens, and a Redis JTI revocation list for immediate logout/disable enforcement.
5. **Tighten CORS & Security Headers:** Replace `allow_methods=["*"]` and `allow_headers=["*"]` in `backend/app/main.py` with explicit allowlists (`GET, POST, PATCH, PUT, DELETE`), restrict `CORS_ORIGINS` to your exact HTTPS domain, and add `CSP`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY` in `frontend/nginx.conf`.
6. **Eliminate `/var/run/docker.sock` & Run Containers Non-Root:** Isolate Strix onto a dedicated rootless runner or Kubernetes Job namespace, drop Linux capabilities on `backend`/`worker`, and run Python processes as a dedicated non-root UID.
7. **Scanner Egress & SSRF Controls:** Keep `ALLOWED_SCAN_CIDRS` / `ALLOWED_SCAN_HOSTS` tightly scoped, enforce outbound firewall/egress policies on scanner workers (allow only approved target subnets + NVD/KEV/EPSS/OpenRouter/SMTP), and resolve DNS before scanning to guard against DNS rebinding into metadata IPs (`169.254.169.254`).
8. **Secrets Hygiene, Backups & Retention:** Rotate all dev/test credentials (`POSTGRES_PASSWORD`, `JWT_SECRET_KEY`, `SMTP_PASSWORD`, `LLM_API_KEY`, `OPENVAS_PASSWORD`), disable or remove `lab-sqli-web` in production Compose overlays, enable automated encrypted `pg_dump` backups, and set retention cleanup for `/data/uploads` and `/data/strix_runs`.

---

## 7. Remote Scanner Satellite Deployment Guide (Zero-Inbound mTLS)

When scanning private data-center VLANs, isolated cloud VPCs, or DMZ segments, opening inbound firewall ports from the central AVMRPS control plane into sensitive production subnets creates unnecessary lateral-movement risk. Instead, deploy a lightweight, **zone-scoped `avmrps_worker` satellite** inside the remote network that initiates **outbound-only mTLS connections** to the central control plane and subscribes exclusively to a dedicated Celery queue (for example, `zone.prod-vpc`).

### Satellite Topology

```mermaid
flowchart LR
    subgraph Central["Central AVMRPS Control Plane"]
        UI["Frontend / FastAPI\nPOST /api/v1/scans/run"]
        Broker["Redis Broker (TLS + mTLS :6380)\nQueue: zone.prod-vpc"]
        PG[("PostgreSQL 16 (SSL verify-full)")]
        UI -->|"Dispatch task\nqueue='zone.prod-vpc'"| Broker
    end

    subgraph RemoteVPC["Isolated Private VLAN / Production VPC (Zero Inbound Ports)"]
        Sat["avmrps_worker_satellite\n-Q zone.prod-vpc -c 2\nTrivy · Nmap · Nuclei"]
        Srv1["Internal App Server\n10.42.10.15"]
        Srv2["Internal DB / API\n10.42.10.22"]
        Sat -->|"Local RFC1918 scan"| Srv1
        Sat -->|"Local RFC1918 scan"| Srv2
    end

    Sat -->|"Outbound-only mTLS :6380\n(BRPOP zone.prod-vpc)"| Broker
    Sat -->|"Outbound-only TLS :5432\n(or signed artifact upload)"| PG
```

### Key Security Properties
- **Zero Inbound Firewall Rules:** The satellite opens no listening ports in the remote VPC/VLAN; all control-plane traffic is initiated outbound over TLS 1.3 with mutual client-certificate authentication (`mTLS`).
- **Queue Isolation:** Each satellite consumes only its assigned zone queue (`-Q zone.prod-vpc`), preventing tasks targeted at other environments (`Lab`, `Staging`, `DMZ`) from reaching the production worker.
- **No Docker Socket Required:** Lightweight satellites run **Trivy**, **Nmap Vulners**, and **Nuclei** via `shell=False` subprocesses without mounting `/var/run/docker.sock`.
- **Least-Privilege Target Scope:** Set `ALLOWED_SCAN_CIDRS` on the satellite strictly to the local subnet(s) it is authorized to assess (e.g., `10.42.10.0/24`).

### Example `docker-compose.satellite.yml`

Deploy the following minimal Compose file on a hardened Linux host inside the remote VPC/VLAN (storing certificates in `/etc/avmrps/certs/` with `chmod 600` on private keys):

```yaml
services:
  avmrps_satellite_prod_vpc:
    image: avmrps-backend:latest
    container_name: avmrps_satellite_prod_vpc
    restart: unless-stopped
    read_only: false
    cap_drop:
      - ALL
    cap_add:
      - NET_RAW        # Optional: only needed for Nmap SYN/OS probes
    environment:
      # Outbound mTLS Redis broker (rediss:// with client cert & CA verification)
      REDIS_URL: "rediss://:${REDIS_PASSWORD}@broker.avmrps.internal:6380/0?ssl_cert_reqs=required&ssl_ca_certs=/certs/ca.crt&ssl_certfile=/certs/satellite.crt&ssl_keyfile=/certs/satellite.key"
      # Outbound TLS PostgreSQL connection (sslmode=verify-full)
      DATABASE_URL: "postgresql+psycopg2://${SAT_DB_USER}:${SAT_DB_PASSWORD}@db.avmrps.internal:5432/${POSTGRES_DB}?sslmode=verify-full&sslrootcert=/certs/ca.crt&sslcert=/certs/satellite.crt&sslkey=/certs/satellite.key"
      # Strict local subnet guardrail — blocks scanning outside this VPC
      ALLOWED_SCAN_CIDRS: "10.42.10.0/24"
      ACTIVE_SCAN_TIMEOUT_SECONDS: "300"
      CELERY_WORKER_MAX_TASKS_PER_CHILD: "50"
      STRIX_ENABLED: "false"
      OPENVAS_ENABLED: "false"
    command: >
      celery -A app.core.celery_app.celery_app worker
      --loglevel=info
      -Q zone.prod-vpc
      -n satellite-prod-vpc@%h
      -c 2
      --prefetch-multiplier=1
      --max-tasks-per-child=50
    volumes:
      - /etc/avmrps/certs:/certs:ro
      - satellite_trivy_cache:/root/.cache/trivy
      - satellite_tmp:/data/uploads

volumes:
  satellite_trivy_cache:
  satellite_tmp:
```

### Routing Scans to a Remote Zone Queue
1. **Register the Zone Queue:** Add the zone queue (e.g., `Queue("zone.prod-vpc", routing_key="zone.prod-vpc")`) to `celery_app.conf.task_queues` or pass `options={"queue": "zone.prod-vpc"}` via `run_active_scan_task.apply_async(..., queue="zone.prod-vpc")` when targeting assets tagged with `environment="Production"`.
2. **Enforce Egress Firewall Rules on the Satellite Subnet:**
   - **Allow Outbound TCP `6380`** → `broker.avmrps.internal` (Redis mTLS)
   - **Allow Outbound TCP `5432`** → `db.avmrps.internal` (PostgreSQL TLS, or HTTPS `443` if routing via an API ingestion proxy)
   - **Allow Outbound Local Scan Traffic** → `10.42.10.0/24` (authorized internal targets only)
   - **Deny Outbound Cloud Metadata** → `169.254.169.254/32`
3. **Certificate Rotation & Revocation:** Issue short-lived client certificates per satellite (`30–90 days`) from your internal PKI (step-ca / Vault PKI) so decommissioning a VPC satellite immediately revokes its broker and database access.

