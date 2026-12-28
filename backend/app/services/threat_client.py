import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import Vulnerability
from app.services.parser import ParsedFinding

logger = logging.getLogger(__name__)
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


class ThreatIntelligenceClient:
    """Enriches CVEs from NIST NVD 2.0, CISA KEV, and FIRST.org EPSS with graceful offline fallback."""

    def __init__(self, http_client: Optional[httpx.Client] = None) -> None:
        self.settings = get_settings()
        self._http_client = http_client
        self._kev_cache: Optional[set[str]] = None
        self._kev_cached_at: Optional[datetime] = None

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._http_client is not None:
            return self._http_client, False
        return httpx.Client(timeout=self.settings.THREAT_HTTP_TIMEOUT_SECONDS), True

    def fetch_cisa_kev_set(self) -> set[str]:
        now = datetime.now(timezone.utc)
        ttl = timedelta(hours=self.settings.THREAT_CACHE_TTL_HOURS)
        if self._kev_cache is not None and self._kev_cached_at and (now - self._kev_cached_at) < ttl:
            return self._kev_cache

        client, should_close = self._get_client()
        try:
            resp = client.get(self.settings.CISA_KEV_URL)
            resp.raise_for_status()
            data = resp.json()
            cves = {
                str(item.get("cveID", "")).strip().upper()
                for item in data.get("vulnerabilities", [])
                if item.get("cveID")
            }
            self._kev_cache = cves
            self._kev_cached_at = now
            return cves
        except Exception as exc:
            logger.warning("CISA KEV lookup unavailable, falling back safely: %s", exc)
            return self._kev_cache or set()
        finally:
            if should_close:
                client.close()

    def fetch_epss_scores(self, cve_ids: list[str]) -> dict[str, float]:
        real_cves = [c.upper() for c in cve_ids if CVE_ID_RE.match(c)]
        if not real_cves:
            return {}

        scores: dict[str, float] = {}
        client, should_close = self._get_client()
        try:
            for start in range(0, len(real_cves), 50):
                batch = real_cves[start : start + 50]
                try:
                    resp = client.get(
                        self.settings.EPSS_API_URL,
                        params={"cve": ",".join(batch)},
                    )
                    resp.raise_for_status()
                    payload = resp.json()
                    for entry in payload.get("data", []):
                        cve = str(entry.get("cve") or "").upper()
                        epss_raw = entry.get("epss")
                        if cve and epss_raw is not None:
                            scores[cve] = float(epss_raw)
                except Exception as exc:
                    logger.warning("FIRST EPSS batch lookup failed, continuing gracefully: %s", exc)
        finally:
            if should_close:
                client.close()
        return scores

    def fetch_nvd_cve(self, cve_id: str) -> Optional[dict[str, Any]]:
        if not CVE_ID_RE.match(cve_id):
            return None

        headers: dict[str, str] = {}
        if self.settings.NVD_API_KEY:
            headers["apiKey"] = self.settings.NVD_API_KEY

        client, should_close = self._get_client()
        try:
            resp = client.get(
                self.settings.NVD_API_URL,
                params={"cveId": cve_id.upper()},
                headers=headers,
            )
            resp.raise_for_status()
            payload = resp.json()
            vulns = payload.get("vulnerabilities") or []
            if not vulns:
                return None

            cve_obj = vulns[0].get("cve") or {}
            metrics = cve_obj.get("metrics") or {}
            cvss_score: Optional[float] = None
            cvss_vector: Optional[str] = None

            for metric_key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(metric_key)
                if isinstance(metric_list, list) and metric_list:
                    cvss_data = metric_list[0].get("cvssData") or {}
                    raw_score = cvss_data.get("baseScore")
                    if raw_score is not None:
                        cvss_score = float(raw_score)
                        cvss_vector = cvss_data.get("vectorString")
                        break

            descriptions = cve_obj.get("descriptions") or []
            eng_desc = next(
                (d.get("value") for d in descriptions if d.get("lang") == "en" and d.get("value")),
                None,
            )
            return {
                "cvss_base_score": cvss_score,
                "cvss_vector": cvss_vector,
                "description": eng_desc,
            }
        except Exception as exc:
            logger.warning("NIST NVD lookup failed for %s, falling back to scanner data: %s", cve_id, exc)
            return None
        finally:
            if should_close:
                client.close()

    def enrich_findings(
        self,
        db: Session,
        parsed_findings: list[ParsedFinding],
    ) -> dict[str, Vulnerability]:
        """Ensure every CVE in parsed_findings has a cached Vulnerability record in DB."""
        if not parsed_findings:
            return {}

        by_cve: dict[str, ParsedFinding] = {}
        for f in parsed_findings:
            cve = f.cve_id.upper()
            existing_pf = by_cve.get(cve)
            if existing_pf is None or (f.cvss_base_score or 0.0) > (existing_pf.cvss_base_score or 0.0):
                by_cve[cve] = f

        existing_rows = db.scalars(
            select(Vulnerability).where(Vulnerability.cve_id.in_(list(by_cve.keys())))
        ).all()
        vuln_map: dict[str, Vulnerability] = {v.cve_id: v for v in existing_rows}

        now = datetime.now(timezone.utc)
        ttl = timedelta(hours=self.settings.THREAT_CACHE_TTL_HOURS)
        stale_cves: list[str] = []

        for cve_id in by_cve:
            existing = vuln_map.get(cve_id)
            if existing is None:
                stale_cves.append(cve_id)
            else:
                cached_at = existing.cached_at
                if cached_at is None:
                    stale_cves.append(cve_id)
                else:
                    if cached_at.tzinfo is None:
                        cached_at = cached_at.replace(tzinfo=timezone.utc)
                    if (now - cached_at) >= ttl:
                        stale_cves.append(cve_id)

        real_stale = [c for c in stale_cves if CVE_ID_RE.match(c)]
        kev_set = self.fetch_cisa_kev_set() if real_stale else set()
        epss_map = self.fetch_epss_scores(real_stale) if real_stale else {}

        for cve_id in stale_cves:
            pf = by_cve[cve_id]
            nvd_data = self.fetch_nvd_cve(cve_id) if CVE_ID_RE.match(cve_id) else None

            fallback_score = pf.cvss_base_score if pf.cvss_base_score is not None else 0.0
            cvss_score = (
                nvd_data["cvss_base_score"]
                if nvd_data and nvd_data.get("cvss_base_score") is not None
                else fallback_score
            )
            cvss_vector = (
                nvd_data["cvss_vector"]
                if nvd_data and nvd_data.get("cvss_vector")
                else pf.cvss_vector
            )
            description = (
                nvd_data["description"]
                if nvd_data and nvd_data.get("description")
                else pf.description
            )
            in_kev = cve_id in kev_set
            epss_prob = epss_map.get(cve_id)

            vuln = vuln_map.get(cve_id)
            if vuln is None:
                vuln = Vulnerability(
                    cve_id=cve_id,
                    title=pf.title[:512],
                    description=description,
                    cvss_base_score=cvss_score,
                    cvss_vector=cvss_vector,
                    in_cisa_kev=in_kev,
                    epss_probability=epss_prob,
                    cached_at=now,
                )
                db.add(vuln)
                vuln_map[cve_id] = vuln
            else:
                if nvd_data and nvd_data.get("cvss_base_score") is not None:
                    vuln.cvss_base_score = nvd_data["cvss_base_score"]
                elif vuln.cvss_base_score == 0.0 and fallback_score > 0.0:
                    vuln.cvss_base_score = fallback_score
                if cvss_vector:
                    vuln.cvss_vector = cvss_vector
                if description and not vuln.description:
                    vuln.description = description
                if cve_id in kev_set:
                    vuln.in_cisa_kev = True
                if epss_prob is not None:
                    vuln.epss_probability = epss_prob
                vuln.cached_at = now

        db.flush()
        return vuln_map
