"""OpenVAS / Greenbone Vulnerability Management (GVM) GMP connector for AVMRPS."""

from __future__ import annotations

from contextlib import contextmanager
import logging
import time
import xml.etree.ElementTree as std_et
from pathlib import Path
from typing import Any, Callable, Optional

from app.core.cancellation import ScanCancelledError
from app.core.config import get_settings

logger = logging.getLogger(__name__)

OPENVAS_START_COMMAND = "docker compose -f docker-compose.openvas.yml up -d"

OPENVAS_SCAN_PROFILES: tuple[str, ...] = (
    "Full and fast",
    "Full and fast ultimate",
    "System Discovery",
    "Host Discovery",
    "Base",
)

# Canonical Greenbone Community Edition UUIDs (used as fallbacks if lookup by name is unavailable)
DEFAULT_FULL_AND_FAST_CONFIG_ID = "daba56c8-73ec-11df-a475-002264764cea"
DEFAULT_OPENVAS_SCANNER_ID = "08b69003-5fc2-4037-a479-93b440211c73"
DEFAULT_XML_REPORT_FORMAT_ID = "a994b278-1f62-11e1-96ac-406186ea4fc5"
DEFAULT_PORT_LIST_ID = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"  # All IANA assigned TCP


def _import_gvm():
    """Import python-gvm lazily so unit tests and lightweight installs degrade gracefully."""
    from gvm.connections import TLSConnection, UnixSocketConnection
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeTransform

    return UnixSocketConnection, TLSConnection, Gmp, EtreeTransform


@contextmanager
def _open_gmp_session(settings):
    """Open a GMP session with automatic version negotiation and latest-protocol fallback."""
    import gvm.protocols.gmp as gmp_mod
    from gvm.errors import GvmError

    _, _, Gmp, EtreeTransform = _import_gvm()
    connection = _build_gvm_connection(settings)
    try:
        with Gmp(connection=connection, transform=EtreeTransform()) as gmp:
            yield gmp
            return
    except GvmError as exc:
        if "unsupported version of GMP" not in str(exc):
            raise
        # Fall back to newest available GMPv22x class for forward minor-version compatibility
        candidates = sorted(
            [name for name in dir(gmp_mod) if name.startswith("GMPv22")],
            reverse=True,
        )
        if not candidates:
            raise
        fallback_cls = getattr(gmp_mod, candidates[0])
        logger.warning(
            "GMP auto-negotiation rejected remote version (%s); falling back to %s",
            exc,
            candidates[0],
        )
        fallback_conn = _build_gvm_connection(settings)
        with fallback_cls(connection=fallback_conn, transform=EtreeTransform()) as gmp:
            yield gmp


def _build_gvm_connection(settings):
    UnixSocketConnection, TLSConnection, _, _ = _import_gvm()
    host = (settings.OPENVAS_HOST or "").strip()
    if host:
        return TLSConnection(hostname=host, port=int(settings.OPENVAS_PORT), timeout=30)

    socket_path = Path(settings.OPENVAS_SOCKET_PATH)
    if not socket_path.exists():
        raise FileNotFoundError(f"gvmd Unix socket not found at {socket_path}")
    return UnixSocketConnection(path=str(socket_path), timeout=30)


def check_openvas_health() -> dict[str, Any]:
    """Check whether OpenVAS / gvmd is enabled, reachable, and has synced feeds."""
    settings = get_settings()
    if not settings.OPENVAS_ENABLED:
        return {
            "enabled": False,
            "reachable": False,
            "feeds_synced": False,
            "gvmd_version": None,
            "message": (
                f"OpenVAS service not reachable — start with `{OPENVAS_START_COMMAND}` "
                "and set OPENVAS_ENABLED=true in .env"
            ),
            "start_command": OPENVAS_START_COMMAND,
        }

    try:
        with _open_gmp_session(settings) as gmp:
            version_xml = gmp.get_version()
            gvmd_version = version_xml.findtext("version") if version_xml is not None else None

            feeds_synced = False
            sync_details: list[str] = []
            if settings.OPENVAS_USERNAME and settings.OPENVAS_PASSWORD:
                gmp.authenticate(settings.OPENVAS_USERNAME, settings.OPENVAS_PASSWORD)
                feeds_xml = gmp.get_feeds()
                if feeds_xml is not None:
                    feeds = feeds_xml.findall(".//feed")
                    if feeds:
                        all_ready = True
                        for feed in feeds:
                            feed_type = (feed.findtext("type") or "FEED").strip()
                            version = (feed.findtext("version") or "").strip()
                            currently_syncing = feed.find("currently_syncing") is not None
                            if currently_syncing:
                                all_ready = False
                                sync_details.append(f"{feed_type}: syncing")
                            elif not version:
                                all_ready = False
                                sync_details.append(f"{feed_type}: empty")
                        feeds_synced = all_ready

            if feeds_synced:
                msg = f"OpenVAS gvmd {gvmd_version or 'online'} reachable and feeds synced."
            elif not settings.OPENVAS_PASSWORD:
                msg = (
                    f"OpenVAS gvmd {gvmd_version or 'online'} reachable, "
                    "but OPENVAS_PASSWORD is not configured in .env."
                )
            elif sync_details:
                msg = f"OpenVAS gvmd reachable; feeds still syncing ({', '.join(sync_details)})."
            else:
                msg = f"OpenVAS gvmd {gvmd_version or 'online'} reachable; waiting for feed sync."

            return {
                "enabled": True,
                "reachable": True,
                "feeds_synced": feeds_synced,
                "gvmd_version": gvmd_version,
                "message": msg,
                "start_command": OPENVAS_START_COMMAND,
            }
    except Exception as exc:
        logger.debug("OpenVAS health check failed: %s", exc)
        return {
            "enabled": True,
            "reachable": False,
            "feeds_synced": False,
            "gvmd_version": None,
            "message": f"OpenVAS service not reachable — start with `{OPENVAS_START_COMMAND}`",
            "start_command": OPENVAS_START_COMMAND,
        }


def _find_by_name(xml_root, tag: str, desired_name: str, fallback_id: Optional[str] = None) -> str:
    desired_lower = desired_name.strip().lower()
    first_id: Optional[str] = None
    if xml_root is not None:
        for node in xml_root.findall(f".//{tag}"):
            node_id = node.get("id")
            if node_id and first_id is None:
                first_id = node_id
            name = (node.findtext("name") or "").strip().lower()
            if node_id and name == desired_lower:
                return node_id
    if fallback_id:
        return fallback_id
    if first_id:
        return first_id
    raise RuntimeError(f"Could not resolve OpenVAS {tag} '{desired_name}'")


def _serialize_xml_node(node) -> bytes:
    """Serialize either an lxml.etree._Element or stdlib ElementTree Element to UTF-8 XML bytes."""
    try:
        from lxml import etree as lxml_etree

        if isinstance(node, lxml_etree._Element):
            return lxml_etree.tostring(node, encoding="utf-8", xml_declaration=True)
    except Exception:
        pass
    return std_et.tostring(node, encoding="utf-8", xml_declaration=True)


def stop_openvas_task(task_id: str) -> bool:
    """Best-effort GMP stop_task call when an operator cancels a running OpenVAS scan."""
    cleaned_id = (task_id or "").strip()
    if not cleaned_id:
        return False
    settings = get_settings()
    if not settings.OPENVAS_ENABLED or not settings.OPENVAS_USERNAME or not settings.OPENVAS_PASSWORD:
        return False
    try:
        with _open_gmp_session(settings) as gmp:
            gmp.authenticate(settings.OPENVAS_USERNAME, settings.OPENVAS_PASSWORD)
            gmp.stop_task(cleaned_id)
            return True
    except Exception as exc:
        logger.warning("Could not stop OpenVAS task %s via GMP: %s", cleaned_id, exc)
        return False


def run_openvas_gmp_scan(
    target: str,
    scan_profile: str = "Full and fast",
    port_list_name: Optional[str] = None,
    ssh_credential_id: Optional[str] = None,
    smb_credential_id: Optional[str] = None,
    on_progress: Optional[Callable[[int, str], None]] = None,
    on_task_created: Optional[Callable[[str], None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    timeout_seconds: Optional[int] = None,
) -> bytes:
    """Execute a full OpenVAS scan via GMP and return the raw XML report bytes."""
    settings = get_settings()
    if not settings.OPENVAS_ENABLED:
        raise RuntimeError(
            f"OpenVAS integration is disabled (OPENVAS_ENABLED=false). "
            f"Start with `{OPENVAS_START_COMMAND}` and enable OPENVAS_ENABLED=true in .env."
        )
    if not settings.OPENVAS_USERNAME or not settings.OPENVAS_PASSWORD:
        raise RuntimeError(
            "OpenVAS credentials (OPENVAS_USERNAME / OPENVAS_PASSWORD) are not configured in .env."
        )

    effective_timeout = int(timeout_seconds or settings.OPENVAS_TIMEOUT_SECONDS)
    poll_interval = max(1, int(settings.OPENVAS_POLL_INTERVAL_SECONDS))
    profile_name = (scan_profile or "Full and fast").strip()

    with _open_gmp_session(settings) as gmp:
        auth_resp = gmp.authenticate(settings.OPENVAS_USERNAME, settings.OPENVAS_PASSWORD)
        if auth_resp is not None:
            status_code = str(auth_resp.get("status") or "200")
            if not status_code.startswith("2"):
                raise RuntimeError(
                    f"OpenVAS authentication failed: {auth_resp.get('status_text') or status_code}"
                )

        # 1. Resolve port list, scan config, scanner, and XML report format
        port_lists_xml = gmp.get_port_lists()
        port_list_id = _find_by_name(
            port_lists_xml,
            "port_list",
            port_list_name or "All IANA assigned TCP",
            fallback_id=DEFAULT_PORT_LIST_ID,
        )

        configs_xml = gmp.get_scan_configs()
        config_id = _find_by_name(
            configs_xml,
            "config",
            profile_name,
            fallback_id=DEFAULT_FULL_AND_FAST_CONFIG_ID,
        )

        scanners_xml = gmp.get_scanners()
        scanner_id = _find_by_name(
            scanners_xml,
            "scanner",
            "OpenVAS Default",
            fallback_id=DEFAULT_OPENVAS_SCANNER_ID,
        )

        formats_xml = gmp.get_report_formats()
        xml_format_id = _find_by_name(
            formats_xml,
            "report_format",
            "XML",
            fallback_id=DEFAULT_XML_REPORT_FORMAT_ID,
        )

        # 2. Reuse existing target or create a new target for this IP / hostname / CIDR
        target_name = f"avmrps-{target}"[:80]
        target_id: Optional[str] = None
        existing_targets = gmp.get_targets()
        if existing_targets is not None:
            for t_node in existing_targets.findall(".//target"):
                if (t_node.findtext("name") or "").strip() == target_name:
                    target_id = t_node.get("id")
                    break

        if not target_id:
            target_kwargs: dict[str, Any] = {
                "name": target_name,
                "hosts": [target],
                "port_list_id": port_list_id,
            }
            if ssh_credential_id:
                target_kwargs["ssh_credential_id"] = ssh_credential_id
            if smb_credential_id:
                target_kwargs["smb_credential_id"] = smb_credential_id

            created_target = gmp.create_target(**target_kwargs)
            target_id = created_target.get("id") if created_target is not None else None
            if not target_id:
                raise RuntimeError(
                    f"Failed to create OpenVAS target for {target}: "
                    f"{created_target.get('status_text') if created_target is not None else 'no response'}"
                )

        # 3. Create & start scan task
        task_name = f"AVMRPS {profile_name} - {target} ({int(time.time())})"[:80]
        created_task = gmp.create_task(
            name=task_name,
            config_id=config_id,
            target_id=target_id,
            scanner_id=scanner_id,
        )
        task_id = created_task.get("id") if created_task is not None else None
        if not task_id:
            raise RuntimeError(
                f"Failed to create OpenVAS task: "
                f"{created_task.get('status_text') if created_task is not None else 'no response'}"
            )
        if on_task_created:
            on_task_created(task_id)

        if is_cancelled and is_cancelled():
            raise ScanCancelledError("Scan cancelled by user")

        started = gmp.start_task(task_id)
        report_id = started.findtext("report_id") if started is not None else None

        # 4. Poll task progress until Done (checking cancellation every second)
        deadline = time.monotonic() + effective_timeout
        last_reported: tuple[int, str] = (-1, "")
        while True:
            if is_cancelled and is_cancelled():
                try:
                    gmp.stop_task(task_id)
                except Exception as exc:
                    logger.warning("gmp.stop_task(%s) failed during cancellation: %s", task_id, exc)
                raise ScanCancelledError("Scan cancelled by user")

            task_xml = gmp.get_task(task_id)
            task_node = task_xml.find("task") if task_xml is not None else None
            if task_node is None:
                task_node = task_xml

            status_text = (task_node.findtext("status") or "Unknown").strip() if task_node is not None else "Unknown"
            raw_progress = (task_node.findtext("progress") or "0").strip() if task_node is not None else "0"
            try:
                progress_pct = max(0, min(100, int(raw_progress)))
            except ValueError:
                progress_pct = 0

            if not report_id and task_node is not None:
                report_node = task_node.find(".//current_report/report") or task_node.find(".//last_report/report")
                if report_node is not None:
                    report_id = report_node.get("id")

            if on_progress and (progress_pct, status_text) != last_reported:
                on_progress(progress_pct, status_text)
                last_reported = (progress_pct, status_text)

            if status_text == "Done":
                break
            if status_text in {"Stopped", "Stop Requested", "Interrupted", "Delete Requested"}:
                if is_cancelled and is_cancelled():
                    raise ScanCancelledError("Scan cancelled by user")
                raise RuntimeError(f"OpenVAS scan task ended early with status '{status_text}'")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"OpenVAS scan timed out after {effective_timeout}s (last status: {status_text} {progress_pct}%)")

            sleep_until = min(deadline, time.monotonic() + poll_interval)
            while time.monotonic() < sleep_until:
                if is_cancelled and is_cancelled():
                    try:
                        gmp.stop_task(task_id)
                    except Exception:
                        pass
                    raise ScanCancelledError("Scan cancelled by user")
                time.sleep(min(1.0, max(0.1, sleep_until - time.monotonic())))

        if not report_id:
            raise RuntimeError("OpenVAS scan completed but no report ID was returned by gvmd")

        # 5. Fetch full XML report
        report_xml = gmp.get_report(
            report_id=report_id,
            report_format_id=xml_format_id,
            details=True,
            ignore_pagination=True,
        )
        if report_xml is None:
            raise RuntimeError("OpenVAS returned an empty XML report")

        inner_report = report_xml.find("report")
        export_node = inner_report if inner_report is not None else report_xml
        return _serialize_xml_node(export_node)
