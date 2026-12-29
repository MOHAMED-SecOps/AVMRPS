from typing import Any, Optional

from celery import Celery
from celery.schedules import crontab
from kombu import Queue

from app.core.config import get_settings

settings = get_settings()

QUEUE_NOTIFICATIONS = "notifications"
QUEUE_SCANS_FAST = "scans_fast"
QUEUE_SCANS_HEAVY = "scans_heavy"

STATIC_TASK_QUEUE_MAP: dict[str, str] = {
    # notifications queue — SMTP emails, password resets, @mention alerts, SLA checks, exception expiry, webhooks
    "app.tasks.notification_tasks.send_remediation_email_task": QUEUE_NOTIFICATIONS,
    "app.tasks.notification_tasks.send_critical_batch_email_task": QUEUE_NOTIFICATIONS,
    "app.tasks.notification_tasks.send_comment_notification_email_task": QUEUE_NOTIFICATIONS,
    "app.tasks.notification_tasks.send_password_reset_email_task": QUEUE_NOTIFICATIONS,
    "app.tasks.notification_tasks.check_overdue_slas_task": QUEUE_NOTIFICATIONS,
    "app.tasks.notification_tasks.expire_risk_exceptions_task": QUEUE_NOTIFICATIONS,
    "app.tasks.notification_tasks.send_webhook_notification_task": QUEUE_NOTIFICATIONS,
    # scans_fast queue — Trivy, Nmap Vulners, Nuclei, XML/JSON uploads, async reports, scheduled discovery
    "app.tasks.ingestion_tasks.ingest_scan_task": QUEUE_SCANS_FAST,
    "app.tasks.ingestion_tasks.dispatch_due_scan_schedules_task": QUEUE_SCANS_FAST,
    "app.tasks.notification_tasks.send_report_email_task": QUEUE_SCANS_FAST,
    "app.tasks.notification_tasks.generate_pdf_report_task": QUEUE_SCANS_FAST,
    # scans_heavy queue — OpenVAS, Strix, active exploit validation
    "app.tasks.ingestion_tasks.run_openvas_scan": QUEUE_SCANS_HEAVY,
    "app.tasks.ingestion_tasks.validate_finding_with_strix_task": QUEUE_SCANS_HEAVY,
}

HEAVY_ACTIVE_SCANNERS = {"STRIX", "OPENVAS"}


def resolve_task_queue(
    name: str,
    args: tuple | list = (),
    kwargs: Optional[dict[str, Any]] = None,
) -> str:
    """Resolve the target Celery queue for any AVMRPS task."""
    if name in STATIC_TASK_QUEUE_MAP:
        return STATIC_TASK_QUEUE_MAP[name]
    if name == "app.tasks.ingestion_tasks.run_active_scan_task":
        scanner_type: Any = None
        if kwargs and "scanner_type" in kwargs:
            scanner_type = kwargs["scanner_type"]
        elif len(args) >= 2:
            scanner_type = args[1]
        if str(scanner_type or "").upper() in HEAVY_ACTIVE_SCANNERS:
            return QUEUE_SCANS_HEAVY
        return QUEUE_SCANS_FAST
    return QUEUE_SCANS_FAST


def route_task(
    name: str,
    args: tuple,
    kwargs: dict[str, Any],
    options: dict[str, Any],
    task: Any = None,
    **_kw: Any,
) -> dict[str, str]:
    """Celery task router assigning tasks across notifications, scans_fast, and scans_heavy."""
    if options and options.get("queue"):
        return {"queue": str(options["queue"])}
    return {"queue": resolve_task_queue(name, args=args or (), kwargs=kwargs or {})}


celery_app = Celery(
    "avmrps",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=[
        "app.tasks.ingestion_tasks",
        "app.tasks.notification_tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    task_default_queue=QUEUE_SCANS_FAST,
    task_queues=(
        Queue(QUEUE_NOTIFICATIONS, routing_key=QUEUE_NOTIFICATIONS),
        Queue(QUEUE_SCANS_FAST, routing_key=QUEUE_SCANS_FAST),
        Queue(QUEUE_SCANS_HEAVY, routing_key=QUEUE_SCANS_HEAVY),
    ),
    task_routes=(route_task,),
    broker_connection_retry_on_startup=True,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=max(1, int(settings.CELERY_WORKER_MAX_TASKS_PER_CHILD)),
    beat_schedule={
        "check-overdue-slas-every-15-minutes": {
            "task": "app.tasks.notification_tasks.check_overdue_slas_task",
            "schedule": crontab(minute="*/15"),
            "options": {"queue": QUEUE_NOTIFICATIONS},
        },
        "dispatch-due-scan-schedules-every-minute": {
            "task": "app.tasks.ingestion_tasks.dispatch_due_scan_schedules_task",
            "schedule": crontab(minute="*"),
            "options": {"queue": QUEUE_SCANS_FAST},
        },
        "expire-risk-exceptions-hourly": {
            "task": "app.tasks.notification_tasks.expire_risk_exceptions_task",
            "schedule": crontab(minute=0),
            "options": {"queue": QUEUE_NOTIFICATIONS},
        },
    },
)
