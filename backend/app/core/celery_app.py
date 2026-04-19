from celery import Celery
from celery.schedules import crontab
from app.config import settings

celery_app = Celery(
    "isecnet",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=["app.tasks.scan_tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="Asia/Kolkata",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    beat_schedule={
        "scheduled-scans-every-minute": {
            "task": "app.tasks.scan_tasks.run_scheduled_scans",
            "schedule": crontab(minute="*"),
        },
        "cert-expiry-check-daily": {
            "task": "app.tasks.scan_tasks.check_certificate_expiry",
            "schedule": crontab(hour=8, minute=0),
        },
    },
)
