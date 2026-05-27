# minioutscan/tasks/celery_app.py
"""Celery application configuration with Redis broker."""

from celery import Celery
from celery.schedules import crontab

from config import settings

celery_app = Celery(
    "minioutscan",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=[
        "tasks.scan_tasks",
        "tasks.pci_tasks",
        "tasks.sls_tasks",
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
    worker_prefetch_multiplier=1,

    # Celery Beat schedule for periodic tasks
    beat_schedule={
        "sls-daily-check": {
            "task": "tasks.sls_tasks.run_sls_task",
            "schedule": crontab(hour=3, minute=0),  # Every day at 03:00 UTC
        },
    },
)
