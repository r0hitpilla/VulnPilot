"""
Celery worker — schedules the pipeline and handles webhook-triggered tasks.
Run with:  celery -A src.worker worker --beat -l info
"""
from celery import Celery
from celery.schedules import crontab
from src.config import settings

app = Celery("vuln_ai", broker=settings.REDIS_URL, backend=settings.REDIS_URL)

app.conf.beat_schedule = {
    "run-pipeline-every-5-min": {
        "task":     "src.worker.run_pipeline_task",
        "schedule": settings.POLL_INTERVAL_SECONDS,
    },
}


@app.task(name="src.worker.run_pipeline_task", bind=True, max_retries=3)
def run_pipeline_task(self, last_found_days: int = 1):
    from src.db import get_db
    from src.pipeline import run_pipeline
    import structlog
    log = structlog.get_logger()

    try:
        with next(get_db()) as db:
            summary = run_pipeline(db, last_found_days=last_found_days)
            log.info("worker.pipeline_done", **summary)
            return summary
    except Exception as exc:
        log.error("worker.pipeline_error", error=str(exc))
        raise self.retry(exc=exc, countdown=60)


@app.task(name="src.worker.process_webhook_finding")
def process_webhook_finding(raw_finding: dict):
    """Triggered immediately when Tenable sends a webhook event."""
    from src.db import get_db
    from src.pipeline import _process_finding
    summary: dict = {}
    with next(get_db()) as db:
        _process_finding(db, raw_finding, summary)
    return summary
