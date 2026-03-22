"""
Celery worker — three scheduled tasks:

  run_pipeline_task       — every POLL_INTERVAL_SECONDS
                            polls Tenable for new findings → phase 1

  poll_approvals_task     — every APPROVAL_POLL_SECONDS
                            checks all AWAITING_APPROVAL tickets in Jira

  run_testbed_task        — triggered immediately after phase 1
                            applies fix to testbed + verifies

  apply_to_production_task — triggered immediately after approval detected
                             applies fix to production
"""
from celery import Celery
from src.config import settings

app = Celery("vuln_ai", broker=settings.REDIS_URL, backend=settings.REDIS_URL)

app.conf.beat_schedule = {
    "poll-tenable": {
        "task":     "src.worker.run_pipeline_task",
        "schedule": settings.POLL_INTERVAL_SECONDS,
    },
    "poll-approvals": {
        "task":     "src.worker.poll_approvals_task",
        "schedule": settings.APPROVAL_POLL_SECONDS,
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
        raise self.retry(exc=exc, countdown=60)


@app.task(name="src.worker.poll_approvals_task", bind=True, max_retries=3)
def poll_approvals_task(self):
    from src.db import get_db
    from src.pipeline import poll_approvals
    import structlog
    log = structlog.get_logger()
    try:
        with next(get_db()) as db:
            summary = poll_approvals(db)
            log.info("worker.approvals_polled", **summary)
            return summary
    except Exception as exc:
        raise self.retry(exc=exc, countdown=30)


@app.task(name="src.worker.run_testbed_task", bind=True, max_retries=2)
def run_testbed_task(self, vuln_id: str):
    from src.db import get_db
    from src.pipeline import run_testbed_phase
    try:
        with next(get_db()) as db:
            run_testbed_phase(db, vuln_id)
    except Exception as exc:
        raise self.retry(exc=exc, countdown=60)


@app.task(name="src.worker.apply_to_production_task", bind=True, max_retries=2)
def apply_to_production_task(self, vuln_id: str):
    from src.db import get_db
    from src.pipeline import apply_to_production
    try:
        with next(get_db()) as db:
            apply_to_production(db, vuln_id)
    except Exception as exc:
        raise self.retry(exc=exc, countdown=60)


@app.task(name="src.worker.process_webhook_finding")
def process_webhook_finding(raw_finding: dict):
    from src.db import get_db
    from src.pipeline import _phase1_detect_and_ticket
    summary: dict = {}
    with next(get_db()) as db:
        _phase1_detect_and_ticket(db, raw_finding, summary)
    return summary
