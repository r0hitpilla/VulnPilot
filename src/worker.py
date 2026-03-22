"""
Celery worker — all scheduled and on-demand tasks.

Scheduled tasks (Celery Beat):
  run_pipeline_task            — every POLL_INTERVAL_SECONDS
                                 polls Tenable for new findings → phase 1

  poll_approvals_task          — every APPROVAL_POLL_SECONDS
                                 checks all AWAITING_APPROVAL tickets in Jira

  compliance_sync_task         — every COMPLIANCE_POLL_INTERVAL_SECONDS (if enabled)
                                 ingests compliance export from Tenable.io

  exception_expiry_task        — every EXCEPTION_EXPIRY_CHECK_INTERVAL_SECONDS
                                 marks expired RiskExceptions inactive and
                                 removes the corresponding Tenable rules

On-demand tasks (queued by pipeline):
  run_testbed_task             — triggered after phase 1
  apply_to_production_task     — triggered after approval detected
  process_webhook_finding      — triggered by /webhook/tenable endpoint
"""
from celery import Celery
from src.config import settings

app = Celery("vuln_ai", broker=settings.REDIS_URL, backend=settings.REDIS_URL)

# ── Beat schedule ─────────────────────────────────────────────────────────────

_beat: dict = {
    "poll-tenable": {
        "task":     "src.worker.run_pipeline_task",
        "schedule": settings.POLL_INTERVAL_SECONDS,
    },
    "poll-approvals": {
        "task":     "src.worker.poll_approvals_task",
        "schedule": settings.APPROVAL_POLL_SECONDS,
    },
    "exception-expiry": {
        "task":     "src.worker.exception_expiry_task",
        "schedule": settings.EXCEPTION_EXPIRY_CHECK_INTERVAL_SECONDS,
    },
}

if settings.COMPLIANCE_SYNC_ENABLED:
    _beat["compliance-sync"] = {
        "task":     "src.worker.compliance_sync_task",
        "schedule": settings.COMPLIANCE_POLL_INTERVAL_SECONDS,
    }

app.conf.beat_schedule = _beat


# ─────────────────────────────────────────────────────────────────────────────
# Existing tasks
# ─────────────────────────────────────────────────────────────────────────────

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


# ─────────────────────────────────────────────────────────────────────────────
# New tasks
# ─────────────────────────────────────────────────────────────────────────────

@app.task(name="src.worker.compliance_sync_task", bind=True, max_retries=3)
def compliance_sync_task(self):
    """
    Periodic task: ingest compliance export from Tenable.io.

    Uses the sync_states cursor to perform an incremental fetch so only
    checks updated since the last run are downloaded.
    """
    import structlog
    log = structlog.get_logger()

    if not settings.COMPLIANCE_SYNC_ENABLED:
        log.debug("worker.compliance_sync_disabled")
        return {"skipped": True}

    try:
        from src.db import get_db
        from src.tenable.client_io import TenableIOClient
        from src.compliance.ingestor import ComplianceIngestor
        from src.models.sync_state import SyncState

        io = TenableIOClient(
            access_key=settings.TENABLE_ACCESS_KEY,
            secret_key=settings.TENABLE_SECRET_KEY,
            base_url=settings.TENABLE_URL,
        )

        with next(get_db()) as db:
            # Read last compliance cursor
            state = (
                db.query(SyncState)
                .filter(SyncState.source == "tenable_io", SyncState.export_type == "compliance")
                .first()
            )
            since_epoch = state.last_cursor if state else None

            ingestor = ComplianceIngestor(io_client=io, db_session=db)
            findings = ingestor.ingest(since_epoch=since_epoch)

            # Update cursor to now
            import time
            now_ts = int(time.time())
            if not state:
                state = SyncState(source="tenable_io", export_type="compliance")
                db.add(state)
            from datetime import datetime
            state.last_cursor       = now_ts
            state.last_run_at       = datetime.utcnow()
            state.findings_exported = (state.findings_exported or 0) + len(findings)
            db.commit()

            log.info("worker.compliance_sync_done", count=len(findings))
            return {"ingested": len(findings)}

    except Exception as exc:
        raise self.retry(exc=exc, countdown=120)


@app.task(name="src.worker.exception_expiry_task", bind=True, max_retries=2)
def exception_expiry_task(self):
    """
    Periodic task: expire RiskException records that have passed their
    expires_at date and remove the corresponding Tenable rules.

    For Tenable.io: calls DELETE /v1/recast/rules/{id} (accept-risk
      was implemented as a recast-to-info rule).
    For Tenable.sc: the rule IDs are stored in tenable_rule_id but SC
      does not provide a DELETE endpoint for acceptRiskRule via public API,
      so we mark the record inactive and log a manual action required warning.
    """
    import structlog
    log = structlog.get_logger()

    try:
        from datetime import datetime
        from src.db import get_db
        from src.models.risk_exception import RiskException

        expired_count = 0
        error_count   = 0

        with next(get_db()) as db:
            now = datetime.utcnow()
            expired = (
                db.query(RiskException)
                .filter(
                    RiskException.is_active == True,   # noqa: E712
                    RiskException.expires_at <= now,
                    RiskException.expires_at != None,  # noqa: E711
                )
                .all()
            )

            if not expired:
                log.debug("worker.exception_expiry_none_expired")
                return {"expired": 0, "errors": 0}

            # Build clients only if we have expired records
            io_client = None
            if settings.TENABLE_ACCESS_KEY and settings.TENABLE_SECRET_KEY:
                from src.tenable.client_io import TenableIOClient
                io_client = TenableIOClient(
                    access_key=settings.TENABLE_ACCESS_KEY,
                    secret_key=settings.TENABLE_SECRET_KEY,
                    base_url=settings.TENABLE_URL,
                )

            for exc_record in expired:
                try:
                    _revoke_tenable_rule(exc_record, io_client, log)
                    exc_record.is_active = False
                    expired_count += 1
                except Exception as revoke_err:
                    log.error(
                        "worker.exception_expiry_revoke_error",
                        exception_id=exc_record.id,
                        error=str(revoke_err),
                    )
                    error_count += 1
                    # Still mark inactive — don't retry forever
                    exc_record.is_active = False

            db.commit()

        log.info(
            "worker.exception_expiry_done",
            expired=expired_count,
            errors=error_count,
        )
        return {"expired": expired_count, "errors": error_count}

    except Exception as exc:
        raise self.retry(exc=exc, countdown=300)


def _revoke_tenable_rule(exc_record, io_client, log) -> None:
    """
    Best-effort removal of the Tenable rule backing a RiskException.
    Logs appropriately but does not raise — callers handle error counting.
    """
    rule_id = exc_record.tenable_rule_id
    if not rule_id:
        log.debug(
            "worker.exception_no_rule_id",
            exception_id=exc_record.id,
            type=exc_record.exception_type,
        )
        return

    # Tenable.io: DELETE the recast rule
    if exc_record.asset_uuid and io_client:
        try:
            io_client._http.delete(f"{io_client.base}/v1/recast/rules/{rule_id}")
            log.info(
                "worker.tenable_rule_deleted",
                rule_id=rule_id,
                exception_id=exc_record.id,
            )
        except Exception as err:
            log.warning(
                "worker.tenable_rule_delete_failed",
                rule_id=rule_id,
                error=str(err),
            )
        return

    # Tenable.sc: no public DELETE endpoint — log manual action required
    log.warning(
        "worker.sc_rule_manual_removal_required",
        rule_id=rule_id,
        exception_id=exc_record.id,
        hint="Delete acceptRiskRule/recastRiskRule manually in SC UI or via SC REST API.",
    )
