"""
FastAPI application — all REST endpoints for the vuln-ai-remediation platform.

Endpoints:
  GET  /health
  GET  /vulnerabilities               — list vulnerabilities (filtered)
  GET  /vulnerabilities/{id}          — single vulnerability detail
  POST /vulnerabilities/{id}/apply    — manually trigger fix
  POST /vulnerabilities/{id}/accept-risk     — create accept-risk exception
  POST /vulnerabilities/{id}/recast-severity — recast severity in Tenable

  GET  /compliance                    — list compliance findings
  GET  /compliance/summary            — counts by status per audit file

  GET  /assets                        — list assets with ACR/exposure scores
  GET  /assets/{id}/vulnerabilities   — all vulns for an asset

  GET  /dashboard                     — aggregate stats

  POST /webhook/tenable               — receive Tenable alert payloads
"""
from __future__ import annotations

from datetime import datetime

from fastapi import FastAPI, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from src.db import get_db, init_db
from src.models.vulnerability import Vulnerability, TicketState
from src.models.asset import Asset
from src.models.risk_exception import RiskException
from src.worker import process_webhook_finding
from src.config import settings
import structlog

log = structlog.get_logger()
app = FastAPI(title="Vuln AI Remediation", version="2.0.0")


# ── Startup ───────────────────────────────────────────────────────────────────

@app.on_event("startup")
def startup():
    init_db()


# ── Request schemas ───────────────────────────────────────────────────────────

class AcceptRiskRequest(BaseModel):
    rationale:    str
    expires_days: int = 365


class RecastSeverityRequest(BaseModel):
    new_severity: str
    rationale:    str


# ── HEALTH ────────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "version": "2.0.0"}


# ── TENABLE WEBHOOK ───────────────────────────────────────────────────────────

@app.post("/webhook/tenable")
async def tenable_webhook(request: Request):
    """
    Configure this URL in Tenable.io:
      Settings → Notifications → Webhooks → Add Webhook → URL = https://yourhost/webhook/tenable
    Tenable sends a JSON payload for each new/changed finding.
    """
    payload = await request.json()
    findings = payload.get("vulnerabilities") or [payload]
    for f in findings:
        process_webhook_finding.delay(f)
    log.info("webhook.received", count=len(findings))
    return {"accepted": len(findings)}


# ── VULNERABILITIES ───────────────────────────────────────────────────────────

@app.get("/vulnerabilities")
def list_vulnerabilities(
    state:    str | None = None,
    severity: str | None = None,
    asset_id: str | None = None,
    db: Session = Depends(get_db),
):
    """List all tracked vulnerabilities with optional filters."""
    q = db.query(Vulnerability)
    if state:
        q = q.filter(Vulnerability.state == state)
    if severity:
        q = q.filter(Vulnerability.severity == severity)
    if asset_id:
        q = q.filter(Vulnerability.asset_id == asset_id)
    vulns = q.order_by(Vulnerability.created_at.desc()).limit(500).all()
    return {"vulnerabilities": [_serialize_vuln(v) for v in vulns]}


@app.get("/vulnerabilities/{vuln_id}")
def get_vulnerability(vuln_id: str, db: Session = Depends(get_db)):
    """Return full detail for a single tracked vulnerability."""
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _serialize_vuln(vuln, full=True)


@app.post("/vulnerabilities/{vuln_id}/apply")
def manual_apply(vuln_id: str, db: Session = Depends(get_db)):
    """
    Manually trigger the automated fix for a vulnerability in FIX_READY or
    FAILED state (useful when REMEDIATION_MODE=suggest is configured).
    """
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    if vuln.state not in (TicketState.FIX_READY, TicketState.FAILED):
        raise HTTPException(
            status_code=400,
            detail=f"Cannot apply fix in state: {vuln.state}",
        )
    if not vuln.ai_analysis:
        raise HTTPException(
            status_code=400,
            detail="No AI analysis available for this vulnerability",
        )

    finding = {
        "asset_ip":       vuln.asset_ip,
        "asset_hostname": vuln.asset_hostname,
        "asset_os":       vuln.asset_os,
        "cve_ids":        vuln.cve_ids,
        "asset_tags":     vuln.asset_tags,
    }

    from src.pipeline import _apply_fix
    _apply_fix(db, vuln, finding, vuln.ai_analysis)
    return {"status": vuln.state, "jira_ticket": vuln.jira_ticket_url}


@app.post("/vulnerabilities/{vuln_id}/accept-risk")
def accept_risk(
    vuln_id: str,
    body: AcceptRiskRequest,
    db: Session = Depends(get_db),
):
    """
    Create an accept-risk rule in Tenable for this vulnerability.
    Records the exception in risk_exceptions table.
    Requires the vulnerability to exist in any non-WONT_FIX state.
    """
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    # Build a minimal NormalizedFinding for ExceptionManager
    from src.tenable.normalizer import NormalizedFinding
    finding = _vuln_to_normalized_finding(vuln)

    try:
        manager = _build_exception_manager()
        result = manager.accept_risk(
            finding=finding,
            rationale=body.rationale,
            expires_days=body.expires_days,
        )
    except Exception as exc:
        log.error("api.accept_risk_failed", vuln_id=vuln_id, error=str(exc))
        raise HTTPException(status_code=500, detail=str(exc))

    # Persist the exception record
    from datetime import timedelta
    exc_record = RiskException(
        plugin_id         = vuln.plugin_id,
        asset_uuid        = vuln.asset_id or "",
        exception_type    = "accept_risk",
        original_severity = vuln.severity,
        new_severity      = "info",
        rationale         = body.rationale,
        approved_by       = "api",
        jira_ticket_key   = vuln.jira_ticket_id or "",
        tenable_rule_id   = str(result.get("id") or ""),
        expires_at        = datetime.utcnow() + timedelta(days=body.expires_days),
        is_active         = True,
    )
    db.add(exc_record)

    vuln.state = TicketState.WONT_FIX
    db.commit()

    log.info(
        "api.accept_risk_ok",
        vuln_id=vuln_id,
        rule_id=result.get("id"),
        expires_days=body.expires_days,
    )
    return {
        "exception_id": exc_record.id,
        "tenable_rule":  result,
        "state":         vuln.state,
    }


@app.post("/vulnerabilities/{vuln_id}/recast-severity")
def recast_severity(
    vuln_id: str,
    body: RecastSeverityRequest,
    db: Session = Depends(get_db),
):
    """
    Override the Tenable severity of a vulnerability finding.
    Records the recast in risk_exceptions table.
    """
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    finding = _vuln_to_normalized_finding(vuln)

    try:
        manager = _build_exception_manager()
        result = manager.recast_severity(
            finding=finding,
            new_severity=body.new_severity,
            rationale=body.rationale,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        log.error("api.recast_severity_failed", vuln_id=vuln_id, error=str(exc))
        raise HTTPException(status_code=500, detail=str(exc))

    exc_record = RiskException(
        plugin_id         = vuln.plugin_id,
        asset_uuid        = vuln.asset_id or "",
        exception_type    = "recast_severity",
        original_severity = vuln.severity,
        new_severity      = body.new_severity,
        rationale         = body.rationale,
        approved_by       = "api",
        jira_ticket_key   = vuln.jira_ticket_id or "",
        tenable_rule_id   = str(result.get("id") or ""),
        is_active         = True,
    )
    db.add(exc_record)
    db.commit()

    log.info(
        "api.recast_severity_ok",
        vuln_id=vuln_id,
        new_severity=body.new_severity,
    )
    return {
        "exception_id": exc_record.id,
        "tenable_rule":  result,
    }


# ── COMPLIANCE ────────────────────────────────────────────────────────────────

@app.get("/compliance")
def list_compliance(
    asset_id:   str | None = None,
    status:     str | None = None,
    audit_file: str | None = None,
    db: Session = Depends(get_db),
):
    """
    List compliance findings.

    Query params:
      asset_id   — filter by Tenable asset UUID
      status     — FAILED | PASSED | WARNING (default: FAILED)
      audit_file — filter by audit file name (e.g. "CIS_Ubuntu_22.04_Benchmark_v1.0.0.audit")
    """
    from src.compliance.ingestor import ComplianceFindingModel

    q = db.query(ComplianceFindingModel).filter(
        ComplianceFindingModel.is_active == True  # noqa: E712
    )
    if asset_id:
        q = q.filter(ComplianceFindingModel.asset_id == asset_id)
    if audit_file:
        q = q.filter(ComplianceFindingModel.audit_file == audit_file)

    effective_status = status or ("FAILED" if not asset_id else None)
    if effective_status:
        q = q.filter(ComplianceFindingModel.status == effective_status.upper())

    records = q.order_by(ComplianceFindingModel.last_failed.desc()).limit(500).all()
    return {
        "findings": [
            {
                "id":               r.id,
                "asset_id":         r.asset_id,
                "asset_name":       r.asset_name,
                "ip_address":       r.ip_address,
                "check_name":       r.check_name,
                "check_id":         r.check_id,
                "audit_file":       r.audit_file,
                "status":           r.status,
                "expected_value":   r.expected_value,
                "actual_value":     r.actual_value,
                "first_failed":     r.first_failed.isoformat() if r.first_failed else None,
                "last_failed":      r.last_failed.isoformat() if r.last_failed else None,
                "references":       r.references or [],
                "remediation_text": r.remediation_text,
            }
            for r in records
        ],
        "count": len(records),
    }


@app.get("/compliance/summary")
def compliance_summary(db: Session = Depends(get_db)):
    """
    Return per-audit-file counts grouped by status.
    Useful for dashboard widgets and compliance posture overview.
    """
    from src.compliance.ingestor import ComplianceFindingModel

    rows = (
        db.query(
            ComplianceFindingModel.audit_file,
            ComplianceFindingModel.status,
            func.count(ComplianceFindingModel.id).label("count"),
        )
        .filter(ComplianceFindingModel.is_active == True)  # noqa: E712
        .group_by(
            ComplianceFindingModel.audit_file,
            ComplianceFindingModel.status,
        )
        .all()
    )

    # Pivot into {audit_file: {FAILED: N, PASSED: N, WARNING: N}}
    summary: dict = {}
    for row in rows:
        af = row.audit_file or "unknown"
        summary.setdefault(af, {})
        summary[af][row.status] = row.count

    return {"summary": summary}


# ── ASSETS ────────────────────────────────────────────────────────────────────

@app.get("/assets")
def list_assets(
    asset_type: str | None = None,
    min_acr:    int | None = None,
    db: Session = Depends(get_db),
):
    """
    List tracked assets with ACR and exposure scores.

    Query params:
      asset_type — filter by type (cloud_vm, network_device, etc.)
      min_acr    — return only assets with ACR >= this value
    """
    q = db.query(Asset)
    if asset_type:
        q = q.filter(Asset.asset_type == asset_type)
    if min_acr is not None:
        q = q.filter(Asset.acr_score >= min_acr)
    assets = q.order_by(Asset.exposure_score.desc().nulls_last()).limit(500).all()
    return {"assets": [a.to_dict() for a in assets]}


@app.get("/assets/{asset_uuid}/vulnerabilities")
def asset_vulnerabilities(asset_uuid: str, db: Session = Depends(get_db)):
    """Return all vulnerability records for a specific asset UUID."""
    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.asset_id == asset_uuid)
        .order_by(Vulnerability.created_at.desc())
        .all()
    )
    return {
        "asset_uuid":      asset_uuid,
        "vulnerability_count": len(vulns),
        "vulnerabilities": [_serialize_vuln(v) for v in vulns],
    }


# ── DASHBOARD ─────────────────────────────────────────────────────────────────

@app.get("/dashboard")
def dashboard(db: Session = Depends(get_db)):
    """
    Aggregate statistics for the operations dashboard.

    Returns:
      - Open vulnerabilities by severity
      - Findings by P1/P2/P3/P4 priority bucket (based on scoring)
      - Assets at risk count
      - Pipeline state distribution
      - Last sync timestamps per source
    """
    from src.models.sync_state import SyncState
    from src.ai.prioritizer import prioritize
    from src.tenable.normalizer import NormalizedFinding, _SEVERITY_STR_TO_INT
    from datetime import timezone

    # ── Open vuln counts by severity ─────────────────────────────────────────
    open_states = [
        TicketState.DETECTED,
        TicketState.AI_ANALYZED,
        TicketState.FIX_READY,
        TicketState.TESTBED_APPLYING,
        TicketState.TESTBED_APPLIED,
        TicketState.TESTBED_VERIFIED,
        TicketState.AWAITING_APPROVAL,
        TicketState.APPROVED,
        TicketState.PROD_APPLYING,
    ]

    open_vulns = (
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .filter(Vulnerability.state.in_(open_states))
        .group_by(Vulnerability.severity)
        .all()
    )
    by_severity = {row[0]: row[1] for row in open_vulns}

    # ── State distribution ────────────────────────────────────────────────────
    state_dist = (
        db.query(Vulnerability.state, func.count(Vulnerability.id))
        .group_by(Vulnerability.state)
        .all()
    )
    by_state = {row[0]: row[1] for row in state_dist}

    # ── Assets at risk ────────────────────────────────────────────────────────
    assets_at_risk = (
        db.query(func.count(func.distinct(Vulnerability.asset_id)))
        .filter(Vulnerability.state.in_(open_states))
        .scalar()
        or 0
    )

    # ── Priority bucket counts ────────────────────────────────────────────────
    # Build lightweight NormalizedFinding objects from open DB records for scoring
    open_records = (
        db.query(Vulnerability)
        .filter(Vulnerability.state.in_(open_states))
        .limit(500)
        .all()
    )

    # Minimal NormalizedFinding reconstruction (no raw payload needed for scoring)
    minimal_findings: list[NormalizedFinding] = []
    for v in open_records:
        try:
            minimal_findings.append(
                NormalizedFinding(
                    source        = "tenable_io",
                    plugin_id     = v.plugin_id or 0,
                    plugin_name   = v.plugin_name or "",
                    plugin_family = "",
                    cve_list      = v.cve_ids or [],
                    asset_id      = v.asset_id or "",
                    asset_name    = v.asset_hostname or "",
                    ip_address    = v.asset_ip or "",
                    fqdn          = "",
                    os            = v.asset_os or "",
                    severity      = v.severity or "info",
                    severity_int  = _SEVERITY_STR_TO_INT.get(v.severity or "info", 0),
                    vpr_score     = None,
                    cvss3_score   = v.cvss_score,
                    cvss3_vector  = None,
                    state         = "open",
                    first_found   = v.created_at,
                    last_found    = v.updated_at,
                    indexed_at    = None,
                    description   = v.description or "",
                    solution      = v.solution or "",
                    synopsis      = "",
                    raw           = {},
                )
            )
        except Exception:
            pass

    prioritized = prioritize(minimal_findings)
    bucket_counts: dict[str, int] = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for pf in prioritized:
        bucket_counts[pf.bucket] = bucket_counts.get(pf.bucket, 0) + 1

    # ── Last sync timestamps ──────────────────────────────────────────────────
    sync_states = db.query(SyncState).all()
    last_syncs = {
        f"{s.source}/{s.export_type}": (
            s.last_run_at.isoformat() if s.last_run_at else None
        )
        for s in sync_states
    }

    return {
        "open_by_severity":  by_severity,
        "by_state":          by_state,
        "assets_at_risk":    assets_at_risk,
        "priority_buckets":  bucket_counts,
        "last_sync":         last_syncs,
        "total_open":        sum(by_severity.values()),
    }


# ── HELPERS ───────────────────────────────────────────────────────────────────

def _serialize_vuln(v: Vulnerability, full: bool = False) -> dict:
    data: dict = {
        "id":             v.id,
        "plugin_name":    v.plugin_name,
        "plugin_id":      v.plugin_id,
        "cve_ids":        v.cve_ids,
        "cvss_score":     v.cvss_score,
        "severity":       v.severity,
        "asset_id":       v.asset_id,
        "asset_hostname": v.asset_hostname,
        "asset_ip":       v.asset_ip,
        "asset_type":     v.asset_type,
        "state":          v.state,
        "fix_type":       v.fix_type,
        "jira_ticket":    v.jira_ticket_url,
        "applied_at":     v.prod_applied_at.isoformat() if v.prod_applied_at else None,
        "verified_at":    v.verified_at.isoformat() if v.verified_at else None,
        "created_at":     v.created_at.isoformat() if v.created_at else None,
    }
    if full:
        data.update({
            "description":      v.description,
            "solution":         v.solution,
            "plugin_output":    v.plugin_output,
            "asset_os":         v.asset_os,
            "asset_tags":       v.asset_tags,
            "testbed_ip":       v.testbed_ip,
            "testbed_output":   v.testbed_output,
            "testbed_verified": v.testbed_verified,
            "testbed_error":    v.testbed_error,
            "ai_analysis":      v.ai_analysis,
            "generated_fix":    v.generated_fix,
            "error_message":    v.error_message,
            "jira_ticket_id":   v.jira_ticket_id,
            "testbed_applied_at": v.testbed_applied_at.isoformat() if v.testbed_applied_at else None,
            "approved_at":      v.approved_at.isoformat() if v.approved_at else None,
        })
    return data


def _vuln_to_normalized_finding(vuln: Vulnerability):
    """Build a minimal NormalizedFinding from a Vulnerability ORM object."""
    from src.tenable.normalizer import NormalizedFinding, _SEVERITY_STR_TO_INT

    return NormalizedFinding(
        source        = "tenable_io",
        plugin_id     = vuln.plugin_id or 0,
        plugin_name   = vuln.plugin_name or "",
        plugin_family = "",
        cve_list      = vuln.cve_ids or [],
        asset_id      = vuln.asset_id or "",
        asset_name    = vuln.asset_hostname or "",
        ip_address    = vuln.asset_ip or "",
        fqdn          = "",
        os            = vuln.asset_os or "",
        severity      = vuln.severity or "info",
        severity_int  = _SEVERITY_STR_TO_INT.get(vuln.severity or "info", 0),
        vpr_score     = None,
        cvss3_score   = vuln.cvss_score,
        cvss3_vector  = None,
        state         = "open",
        first_found   = vuln.created_at,
        last_found    = vuln.updated_at,
        indexed_at    = None,
        description   = vuln.description or "",
        solution      = vuln.solution or "",
        synopsis      = "",
        raw           = {},
    )


def _build_exception_manager():
    """Construct an ExceptionManager with whichever Tenable clients are configured."""
    from src.remediation.exceptions import ExceptionManager

    io_client = None
    sc_client = None

    if settings.TENABLE_ACCESS_KEY and settings.TENABLE_SECRET_KEY:
        from src.tenable.client_io import TenableIOClient
        io_client = TenableIOClient(
            access_key=settings.TENABLE_ACCESS_KEY,
            secret_key=settings.TENABLE_SECRET_KEY,
            base_url=settings.TENABLE_URL,
        )

    if settings.TENABLE_SC_URL and (
        settings.TENABLE_SC_USERNAME or settings.TENABLE_SC_ACCESS_KEY
    ):
        from src.tenable.client_sc import TenableSCClient
        sc_client = TenableSCClient(
            base_url=settings.TENABLE_SC_URL,
            username=settings.TENABLE_SC_USERNAME or None,
            password=settings.TENABLE_SC_PASSWORD or None,
            access_key=settings.TENABLE_SC_ACCESS_KEY or None,
            secret_key=settings.TENABLE_SC_SECRET_KEY or None,
        )

    repo_ids = settings.TENABLE_SC_REPOSITORY_IDS
    sc_repo_id = repo_ids[0] if repo_ids else None

    return ExceptionManager(
        io_client=io_client,
        sc_client=sc_client,
        sc_repository_id=sc_repo_id,
    )
