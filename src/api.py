"""
FastAPI app — exposes:
  POST /webhook/tenable   — receives real-time Tenable alerts
  GET  /vulnerabilities   — list all tracked vulnerabilities + states
  POST /vulnerabilities/{id}/apply  — manually trigger fix for a specific finding
  GET  /health
"""
from fastapi import FastAPI, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from src.db import get_db, init_db
from src.models.vulnerability import Vulnerability, TicketState
from src.worker import process_webhook_finding
import structlog

log = structlog.get_logger()
app = FastAPI(title="Vuln AI Remediation", version="1.0.0")


@app.on_event("startup")
def startup():
    init_db()


@app.get("/health")
def health():
    return {"status": "ok"}


# ── TENABLE WEBHOOK ───────────────────────────────────────────────────────────

@app.post("/webhook/tenable")
async def tenable_webhook(request: Request):
    """
    Configure this URL in Tenable.io:
      Settings → Notifications → Webhooks → Add Webhook → URL = https://yourhost/webhook/tenable
    Tenable sends a JSON payload for each new/changed finding.
    """
    payload = await request.json()
    findings = payload.get("vulnerabilities") or [payload]  # handles both batch and single
    for f in findings:
        process_webhook_finding.delay(f)   # hand off to Celery worker
    log.info("webhook.received", count=len(findings))
    return {"accepted": len(findings)}


# ── VULNERABILITIES LIST ──────────────────────────────────────────────────────

@app.get("/vulnerabilities")
def list_vulnerabilities(
    state:    str | None = None,
    severity: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(Vulnerability)
    if state:
        q = q.filter(Vulnerability.state == state)
    if severity:
        q = q.filter(Vulnerability.severity == severity)
    vulns = q.order_by(Vulnerability.created_at.desc()).limit(500).all()
    return {"vulnerabilities": [_serialize(v) for v in vulns]}


# ── MANUAL APPLY ──────────────────────────────────────────────────────────────

@app.post("/vulnerabilities/{vuln_id}/apply")
def manual_apply(vuln_id: str, db: Session = Depends(get_db)):
    """
    Manually trigger automated fix for a vulnerability that was set to
    REMEDIATION_MODE=suggest (i.e., AI generated the fix but didn't auto-apply).
    """
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln:
        raise HTTPException(404, "Vulnerability not found")
    if vuln.state not in (TicketState.FIX_READY, TicketState.FAILED):
        raise HTTPException(400, f"Cannot apply fix in state: {vuln.state}")
    if not vuln.ai_analysis:
        raise HTTPException(400, "No AI analysis available for this vulnerability")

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


# ── HELPERS ───────────────────────────────────────────────────────────────────

def _serialize(v: Vulnerability) -> dict:
    return {
        "id":             v.id,
        "plugin_name":    v.plugin_name,
        "cve_ids":        v.cve_ids,
        "cvss_score":     v.cvss_score,
        "severity":       v.severity,
        "asset_hostname": v.asset_hostname,
        "asset_ip":       v.asset_ip,
        "asset_type":     v.asset_type,
        "state":          v.state,
        "fix_type":       v.fix_type,
        "jira_ticket":    v.jira_ticket_url,
        "applied_at":     v.applied_at,
        "verified_at":    v.verified_at,
        "created_at":     v.created_at,
    }
