"""
Pipeline — full orchestration:

  Tenable → AI → Jira ticket
        → apply to TESTBED
        → verify on testbed
        → post results + ask for approval in Jira
        → wait for developer approval
        → apply to PRODUCTION
        → update Jira + trigger re-scan
"""
from datetime import datetime
from sqlalchemy.orm import Session
from src.tenable.client import TenableClient
from src.ai.engine import analyze_and_fix
from src.jira.client import JiraClient
from src.remediation.engine import RemediationEngine
from src.testbed.resolver import TestbedResolver
from src.testbed.verifier import TestbedVerifier
from src.models.vulnerability import Vulnerability, TicketState, AssetType
from src.config import settings
import structlog

log = structlog.get_logger()

tenable  = TenableClient()
jira     = JiraClient()
remediate = RemediationEngine()
resolver  = TestbedResolver()
verifier  = TestbedVerifier()


def determine_asset_type(finding: dict) -> AssetType:
    tags   = finding.get("asset_tags", {})
    os_str = (finding.get("asset_os") or "").lower()
    if tags.get("aws:instance-id") or tags.get("azure:vm-id") or tags.get("gcp:instance-id"):
        return AssetType.CLOUD_VM
    if "docker" in os_str or "container" in os_str:
        return AssetType.CONTAINER
    if any(k in os_str for k in ["ios", "junos", "asa", "fortios", "panos"]):
        return AssetType.NETWORK_DEVICE
    if any(k in os_str for k in ["mysql", "postgres", "oracle", "mssql"]):
        return AssetType.DATABASE
    return AssetType.UNKNOWN


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 1 — Detect, Analyze, Ticket, Kick off testbed
# Called by the Celery poller or webhook handler
# ─────────────────────────────────────────────────────────────────────────────

def run_pipeline(db: Session, last_found_days: int = 1) -> dict:
    summary = {"processed": 0, "skipped": 0, "failed": 0, "tickets_created": 0}
    resp    = tenable.get_vulnerabilities(severity=settings.SEVERITIES, last_found_days=last_found_days)

    for raw in resp.get("vulnerabilities", []):
        try:
            _phase1_detect_and_ticket(db, raw, summary)
        except Exception as e:
            log.error("pipeline.phase1_error", error=str(e))
            summary["failed"] += 1

    return summary


def _phase1_detect_and_ticket(db: Session, raw: dict, summary: dict) -> None:
    plugin_id = raw.get("plugin_id")
    asset_id  = raw.get("asset_id")
    vuln_id   = f"{plugin_id}_{asset_id}"

    # Skip if already past detection
    existing = db.get(Vulnerability, vuln_id)
    if existing and existing.state not in (TicketState.DETECTED, TicketState.FAILED):
        summary["skipped"] += 1
        return

    # Enrich
    plugin  = tenable.get_plugin_info(plugin_id)
    asset   = tenable.get_asset(asset_id)
    finding = tenable.normalize_finding(raw, asset, plugin)

    # Resolve testbed early so we know before creating the ticket
    testbed_ip = resolver.resolve(finding)

    # Upsert record
    vuln = existing or Vulnerability(id=vuln_id)
    vuln.tenable_id     = str(asset_id)
    vuln.plugin_id      = plugin_id
    vuln.plugin_name    = finding["plugin_name"]
    vuln.cve_ids        = finding["cve_ids"]
    vuln.cvss_score     = finding["cvss_score"]
    vuln.severity       = finding["severity"]
    vuln.asset_id       = asset_id
    vuln.asset_hostname = finding["asset_hostname"]
    vuln.asset_ip       = finding["asset_ip"]
    vuln.asset_type     = determine_asset_type(finding)
    vuln.asset_os       = finding["asset_os"]
    vuln.asset_tags     = finding["asset_tags"]
    vuln.description    = finding["description"]
    vuln.solution       = finding["solution"]
    vuln.plugin_output  = finding["plugin_output"]
    vuln.testbed_ip     = testbed_ip
    vuln.state          = TicketState.DETECTED
    db.add(vuln)
    db.commit()

    # AI analysis
    ai = analyze_and_fix(finding)
    vuln.ai_analysis   = ai
    vuln.generated_fix = ai.get("fix_artefact")
    vuln.fix_type      = ai.get("fix_type")
    vuln.state         = TicketState.AI_ANALYZED
    db.commit()

    # Create Jira ticket
    ticket = jira.create_vulnerability_ticket(vuln_id, finding["severity"], ai, finding)
    vuln.jira_ticket_id  = ticket["key"]
    vuln.jira_ticket_url = ticket["url"]
    vuln.state           = TicketState.FIX_READY
    db.commit()
    summary["tickets_created"] += 1

    # Post fix artefact comment + announce testbed run
    jira.comment_fix_generated(ticket["key"], ai)

    # Queue testbed phase
    from src.worker import run_testbed_task
    run_testbed_task.delay(vuln_id)

    summary["processed"] += 1
    log.info("phase1.done", vuln_id=vuln_id, ticket=ticket["key"], testbed=testbed_ip)


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 2 — Apply to testbed + verify
# Called by Celery task after phase 1 completes
# ─────────────────────────────────────────────────────────────────────────────

def run_testbed_phase(db: Session, vuln_id: str) -> None:
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln or vuln.state != TicketState.FIX_READY:
        return

    ai      = vuln.ai_analysis or {}
    finding = _finding_from_vuln(vuln)

    # No testbed available — skip to awaiting approval with manual note
    if not vuln.testbed_ip:
        log.warning("phase2.no_testbed", vuln_id=vuln_id)
        jira.comment_no_testbed(vuln.jira_ticket_id, ai)
        vuln.state = TicketState.AWAITING_APPROVAL
        db.commit()
        return

    # Apply fix to testbed
    jira.comment_testbed_running(vuln.jira_ticket_id, vuln.testbed_ip)
    vuln.state = TicketState.TESTBED_APPLYING
    db.commit()

    testbed_finding = {**finding, "asset_ip": vuln.testbed_ip}
    result = remediate.apply(testbed_finding, ai)

    if not result.success:
        vuln.state         = TicketState.FAILED
        vuln.testbed_error = result.error
        db.commit()
        jira.comment_testbed_failed(vuln.jira_ticket_id, vuln.testbed_ip, result.error)
        log.error("phase2.testbed_apply_failed", vuln_id=vuln_id, error=result.error)
        return

    vuln.state             = TicketState.TESTBED_APPLIED
    vuln.testbed_output    = result.output
    vuln.testbed_applied_at = datetime.utcnow()
    db.commit()

    # Verify on testbed
    verification_cmd = ai.get("post_fix_verification", "")
    vr = verifier.verify(vuln.testbed_ip, verification_cmd)

    if not vr.passed:
        vuln.state         = TicketState.FAILED
        vuln.testbed_error = vr.error or vr.output
        db.commit()
        jira.comment_testbed_failed(
            vuln.jira_ticket_id, vuln.testbed_ip,
            f"Verification command failed:\n{vr.output}\n{vr.error}"
        )
        log.error("phase2.testbed_verify_failed", vuln_id=vuln_id)
        return

    # Success — ask for approval
    vuln.state            = TicketState.TESTBED_VERIFIED
    vuln.testbed_verified = True
    db.commit()

    jira.comment_testbed_success(
        vuln.jira_ticket_id,
        vuln.testbed_ip,
        result.output,
        vr.output,
    )
    vuln.state = TicketState.AWAITING_APPROVAL
    db.commit()

    log.info("phase2.awaiting_approval", vuln_id=vuln_id, ticket=vuln.jira_ticket_id)


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 3 — Poll for developer approval, then apply to production
# Called by Celery beat every N seconds for all AWAITING_APPROVAL vulns
# ─────────────────────────────────────────────────────────────────────────────

def poll_approvals(db: Session) -> dict:
    """
    Check all tickets in AWAITING_APPROVAL state.
    If developer approved in Jira → apply to production.
    If developer rejected → mark WONT_FIX.
    """
    summary = {"approved": 0, "rejected": 0, "still_waiting": 0}

    pending = db.query(Vulnerability).filter(
        Vulnerability.state == TicketState.AWAITING_APPROVAL
    ).all()

    for vuln in pending:
        if not vuln.jira_ticket_id:
            continue
        try:
            if jira.is_approved(vuln.jira_ticket_id):
                log.info("phase3.approved", vuln_id=vuln.id, ticket=vuln.jira_ticket_id)
                vuln.state      = TicketState.APPROVED
                vuln.approved_at = datetime.utcnow()
                db.commit()
                # Queue production apply
                from src.worker import apply_to_production_task
                apply_to_production_task.delay(vuln.id)
                summary["approved"] += 1

            elif jira.is_rejected(vuln.jira_ticket_id):
                log.info("phase3.rejected", vuln_id=vuln.id)
                vuln.state = TicketState.WONT_FIX
                db.commit()
                summary["rejected"] += 1

            else:
                summary["still_waiting"] += 1

        except Exception as e:
            log.error("phase3.poll_error", vuln_id=vuln.id, error=str(e))

    return summary


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 4 — Apply to production
# Called by Celery task after approval detected
# ─────────────────────────────────────────────────────────────────────────────

def apply_to_production(db: Session, vuln_id: str) -> None:
    vuln = db.get(Vulnerability, vuln_id)
    if not vuln or vuln.state != TicketState.APPROVED:
        return

    ai      = vuln.ai_analysis or {}
    finding = _finding_from_vuln(vuln)

    vuln.state = TicketState.PROD_APPLYING
    db.commit()

    result = remediate.apply(finding, ai)

    if result.success:
        vuln.state          = TicketState.PROD_APPLIED
        vuln.prod_applied_at = datetime.utcnow()
        db.commit()
        jira.comment_prod_applied(vuln.jira_ticket_id, vuln.asset_ip, result.output)
        # Optionally trigger Tenable re-scan to confirm
        verifier.trigger_tenable_rescan(vuln.asset_id)
        log.info("phase4.prod_applied", vuln_id=vuln_id)
    else:
        vuln.state         = TicketState.FAILED
        vuln.error_message = result.error
        db.commit()
        jira.comment_prod_failed(vuln.jira_ticket_id, result.error)
        log.error("phase4.prod_failed", vuln_id=vuln_id, error=result.error)


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _finding_from_vuln(vuln: Vulnerability) -> dict:
    return {
        "asset_ip":       vuln.asset_ip,
        "asset_hostname": vuln.asset_hostname,
        "asset_os":       vuln.asset_os,
        "cve_ids":        vuln.cve_ids or [],
        "asset_tags":     vuln.asset_tags or {},
    }
