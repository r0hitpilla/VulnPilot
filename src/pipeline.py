"""
Main pipeline — orchestrates:
  Tenable → AI Analysis → Jira Ticket → (Optional) Remediation → Jira Update

Called by the Celery worker (worker.py) on a schedule or via webhook.
"""
from datetime import datetime
from sqlalchemy.orm import Session
from src.tenable.client import TenableClient
from src.ai.engine import analyze_and_fix
from src.jira.client import JiraClient
from src.remediation.engine import RemediationEngine
from src.models.vulnerability import Vulnerability, TicketState, AssetType
from src.config import settings
import structlog

log = structlog.get_logger()

tenable    = TenableClient()
jira       = JiraClient()
remediate  = RemediationEngine()


def determine_asset_type(finding: dict) -> AssetType:
    tags   = finding.get("asset_tags", {})
    os_str = (finding.get("asset_os") or "").lower()

    # Cloud tags set by Tenable cloud connectors
    if tags.get("aws:instance-id") or tags.get("azure:vm-id") or tags.get("gcp:instance-id"):
        return AssetType.CLOUD_VM
    if "docker" in os_str or "container" in os_str:
        return AssetType.CONTAINER
    if any(k in os_str for k in ["ios", "junos", "asa", "fortios", "panos"]):
        return AssetType.NETWORK_DEVICE
    if any(k in os_str for k in ["mysql", "postgres", "oracle", "mssql"]):
        return AssetType.DATABASE
    if finding.get("plugin_name", "").lower().find("web") >= 0:
        return AssetType.APPLICATION
    return AssetType.UNKNOWN


def run_pipeline(db: Session, last_found_days: int = 1) -> dict:
    """
    Full pipeline run. Returns a summary dict.
    """
    summary = {"processed": 0, "skipped": 0, "failed": 0, "tickets_created": 0}

    # 1. Fetch new findings from Tenable
    log.info("pipeline.fetch_start")
    resp = tenable.get_vulnerabilities(
        severity=settings.SEVERITIES,
        last_found_days=last_found_days,
    )
    findings = resp.get("vulnerabilities", [])
    log.info("pipeline.findings_fetched", count=len(findings))

    for raw_finding in findings:
        try:
            _process_finding(db, raw_finding, summary)
        except Exception as e:
            log.error("pipeline.finding_error", error=str(e))
            summary["failed"] += 1

    return summary


def _process_finding(db: Session, raw: dict, summary: dict) -> None:
    plugin_id = raw.get("plugin_id")
    asset_id  = raw.get("asset_id")
    vuln_id   = f"{plugin_id}_{asset_id}"

    # Skip already-processed findings
    existing = db.get(Vulnerability, vuln_id)
    if existing and existing.state not in (TicketState.DETECTED, TicketState.FAILED):
        summary["skipped"] += 1
        return

    # Enrich with full plugin + asset info
    plugin  = tenable.get_plugin_info(plugin_id)
    asset   = tenable.get_asset(asset_id)
    finding = tenable.normalize_finding(raw, asset, plugin)

    asset_type = determine_asset_type(finding)

    # Upsert Vulnerability record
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
    vuln.asset_type     = asset_type
    vuln.asset_os       = finding["asset_os"]
    vuln.asset_tags     = finding["asset_tags"]
    vuln.description    = finding["description"]
    vuln.solution       = finding["solution"]
    vuln.plugin_output  = finding["plugin_output"]
    vuln.state          = TicketState.DETECTED
    db.add(vuln)
    db.commit()

    # 2. AI Analysis
    log.info("pipeline.ai_start", vuln_id=vuln_id)
    ai = analyze_and_fix(finding)
    vuln.ai_analysis   = ai
    vuln.generated_fix = ai.get("fix_artefact")
    vuln.fix_type      = ai.get("fix_type")
    vuln.state         = TicketState.AI_ANALYZED
    db.commit()

    # 3. Create Jira Ticket
    ticket = jira.create_vulnerability_ticket(
        vuln_id=vuln_id,
        severity=finding["severity"],
        ai=ai,
        finding=finding,
    )
    vuln.jira_ticket_id  = ticket["key"]
    vuln.jira_ticket_url = ticket["url"]
    vuln.state           = TicketState.FIX_READY
    db.commit()
    summary["tickets_created"] += 1

    # Post fix artefact as Jira comment
    jira.comment_fix_generated(ticket["key"], ai)

    # 4. Auto-apply if configured and AI is confident + not manual
    if (
        settings.REMEDIATION_MODE == "auto"
        and ai.get("fix_type") != "manual"
        and not ai.get("requires_approval")
        and ai.get("confidence") == "high"
    ):
        _apply_fix(db, vuln, finding, ai)

    summary["processed"] += 1
    log.info("pipeline.finding_done", vuln_id=vuln_id, ticket=ticket["key"])


def _apply_fix(db: Session, vuln: Vulnerability, finding: dict, ai: dict) -> None:
    vuln.state = TicketState.APPLYING
    db.commit()

    result = remediate.apply(finding, ai)

    if result.success:
        vuln.state      = TicketState.APPLIED
        vuln.applied_at = datetime.utcnow()
        jira.comment_fix_applied(vuln.jira_ticket_id, result.output)
        jira.transition(vuln.jira_ticket_id, "In Progress")
    else:
        vuln.state         = TicketState.FAILED
        vuln.error_message = result.error
        jira.comment_fix_failed(vuln.jira_ticket_id, result.error)

    db.commit()
