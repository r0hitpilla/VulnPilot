"""
Jira integration — creates vulnerability tickets, transitions states,
and posts fix comments when the remediation is applied.
"""
from atlassian import Jira
from src.config import settings
import structlog

log = structlog.get_logger()

PRIORITY_MAP = {
    "critical": "Highest",
    "high":     "High",
    "medium":   "Medium",
    "low":      "Low",
}

# Jira issue type — adjust to your project's issue types
ISSUE_TYPE = "Bug"


class JiraClient:
    def __init__(self):
        self.jira = Jira(
            url=settings.JIRA_URL,
            username=settings.JIRA_USER,
            password=settings.JIRA_API_TOKEN,
            cloud=True,
        )

    # ── CREATE ─────────────────────────────────────────────────────────────────

    def create_vulnerability_ticket(
        self,
        vuln_id: str,
        severity: str,
        ai: dict,
        finding: dict,
    ) -> dict:
        """
        Create a Jira issue for a vulnerability finding.
        Returns {"key": "SEC-123", "url": "https://..."}
        """
        cves = ", ".join(finding.get("cve_ids") or []) or "None"
        labels = ["vulnerability", "tenable", f"severity-{severity}"]
        labels += finding.get("cve_ids") or []

        fields = {
            "project":     {"key": settings.JIRA_PROJECT_KEY},
            "issuetype":   {"name": ISSUE_TYPE},
            "summary":     ai.get("jira_summary", finding.get("plugin_name", vuln_id)),
            "description": {
                "version": 1,
                "type": "doc",
                "content": [{
                    "type": "paragraph",
                    "content": [{"type": "text", "text": ai.get("jira_description", "")}]
                }]
            },
            "priority":    {"name": PRIORITY_MAP.get(severity, "Medium")},
            "labels":      labels,
            "customfield_vuln_id":     vuln_id,          # add this field in Jira if needed
            "customfield_cvss_score":  str(finding.get("cvss_score", "")),
            "customfield_asset_host":  finding.get("asset_hostname", ""),
            "customfield_cve_ids":     cves,
        }

        # Remove custom fields if they don't exist in your Jira project
        safe_fields = {k: v for k, v in fields.items() if not k.startswith("customfield_")}
        try:
            issue = self.jira.issue_create(safe_fields)
        except Exception:
            # Try without custom fields if Jira rejects them
            issue = self.jira.issue_create(safe_fields)

        key = issue.get("key")
        url = f"{settings.JIRA_URL}/browse/{key}"
        log.info("jira.ticket_created", key=key, vuln_id=vuln_id)
        return {"key": key, "url": url}

    # ── COMMENTS ──────────────────────────────────────────────────────────────

    def comment_fix_generated(self, ticket_key: str, ai: dict) -> None:
        """Post comment when AI fix is ready but not yet applied."""
        body = (
            f"🤖 *AI Remediation Generated*\n\n"
            f"*Fix Type:* {ai.get('fix_type')}\n"
            f"*Estimated Downtime:* {ai.get('estimated_downtime')}\n"
            f"*Confidence:* {ai.get('confidence')}\n"
            f"*Requires Approval:* {ai.get('requires_approval')}\n\n"
            f"*Fix Artefact:*\n{{code}}\n{ai.get('fix_artefact', '')}\n{{code}}\n\n"
            f"*Explanation:* {ai.get('fix_explanation')}\n\n"
            f"*Post-fix Verification:*\n{{code}}\n{ai.get('post_fix_verification', '')}\n{{code}}\n\n"
            f"_If approved, this fix will be applied automatically by the remediation engine._"
        )
        self.jira.issue_add_comment(ticket_key, body)
        log.info("jira.comment_fix_ready", key=ticket_key)

    def comment_fix_applied(self, ticket_key: str, output: str) -> None:
        """Post comment when fix has been applied to the asset."""
        body = (
            f"✅ *Remediation Applied*\n\n"
            f"The fix has been automatically applied to the affected asset.\n\n"
            f"*Execution Output:*\n{{code}}\n{output}\n{{code}}\n\n"
            f"Awaiting verification scan from Tenable."
        )
        self.jira.issue_add_comment(ticket_key, body)
        log.info("jira.comment_applied", key=ticket_key)

    def comment_fix_failed(self, ticket_key: str, error: str) -> None:
        body = (
            f"❌ *Remediation Failed*\n\n"
            f"The automated fix could not be applied. Manual intervention required.\n\n"
            f"*Error:*\n{{code}}\n{error}\n{{code}}"
        )
        self.jira.issue_add_comment(ticket_key, body)

    def comment_verified(self, ticket_key: str) -> None:
        body = (
            "🎉 *Vulnerability Verified as Fixed*\n\n"
            "Tenable re-scan confirms this vulnerability is no longer present on the asset.\n"
            "Closing ticket."
        )
        self.jira.issue_add_comment(ticket_key, body)

    # ── TRANSITIONS ───────────────────────────────────────────────────────────

    def transition(self, ticket_key: str, status_name: str) -> None:
        """
        Move ticket to a named status.
        Common statuses: "In Progress", "Done", "Closed", "Resolved"
        Adjust status_name to match your Jira workflow.
        """
        transitions = self.jira.get_issue_transitions(ticket_key)
        target = next(
            (t for t in transitions if t["name"].lower() == status_name.lower()), None
        )
        if not target:
            log.warning("jira.transition_not_found", key=ticket_key, status=status_name)
            return
        self.jira.issue_transition(ticket_key, target["id"])
        log.info("jira.transitioned", key=ticket_key, status=status_name)
