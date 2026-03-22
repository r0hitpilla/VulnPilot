"""
Jira integration — creates vulnerability tickets, transitions states,
posts testbed results, and handles the developer approval flow.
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
ISSUE_TYPE = "Bug"


class JiraClient:
    def __init__(self):
        self.jira = Jira(
            url=settings.JIRA_URL,
            username=settings.JIRA_USER,
            password=settings.JIRA_API_TOKEN,
            cloud=True,
        )

    # ── CREATE ────────────────────────────────────────────────────────────────

    def create_vulnerability_ticket(self, vuln_id: str, severity: str, ai: dict, finding: dict) -> dict:
        cves   = ", ".join(finding.get("cve_ids") or []) or "None"
        labels = ["vulnerability", "tenable", f"severity-{severity}"] + (finding.get("cve_ids") or [])

        fields = {
            "project":   {"key": settings.JIRA_PROJECT_KEY},
            "issuetype": {"name": ISSUE_TYPE},
            "summary":   ai.get("jira_summary", finding.get("plugin_name", vuln_id)),
            "description": {
                "version": 1, "type": "doc",
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": ai.get("jira_description", "")}]}]
            },
            "priority": {"name": PRIORITY_MAP.get(severity, "Medium")},
            "labels":   labels,
        }
        issue = self.jira.issue_create(fields)
        key = issue.get("key")
        url = f"{settings.JIRA_URL}/browse/{key}"
        log.info("jira.ticket_created", key=key, vuln_id=vuln_id)
        return {"key": key, "url": url}

    # ── COMMENTS ──────────────────────────────────────────────────────────────

    def comment_fix_generated(self, ticket_key: str, ai: dict) -> None:
        body = (
            f"🤖 *AI Remediation Generated — Testbed Run Queued*\n\n"
            f"*Fix Type:* {ai.get('fix_type')}\n"
            f"*Estimated Downtime:* {ai.get('estimated_downtime')}\n"
            f"*Confidence:* {ai.get('confidence')}\n\n"
            f"*Fix Artefact:*\n{{code}}\n{ai.get('fix_artefact', '')}\n{{code}}\n\n"
            f"*Explanation:* {ai.get('fix_explanation')}\n\n"
            f"*Verification Command:*\n{{code}}\n{ai.get('post_fix_verification', '')}\n{{code}}\n\n"
            f"_This fix will first be applied to the testbed. "
            f"Results will be posted here before asking for your approval._"
        )
        self.jira.issue_add_comment(ticket_key, body)

    def comment_testbed_running(self, ticket_key: str, testbed_ip: str) -> None:
        self.jira.issue_add_comment(
            ticket_key,
            f"⏳ *Applying fix to testbed* `{testbed_ip}` — verification will follow automatically."
        )

    def comment_testbed_success(self, ticket_key: str, testbed_ip: str, output: str, verification_output: str) -> None:
        body = (
            f"✅ *Testbed Verification Passed*\n\n"
            f"*Testbed Host:* `{testbed_ip}`\n\n"
            f"*Fix Execution Output:*\n{{code}}\n{output}\n{{code}}\n\n"
            f"*Verification Command Output:*\n{{code}}\n{verification_output}\n{{code}}\n\n"
            f"---\n"
            f"🚀 *The fix is ready to be applied to production.*\n\n"
            f"*To approve:* Transition this ticket to *\"{settings.JIRA_APPROVAL_TRANSITION}\"*\n"
            f"*To reject:* Transition this ticket to *\"Won't Fix\"* or add a comment with reason.\n\n"
            f"Once approved, the remediation engine will automatically apply the fix to the production asset "
            f"and update this ticket."
        )
        self.jira.issue_add_comment(ticket_key, body)
        # Also transition to "Awaiting Approval"
        self.transition(ticket_key, settings.JIRA_AWAITING_APPROVAL_TRANSITION)

    def comment_testbed_failed(self, ticket_key: str, testbed_ip: str, error: str) -> None:
        body = (
            f"❌ *Testbed Fix Failed — Manual Review Required*\n\n"
            f"*Testbed Host:* `{testbed_ip}`\n\n"
            f"*Error:*\n{{code}}\n{error}\n{{code}}\n\n"
            f"The automated fix did not pass testbed verification. "
            f"Please review the fix artefact in the previous comment and apply manually, "
            f"or reassign to the security team for a revised fix."
        )
        self.jira.issue_add_comment(ticket_key, body)

    def comment_no_testbed(self, ticket_key: str, ai: dict) -> None:
        body = (
            f"⚠️ *No Testbed Mapping Found — Manual Verification Required*\n\n"
            f"No testbed environment was found for this production asset. "
            f"The fix artefact has been generated (see above) but cannot be automatically tested.\n\n"
            f"*Please:*\n"
            f"# Apply the fix artefact to a test environment manually\n"
            f"# Run the verification command:\n{{code}}\n{ai.get('post_fix_verification', '')}\n{{code}}\n"
            f"# If verified, transition this ticket to *\"{settings.JIRA_APPROVAL_TRANSITION}\"* to push to production."
        )
        self.jira.issue_add_comment(ticket_key, body)
        self.transition(ticket_key, settings.JIRA_AWAITING_APPROVAL_TRANSITION)

    def comment_prod_applied(self, ticket_key: str, prod_ip: str, output: str) -> None:
        body = (
            f"🎉 *Production Fix Applied*\n\n"
            f"*Production Host:* `{prod_ip}`\n\n"
            f"*Execution Output:*\n{{code}}\n{output}\n{{code}}\n\n"
            f"Tenable re-scan has been triggered to confirm the vulnerability is resolved. "
            f"This ticket will be closed once the scan confirms the fix."
        )
        self.jira.issue_add_comment(ticket_key, body)
        self.transition(ticket_key, "In Progress")

    def comment_prod_failed(self, ticket_key: str, error: str) -> None:
        self.jira.issue_add_comment(
            ticket_key,
            f"❌ *Production Fix Failed — Immediate Attention Required*\n\n"
            f"{{code}}\n{error}\n{{code}}\n\n"
            f"The production asset was not patched. Please apply the fix manually using the artefact above."
        )

    def comment_verified_closed(self, ticket_key: str) -> None:
        self.jira.issue_add_comment(
            ticket_key,
            "✅ *Vulnerability Confirmed Fixed — Closing Ticket*\n\n"
            "Tenable re-scan confirms the vulnerability is no longer present on the production asset."
        )
        self.transition(ticket_key, "Done")

    # ── TRANSITIONS ───────────────────────────────────────────────────────────

    def transition(self, ticket_key: str, status_name: str) -> None:
        transitions = self.jira.get_issue_transitions(ticket_key)
        target = next((t for t in transitions if t["name"].lower() == status_name.lower()), None)
        if not target:
            log.warning("jira.transition_not_found", key=ticket_key, status=status_name)
            return
        self.jira.issue_transition(ticket_key, target["id"])
        log.info("jira.transitioned", key=ticket_key, status=status_name)

    def is_approved(self, ticket_key: str) -> bool:
        """Check if the ticket's current status matches the approval transition name."""
        issue = self.jira.get_issue(ticket_key, fields="status")
        current = issue["fields"]["status"]["name"]
        return current.lower() == settings.JIRA_APPROVAL_TRANSITION.lower()

    def is_rejected(self, ticket_key: str) -> bool:
        issue = self.jira.get_issue(ticket_key, fields="status")
        current = issue["fields"]["status"]["name"]
        return current.lower() in ("won't fix", "wont fix", "rejected", "closed")
