"""
Slack + email notifier for pipeline events.

Sends Block Kit messages to Slack and plain-text / HTML emails via SMTP.
Both channels are optional — if not configured, the relevant send is skipped
silently.

Slack messages use color-coded attachments:
  green  (#36a64f) — success events (fix applied, testbed verified)
  red    (#cc0000) — failure events (fix failed, rollback triggered)
  yellow (#f0b429) — waiting events (awaiting approval)
  blue   (#0070d2) — informational (new finding, exception created)

Usage:
    notifier = Notifier(
        slack_webhook="https://hooks.slack.com/services/...",
        slack_channel="#security-alerts",
        smtp_host="smtp.example.com",
        smtp_user="alerts@example.com",
        smtp_pass="...",
        email_to="security-team@example.com",
    )

    notifier.notify_new_finding(finding, jira_key="SEC-123")
    notifier.notify_prod_applied(finding, jira_key="SEC-123")
"""
from __future__ import annotations

import smtplib
import traceback
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import structlog

from src.tenable.normalizer import NormalizedFinding

log = structlog.get_logger()

# Slack colour constants
_COLOUR_SUCCESS = "#36a64f"
_COLOUR_FAILURE = "#cc0000"
_COLOUR_WARNING = "#f0b429"
_COLOUR_INFO    = "#0070d2"


class Notifier:
    """
    Sends notifications on key vulnerability pipeline events to Slack
    and/or email. Each channel is independently optional.
    """

    def __init__(
        self,
        slack_webhook:  str | None = None,
        slack_channel:  str = "#security-alerts",
        smtp_host:      str | None = None,
        smtp_port:      int = 587,
        smtp_user:      str | None = None,
        smtp_pass:      str | None = None,
        email_to:       str | None = None,
    ) -> None:
        self._slack_webhook  = slack_webhook
        self._slack_channel  = slack_channel
        self._smtp_host      = smtp_host
        self._smtp_port      = smtp_port
        self._smtp_user      = smtp_user
        self._smtp_pass      = smtp_pass
        self._email_to       = email_to

        # Lazy-import Slack SDK — only required if webhook is configured
        self._slack_client = None
        if slack_webhook:
            try:
                from slack_sdk.webhook import WebhookClient  # type: ignore
                self._slack_client = WebhookClient(url=slack_webhook)
            except ImportError:
                log.warning("notifier.slack_sdk_missing",
                            hint="pip install slack-sdk to enable Slack notifications")

    # ── Public notification methods ───────────────────────────────────────────

    def notify_new_finding(
        self,
        finding: NormalizedFinding,
        jira_key: str,
    ) -> None:
        """New vulnerability detected and Jira ticket created."""
        title   = f":mag: New {finding.severity.upper()} Finding: {finding.plugin_name}"
        message = (
            f"*Plugin:* {finding.plugin_name} (ID: {finding.plugin_id})\n"
            f"*Asset:* {finding.asset_name} ({finding.ip_address})\n"
            f"*CVEs:* {', '.join(finding.cve_list) or 'None'}\n"
            f"*VPR:* {finding.vpr_score or 'N/A'}  *CVSS3:* {finding.cvss3_score or 'N/A'}\n"
            f"*Jira:* {jira_key}"
        )
        self._send(title, message, _COLOUR_INFO, jira_key)

    def notify_testbed_success(
        self,
        finding: NormalizedFinding,
        jira_key: str,
        verification_output: str,
    ) -> None:
        """Fix applied to testbed and verification command passed."""
        title   = f":white_check_mark: Testbed Fix Verified: {finding.plugin_name}"
        message = (
            f"*Asset:* {finding.asset_name} — fix verified on testbed.\n"
            f"*Jira:* {jira_key}\n"
            f"*Verification output:*\n```{verification_output[:500]}```"
        )
        self._send(title, message, _COLOUR_SUCCESS, jira_key)

    def notify_testbed_failure(
        self,
        finding: NormalizedFinding,
        jira_key: str,
        error: str,
    ) -> None:
        """Fix or verification failed on testbed."""
        title   = f":x: Testbed Fix FAILED: {finding.plugin_name}"
        message = (
            f"*Asset:* {finding.asset_name}\n"
            f"*Jira:* {jira_key}\n"
            f"*Error:*\n```{error[:500]}```"
        )
        self._send(title, message, _COLOUR_FAILURE, jira_key)

    def notify_awaiting_approval(
        self,
        finding: NormalizedFinding,
        jira_key: str,
    ) -> None:
        """Fix verified on testbed; waiting for developer approval in Jira."""
        title   = f":hourglass: Awaiting Approval: {finding.plugin_name}"
        message = (
            f"*Asset:* {finding.asset_name} ({finding.ip_address})\n"
            f"*Severity:* {finding.severity.upper()}\n"
            f"Testbed verified. Please review and approve in Jira.\n"
            f"*Jira:* {jira_key}"
        )
        self._send(title, message, _COLOUR_WARNING, jira_key)

    def notify_prod_applied(
        self,
        finding: NormalizedFinding,
        jira_key: str,
    ) -> None:
        """Fix successfully applied to production."""
        title   = f":rocket: Production Fix Applied: {finding.plugin_name}"
        message = (
            f"*Asset:* {finding.asset_name} ({finding.ip_address})\n"
            f"*Severity:* {finding.severity.upper()}\n"
            f"Fix deployed to production. Tenable re-scan queued.\n"
            f"*Jira:* {jira_key}"
        )
        self._send(title, message, _COLOUR_SUCCESS, jira_key)

    def notify_prod_failed(
        self,
        finding: NormalizedFinding,
        jira_key: str,
        error: str,
    ) -> None:
        """Production apply failed — rollback may have been triggered."""
        title   = f":rotating_light: Production Apply FAILED: {finding.plugin_name}"
        message = (
            f"*Asset:* {finding.asset_name} ({finding.ip_address})\n"
            f"*Error:*\n```{error[:500]}```\n"
            f"Rollback has been triggered. *Jira:* {jira_key}"
        )
        self._send(title, message, _COLOUR_FAILURE, jira_key)

    def notify_rollback_triggered(
        self,
        finding: NormalizedFinding,
        jira_key: str,
    ) -> None:
        """Rollback artefact is being applied after production failure."""
        title   = f":rewind: Rollback Triggered: {finding.plugin_name}"
        message = (
            f"*Asset:* {finding.asset_name} ({finding.ip_address})\n"
            f"Production fix failed — rollback in progress.\n"
            f"*Jira:* {jira_key}"
        )
        self._send(title, message, _COLOUR_WARNING, jira_key)

    def notify_exception_created(
        self,
        finding: NormalizedFinding,
        jira_key: str,
        exception_type: str,
    ) -> None:
        """Risk exception (accept-risk or recast) created in Tenable."""
        type_label = "Accept Risk" if exception_type == "accept_risk" else "Recast Severity"
        title   = f":shield: Risk Exception Created ({type_label}): {finding.plugin_name}"
        message = (
            f"*Type:* {type_label}\n"
            f"*Asset:* {finding.asset_name} ({finding.ip_address})\n"
            f"*Plugin:* {finding.plugin_id} — {finding.plugin_name}\n"
            f"*Jira:* {jira_key}"
        )
        self._send(title, message, _COLOUR_INFO, jira_key)

    # ── Internal send ────────────────────────────────────────────────────────

    def _send(
        self,
        title:    str,
        message:  str,
        colour:   str,
        jira_key: str,
    ) -> None:
        """Dispatch to both Slack and email (each independently)."""
        self._send_slack(title, message, colour)
        self._send_email(title, message)

    def _send_slack(self, title: str, message: str, colour: str) -> None:
        """Send a Block Kit attachment message to Slack."""
        if not self._slack_client:
            return

        try:
            response = self._slack_client.send(
                channel=self._slack_channel,
                attachments=[
                    {
                        "color":     colour,
                        "title":     title,
                        "text":      message,
                        "mrkdwn_in": ["text"],
                        "footer":    "vuln-ai-remediation",
                        "ts":        _now_ts(),
                        "blocks": [
                            {
                                "type": "section",
                                "text": {
                                    "type": "mrkdwn",
                                    "text": f"*{title}*",
                                },
                            },
                            {
                                "type": "section",
                                "text": {
                                    "type": "mrkdwn",
                                    "text": message,
                                },
                            },
                        ],
                    }
                ],
            )
            if response.status_code != 200:
                log.warning(
                    "notifier.slack_error",
                    status=response.status_code,
                    body=response.body,
                )
            else:
                log.debug("notifier.slack_sent", title=title)

        except Exception as exc:
            log.error(
                "notifier.slack_exception",
                error=str(exc),
                trace=traceback.format_exc(),
            )

    def _send_email(self, title: str, body_text: str) -> None:
        """Send a plain-text email via SMTP."""
        if not all([self._smtp_host, self._smtp_user, self._email_to]):
            return

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[vuln-ai] {title}"
            msg["From"]    = self._smtp_user
            msg["To"]      = self._email_to

            # Plain text
            plain = body_text.replace("*", "").replace("`", "")
            msg.attach(MIMEText(plain, "plain"))

            # Simple HTML
            html = (
                "<html><body><pre style='font-family:monospace'>"
                + body_text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                + "</pre></body></html>"
            )
            msg.attach(MIMEText(html, "html"))

            with smtplib.SMTP(self._smtp_host, self._smtp_port) as server:  # type: ignore[arg-type]
                server.ehlo()
                server.starttls()
                if self._smtp_pass:
                    server.login(self._smtp_user, self._smtp_pass)  # type: ignore[arg-type]
                server.sendmail(self._smtp_user, self._email_to, msg.as_string())  # type: ignore[arg-type]

            log.debug("notifier.email_sent", to=self._email_to, subject=msg["Subject"])

        except Exception as exc:
            log.error(
                "notifier.email_exception",
                error=str(exc),
                trace=traceback.format_exc(),
            )


def _now_ts() -> int:
    """Return current UTC Unix timestamp as int."""
    from datetime import datetime, timezone
    return int(datetime.now(timezone.utc).timestamp())
