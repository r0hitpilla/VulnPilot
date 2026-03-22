from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # ── Anthropic ─────────────────────────────────────────────────────────────
    ANTHROPIC_API_KEY: str

    # ── Tenable.io (SaaS) ─────────────────────────────────────────────────────
    TENABLE_ACCESS_KEY: str
    TENABLE_SECRET_KEY: str
    TENABLE_URL: str        = "https://cloud.tenable.com"
    # Optional: scan ID to trigger re-scan after prod apply
    TENABLE_SCAN_ID: str    = ""

    # ── Tenable.sc (on-premises SecurityCenter) ───────────────────────────────
    TENABLE_SC_URL:           str        = ""
    TENABLE_SC_USERNAME:      str        = ""
    TENABLE_SC_PASSWORD:      str        = ""
    TENABLE_SC_ACCESS_KEY:    str        = ""
    TENABLE_SC_SECRET_KEY:    str        = ""
    # Comma-separated list of repository IDs to scope SC vulnerability queries
    TENABLE_SC_REPOSITORY_IDS: list[int] = []

    # ── Jira ──────────────────────────────────────────────────────────────────
    JIRA_URL:           str
    JIRA_USER:          str
    JIRA_API_TOKEN:     str
    JIRA_PROJECT_KEY:   str = "SEC"
    # Name of the Jira transition that means "developer approved, push to prod"
    JIRA_APPROVAL_TRANSITION:           str = "Approved"
    # Name of the Jira transition to set when waiting for developer approval
    JIRA_AWAITING_APPROVAL_TRANSITION:  str = "Awaiting Approval"

    # ── Database ──────────────────────────────────────────────────────────────
    DATABASE_URL: str = "postgresql://localhost/vuln_ai"

    # ── Redis / Celery ────────────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"

    # ── Polling intervals (seconds) ───────────────────────────────────────────
    POLL_INTERVAL_SECONDS:  int = 300   # how often to check Tenable for new findings
    APPROVAL_POLL_SECONDS:  int = 60    # how often to check Jira for developer approvals

    # ── Which Tenable severities to process ───────────────────────────────────
    SEVERITIES: list[str] = ["critical", "high"]

    # ── SSH credentials (used for shell + verification) ───────────────────────
    SSH_USER:       str = "ubuntu"
    SSH_KEY_PATH:   str = "~/.ssh/id_rsa"

    # ── Testbed host mapping ──────────────────────────────────────────────────
    # Explicit map: {"prod-web-01": "10.0.2.50", "10.0.1.50": "10.0.2.50"}
    TESTBED_HOST_MAP:     dict  = {}
    # Prefix swap: ("prod-", "tb-")  →  prod-web-01 becomes tb-web-01
    TESTBED_PREFIX_SWAP:  tuple = ("prod-", "tb-")

    # ── Code / Terraform paths (fix type artefacts) ───────────────────────────
    CODE_REPO_PATH:  str = ""
    TERRAFORM_DIR:   str = ""

    # ── Slack ─────────────────────────────────────────────────────────────────
    SLACK_WEBHOOK_URL: str = ""
    SLACK_CHANNEL:     str = "#security-alerts"

    # ── Email (SMTP) ──────────────────────────────────────────────────────────
    SMTP_HOST:      str = ""
    SMTP_PORT:      int = 587
    SMTP_USER:      str = ""
    SMTP_PASS:      str = ""
    ALERT_EMAIL_TO: str = ""

    # ── MSSP multi-tenancy ────────────────────────────────────────────────────
    # When True, all findings and exceptions are scoped by tenant_id
    MSSP_MODE:          bool = False
    DEFAULT_TENANT_ID:  str  = "default"

    # ── Compliance sync ───────────────────────────────────────────────────────
    COMPLIANCE_SYNC_ENABLED:         bool = False
    COMPLIANCE_POLL_INTERVAL_SECONDS: int = 3600   # 1 hour

    # ── Risk exception expiry ─────────────────────────────────────────────────
    # How often to check for expired RiskExceptions and remove Tenable rules
    EXCEPTION_EXPIRY_CHECK_INTERVAL_SECONDS: int = 86400  # daily

    # ── Pipeline caps ─────────────────────────────────────────────────────────
    # Maximum number of findings to process per pipeline run
    MAX_FINDINGS_PER_RUN: int = 50

    class Config:
        env_file = ".env"
        extra    = "ignore"


settings = Settings()
