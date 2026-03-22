from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Anthropic
    ANTHROPIC_API_KEY: str

    # Tenable
    TENABLE_ACCESS_KEY: str
    TENABLE_SECRET_KEY: str
    TENABLE_URL: str        = "https://cloud.tenable.com"
    TENABLE_SCAN_ID: str    = ""   # optional: scan ID to trigger re-scan after prod apply

    # Jira
    JIRA_URL: str
    JIRA_USER: str
    JIRA_API_TOKEN: str
    JIRA_PROJECT_KEY: str   = "SEC"
    # Name of the Jira transition that means "developer approved, push to prod"
    JIRA_APPROVAL_TRANSITION: str           = "Approved"
    # Name of the Jira transition to set when waiting for approval
    JIRA_AWAITING_APPROVAL_TRANSITION: str  = "Awaiting Approval"

    # Database
    DATABASE_URL: str = "postgresql://localhost/vuln_ai"

    # Redis / Celery
    REDIS_URL: str = "redis://localhost:6379/0"

    # Polling intervals (seconds)
    POLL_INTERVAL_SECONDS: int  = 300   # how often to check Tenable for new findings
    APPROVAL_POLL_SECONDS: int  = 60    # how often to check Jira for developer approvals

    # Which Tenable severities to process
    SEVERITIES: list[str] = ["critical", "high"]

    # SSH credentials (used for shell + verification)
    SSH_USER: str       = "ubuntu"
    SSH_KEY_PATH: str   = "~/.ssh/id_rsa"

    # Testbed mapping
    # Explicit map: {"prod-web-01": "10.0.2.50", "10.0.1.50": "10.0.2.50"}
    TESTBED_HOST_MAP: dict = {}
    # Prefix swap: ("prod-", "tb-")  →  prod-web-01 becomes tb-web-01
    TESTBED_PREFIX_SWAP: tuple = ("prod-", "tb-")

    # Code repo local path (for code_diff fix type)
    CODE_REPO_PATH: str  = ""

    # Terraform directory (for terraform fix type)
    TERRAFORM_DIR: str   = ""

    class Config:
        env_file = ".env"
        extra    = "ignore"


settings = Settings()
