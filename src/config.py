from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Anthropic
    ANTHROPIC_API_KEY: str

    # Tenable
    TENABLE_ACCESS_KEY: str
    TENABLE_SECRET_KEY: str
    TENABLE_URL: str = "https://cloud.tenable.com"

    # Jira
    JIRA_URL: str
    JIRA_USER: str
    JIRA_API_TOKEN: str
    JIRA_PROJECT_KEY: str = "SEC"

    # Database
    DATABASE_URL: str = "postgresql://localhost/vuln_ai"

    # Redis / Celery
    REDIS_URL: str = "redis://localhost:6379/0"

    # Remediation
    REMEDIATION_MODE: str = "suggest"   # "suggest" | "auto"
    POLL_INTERVAL_SECONDS: int = 300
    SEVERITIES: list[str] = ["critical", "high"]  # which severities to process

    # SSH (for shell fix type)
    SSH_USER: str = "ubuntu"
    SSH_KEY_PATH: str = "~/.ssh/id_rsa"

    # Code repo local path (for code_diff fix type)
    CODE_REPO_PATH: str = ""

    # Terraform directory (for terraform fix type)
    TERRAFORM_DIR: str = ""

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
