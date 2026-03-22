# Vuln AI Remediation — Architecture

## Flow

```
Tenable.io
    │
    │  (1) Poll every 5 min  OR  (2) Webhook on new finding
    ▼
Celery Worker  ──────────────────────────────────────────────────────
    │
    │  fetch full plugin + asset details from Tenable API
    ▼
AI Engine (Claude claude-sonnet-4-6)
    │  Input:  plugin_name, CVEs, CVSS, asset OS, tags, description,
    │          vendor solution, scanner plugin_output
    │
    │  Output (strict JSON):
    │    asset_type, risk_summary, fix_type, fix_artefact,
    │    estimated_downtime, confidence, requires_approval,
    │    jira_summary, jira_description, post_fix_verification
    ▼
Jira Client
    │  CREATE issue  (priority = CVSS severity, labels = CVE IDs)
    │  COMMENT       (fix artefact + explanation + verification steps)
    ▼
─ REMEDIATION_MODE=suggest ──────────────────────────────────────────
    │  Stop here. Developer sees Jira ticket + ready-to-run fix.
    │  They can hit POST /vulnerabilities/{id}/apply to trigger it.

─ REMEDIATION_MODE=auto  (confidence=high, requires_approval=false) ─
    ▼
Remediation Engine
    │
    ├── fix_type=ansible    → ansible_runner.run(playbook, inventory)
    ├── fix_type=shell      → SSH + exec generated commands
    ├── fix_type=code_diff  → git apply + commit patch to repo
    ├── fix_type=terraform  → terraform apply generated HCL
    └── fix_type=manual     → skip; developer action required
    │
    ▼
Jira Client
    │  COMMENT  "Fix applied — output: ..."
    │  TRANSITION → In Progress
    ▼
(Future) Tenable re-scan → verify finding is gone → TRANSITION → Done
```

## Ticket State Machine

```
DETECTED → AI_ANALYZED → FIX_READY → APPLYING → APPLIED → VERIFIED
                                              └──────────→ FAILED
```

## Fix Types by Asset

| Asset             | Typical Fix Type | What the AI generates                      |
|-------------------|------------------|--------------------------------------------|
| Network Device    | ansible          | Playbook to upgrade IOS/JunOS/firmware     |
| Cloud VM (Linux)  | shell / ansible  | apt/yum upgrade commands or playbook       |
| Cloud VM (Win)    | ansible          | win_updates / patch playbook               |
| Container Image   | code_diff        | Dockerfile base image bump or dep update   |
| Application code  | code_diff        | requirements.txt / package.json diff       |
| Cloud config      | terraform        | Security group, IAM policy, S3 ACL patch   |
| Manual only       | manual           | Step-by-step runbook in Jira               |

## Jira Ticket Structure

```
Summary:   [CVE-2024-XXXX] OpenSSH RCE on prod-web-01 (CVSS 9.8 Critical)
Priority:  Highest
Labels:    vulnerability, tenable, severity-critical, CVE-2024-XXXX
Description:
  Risk: Unauthenticated remote code execution via heap overflow in sshd.
  Asset: prod-web-01 (10.0.1.50) — Ubuntu 22.04 on AWS (i-0abc123)
  Fix: Upgrade openssh-server to >= 9.6p1
  Estimated downtime: <5min
  Confidence: high

  [Fix Artefact — Ansible Playbook attached in comment]
  [Verification: ssh -V | grep "OpenSSH_9.6"]
```

## Environment Variables

See `.env.example` for full list.

Key flags:
- `REMEDIATION_MODE=suggest`  — AI generates fix, posts to Jira, waits for human
- `REMEDIATION_MODE=auto`     — AI generates + applies fix if confidence=high and requires_approval=false
- `SEVERITIES=["critical","high"]` — which Tenable severities to process

## Running Locally

```bash
cp .env.example .env
# fill in keys

docker-compose up -d postgres redis
pip install -r requirements.txt

# Start API
uvicorn src.api:app --reload

# Start worker + scheduler
celery -A src.worker worker --beat -l info
```

## Running via Docker

```bash
docker-compose up --build
```
