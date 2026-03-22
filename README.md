# VulnPilot

Enterprise-grade, AI-powered vulnerability remediation platform. VulnPilot ingests security findings from Tenable (cloud and on-premises), uses Claude AI to generate executable fix artefacts, applies them in a gated testbed-first workflow, and closes the loop back into Tenable and Jira.

---

## Overview

Security teams face a growing backlog of vulnerabilities with no scalable way to remediate them. VulnPilot automates the entire remediation lifecycle — from detection to verified production patch — with a human approval gate before anything touches production.

**Core flow:**

```
Tenable finding detected
  -> AI generates fix artefact + rollback plan
  -> Jira ticket created with full context
  -> Fix applied to testbed environment
  -> Verification command confirms patch success
  -> Developer reviews in Jira and approves
  -> Fix applied to production
  -> Tenable re-scan confirms vulnerability is closed
```

---

## Features

- **Dual Tenable support** — Tenable.io (SaaS) and Tenable.sc (on-premises SecurityCenter)
- **Incremental sync** — `indexed_at` cursor for Tenable.io; epoch cursor for Tenable.sc; no redundant processing
- **AI-generated fixes** — Claude generates Ansible playbooks, shell scripts, code diffs, or Terraform plans based on asset type
- **Asset-aware prompting** — separate prompt strategies for cloud VMs, network devices, containers, applications, and databases
- **Risk prioritization** — VPR x 4 + CVSS3 x 2 + age/state bonuses; P1/P2/P3/P4 buckets
- **Testbed-first workflow** — fixes are verified in a testbed environment before production is touched
- **Human approval gate** — Jira workflow transition required before production apply
- **Automatic rollback** — `rollback_artefact` applied immediately if production fix fails
- **Risk exceptions** — accept-risk and recast-severity rules written back to Tenable
- **Compliance ingestion** — CIS, DISA STIG, PCI DSS benchmark results via Tenable.io compliance export
- **Notifications** — Slack Block Kit and SMTP email on all key pipeline events
- **REST API** — FastAPI dashboard, asset explorer, compliance viewer, exception management
- **Celery task queue** — async execution with scheduled polling via Celery Beat

---

## Architecture

```
Tenable.io (SaaS)          Tenable.sc (on-prem)
      |                           |
      +------------ IncrementalExporter -----------+
                         |
                   NormalizedFinding
                         |
                    Prioritizer
               (VPR x 4 + CVSS3 x 2)
                         |
              Pipeline Phase 1: Detect
              - Upsert vulnerability record
              - Claude AI generates fix
              - Jira ticket created
                         |
              Pipeline Phase 2: Testbed
              - Resolve testbed host
              - Apply fix artefact
              - Run verification command
              - Post results to Jira
                         |
              Pipeline Phase 3: Approval
              - Poll Jira every 60 seconds
              - Developer approves or rejects
                         |
              Pipeline Phase 4: Production
              - Apply fix to production
              - On failure: rollback artefact
              - Trigger Tenable re-scan
                         |
                  Jira + Slack + Email
```

Full state machine, fix type matrix, Tenable field mapping, and deployment guide: see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Technology Stack

| Layer | Technology |
|-------|-----------|
| AI | Anthropic Claude (claude-sonnet-4-6) |
| API | FastAPI + Uvicorn |
| Task queue | Celery + Redis |
| Database | PostgreSQL + SQLAlchemy + Alembic |
| Tenable integration | httpx + tenacity |
| Jira integration | atlassian-python-api |
| Remediation | ansible-runner, paramiko, subprocess |
| Notifications | slack-sdk, smtplib |
| Configuration | pydantic-settings |
| Logging | structlog |

---

## State Machine

```
DETECTED -> AI_ANALYZED -> FIX_READY -> TESTBED_APPLYING -> TESTBED_APPLIED
  -> TESTBED_VERIFIED -> AWAITING_APPROVAL -> APPROVED -> PROD_APPLYING
  -> PROD_APPLIED -> VERIFIED

Exception paths:
  AWAITING_APPROVAL -> WONT_FIX   (developer rejects or risk accepted)
  PROD_APPLYING     -> FAILED     (rollback triggered automatically)
  FAILED            -> FIX_READY  (retry via API)
```

---

## Fix Types

| Asset Type | Fix Type | Artefact |
|-----------|---------|---------|
| Cloud VM | ansible / shell | Ansible playbook or shell script |
| Network device | ansible | ios_config / junos_config playbook |
| Container | code_diff | Dockerfile FROM update + rebuild |
| Application | code_diff | Dependency lock file diff |
| Database | ansible | Upgrade + backup playbook |
| Unknown | shell | OS-detecting shell script |

---

## Getting Started

### Prerequisites

- Docker and Docker Compose
- Tenable.io API keys or Tenable.sc credentials
- Jira Cloud API token
- Anthropic API key
- SSH access from the worker to your servers

### 1. Clone and configure

```bash
git clone https://github.com/r0hitpilla/VulnPilot.git
cd VulnPilot
cp .env.example .env
```

Edit `.env` with your credentials. Required fields:

```env
ANTHROPIC_API_KEY=sk-ant-...
TENABLE_ACCESS_KEY=your_access_key
TENABLE_SECRET_KEY=your_secret_key
JIRA_URL=https://yourorg.atlassian.net
JIRA_USER=you@yourorg.com
JIRA_API_TOKEN=your_jira_token
JIRA_PROJECT_KEY=SEC
DATABASE_URL=postgresql://vuln_ai:secret@db:5432/vuln_ai
REDIS_URL=redis://redis:6379/0
SSH_USER=ubuntu
SSH_KEY_PATH=/app/.ssh/id_rsa
```

### 2. Add SSH key

```bash
mkdir -p .ssh
cp ~/.ssh/id_rsa .ssh/id_rsa
chmod 600 .ssh/id_rsa
```

Mount it in `docker-compose.yml` under the `worker` service:

```yaml
volumes:
  - ./.ssh:/app/.ssh:ro
```

### 3. Configure Jira workflow

Create two transitions in your Jira project workflow:

- **Awaiting Approval** — set by VulnPilot after testbed verification
- **Approved** — set by the developer to authorise production apply

The transition names must match `JIRA_APPROVAL_TRANSITION` and `JIRA_AWAITING_APPROVAL_TRANSITION` in `.env`.

### 4. Start the platform

```bash
docker compose up -d
```

Services started:
- `db` — PostgreSQL (schema auto-created)
- `redis` — Celery broker
- `api` — FastAPI on port 8000
- `worker` — Celery worker
- `beat` — Celery Beat scheduler (polls Tenable every 5 minutes)

### 5. Verify

```bash
# Platform health and vuln counts
curl http://localhost:8000/dashboard

# All tracked vulnerabilities
curl http://localhost:8000/vulnerabilities

# Force an immediate pipeline run
curl -X POST http://localhost:8000/webhook/tenable \
  -H "Content-Type: application/json" -d '{}'
```

---

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | Yes | — | Claude API key |
| `TENABLE_ACCESS_KEY` | Yes* | — | Tenable.io access key |
| `TENABLE_SECRET_KEY` | Yes* | — | Tenable.io secret key |
| `TENABLE_URL` | No | `https://cloud.tenable.com` | Tenable.io base URL |
| `TENABLE_SC_URL` | No | — | Tenable.sc base URL |
| `TENABLE_SC_USERNAME` | No | — | Tenable.sc username |
| `TENABLE_SC_PASSWORD` | No | — | Tenable.sc password |
| `JIRA_URL` | Yes | — | Jira base URL |
| `JIRA_USER` | Yes | — | Jira user email |
| `JIRA_API_TOKEN` | Yes | — | Jira API token |
| `JIRA_PROJECT_KEY` | No | `SEC` | Jira project key |
| `JIRA_APPROVAL_TRANSITION` | No | `Approved` | Approve transition name |
| `DATABASE_URL` | No | `postgresql://localhost/vuln_ai` | Postgres URL |
| `REDIS_URL` | No | `redis://localhost:6379/0` | Redis URL |
| `POLL_INTERVAL_SECONDS` | No | `300` | Tenable poll frequency |
| `APPROVAL_POLL_SECONDS` | No | `60` | Jira approval check frequency |
| `SEVERITIES` | No | `["critical","high"]` | Severities to process |
| `MAX_FINDINGS_PER_RUN` | No | `50` | Findings cap per pipeline run |
| `SSH_USER` | No | `ubuntu` | SSH username |
| `SSH_KEY_PATH` | No | `~/.ssh/id_rsa` | SSH private key path |
| `TESTBED_HOST_MAP` | No | `{}` | Explicit prod-to-testbed host map |
| `TESTBED_PREFIX_SWAP` | No | `["prod-","tb-"]` | Hostname prefix swap |
| `CODE_REPO_PATH` | No | — | Local git repo for code_diff fixes |
| `TERRAFORM_DIR` | No | — | Directory for Terraform fixes |
| `SLACK_WEBHOOK_URL` | No | — | Slack incoming webhook URL |
| `SLACK_CHANNEL` | No | `#security-alerts` | Slack channel |
| `SMTP_HOST` | No | — | SMTP host for email alerts |
| `SMTP_USER` | No | — | SMTP username |
| `SMTP_PASS` | No | — | SMTP password |
| `ALERT_EMAIL_TO` | No | — | Alert recipient address |
| `COMPLIANCE_SYNC_ENABLED` | No | `false` | Enable compliance ingestion |
| `MSSP_MODE` | No | `false` | Enable multi-tenant mode |

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/dashboard` | Severity counts, P1-P4 buckets, assets at risk, sync times |
| GET | `/vulnerabilities` | All tracked vulnerabilities |
| GET | `/vulnerabilities/{id}` | Single vulnerability detail |
| POST | `/vulnerabilities/{id}/apply` | Manually trigger pipeline for a finding |
| POST | `/vulnerabilities/{id}/accept-risk` | Accept risk — suppress in Tenable |
| POST | `/vulnerabilities/{id}/recast-severity` | Override severity in Tenable |
| GET | `/assets` | All assets with ACR and exposure scores |
| GET | `/assets/{id}/vulnerabilities` | All vulnerabilities for an asset |
| GET | `/compliance` | Compliance findings (filter by status, asset, audit file) |
| GET | `/compliance/summary` | Pass/fail/warning counts per audit file |
| POST | `/webhook/tenable` | Tenable webhook receiver (or manual trigger) |

---

## Risk Exception Management

**Accept risk** (suppress finding in Tenable for N days):

```bash
curl -X POST http://localhost:8000/vulnerabilities/{id}/accept-risk \
  -H "Content-Type: application/json" \
  -d '{"rationale": "Compensating control in place", "expires_days": 90}'
```

**Recast severity** (lower the severity in Tenable):

```bash
curl -X POST http://localhost:8000/vulnerabilities/{id}/recast-severity \
  -H "Content-Type: application/json" \
  -d '{"new_severity": "medium", "rationale": "Not internet-facing"}'
```

Exceptions are stored with an expiry date and automatically revoked when they expire (daily check).

---

## Compliance

Enable compliance ingestion for CIS, DISA STIG, and PCI DSS benchmark results:

```env
COMPLIANCE_SYNC_ENABLED=true
COMPLIANCE_POLL_INTERVAL_SECONDS=3600
```

Query results:

```bash
# All failed checks
curl "http://localhost:8000/compliance?status=FAILED"

# Failed checks for a specific asset
curl "http://localhost:8000/compliance?status=FAILED&asset_id={uuid}"

# Summary by audit file
curl http://localhost:8000/compliance/summary
```

---

## Testbed Mapping

VulnPilot resolves testbed hosts using three strategies in order:

1. **Explicit map** — `TESTBED_HOST_MAP={"prod-web-01":"tb-web-01"}`
2. **Tenable tag** — asset tag `testbed:peer` set in Tenable.io
3. **Prefix swap** — `TESTBED_PREFIX_SWAP=["prod-","tb-"]` converts `prod-web-01` to `tb-web-01`

If no testbed is found, the finding skips directly to `AWAITING_APPROVAL` with a note in the Jira ticket.

---

## Tenable.sc (On-Premises)

For SecurityCenter deployments, set:

```env
TENABLE_SC_URL=https://sc.yourorg.internal
TENABLE_SC_USERNAME=admin
TENABLE_SC_PASSWORD=secret
# OR use API key auth:
TENABLE_SC_ACCESS_KEY=your_access_key
TENABLE_SC_SECRET_KEY=your_secret_key
TENABLE_SC_REPOSITORY_IDS=[1,2,3]
```

Tenable.sc uses a different API (`/rest/analysis` with pagination, `/rest/acceptRiskRule`, `/rest/recastRiskRule`, native `/rest/ticket`). VulnPilot normalises both sources to the same internal schema.

---

## MSSP Multi-Tenancy

Set `MSSP_MODE=true` to enable multi-tenant mode. The current release provides the flag and `DEFAULT_TENANT_ID` as extension points. Full per-tenant credential isolation and data scoping requires adding `tenant_id` columns to the data models and routing credentials through a secrets manager (AWS Secrets Manager, HashiCorp Vault). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the recommended extension pattern.

---

## Project Structure

```
src/
  tenable/
    client_io.py       Tenable.io SaaS client
    client_sc.py       Tenable.sc on-premises client
    normalizer.py      Unified NormalizedFinding schema
    exporter.py        Incremental sync with cursor management
  ai/
    engine.py          Claude API calls + JSON parsing
    prompts.py         Asset-type-specific prompt templates
    prioritizer.py     VPR + CVSS3 risk scoring and bucketing
  remediation/
    engine.py          Fix executor (Ansible, shell, code_diff, Terraform)
    rollback.py        Rollback executor for production failures
    exceptions.py      Tenable accept-risk and recast-severity rules
  compliance/
    ingestor.py        Compliance export ingestion and storage
  notifications/
    notifier.py        Slack Block Kit and SMTP email
  jira/
    client.py          Ticket creation, comments, transition polling
  testbed/
    resolver.py        Prod-to-testbed host resolution
    verifier.py        SSH verification command execution
  models/
    vulnerability.py   Core vulnerability + state machine model
    asset.py           Asset model with ACR/exposure scores
    risk_exception.py  Risk acceptance audit records
    sync_state.py      Incremental export cursor storage
  pipeline.py          4-phase orchestration
  worker.py            Celery tasks and beat schedule
  api.py               FastAPI REST layer
  config.py            Pydantic-Settings from environment
  db.py                SQLAlchemy engine and session factory
docs/
  ARCHITECTURE.md      Full architecture reference
docker-compose.yml
Dockerfile
requirements.txt
.env.example
```

---

## License

MIT
