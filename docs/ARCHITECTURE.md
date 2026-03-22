# Architecture — vuln-ai-remediation

## 1. Overview

vuln-ai-remediation is an enterprise-grade, AI-powered vulnerability remediation
platform. It ingests security findings from Tenable (SaaS or on-premises), uses
Claude AI to generate executable fix artefacts, applies them in a gated
testbed-first workflow, and closes the loop back into Tenable and Jira.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                         DATA SOURCES                                         │
│                                                                              │
│  ┌─────────────────┐          ┌─────────────────────────────────────────┐   │
│  │  Tenable.io     │          │  Tenable.sc (on-prem SecurityCenter)    │   │
│  │  (SaaS)         │          │  - Session token or API key auth        │   │
│  │  - Bulk export  │          │  - /rest/analysis (paginated)           │   │
│  │  - indexed_at   │          │  - since_epoch cursor                   │   │
│  │    cursor       │          │  - acceptRiskRule / recastRiskRule       │   │
│  └────────┬────────┘          └──────────────────┬──────────────────────┘   │
│           │                                       │                          │
└───────────┼───────────────────────────────────────┼──────────────────────────┘
            │                                       │
            ▼                                       ▼
┌───────────────────────────────────────────────────────────────────────┐
│               IncrementalExporter (src/tenable/exporter.py)           │
│  - Reads/writes sync_states cursor per (source, export_type)          │
│  - Yields NormalizedFinding via normalizer.py                         │
└───────────────────────────────┬───────────────────────────────────────┘
                                │  list[NormalizedFinding]
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│                Prioritizer (src/ai/prioritizer.py)                    │
│  score = (vpr*4) + (cvss3*2) + age_bonus + state_bonus               │
│  Buckets: P1 (>=35) / P2 (>=25) / P3 (>=15) / P4 (<15)              │
│  filter_actionable() caps at MAX_FINDINGS_PER_RUN                     │
└───────────────────────────────┬───────────────────────────────────────┘
                                │  list[PrioritizedFinding]
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│            Pipeline Phase 1 — Detect, Analyze, Ticket                 │
│  (src/pipeline.py → _phase1_detect_and_ticket)                        │
│                                                                        │
│  1. Upsert Vulnerability record (state=DETECTED)                      │
│  2. Call Claude AI with asset-type-specific prompt                    │
│     (src/ai/prompts.py → SYSTEM_PROMPT + build_prompt)               │
│  3. Parse JSON response → fix_artefact, rollback_artefact, etc.       │
│  4. Create Jira ticket (state=FIX_READY)                              │
│  5. Queue run_testbed_task                                             │
└───────────────────────────────┬───────────────────────────────────────┘
                                │  Celery: run_testbed_task
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│           Pipeline Phase 2 — Testbed Apply + Verify                   │
│  (src/pipeline.py → run_testbed_phase)                                │
│                                                                        │
│  1. Resolve testbed IP via TestbedResolver                            │
│  2. Apply fix_artefact to testbed (RemediationEngine)                 │
│  3. Run post_fix_verification command (TestbedVerifier)               │
│  4. Post results to Jira comment                                      │
│  5. Transition to AWAITING_APPROVAL                                   │
└───────────────────────────────┬───────────────────────────────────────┘
                                │  Celery Beat: poll_approvals_task
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│           Pipeline Phase 3 — Approval Gate                            │
│  (src/pipeline.py → poll_approvals)                                   │
│                                                                        │
│  Jira transition "Approved"   → state=APPROVED, queue prod task       │
│  Jira transition "Rejected"   → state=WONT_FIX                       │
└───────────────────────────────┬───────────────────────────────────────┘
                                │  Celery: apply_to_production_task
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│           Pipeline Phase 4 — Production Apply                         │
│  (src/pipeline.py → apply_to_production)                              │
│                                                                        │
│  Success → state=PROD_APPLIED → trigger Tenable re-scan              │
│  Failure → RollbackEngine.rollback() → Notifier.notify_prod_failed() │
└───────────────────────────────────────────────────────────────────────┘
                    │                          │
                    ▼                          ▼
            ┌──────────────┐         ┌──────────────────────┐
            │  Jira Cloud  │         │  Slack + Email        │
            │  (tickets,   │         │  (src/notifications/  │
            │   comments,  │         │   notifier.py)        │
            │   transitions│         └──────────────────────┘
            └──────────────┘
```

---

## 2. Component Descriptions

| Component | File | Responsibility |
|-----------|------|----------------|
| Tenable.io client | `src/tenable/client_io.py` | Bulk vuln/asset/compliance export, scan launch, recast rules, exclusions, tags |
| Tenable.sc client | `src/tenable/client_sc.py` | Session/API-key auth, paginated analysis query, accept/recast risk rules, native tickets, alerts |
| Normalizer | `src/tenable/normalizer.py` | Maps raw IO or SC finding dicts to `NormalizedFinding` dataclass |
| Incremental exporter | `src/tenable/exporter.py` | Cursor-based incremental sync; persists `SyncState` per (source, export_type) |
| Prioritizer | `src/ai/prioritizer.py` | Scores findings, assigns P1-P4 buckets, groups by asset, filters actionable set |
| Prompt builder | `src/ai/prompts.py` | Asset-type-specific Claude prompts; enforces JSON output schema |
| AI engine | `src/ai/engine.py` | Calls Anthropic API, parses JSON response |
| Pipeline | `src/pipeline.py` | Orchestrates all 4 phases; called by Celery tasks |
| Remediation engine | `src/remediation/engine.py` | Executes fix artefact (Ansible, shell, code diff, Terraform) |
| Rollback engine | `src/remediation/rollback.py` | Applies rollback_artefact when production apply fails |
| Exception manager | `src/remediation/exceptions.py` | Creates accept-risk / recast-severity rules in Tenable |
| Compliance ingestor | `src/compliance/ingestor.py` | Ingests IO compliance export, normalises, persists `ComplianceFindingModel` |
| Notifier | `src/notifications/notifier.py` | Sends Block Kit Slack messages and SMTP emails on pipeline events |
| Jira client | `src/jira/client.py` | Creates tickets, posts comments, reads transitions |
| Testbed resolver | `src/testbed/resolver.py` | Maps production host to testbed equivalent |
| Testbed verifier | `src/testbed/verifier.py` | Runs post_fix_verification command via SSH |
| Worker | `src/worker.py` | Celery task definitions and beat schedule |
| API | `src/api.py` | FastAPI REST layer |
| Config | `src/config.py` | Pydantic-Settings from environment / .env |
| DB | `src/db.py` | SQLAlchemy engine, session factory, init_db |

---

## 3. State Machine

All 12 states defined in `TicketState` (src/models/vulnerability.py):

```
DETECTED
  |  AI analysis + Jira ticket created
  v
AI_ANALYZED
  |  Jira ticket URL stored
  v
FIX_READY
  |  run_testbed_task queued
  v
TESTBED_APPLYING
  |  RemediationEngine.apply() executing
  v
TESTBED_APPLIED
  |  fix applied to testbed
  v
TESTBED_VERIFIED
  |  post_fix_verification passed
  v
AWAITING_APPROVAL     <-- (also reached directly if no testbed is configured)
  |                        |
  |  developer approves    |  developer rejects
  v                        v
APPROVED             WONT_FIX  <-- (also set by /accept-risk API endpoint)
  |
  |  apply_to_production_task executes
  v
PROD_APPLYING
  |              |
  | success      | failure
  v              v
PROD_APPLIED   FAILED  --> RollbackEngine.rollback()
  |
  |  Tenable re-scan confirms fix
  v
VERIFIED
```

Transitions allowed from `FAILED`:
- Back to `FIX_READY` via `POST /vulnerabilities/{id}/apply` for a retry

---

## 4. Fix Type Matrix

| Asset Type | Preferred Fix Type | Artefact Format | Notes |
|------------|--------------------|-----------------|-------|
| `cloud_vm` | `ansible` / `shell` | Ansible playbook YAML or shell script | Prefer SSM Run Command over inbound SSH |
| `network_device` | `ansible` | Ansible playbook using `ios_config` / `junos_config` | Must backup running-config first |
| `container` | `code_diff` | Dockerfile FROM update + rebuild commands | Fix the image; redeploy |
| `application` | `code_diff` | Package lock file diff | Triggers CI pipeline |
| `database` | `ansible` | Full upgrade + backup playbook | `requires_approval=true` for major versions |
| `unknown` | `shell` | Generic package manager commands | OS detection included in script |

Fix types and their executors:

| fix_type | Executor | Required config |
|----------|----------|-----------------|
| `ansible` | `ansible_runner.run()` | `SSH_USER`, `SSH_KEY_PATH` |
| `shell` | `paramiko.SSHClient` | `SSH_USER`, `SSH_KEY_PATH` |
| `code_diff` | `git apply` + commit | `CODE_REPO_PATH` |
| `terraform` | `terraform plan/apply` | `TERRAFORM_DIR` |
| `manual` | No-op | Jira contains the runbook |

---

## 5. Tenable Integration

### Tenable.io (SaaS)

Authentication: `X-ApiKeys: accessKey=X; secretKey=Y` header on all requests.

**Vulnerability export (incremental):**
```
POST /vulns/export  ->  export_uuid
GET  /vulns/export/{uuid}/status  ->  poll until FINISHED
GET  /vulns/export/{uuid}/chunks/{n}  ->  yield dicts
```
Incremental sync uses the `indexed_at` field — each finding carries a Unix
timestamp of when Tenable indexed the change. The exporter stores the highest
`indexed_at` seen as the cursor for the next run.

**Compliance export:**
```
POST /compliance/export  ->  export_uuid  (same pattern as vulns)
```

**Asset export:**
```
POST /assets/v2/export  ->  export_uuid  (same pattern)
```

**Risk rules:**
- `POST /v1/recast/rules` — override severity
- `POST /exclusions` — prevent scanning an IP/CIDR

### Tenable.sc (on-premises)

Authentication options:
1. Session token: `POST /rest/token` -> store token in `X-SecurityCenter` header.
   Token is invalidated on `DELETE /rest/token`.
2. API key: `x-apikey: accesskey=X; secretkey=Y` header (no login step).

**Vulnerability query (paginated):**
```
POST /rest/analysis
  {
    "type": "vuln",
    "sourceType": "cumulative",
    "startOffset": 0,
    "endOffset": 999,
    "query": {"tool": "vulndetails", "filters": [...]}
  }
```
Pages of 1000 records. Repeat with `startOffset += 1000` until
`startOffset >= totalRecords`.

Incremental sync: the `lastSeen` filter (`filterName: "lastSeen"`) accepts
a Unix epoch. The exporter stores the run-start timestamp as the cursor.

**Risk rules:**
- `POST /rest/acceptRiskRule` — true accept-risk with expiry
- `POST /rest/recastRiskRule` — severity override

### Normalizer field mapping

| NormalizedFinding field | Tenable.io path | Tenable.sc path |
|------------------------|-----------------|-----------------|
| `plugin_id` | `plugin.id` | `pluginID` |
| `plugin_name` | `plugin.name` | `pluginName` |
| `plugin_family` | `plugin.family.name` | `family.name` |
| `cve_list` | `plugin.cve` (list) | `cve` (comma-sep string) |
| `asset_id` | `asset.uuid` | `uniqueness` |
| `asset_name` | `asset.hostname` | `netbiosName` / `dnsName` |
| `ip_address` | `asset.ipv4` | `ip` |
| `fqdn` | `asset.fqdn` | `dnsName` |
| `os` | `asset.operating_system` (list) | `operatingSystem` |
| `severity` | `severity` (string) | `severity.name` |
| `vpr_score` | `vpr_score` (float) | `vprScore` (string) |
| `cvss3_score` | `plugin.cvss3_base_score` | `cvssV3BaseScore` |
| `cvss3_vector` | `plugin.cvss3_vector` | `cvssV3Vector` |
| `first_found` | `first_found` (ISO string) | `firstSeen` (epoch string) |
| `last_found` | `last_found` (ISO string) | `lastSeen` (epoch string) |
| `indexed_at` | `indexed_at` (int) | `None` |
| `description` | `plugin.description` | `pluginText` |
| `solution` | `plugin.solution` | `solution` |
| `synopsis` | `plugin.synopsis` | `synopsis` |

---

## 6. AI Engine

### Prompt design

Two-message conversation sent to Claude:

1. **System prompt** (`SYSTEM_PROMPT` in `src/ai/prompts.py`):
   - Defines the AI's role: expert security engineer + automation architect
   - States output contract: single JSON object, no prose
   - Enumerates the JSON schema with field descriptions

2. **User prompt** (`build_prompt()` in `src/ai/prompts.py`):
   - Asset-type-specific context block (tool references, constraints)
   - Structured finding summary table (plugin, CVEs, scores, asset info)
   - Full plugin description, synopsis, and solution text
   - Optional additional plugin metadata (exploit availability, patch date)

Asset types and their prompt focus:
- `network_device` — CLI commands, config backup, rolling restart
- `cloud_vm` — SSM Run Command, package manager, IMDSv2
- `container` — base image rebuild, Dockerfile diff, registry push
- `application` — dependency upgrade diff, lock file, CI trigger
- `database` — engine upgrade, backup, maintenance window
- `unknown` — OS-detecting shell script

### JSON output schema

```json
{
  "asset_type":           "string",
  "fix_type":             "ansible|shell|code_diff|terraform|manual",
  "fix_artefact":         "string — complete, executable fix",
  "confidence":           0.0-1.0,
  "requires_approval":    true|false,
  "estimated_downtime":   "string",
  "rollback_artefact":    "string — complete rollback instructions",
  "jira_summary":         "string <=80 chars",
  "jira_description":     "string — full markdown",
  "post_fix_verification":"string — shell command"
}
```

### Confidence scoring

Claude returns `confidence: 0.0-1.0`. The pipeline uses this to:
- Set `requires_approval=true` for confidence < 0.7 (override safety net)
- Include confidence in the Jira ticket description
- Log low-confidence remediations for human review

---

## 7. Testbed Flow

```
Phase 1 complete
      |
      v
TestbedResolver.resolve(finding)
  +- Check TESTBED_HOST_MAP for explicit mapping
  +- Apply TESTBED_PREFIX_SWAP (e.g. prod-web-01 -> tb-web-01)
  +- Return None if no testbed found

No testbed? --> Skip to AWAITING_APPROVAL with Jira comment
      |
Testbed found? --> TESTBED_APPLYING
      |
RemediationEngine.apply(testbed_finding, ai)
  +- fix_type dispatch (ansible / shell / code_diff / terraform / manual)
  +- target IP = testbed_ip (NOT production IP)
      |
      +- Failure --> FAILED + Jira comment
      |
      v
TESTBED_APPLIED

TestbedVerifier.verify(testbed_ip, post_fix_verification)
  +- SSH to testbed, run verification command
  +- RC=0 -> passed, RC!=0 -> failed
      |
      +- Failure --> FAILED + Jira comment
      |
      v
TESTBED_VERIFIED
Jira comment with testbed output + verification result
      |
      v
AWAITING_APPROVAL
```

---

## 8. Approval Flow

```
AWAITING_APPROVAL
      |
      |  (Celery Beat: poll_approvals_task every APPROVAL_POLL_SECONDS)
      |
      v
JiraClient.is_approved(ticket_id)
  +- Checks if current Jira status == JIRA_APPROVAL_TRANSITION

JiraClient.is_rejected(ticket_id)
  +- Checks if current Jira status leads to rejection

      +- Approved --> APPROVED
      |               apply_to_production_task.delay(vuln_id)
      |
      +- Rejected --> WONT_FIX
```

Jira transitions are configurable:
- `JIRA_APPROVAL_TRANSITION` (default: "Approved")
- `JIRA_AWAITING_APPROVAL_TRANSITION` (default: "Awaiting Approval")

The developer reviews the Jira ticket which contains:
- Full AI analysis with confidence score
- Testbed apply output
- Verification command output
- `fix_artefact` (the exact change that will be applied to production)
- `rollback_artefact` (what will run if production apply fails)
- `estimated_downtime`
- `post_fix_verification` command

---

## 9. Rollback Flow

```
Production apply fails (RemediationEngine returns success=False)
      |
      v
RollbackEngine.rollback(vuln, target_host)
  +- Dispatch on fix_type:
      +- ansible    -> run rollback_artefact as Ansible playbook
      +- shell      -> SSH + run rollback_artefact as shell script
      +- code_diff  -> git apply -R (reverse patch) or git revert <sha>
      +- terraform  -> terraform state push or apply with rollback HCL
      +- manual     -> log rollback runbook, return True (human acts)

      +- Rollback success --> Jira comment "Rollback succeeded"
      |                        Notifier.notify_rollback_triggered()
      |
      +- Rollback failure --> log.critical(...)
                               Notifier.notify_prod_failed() with error
                               vuln.state = FAILED
                               Jira comment "CRITICAL: Rollback also failed"
```

---

## 10. Risk Exception Flow

```
Developer calls POST /vulnerabilities/{id}/accept-risk
  or POST /vulnerabilities/{id}/recast-severity

      v
ExceptionManager (src/remediation/exceptions.py)
  +- finding.source == "tenable_io"
  |     +- TenableIOClient.create_recast_rule(new_severity="info")
  |
  +- finding.source == "tenable_sc"
        +- TenableSCClient.create_accept_risk_rule(expires=N days)

      v
RiskException record inserted (plugin_id, asset_uuid, rationale, expires_at)
vuln.state -> WONT_FIX

      v  (Daily: exception_expiry_task)
Expired RiskExceptions (expires_at <= now)
  +- For IO: DELETE /v1/recast/rules/{tenable_rule_id}
  +- For SC: Manual removal warning logged
  +- is_active = False
```

---

## 11. Compliance Ingestion

Tenable.io provides a dedicated `/compliance/export` endpoint for benchmark
check results (CIS, DISA STIG, PCI DSS, etc.).

```
ComplianceIngestor.ingest(since_epoch)
  +- TenableIOClient.export_compliance(since=cursor)
  +- For each check result: _normalize() -> ComplianceFinding dataclass
  +- _upsert() into compliance_findings table
      (keyed on asset_id + check_id — idempotent)
  +- Update sync_states cursor

ComplianceFinding fields:
  asset_id, asset_name, ip_address
  check_name, check_id, audit_file
  status (FAILED / PASSED / WARNING)
  expected_value, actual_value
  first_failed, last_failed
  reference (list of benchmark refs)
  remediation_text
```

Periodic sync: `compliance_sync_task` runs every
`COMPLIANCE_POLL_INTERVAL_SECONDS` (default 1 hour) when
`COMPLIANCE_SYNC_ENABLED=true`.

---

## 12. Notification Events

All notifications are sent via `Notifier` (src/notifications/notifier.py).
Both Slack and email are independently optional — unconfigured channels are
silently skipped.

| Event | Method | Colour |
|-------|--------|--------|
| New finding detected | `notify_new_finding` | Blue |
| Testbed fix verified | `notify_testbed_success` | Green |
| Testbed fix failed | `notify_testbed_failure` | Red |
| Awaiting developer approval | `notify_awaiting_approval` | Yellow |
| Production fix applied | `notify_prod_applied` | Green |
| Production fix failed | `notify_prod_failed` | Red |
| Rollback triggered | `notify_rollback_triggered` | Yellow |
| Risk exception created | `notify_exception_created` | Blue |

Slack messages use Block Kit attachments with colour-coded sidebars.
Email messages include both plain-text and HTML parts.

---

## 13. Deployment Guide

### docker-compose

```yaml
version: "3.9"
services:
  api:
    build: .
    command: uvicorn src.api:app --host 0.0.0.0 --port 8000
    ports:
      - "8000:8000"
    env_file: .env
    depends_on: [db, redis]

  worker:
    build: .
    command: celery -A src.worker worker --loglevel=info --concurrency=4
    env_file: .env
    depends_on: [db, redis]

  beat:
    build: .
    command: celery -A src.worker beat --loglevel=info
    env_file: .env
    depends_on: [db, redis]

  db:
    image: postgres:15
    environment:
      POSTGRES_DB: vuln_ai
      POSTGRES_USER: vuln_ai
      POSTGRES_PASSWORD: secret
    volumes:
      - pgdata:/var/lib/postgresql/data

  redis:
    image: redis:7-alpine

volumes:
  pgdata:
```

### Environment variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | Yes | — | Claude API key |
| `TENABLE_ACCESS_KEY` | Yes* | — | Tenable.io access key (*or SC) |
| `TENABLE_SECRET_KEY` | Yes* | — | Tenable.io secret key |
| `TENABLE_URL` | No | `https://cloud.tenable.com` | Tenable.io base URL |
| `TENABLE_SCAN_ID` | No | `""` | Scan to relaunch post-fix |
| `TENABLE_SC_URL` | No | `""` | SC base URL, e.g. `https://sc.corp` |
| `TENABLE_SC_USERNAME` | No | `""` | SC username (session auth) |
| `TENABLE_SC_PASSWORD` | No | `""` | SC password |
| `TENABLE_SC_ACCESS_KEY` | No | `""` | SC API access key |
| `TENABLE_SC_SECRET_KEY` | No | `""` | SC API secret key |
| `TENABLE_SC_REPOSITORY_IDS` | No | `[]` | SC repository IDs (JSON array) |
| `JIRA_URL` | Yes | — | Jira base URL |
| `JIRA_USER` | Yes | — | Jira user email |
| `JIRA_API_TOKEN` | Yes | — | Jira API token |
| `JIRA_PROJECT_KEY` | No | `SEC` | Jira project for tickets |
| `JIRA_APPROVAL_TRANSITION` | No | `Approved` | Name of approve transition |
| `DATABASE_URL` | No | `postgresql://localhost/vuln_ai` | Postgres connection URL |
| `REDIS_URL` | No | `redis://localhost:6379/0` | Redis/Celery broker URL |
| `POLL_INTERVAL_SECONDS` | No | `300` | Tenable poll frequency |
| `APPROVAL_POLL_SECONDS` | No | `60` | Jira approval poll frequency |
| `SEVERITIES` | No | `["critical","high"]` | Severities to process |
| `SSH_USER` | No | `ubuntu` | SSH username for shell/ansible |
| `SSH_KEY_PATH` | No | `~/.ssh/id_rsa` | SSH private key path |
| `TESTBED_HOST_MAP` | No | `{}` | Explicit prod to testbed map |
| `TESTBED_PREFIX_SWAP` | No | `["prod-","tb-"]` | Prefix swap rule |
| `CODE_REPO_PATH` | No | `""` | Local git repo for code_diff |
| `TERRAFORM_DIR` | No | `""` | Directory for terraform fixes |
| `SLACK_WEBHOOK_URL` | No | `""` | Slack incoming webhook URL |
| `SLACK_CHANNEL` | No | `#security-alerts` | Slack channel |
| `SMTP_HOST` | No | `""` | SMTP host for email alerts |
| `SMTP_PORT` | No | `587` | SMTP port |
| `SMTP_USER` | No | `""` | SMTP username |
| `SMTP_PASS` | No | `""` | SMTP password |
| `ALERT_EMAIL_TO` | No | `""` | Alert recipient email |
| `MSSP_MODE` | No | `false` | Enable multi-tenant scoping |
| `DEFAULT_TENANT_ID` | No | `default` | Default tenant ID |
| `COMPLIANCE_SYNC_ENABLED` | No | `false` | Enable compliance ingestion |
| `COMPLIANCE_POLL_INTERVAL_SECONDS` | No | `3600` | Compliance sync frequency |
| `EXCEPTION_EXPIRY_CHECK_INTERVAL_SECONDS` | No | `86400` | Exception expiry check frequency |
| `MAX_FINDINGS_PER_RUN` | No | `50` | Pipeline cap per run |

---

## 14. MSSP Multi-tenancy

When `MSSP_MODE=true`, the platform is intended for managed security service
providers operating on behalf of multiple client organisations (tenants).

### Current implementation

- `DEFAULT_TENANT_ID` provides a default scope identifier.
- The `MSSP_MODE` flag is available in `settings` for all components to
  inspect at runtime.

### Recommended extension pattern

For full multi-tenancy, extend the data model:

1. Add `tenant_id: str` column to `Vulnerability`, `Asset`,
   `RiskException`, `ComplianceFindingModel`, and `SyncState`.
2. Pass `tenant_id` through the pipeline and filter all queries by it.
3. Store per-tenant Tenable credentials encrypted in a secrets store
   (AWS Secrets Manager, HashiCorp Vault) keyed by `tenant_id`.
4. Extend `IncrementalExporter` to accept a `tenant_id` and load the
   corresponding credentials at runtime.
5. Route Slack and email notifications to per-tenant channels and addresses.

### MSSP API scoping

All API endpoints should accept an optional `tenant_id` query parameter
or read it from a JWT claim when `MSSP_MODE=true`, and apply it as an
additional filter on all database queries.

This design intentionally keeps the MSSP scaffolding minimal in the core
version — the `MSSP_MODE` flag and `DEFAULT_TENANT_ID` are the
extension points.
