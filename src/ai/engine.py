"""
AI Analysis & Fix Generation Engine — uses Claude to:
1. Classify the asset type and attack surface
2. Generate an exact remediation (Ansible playbook, shell command,
   code diff, Terraform patch, or manual runbook)
3. Produce a Jira-ready summary for the developer
"""
import json
import anthropic
from src.config import settings
import structlog

log = structlog.get_logger()

client = anthropic.Anthropic(api_key=settings.ANTHROPIC_API_KEY)
MODEL  = "claude-sonnet-4-6"

# ── SYSTEM PROMPT ─────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """
You are a senior security engineer and automated vulnerability remediation system.

Your job:
1. Analyse a vulnerability finding from Tenable.
2. Determine the asset type and exact remediation path.
3. Generate production-ready fix artefacts (Ansible playbook, shell commands,
   code diff, Terraform snippet, or a manual runbook step-by-step).
4. Write a concise Jira ticket summary that a developer can act on immediately.

Rules:
- Be precise. Provide exact commands, package versions, file paths.
- If you cannot safely auto-remediate (e.g. requires business sign-off, could
  cause downtime), set fix_type to "manual" and provide a clear runbook.
- Never fabricate CVE details. Use only what is provided.
- Output ONLY valid JSON — no markdown fences, no extra text.

Output schema (strict JSON):
{
  "asset_type": "network_device | cloud_vm | container | application | database | unknown",
  "risk_summary": "1-2 sentence plain-English description of the risk",
  "fix_type": "ansible | shell | code_diff | terraform | manual",
  "fix_artefact": "<the actual fix — playbook YAML, shell script, unified diff, Terraform HCL, or step-by-step runbook>",
  "fix_explanation": "Why this fix resolves the vulnerability",
  "estimated_downtime": "none | <5min | 5-30min | >30min | unknown",
  "confidence": "high | medium | low",
  "jira_summary": "One-line Jira ticket title",
  "jira_description": "Full Jira description in Atlassian markdown — include CVEs, CVSS, asset, what was found, what the fix does, and any caveats",
  "requires_approval": true | false,
  "post_fix_verification": "How to verify the fix worked (command or check)"
}
""".strip()


def analyze_and_fix(finding: dict) -> dict:
    """
    Main entry point. Pass the normalized finding dict from TenableClient.normalize_finding().
    Returns the parsed AI response dict.
    """
    user_message = _build_user_message(finding)
    log.info("ai.analyze_start", plugin=finding.get("plugin_name"), asset=finding.get("asset_hostname"))

    response = client.messages.create(
        model=MODEL,
        max_tokens=4096,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_message}],
    )
    raw = response.content[0].text.strip()

    try:
        result = json.loads(raw)
    except json.JSONDecodeError:
        # Attempt to extract JSON if model added any framing text
        import re
        match = re.search(r'\{[\s\S]+\}', raw)
        if match:
            result = json.loads(match.group())
        else:
            raise ValueError(f"AI returned non-JSON: {raw[:200]}")

    log.info(
        "ai.analyze_done",
        fix_type=result.get("fix_type"),
        confidence=result.get("confidence"),
        requires_approval=result.get("requires_approval"),
    )
    return result


def _build_user_message(f: dict) -> str:
    cves = ", ".join(f.get("cve_ids") or []) or "None listed"
    tags = json.dumps(f.get("asset_tags") or {}, indent=2)
    return f"""
## Vulnerability Finding from Tenable

**Plugin:** {f.get('plugin_id')} — {f.get('plugin_name')}
**CVEs:** {cves}
**CVSS Score:** {f.get('cvss_score')}
**Severity:** {f.get('severity', '').upper()}

## Affected Asset
- **Hostname:** {f.get('asset_hostname')}
- **IP:** {f.get('asset_ip')}
- **OS / Platform:** {f.get('asset_os')}
- **Cloud Tags:**
{tags}

## Vulnerability Description
{f.get('description', 'Not provided')}

## Vendor-Suggested Solution
{f.get('solution', 'Not provided')}

## Tenable Scanner Output
{f.get('plugin_output', 'Not provided')}

---
Generate the remediation artefact and Jira ticket content as described.
""".strip()
