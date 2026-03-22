"""
Asset-type-specific prompt templates for Claude.

Each asset class gets a tailored user prompt that puts Claude in the right
context for generating an appropriate fix artefact. The system prompt
establishes Claude's role and the mandatory JSON output contract.

Usage:
    from src.ai.prompts import SYSTEM_PROMPT, build_prompt

    messages = [
        {"role": "system",  "content": SYSTEM_PROMPT},
        {"role": "user",    "content": build_prompt(finding, asset_type="cloud_vm")},
    ]
"""
from __future__ import annotations

import json

from src.tenable.normalizer import NormalizedFinding

# ── System prompt ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """\
You are an expert security engineer and automation architect embedded in an
enterprise vulnerability remediation platform. Your job is to analyse a
security finding and produce a machine-executable remediation artefact that
can be applied to a production asset with zero human intervention.

Rules:
1. You MUST output ONLY a single valid JSON object — no preamble, no markdown
   fences, no commentary before or after the JSON.
2. The JSON MUST conform exactly to the schema described below.
3. Prefer automation over manual steps. Only set fix_type to "manual" when
   the remediation genuinely cannot be automated (e.g., requires physical
   access or vendor engagement).
4. The fix_artefact must be complete and executable. Do not include
   placeholder values or TODO comments.
5. The rollback_artefact must undo every change made by fix_artefact. It
   should be runnable immediately after a failed production apply.
6. Set requires_approval to true for changes that restart services,
   modify kernel parameters, replace binaries, or touch production
   databases during business hours.
7. Keep estimated_downtime accurate — it directly affects change-window
   scheduling.
8. jira_summary must be 80 characters or fewer and begin with the CVE or
   plugin name.
9. post_fix_verification must be a shell command (or Ansible task name)
   that returns exit code 0 only when the vulnerability is remediated.

Output JSON schema:
{
  "asset_type":           "<string — the asset class you detected>",
  "fix_type":             "<ansible|shell|code_diff|terraform|manual>",
  "fix_artefact":         "<string — the complete fix: playbook YAML, shell script, unified diff, HCL, or runbook>",
  "confidence":           <float 0.0–1.0>,
  "requires_approval":    <true|false>,
  "estimated_downtime":   "<string, e.g. '0 minutes' or '5–10 minutes'>",
  "rollback_artefact":    "<string — complete instructions to undo the fix>",
  "jira_summary":         "<string ≤80 chars>",
  "jira_description":     "<string — full markdown description for the Jira ticket>",
  "post_fix_verification":"<string — command to verify fix succeeded>"
}
"""

# ── Asset-specific context blocks ─────────────────────────────────────────────

_CONTEXT_NETWORK_DEVICE = """\
Target asset class: NETWORK DEVICE (router, switch, firewall, load balancer).

Constraints and guidance:
- Configuration must be applied via CLI commands (Cisco IOS/IOS-XE/IOS-XR,
  Juniper JunOS, Arista EOS, Palo Alto PAN-OS, F5 TMSH, etc.).
- Always back up the running config before making changes:
  Cisco: `copy running-config flash:backup-<date>.cfg`
  Junos: `request system snapshot`
- For firmware upgrades: include pre-staging (copy image to device),
  then a reload with a maintenance window.
- Prefer rolling restarts where possible (one node at a time in HA pairs).
- If using Ansible, target the correct network_os module (ios, junos,
  eos, panos, etc.).
- The fix_type should be "ansible" for config changes and "manual" only for
  physical hardware interventions.
- rollback_artefact must restore the previous config from the backup.
"""

_CONTEXT_CLOUD_VM = """\
Target asset class: CLOUD VIRTUAL MACHINE (AWS EC2, Azure VM, GCP Compute).

Constraints and guidance:
- Prefer cloud-native execution: AWS SSM Run Command, Azure Run Command,
  or GCP OS Config for agentless execution without opening inbound SSH.
- For package updates, use the native package manager:
  apt-get (Debian/Ubuntu), yum/dnf (RHEL/CentOS/Amazon Linux),
  zypper (SUSE), apk (Alpine).
- Include IMDSv2 token retrieval where applicable.
- Tag instance after remediation: `aws ec2 create-tags --tags Key=patched,Value=<CVE>`.
- The fix_type should be "ansible" for multi-step procedures or "shell" for
  single-package updates.
- rollback_artefact should downgrade the package or revert via snapshot/AMI
  if available.
"""

_CONTEXT_CONTAINER = """\
Target asset class: CONTAINER / CONTAINER IMAGE.

Constraints and guidance:
- The fix is almost always a base image rebuild, not a runtime patch.
- Produce a Dockerfile diff showing the FROM line update (newer base tag)
  or the RUN layer that applies the security patch.
- Include the full image build, tag, push, and rolling deploy sequence
  (Kubernetes rolling update, ECS service update, etc.).
- Do NOT modify running containers — remediation targets the image and
  triggers a redeploy.
- fix_type should be "code_diff" for Dockerfile changes or "shell" for
  kubectl/ecs-cli commands.
- rollback_artefact must revert the FROM tag and redeploy the previous image.
- Include image digest pinning after the update to prevent regression.
"""

_CONTEXT_APPLICATION = """\
Target asset class: APPLICATION / CODEBASE.

Constraints and guidance:
- Focus on dependency upgrades (npm, pip, Maven, Gradle, Bundler, Cargo, Go mod).
- Produce a unified diff of the relevant lock file (package-lock.json,
  requirements.txt, pom.xml, go.sum, Gemfile.lock, Cargo.lock).
- Include the exact command to perform the upgrade (e.g., `npm audit fix`,
  `pip install --upgrade <pkg>==<safe_version>`).
- If the fix requires a code change (e.g., deprecated API with CVE),
  produce the minimal diff to the source file.
- fix_type should be "code_diff". Indicate the build pipeline trigger step
  in estimated_downtime.
- rollback_artefact should revert the dependency to the previous pinned version.
"""

_CONTEXT_DATABASE = """\
Target asset class: DATABASE SERVER (PostgreSQL, MySQL/MariaDB, Oracle, MSSQL,
MongoDB, Redis, Elasticsearch).

Constraints and guidance:
- Always schedule upgrades during a maintenance window; set
  requires_approval = true for major version upgrades.
- Include pre-upgrade steps: backup via pg_dump / mysqldump / mongodump.
- After upgrade, run ANALYZE / OPTIMIZE TABLE / REINDEX as appropriate.
- For configuration hardening (e.g., disabling old TLS, binding to localhost),
  show the exact config-file diff and the reload command.
- fix_type should be "ansible" for full upgrade workflows, "shell" for
  config-only changes.
- rollback_artefact must restore from the backup taken in pre-upgrade steps.
- estimated_downtime must reflect the replica catch-up time for HA setups.
"""

_CONTEXT_UNKNOWN = """\
Target asset class: GENERIC / UNKNOWN.

Apply a general shell- or Ansible-based remediation using the package manager
most appropriate for the detected OS. If OS is unknown, generate both
apt-get and yum variants separated by OS detection logic.

Focus on:
1. Identifying and updating the vulnerable package.
2. Restarting affected services if required.
3. Verifying the package version after update.
"""

_ASSET_CONTEXT_MAP: dict[str, str] = {
    "network_device": _CONTEXT_NETWORK_DEVICE,
    "cloud_vm":       _CONTEXT_CLOUD_VM,
    "container":      _CONTEXT_CONTAINER,
    "application":    _CONTEXT_APPLICATION,
    "database":       _CONTEXT_DATABASE,
    "unknown":        _CONTEXT_UNKNOWN,
}


# ── Prompt builder ────────────────────────────────────────────────────────────

def build_prompt(
    finding: NormalizedFinding,
    asset_type: str,
    plugin_details: dict | None = None,
) -> str:
    """
    Build the user-turn prompt for Claude.

    Args:
        finding:        NormalizedFinding to remediate.
        asset_type:     Detected asset class string (e.g. "cloud_vm").
                        Falls back to "unknown" if not recognised.
        plugin_details: Optional dict of additional plugin metadata from
                        the Tenable plugin API (XREF, cvss vectors, etc.)
                        to give Claude extra context.

    Returns:
        Complete user-turn prompt string to send to Claude.
    """
    context_block = _ASSET_CONTEXT_MAP.get(asset_type.lower(), _CONTEXT_UNKNOWN)

    # Build a structured finding summary
    cves_str = ", ".join(finding.cve_list) if finding.cve_list else "None listed"
    vpr_str  = f"{finding.vpr_score:.1f}" if finding.vpr_score is not None else "N/A"
    cvss_str = f"{finding.cvss3_score:.1f}" if finding.cvss3_score is not None else "N/A"

    plugin_extra = ""
    if plugin_details:
        # Strip raw output — pass structured metadata only
        trimmed = {k: v for k, v in plugin_details.items()
                   if k in ("xref", "risk_factor", "cvss_temporal_score",
                             "exploit_available", "exploit_ease",
                             "patch_publication_date", "vuln_publication_date",
                             "plugin_modification_date")}
        if trimmed:
            plugin_extra = (
                "\n\nAdditional plugin metadata:\n"
                + json.dumps(trimmed, indent=2, default=str)
            )

    first_found_str = (
        finding.first_found.strftime("%Y-%m-%d") if finding.first_found else "Unknown"
    )
    last_found_str = (
        finding.last_found.strftime("%Y-%m-%d") if finding.last_found else "Unknown"
    )

    prompt = f"""\
{context_block}

---

## Security Finding to Remediate

| Field             | Value                          |
|-------------------|--------------------------------|
| Plugin ID         | {finding.plugin_id}            |
| Plugin Name       | {finding.plugin_name}          |
| Plugin Family     | {finding.plugin_family}        |
| CVE(s)            | {cves_str}                     |
| Severity          | {finding.severity.upper()} (int={finding.severity_int}) |
| VPR Score         | {vpr_str}                      |
| CVSS3 Score       | {cvss_str}                     |
| CVSS3 Vector      | {finding.cvss3_vector or "N/A"}|
| State             | {finding.state}                |
| First Found       | {first_found_str}              |
| Last Found        | {last_found_str}               |

### Target Asset

| Field       | Value                         |
|-------------|-------------------------------|
| Asset ID    | {finding.asset_id}            |
| Hostname    | {finding.asset_name}          |
| IP Address  | {finding.ip_address}          |
| FQDN        | {finding.fqdn or "N/A"}       |
| OS          | {finding.os or "Unknown"}     |
| Asset Type  | {asset_type}                  |

### Synopsis

{finding.synopsis or "No synopsis available."}

### Description

{finding.description or "No description available."}

### Solution

{finding.solution or "No solution text available."}\
{plugin_extra}

---

Generate the complete remediation JSON now. Remember: output ONLY the JSON object.
"""
    return prompt
